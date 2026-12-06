package main

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	box "github.com/pasadizo-net/pasadizo"
	"github.com/pasadizo-net/pasadizo/common/warp"
	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/pasadizo-net/pasadizo/log"
	"github.com/pasadizo-net/pasadizo/option"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	"github.com/spf13/cobra"
)

const defaultWARPScanURL = "https://1.1.1.1/cdn-cgi/trace"

var (
	commandWARPScanFlagEndpoint    string
	commandWARPScanFlagPrefixes    []string
	commandWARPScanFlagPorts       []uint
	commandWARPScanFlagCount       int
	commandWARPScanFlagConcurrency int
	commandWARPScanFlagTimeout     time.Duration
	commandWARPScanFlagURL         string
	commandWARPScanFlagTop         int
)

var commandWARPScan = &cobra.Command{
	Use:   "scan",
	Short: "Find WARP edges that carry traffic for an endpoint",
	Long: `Try a masque-client or wireguard endpoint of the configuration against WARP edge addresses, and list the edges that carry traffic, fastest first.

For each candidate, the endpoint is started with the candidate as its server and fetches --url through the tunnel. An edge counts only when that fetch gets an answer below 400, so an edge that completes the handshake but drops traffic is left out. With the default URL, the answer must also say warp=on.

Candidates are taken at random from --prefix and --port, which default to the edges WARP serves the endpoint's tunnel type on.`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		err := scanWARP()
		if err != nil {
			log.Fatal(err)
		}
	},
}

func init() {
	flags := commandWARPScan.Flags()
	flags.StringVar(&commandWARPScanFlagEndpoint, "endpoint", "", "Tag of the endpoint to scan for; the only masque-client or wireguard endpoint when empty")
	flags.StringSliceVar(&commandWARPScanFlagPrefixes, "prefix", nil, "Edge prefix to take candidates from (repeatable)")
	flags.UintSliceVar(&commandWARPScanFlagPorts, "port", nil, "Edge port to try (repeatable)")
	flags.IntVar(&commandWARPScanFlagCount, "count", 64, "Number of candidates to try")
	flags.IntVar(&commandWARPScanFlagConcurrency, "concurrency", 8, "Number of candidates tried at once")
	flags.DurationVar(&commandWARPScanFlagTimeout, "timeout", 8*time.Second, "Time a candidate has to connect and fetch")
	flags.StringVar(&commandWARPScanFlagURL, "url", defaultWARPScanURL, "URL fetched through the tunnel")
	flags.IntVar(&commandWARPScanFlagTop, "top", 10, "Number of working edges to print")
	commandWARP.AddCommand(commandWARPScan)
}

type warpScanResult struct {
	server  netip.AddrPort
	latency time.Duration
	err     error
}

func scanWARP() error {
	options, err := readConfigAndMerge()
	if err != nil {
		return err
	}
	endpoint, err := findWARPScanEndpoint(options.Endpoints, commandWARPScanFlagEndpoint)
	if err != nil {
		return err
	}
	prefixes, ports, err := warp.DefaultScanRange(endpoint.Type)
	if err != nil {
		return err
	}
	if len(commandWARPScanFlagPrefixes) > 0 {
		prefixes = nil
		for _, prefixString := range commandWARPScanFlagPrefixes {
			prefix, parseErr := netip.ParsePrefix(prefixString)
			if parseErr != nil {
				address, addressErr := netip.ParseAddr(prefixString)
				if addressErr != nil {
					return E.Cause(parseErr, "parse prefix")
				}
				prefix = netip.PrefixFrom(address, address.BitLen())
			}
			prefixes = append(prefixes, prefix)
		}
	}
	if len(commandWARPScanFlagPorts) > 0 {
		ports = nil
		for _, port := range commandWARPScanFlagPorts {
			if port == 0 || port > 65535 {
				return E.New("invalid port: ", port)
			}
			ports = append(ports, uint16(port))
		}
	}
	candidates := warp.Candidates(prefixes, ports, commandWARPScanFlagCount, rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64())))
	if len(candidates) == 0 {
		return E.New("no candidates")
	}
	log.Info("trying ", len(candidates), " edges for endpoint ", endpoint.Tag)
	results := make([]warpScanResult, len(candidates))
	semaphore := make(chan struct{}, max(commandWARPScanFlagConcurrency, 1))
	var group sync.WaitGroup
	for i, candidate := range candidates {
		group.Go(func() {
			select {
			case semaphore <- struct{}{}:
			case <-globalCtx.Done():
				results[i] = warpScanResult{server: candidate, err: globalCtx.Err()}
				return
			}
			defer func() { <-semaphore }()
			latency, probeErr := probeWARPEdge(&options, endpoint, candidate)
			results[i] = warpScanResult{server: candidate, latency: latency, err: probeErr}
			if probeErr != nil {
				log.Debug(candidate, ": ", probeErr)
			} else {
				log.Info(candidate, ": ", latency.Round(time.Millisecond))
			}
		})
	}
	group.Wait()
	working := slices.DeleteFunc(slices.Clone(results), func(result warpScanResult) bool { return result.err != nil })
	slices.SortFunc(working, func(a, b warpScanResult) int { return int(a.latency - b.latency) })
	if len(working) == 0 {
		return E.Cause(results[0].err, "none of ", len(candidates), " edges carried traffic, first error")
	}
	fmt.Fprint(os.Stderr, len(working), " of ", len(candidates), " edges carried traffic\n")
	for _, result := range working[:min(len(working), max(commandWARPScanFlagTop, 1))] {
		fmt.Fprintf(os.Stdout, "%-24s %v\n", result.server, result.latency.Round(time.Millisecond))
	}
	return nil
}

func findWARPScanEndpoint(endpoints []option.Endpoint, tag string) (option.Endpoint, error) {
	var found []option.Endpoint
	for _, endpoint := range endpoints {
		if tag != "" {
			if endpoint.Tag == tag {
				return endpoint, nil
			}
			continue
		}
		if endpoint.Type == C.TypeMASQUEClient || endpoint.Type == C.TypeWireGuard {
			found = append(found, endpoint)
		}
	}
	if tag != "" {
		return option.Endpoint{}, E.New("endpoint not found: ", tag)
	}
	switch len(found) {
	case 0:
		return option.Endpoint{}, E.New("no masque-client or wireguard endpoint in the configuration")
	case 1:
		return found[0], nil
	default:
		return option.Endpoint{}, E.New("several masque-client or wireguard endpoints in the configuration: name one with --endpoint")
	}
}

// probeWARPEdge starts endpoint, sent to server, in a box of its own and fetches
// the scan URL through it. The box keeps the outbounds and DNS servers of the
// configuration, which the endpoint may dial or resolve through, but none of
// its inbounds, other endpoints or rules.
func probeWARPEdge(options *option.Options, endpoint option.Endpoint, server netip.AddrPort) (time.Duration, error) {
	endpoint, err := warp.WithServer(endpoint, server)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(globalCtx, commandWARPScanFlagTimeout)
	defer cancel()
	instance, err := box.New(box.Options{
		Context: service.ExtendContext(globalCtx),
		Options: probeWARPOptions(options, endpoint),
	})
	if err != nil {
		return 0, err
	}
	defer instance.Close()
	start := time.Now()
	err = instance.Start()
	if err != nil {
		return 0, err
	}
	dialer, loaded := instance.Endpoint().Get(endpoint.Tag)
	if !loaded {
		return 0, E.New("endpoint not started")
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, M.ParseSocksaddr(addr))
		},
		ForceAttemptHTTP2: true,
	}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, commandWARPScanFlagURL, nil)
	if err != nil {
		return 0, err
	}
	response, err := transport.RoundTrip(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	if err != nil {
		return 0, err
	}
	latency := time.Since(start)
	if response.StatusCode >= 400 {
		return 0, E.New("unexpected status ", response.Status)
	}
	if commandWARPScanFlagURL == defaultWARPScanURL && !strings.Contains(string(body), "\nwarp=on") && !strings.Contains(string(body), "\nwarp=plus") {
		return 0, E.New("the trace does not say warp=on")
	}
	return latency, nil
}

func probeWARPOptions(options *option.Options, endpoint option.Endpoint) option.Options {
	probeOptions := option.Options{
		Log:       &option.LogOptions{Disabled: true},
		Outbounds: options.Outbounds,
		Endpoints: []option.Endpoint{endpoint},
	}
	if options.DNS != nil {
		dnsOptions := *options.DNS
		dnsOptions.Rules = nil
		probeOptions.DNS = &dnsOptions
	}
	if options.Route != nil {
		probeOptions.Route = &option.RouteOptions{
			AutoDetectInterface:   options.Route.AutoDetectInterface,
			DefaultInterface:      options.Route.DefaultInterface,
			DefaultMark:           options.Route.DefaultMark,
			DefaultDomainResolver: options.Route.DefaultDomainResolver,
		}
	}
	return probeOptions
}
