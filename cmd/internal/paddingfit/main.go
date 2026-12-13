// Command paddingfit fits an AnyTLS padding_scheme to the TLS records of one
// real HTTPS server, from a packet capture, and compares the packet sizes of
// two captures.
//
// AnyTLS pads only what the client sends: the server gives the client the
// scheme, and the client splits and pads its first writes on a session into
// records of the sizes the scheme draws. Line 0 is the authentication request
// (a 32-byte password hash, a 2-byte length and the padding), line n the n-th
// write after it. fit therefore fits each line to the n-th application data
// record that real clients send to the server after the handshake.
//
// To fit a scheme to a server:
//
//  1. Capture headless Chromium loading several pages of the site, three
//     times each (needs Docker; the image is removed afterwards):
//
//     RUNS=3 cmd/internal/paddingfit/capture.sh capture/real https://www.example.com/ https://www.example.com/about/
//
//  2. Fit the first 20 writes:
//
//     go run ./cmd/internal/paddingfit fit -sni www.example.com -packets 20 capture/real/capture.pcap
//
//  3. Put the printed lines in the AnyTLS inbound's padding_scheme, capture
//     the proxy, and compare:
//
//     go run ./cmd/internal/paddingfit compare -real capture/real/capture.pcap -real-sni www.example.com \
//     -test capture/anytls.pcap -test-port 8443
//
// show prints the TLS records and the first packets of each connection.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"strings"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "fit":
		err = fit(os.Args[2:], os.Stdout, os.Stderr)
	case "show":
		err = show(os.Args[2:], os.Stdout)
	case "compare":
		err = compare(os.Args[2:], os.Stdout)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "paddingfit:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: paddingfit fit|show|compare [flags] <capture.pcap>...")
	os.Exit(2)
}

// selection picks the connections of a capture.
type selection struct {
	port  uint
	sni   string
	limit int
}

func (s *selection) register(flags *flag.FlagSet, prefix string) {
	flags.UintVar(&s.port, prefix+"port", 443, "server TCP port")
	flags.StringVar(&s.sni, prefix+"sni", "", "keep only connections with this server name (empty: all)")
	flags.IntVar(&s.limit, prefix+"mss", 1448, "segment payload limit when the capture has no SYN")
}

func (s *selection) load(paths []string) ([]*flow, error) {
	if len(paths) == 0 {
		return nil, fmt.Errorf("no capture given")
	}
	var flows []*flow
	for _, path := range paths {
		packets, err := readPcap(path)
		if err != nil {
			return nil, err
		}
		for _, item := range assembleFlows(packets, uint16(s.port), s.limit) {
			if item.finished < 0 || s.sni != "" && item.sni != s.sni {
				continue
			}
			flows = append(flows, item)
		}
	}
	if len(flows) == 0 {
		return nil, fmt.Errorf("no complete TLS connection to port %d with server name %q", s.port, s.sni)
	}
	return flows, nil
}

// authRequestSize is the plaintext of the AnyTLS authentication request
// without padding: the SHA-256 of the password and the padding length.
const authRequestSize = 32 + 2

func fit(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("fit", flag.ExitOnError)
	var choose selection
	choose.register(flags, "")
	lines := flags.Int("packets", 16, "number of client writes to shape (the scheme's stop)")
	minFlows := flags.Int("min-flows", 4, "stop at the first write that fewer connections reach")
	low := flags.Float64("low", 0.1, "quantile for the bottom of each range")
	high := flags.Float64("high", 0.9, "quantile for the top of each range")
	format := flags.String("format", "json", "output: json (an array for padding_scheme) or text (the scheme itself)")
	_ = flags.Parse(args)
	flows, err := choose.load(flags.Args())
	if err != nil {
		return err
	}
	var perIndex [][]int
	for _, item := range flows {
		for index, size := range item.clientRecords() {
			if index >= *lines {
				break
			}
			if index == len(perIndex) {
				perIndex = append(perIndex, nil)
			}
			perIndex[index] = append(perIndex[index], size)
		}
	}
	scheme := []string{""}
	fmt.Fprintf(stderr, "%d connections; client record plaintext per write:\n", len(flows))
	fmt.Fprintln(stderr, "write  n    min  p10  p50  p90   max  scheme")
	for index, sizes := range perIndex {
		if len(sizes) < *minFlows {
			break
		}
		slices.Sort(sizes)
		bottom, top := quantile(sizes, *low), quantile(sizes, *high)
		if index == 0 {
			bottom, top = bottom-authRequestSize, top-authRequestSize
		}
		bottom, top = max(bottom, 1), max(top, 1)
		line := fmt.Sprintf("%d=%s", index, sizeRange(bottom, top))
		scheme = append(scheme, line)
		fmt.Fprintf(stderr, "%5d %3d %5d %4d %4d %4d %5d  %s\n", index, len(sizes), sizes[0], quantile(sizes, 0.1), quantile(sizes, 0.5), quantile(sizes, 0.9), sizes[len(sizes)-1], line)
	}
	if len(scheme) == 1 {
		return fmt.Errorf("fewer than %d connections sent an application data record", *minFlows)
	}
	scheme[0] = fmt.Sprintf("stop=%d", len(scheme)-1)
	switch *format {
	case "json":
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(scheme)
	case "text":
		_, err = fmt.Fprintln(stdout, strings.Join(scheme, "\n"))
		return err
	default:
		return fmt.Errorf("unknown format %q", *format)
	}
}

// sizeRange writes a range of the padding scheme. AnyTLS draws a size in
// [min, max) and uses min alone when they are equal, so the top of the
// range is one past the largest size wanted.
func sizeRange(bottom, top int) string {
	if top <= bottom {
		return fmt.Sprintf("%d-%d", bottom, bottom)
	}
	return fmt.Sprintf("%d-%d", bottom, top+1)
}

// quantile returns the nearest-rank quantile of sorted values.
func quantile(sorted []int, q float64) int {
	rank := int(math.Ceil(q*float64(len(sorted)))) - 1
	return sorted[min(max(rank, 0), len(sorted)-1)]
}

func show(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("show", flag.ExitOnError)
	var choose selection
	choose.register(flags, "")
	count := flags.Int("packets", 20, "number of post-handshake packets and records to print")
	_ = flags.Parse(args)
	flows, err := choose.load(flags.Args())
	if err != nil {
		return err
	}
	for _, item := range flows {
		version := "TLS 1.2"
		if item.tls13 {
			version = "TLS 1.3"
		}
		fmt.Fprintf(stdout, "%s %s -> %s %q %s, segment limit up %d down %d\n", item.start.Format("15:04:05.000"), item.client, item.server, item.sni, version, item.up.limit, item.down.limit)
		fmt.Fprintf(stdout, "  client records: %v\n", head(item.clientRecords(), *count))
		fmt.Fprintf(stdout, "  server records: %v\n", head(item.serverRecords(), *count))
		fmt.Fprintf(stdout, "  packets:        %v\n", head(item.packets(), *count))
	}
	return nil
}

func head[T any](values []T, count int) []T {
	return values[:min(len(values), count)]
}

func compare(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("compare", flag.ExitOnError)
	var real, test selection
	real.register(flags, "real-")
	test.register(flags, "test-")
	realPaths := flags.String("real", "", "comma-separated captures of the real server")
	testPaths := flags.String("test", "", "comma-separated captures to compare with them")
	count := flags.Int("packets", 20, "number of post-handshake packets to compare")
	_ = flags.Parse(args)
	realFlows, err := real.load(splitList(*realPaths))
	if err != nil {
		return fmt.Errorf("real: %w", err)
	}
	testFlows, err := test.load(splitList(*testPaths))
	if err != nil {
		return fmt.Errorf("test: %w", err)
	}
	realPackets := flowPackets(realFlows, *count)
	testPackets := flowPackets(testFlows, *count)
	fmt.Fprintf(stdout, "%d real and %d test connections; first %d packets after the client's Finished (+ up, - down)\n", len(realFlows), len(testFlows), *count)
	fmt.Fprintln(stdout, "packet  real: up%  p10   p50   p90 | test: up%  p10   p50   p90")
	for index := range *count {
		fmt.Fprintf(stdout, "%6d  %s | %s\n", index, positionSummary(realPackets, index), positionSummary(testPackets, index))
	}
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "client record  real: p10  p50  p90 | test: p10  p50  p90 | test inside real p10-p90")
	realRecords := flowRecords(realFlows, *count)
	testRecords := flowRecords(testFlows, *count)
	for index := range *count {
		fmt.Fprintf(stdout, "%13d  %s | %s | %s\n", index, recordSummary(realRecords, index), recordSummary(testRecords, index), insideBand(realRecords, testRecords, index))
	}
	fmt.Fprintln(stdout)
	divergence := packetDivergence(testPackets, realPackets, *count)
	var floor float64
	if len(realPackets) >= 4 {
		half := len(realPackets) / 2
		floor = packetDivergence(realPackets[half:], realPackets[:half], *count)
	}
	fmt.Fprintf(stdout, "divergence of the test packets from the real ones: %.2f nats (sum over the %d positions of KL(test||real), %d-byte bins)\n", divergence, *count, divergenceBin)
	fmt.Fprintf(stdout, "the same between two halves of the real connections: %.2f nats\n", floor)
	return nil
}

func splitList(value string) []string {
	var out []string
	for item := range strings.SplitSeq(value, ",") {
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

func flowPackets(flows []*flow, count int) [][]packet {
	out := make([][]packet, len(flows))
	for index, item := range flows {
		out[index] = head(item.packets(), count)
	}
	return out
}

func flowRecords(flows []*flow, count int) [][]int {
	out := make([][]int, len(flows))
	for index, item := range flows {
		out[index] = head(item.clientRecords(), count)
	}
	return out
}

func positionSummary(flows [][]packet, index int) string {
	var up, sizes []int
	for _, item := range flows {
		if index < len(item) {
			size := int(item[index])
			if size > 0 {
				up = append(up, size)
			}
			sizes = append(sizes, abs(size))
		}
	}
	if len(sizes) == 0 {
		return fmt.Sprintf("%8s %5s %5s %5s", "-", "-", "-", "-")
	}
	slices.Sort(sizes)
	return fmt.Sprintf("%7.0f%% %5d %5d %5d", 100*float64(len(up))/float64(len(sizes)), quantile(sizes, 0.1), quantile(sizes, 0.5), quantile(sizes, 0.9))
}

func recordValues(flows [][]int, index int) []int {
	var values []int
	for _, item := range flows {
		if index < len(item) {
			values = append(values, item[index])
		}
	}
	slices.Sort(values)
	return values
}

func recordSummary(flows [][]int, index int) string {
	values := recordValues(flows, index)
	if len(values) == 0 {
		return fmt.Sprintf("%9s %4s %4s", "-", "-", "-")
	}
	return fmt.Sprintf("%9d %4d %4d", quantile(values, 0.1), quantile(values, 0.5), quantile(values, 0.9))
}

func insideBand(real, test [][]int, index int) string {
	realValues, testValues := recordValues(real, index), recordValues(test, index)
	if len(realValues) == 0 || len(testValues) == 0 {
		return "-"
	}
	bottom, top := quantile(realValues, 0.1), quantile(realValues, 0.9)
	inside := 0
	for _, value := range testValues {
		if value >= bottom && value <= top {
			inside++
		}
	}
	return fmt.Sprintf("%.0f%%", 100*float64(inside)/float64(len(testValues)))
}

// divergenceBin is the width of the size bins of packetDivergence.
const divergenceBin = 100

// packetDivergence sums, over the packet positions, the Kullback-Leibler
// divergence of the distribution of (direction, size bin) at that position
// in p from the one in q. A connection with fewer packets counts as an event
// of its own. Both distributions are smoothed by adding one half to every
// event seen in either.
func packetDivergence(p, q [][]packet, count int) float64 {
	const absent = math.MinInt
	var total float64
	for index := range count {
		pCounts, qCounts := make(map[int]float64), make(map[int]float64)
		event := func(flow []packet) int {
			if index >= len(flow) {
				return absent
			}
			size := int(flow[index])
			if size < 0 {
				return -1 - (-size)/divergenceBin
			}
			return size / divergenceBin
		}
		for _, item := range p {
			pCounts[event(item)]++
		}
		for _, item := range q {
			qCounts[event(item)]++
		}
		support := make(map[int]struct{})
		for key := range pCounts {
			support[key] = struct{}{}
		}
		for key := range qCounts {
			support[key] = struct{}{}
		}
		smoothing := 0.5 * float64(len(support))
		pTotal, qTotal := float64(len(p))+smoothing, float64(len(q))+smoothing
		for key := range support {
			pShare := (pCounts[key] + 0.5) / pTotal
			qShare := (qCounts[key] + 0.5) / qTotal
			total += pShare * math.Log(pShare/qShare)
		}
	}
	return total
}

func abs(value int) int {
	if value < 0 {
		return -value
	}
	return value
}
