package warp

import (
	"math/rand/v2"
	"net/netip"
	"slices"

	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/pasadizo-net/pasadizo/option"
	E "github.com/sagernet/sing/common/exceptions"
)

// The edges WARP serves each tunnel type on.
var (
	defaultMASQUEPrefixes = []netip.Prefix{
		netip.MustParsePrefix("162.159.198.0/24"),
	}
	defaultMASQUEPorts       = []uint16{443}
	defaultWireGuardPrefixes = []netip.Prefix{
		netip.MustParsePrefix("162.159.192.0/24"),
		netip.MustParsePrefix("162.159.195.0/24"),
		netip.MustParsePrefix("188.114.96.0/24"),
		netip.MustParsePrefix("188.114.97.0/24"),
		netip.MustParsePrefix("188.114.98.0/24"),
		netip.MustParsePrefix("188.114.99.0/24"),
	}
	defaultWireGuardPorts = []uint16{2408, 500, 1701, 4500}
)

// DefaultScanRange returns the edge prefixes and ports to scan for an endpoint type.
func DefaultScanRange(endpointType string) ([]netip.Prefix, []uint16, error) {
	switch endpointType {
	case C.TypeMASQUEClient:
		return defaultMASQUEPrefixes, defaultMASQUEPorts, nil
	case C.TypeWireGuard:
		return defaultWireGuardPrefixes, defaultWireGuardPorts, nil
	default:
		return nil, nil, E.New("cannot scan an endpoint of type ", endpointType)
	}
}

// Candidates returns up to limit distinct addresses from prefixes paired with ports,
// in random order, spread across the prefixes.
func Candidates(prefixes []netip.Prefix, ports []uint16, limit int, random *rand.Rand) []netip.AddrPort {
	if len(prefixes) == 0 || len(ports) == 0 || limit <= 0 {
		return nil
	}
	type slot struct {
		prefix netip.Prefix
		port   uint16
		size   uint64
	}
	var slots []slot
	var total uint64
	for _, prefix := range prefixes {
		prefix = prefix.Masked()
		hostBits := prefix.Addr().BitLen() - prefix.Bits()
		size := uint64(1) << min(hostBits, 32)
		for _, port := range ports {
			slots = append(slots, slot{prefix: prefix, port: port, size: size})
			total += size
		}
	}
	if uint64(limit) > total {
		limit = int(total)
	}
	seen := make(map[netip.AddrPort]struct{}, limit)
	candidates := make([]netip.AddrPort, 0, limit)
	for attempts := 0; len(candidates) < limit && attempts < limit*64; attempts++ {
		current := slots[len(candidates)%len(slots)]
		if uint64(len(seen)) >= total {
			break
		}
		candidate := netip.AddrPortFrom(randomAddress(current.prefix, current.size, random), current.port)
		if _, loaded := seen[candidate]; loaded {
			current = slots[random.IntN(len(slots))]
			candidate = netip.AddrPortFrom(randomAddress(current.prefix, current.size, random), current.port)
			if _, loaded = seen[candidate]; loaded {
				continue
			}
		}
		seen[candidate] = struct{}{}
		candidates = append(candidates, candidate)
	}
	random.Shuffle(len(candidates), func(i, j int) {
		candidates[i], candidates[j] = candidates[j], candidates[i]
	})
	return candidates
}

func randomAddress(prefix netip.Prefix, size uint64, random *rand.Rand) netip.Addr {
	offset := random.Uint64N(size)
	address := prefix.Addr().AsSlice()
	for i := len(address) - 1; i >= 0 && offset > 0; i-- {
		sum := uint64(address[i]) + offset&0xff
		address[i] = byte(sum)
		offset = offset>>8 + sum>>8
	}
	result, _ := netip.AddrFromSlice(address)
	return result
}

// WithServer returns a copy of a masque-client or wireguard endpoint that connects
// to server instead. The masque-client copy is on demand, so that a dial waits for
// its session.
func WithServer(endpoint option.Endpoint, server netip.AddrPort) (option.Endpoint, error) {
	switch options := endpoint.Options.(type) {
	case *option.MASQUEClientEndpointOptions:
		copied := *options
		copied.Server = server.Addr().String()
		copied.ServerPort = server.Port()
		copied.OnDemand = true
		endpoint.Options = &copied
	case *option.WireGuardEndpointOptions:
		if len(options.Peers) != 1 {
			return endpoint, E.New("cannot scan a wireguard endpoint with ", len(options.Peers), " peers")
		}
		copied := *options
		copied.Peers = slices.Clone(options.Peers)
		copied.Peers[0].Address = server.Addr().String()
		copied.Peers[0].Port = server.Port()
		endpoint.Options = &copied
	default:
		return endpoint, E.New("cannot scan an endpoint of type ", endpoint.Type)
	}
	return endpoint, nil
}
