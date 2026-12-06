package warp

import (
	"math/rand/v2"
	"net/netip"
	"testing"

	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/pasadizo-net/pasadizo/option"
)

func TestCandidates(t *testing.T) {
	t.Parallel()
	random := rand.New(rand.NewPCG(1, 2))
	prefixes := []netip.Prefix{netip.MustParsePrefix("162.159.192.0/24"), netip.MustParsePrefix("188.114.96.0/30")}
	ports := []uint16{2408, 500}
	candidates := Candidates(prefixes, ports, 40, random)
	if len(candidates) != 40 {
		t.Fatalf("got %d candidates", len(candidates))
	}
	seen := make(map[netip.AddrPort]bool)
	perPrefix := make(map[netip.Prefix]int)
	for _, candidate := range candidates {
		if seen[candidate] {
			t.Fatalf("duplicate candidate %s", candidate)
		}
		seen[candidate] = true
		if candidate.Port() != 2408 && candidate.Port() != 500 {
			t.Fatalf("unexpected port in %s", candidate)
		}
		matched := false
		for _, prefix := range prefixes {
			if prefix.Contains(candidate.Addr()) {
				perPrefix[prefix]++
				matched = true
			}
		}
		if !matched {
			t.Fatalf("candidate %s outside the prefixes", candidate)
		}
	}
	if perPrefix[prefixes[1]] != 8 {
		t.Fatalf("the /30 gave %d of its 8 candidates", perPrefix[prefixes[1]])
	}
}

func TestCandidatesSmallRange(t *testing.T) {
	t.Parallel()
	candidates := Candidates([]netip.Prefix{netip.MustParsePrefix("162.159.198.1/32")}, []uint16{443}, 10, rand.New(rand.NewPCG(1, 2)))
	if len(candidates) != 1 || candidates[0] != netip.MustParseAddrPort("162.159.198.1:443") {
		t.Fatalf("unexpected candidates %v", candidates)
	}
}

func TestWithServer(t *testing.T) {
	t.Parallel()
	device := NewTestDevice(t)
	server := netip.MustParseAddrPort("162.159.198.7:443")
	for _, tunnel := range []Tunnel{TunnelMASQUE, TunnelWireGuard} {
		device.Tunnel = tunnel
		original := device.EndpointOptions("warp")
		changed, err := WithServer(original, server)
		if err != nil {
			t.Fatal(err)
		}
		switch options := changed.Options.(type) {
		case *option.MASQUEClientEndpointOptions:
			if options.Server != "162.159.198.7" || options.ServerPort != 443 {
				t.Fatalf("unexpected server %s:%d", options.Server, options.ServerPort)
			}
			if original.Options.(*option.MASQUEClientEndpointOptions).Server != device.Endpoint {
				t.Fatal("the original endpoint changed")
			}
		case *option.WireGuardEndpointOptions:
			if options.Peers[0].Address != "162.159.198.7" || options.Peers[0].Port != 443 {
				t.Fatalf("unexpected peer %+v", options.Peers[0])
			}
			if original.Options.(*option.WireGuardEndpointOptions).Peers[0].Address != device.Endpoint {
				t.Fatal("the original endpoint changed")
			}
		}
	}
	_, err := WithServer(option.Endpoint{Type: C.TypeTailscale}, server)
	if err == nil {
		t.Fatal("scanned a tailscale endpoint")
	}
}
