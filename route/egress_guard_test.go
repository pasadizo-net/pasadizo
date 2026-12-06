package route

import (
	"context"
	"net/netip"
	"testing"

	"github.com/pasadizo-net/pasadizo/adapter"
	"github.com/pasadizo-net/pasadizo/common/metrics"
	"github.com/pasadizo-net/pasadizo/log"
	"github.com/pasadizo-net/pasadizo/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func TestNewEgressGuardWithoutOptions(t *testing.T) {
	t.Parallel()
	guard, err := NewEgressGuard(context.Background(), nil, log.NewNOPFactory().NewLogger("egress-guard"), nil)
	require.NoError(t, err)
	require.Nil(t, guard)
}

func newTestEgressGuard(t *testing.T, ctx context.Context, prefixes ...string) *EgressGuard {
	t.Helper()
	var options option.EgressGuardOptions
	for _, prefix := range prefixes {
		options.IPCIDR = append(options.IPCIDR, netip.MustParsePrefix(prefix))
	}
	options.IPCIDR = badoption.Listable[netip.Prefix](options.IPCIDR)
	guard, err := NewEgressGuard(ctx, nil, log.NewNOPFactory().NewLogger("egress-guard"), &options)
	require.NoError(t, err)
	return guard
}

func TestEgressGuardAllowed(t *testing.T) {
	t.Parallel()
	guard := newTestEgressGuard(t, context.Background(), "2.144.0.0/14", "77.104.112.0/22")
	for _, address := range []string{
		"2.144.10.1", "77.104.113.9", "::ffff:2.144.10.1", // the allowed prefixes
		"192.168.78.254", "10.0.0.1", "127.0.0.1", "169.254.1.1", "100.64.0.1", // never leave the house
		"224.0.0.251", "255.255.255.255", "0.0.0.0", "::1", "fe80::1", "fd00::1", "ff02::fb",
	} {
		require.True(t, guard.Allowed(netip.MustParseAddr(address)), address)
	}
	for _, address := range []string{"1.1.1.1", "142.250.0.1", "2.148.0.1", "2606:4700::1111"} {
		require.False(t, guard.Allowed(netip.MustParseAddr(address)), address)
	}
}

func TestEgressGuardExcludeOutbound(t *testing.T) {
	t.Parallel()
	guard, err := NewEgressGuard(context.Background(), nil, log.NewNOPFactory().NewLogger("egress-guard"), &option.EgressGuardOptions{
		ExcludeOutbound: []string{"starlink"},
	})
	require.NoError(t, err)
	require.True(t, guard.Guards("direct"))
	require.True(t, guard.Guards(""))
	require.False(t, guard.Guards("starlink"))
}

func TestEgressGuardCheck(t *testing.T) {
	t.Parallel()
	registry := metrics.NewRegistry()
	guard := newTestEgressGuard(t, service.ContextWithPtr(context.Background(), registry), "2.144.0.0/14")

	require.NoError(t, guard.Check(context.Background(), "tcp4", netip.MustParseAddrPort("2.144.10.1:443")))

	ctx := adapter.WithContext(context.Background(), &adapter.InboundContext{
		Outbound:    "direct",
		Destination: M.ParseSocksaddrHostPort("www.google.com", 443),
	})
	err := guard.Check(ctx, "tcp4", netip.MustParseAddrPort("142.250.0.1:443"))
	require.ErrorContains(t, err, "142.250.0.1:443")
	snapshot := registry.Snapshot()
	require.Equal(t, []metrics.EgressSnapshot{{Outbound: "direct", Network: "tcp", Port: 443, Blocked: 1}}, snapshot.Egress)
	require.Equal(t, []metrics.EgressRecentSnapshot{{
		Outbound: "direct", Network: "tcp", Address: netip.MustParseAddr("142.250.0.1"), Port: 443,
		Domain: "www.google.com", URL: "https://www.google.com/", Blocked: 1,
	}}, snapshot.EgressRecent)
}

func TestEgressURL(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		network     string
		destination string
		domain      string
		url         string
	}{
		{"tcp", "142.250.0.1:443", "www.google.com", "https://www.google.com/"},
		{"tcp", "1.1.1.1:443", "", "https://1.1.1.1/"},
		{"tcp", "93.184.215.14:80", "example.com", "http://example.com/"},
		{"udp", "142.250.0.1:443", "www.youtube.com", "quic://www.youtube.com/"},
		{"udp", "8.8.8.8:53", "", "dns://8.8.8.8/"},
		{"tcp", "8.8.8.8:53", "", "dns://8.8.8.8/"},
		{"tcp", "[2606:4700::1111]:443", "", "https://[2606:4700::1111]/"},
		{"tcp", "149.154.167.51:5222", "", "tcp://149.154.167.51:5222"},
		{"icmp", "1.1.1.1:0", "", "icmp://1.1.1.1"},
		{"udp", "162.159.200.1:123", "time.cloudflare.com", "udp://time.cloudflare.com:123"},
	} {
		require.Equal(t, test.url, EgressURL(test.network, netip.MustParseAddrPort(test.destination), test.domain))
	}
}

// A guarded UDP socket asks the guard for every packet, so Allowed must stay
// cheap and allocation free with a country-sized list.
func BenchmarkEgressGuardAllowed(b *testing.B) {
	var options option.EgressGuardOptions
	for i := range 2000 {
		options.IPCIDR = append(options.IPCIDR, netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(2 + i/256), byte(i), 0, 0}), 20))
	}
	guard, err := NewEgressGuard(context.Background(), nil, log.NewNOPFactory().NewLogger("egress-guard"), &options)
	require.NoError(b, err)
	addresses := []netip.Addr{netip.MustParseAddr("5.200.0.1"), netip.MustParseAddr("142.250.0.1")}
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		guard.Allowed(addresses[i%2])
	}
}
