package metrics

import (
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestNilRegistryIgnoresEgress(t *testing.T) {
	t.Parallel()
	var registry *Registry
	registry.EgressBlocked("direct", "tcp", netip.MustParseAddrPort("1.1.1.1:443"), "", "https://1.1.1.1/")
	require.Equal(t, Snapshot{}, registry.Snapshot())
}

func TestEgressBlocked(t *testing.T) {
	t.Parallel()
	registry := NewRegistry()
	registry.EgressBlocked("direct", "tcp", netip.MustParseAddrPort("142.250.0.1:443"), "www.google.com", "https://www.google.com/")
	registry.EgressBlocked("direct", "tcp", netip.MustParseAddrPort("142.250.0.1:443"), "www.google.com", "https://www.google.com/")
	registry.EgressBlocked("direct", "tcp", netip.MustParseAddrPort("1.1.1.1:443"), "", "https://1.1.1.1/")
	registry.EgressBlocked("direct", "udp", netip.MustParseAddrPort("8.8.8.8:53"), "", "dns://8.8.8.8/")

	snapshot := registry.Snapshot()
	require.Equal(t, []EgressSnapshot{
		{Outbound: "direct", Network: "tcp", Port: 443, Blocked: 3},
		{Outbound: "direct", Network: "udp", Port: 53, Blocked: 1},
	}, snapshot.Egress)
	require.Equal(t, []EgressRecentSnapshot{
		{Outbound: "direct", Network: "udp", Address: netip.MustParseAddr("8.8.8.8"), Port: 53, URL: "dns://8.8.8.8/", Blocked: 1},
		{Outbound: "direct", Network: "tcp", Address: netip.MustParseAddr("1.1.1.1"), Port: 443, URL: "https://1.1.1.1/", Blocked: 1},
		{Outbound: "direct", Network: "tcp", Address: netip.MustParseAddr("142.250.0.1"), Port: 443, Domain: "www.google.com", URL: "https://www.google.com/", Blocked: 2},
	}, snapshot.EgressRecent)
}

func TestEgressRecentExpires(t *testing.T) {
	t.Parallel()
	registry := NewRegistry()
	registry.EgressBlocked("direct", "tcp", netip.MustParseAddrPort("1.1.1.1:443"), "", "https://1.1.1.1/")

	blocked, recent := registry.egressSnapshot(time.Now().Add(EgressRecentWindow - time.Minute))
	require.Len(t, blocked, 1)
	require.Len(t, recent, 1)

	// After the window the destination leaves the recent metric for good,
	// and the counter stays.
	blocked, recent = registry.egressSnapshot(time.Now().Add(EgressRecentWindow + time.Minute))
	require.Equal(t, []EgressSnapshot{{Outbound: "direct", Network: "tcp", Port: 443, Blocked: 1}}, blocked)
	require.Empty(t, recent)
	_, recent = registry.egressSnapshot(time.Now())
	require.Empty(t, recent)
}
