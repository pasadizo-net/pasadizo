package metrics

import (
	"net/netip"
	"strconv"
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

	blocked, recent, _ := registry.egressSnapshot(time.Now().Add(EgressRecentWindow - time.Minute))
	require.Len(t, blocked, 1)
	require.Len(t, recent, 1)

	// After the window the destination leaves the recent metric for good,
	// and the counter stays.
	blocked, recent, _ = registry.egressSnapshot(time.Now().Add(EgressRecentWindow + time.Minute))
	require.Equal(t, []EgressSnapshot{{Outbound: "direct", Network: "tcp", Port: 443, Blocked: 1}}, blocked)
	require.Empty(t, recent)
	_, recent, _ = registry.egressSnapshot(time.Now())
	require.Empty(t, recent)
}

func TestEgressRecentIsBounded(t *testing.T) {
	t.Parallel()
	registry := NewRegistry()
	// A client that sweeps ports: one destination per port, with no scrape
	// in between.
	for port := range EgressRecentLimit + 10 {
		registry.EgressBlocked("direct", "tcp", netip.AddrPortFrom(netip.MustParseAddr("1.1.1.1"), uint16(1000+port)), "", "tcp://1.1.1.1:"+strconv.Itoa(1000+port))
	}
	registry.egressRecent.access.Lock()
	held := len(registry.egressRecent.entries)
	registry.egressRecent.access.Unlock()
	require.Equal(t, EgressRecentLimit, held)

	// A destination that is already held still counts.
	registry.EgressBlocked("direct", "tcp", netip.MustParseAddrPort("1.1.1.1:1000"), "", "tcp://1.1.1.1:1000")

	snapshot := registry.Snapshot()
	require.Len(t, snapshot.EgressRecent, EgressRecentLimit)
	require.Equal(t, uint64(10), snapshot.EgressRecentDropped)
	var total uint64
	for _, egress := range snapshot.Egress {
		total += egress.Blocked
	}
	require.Equal(t, uint64(EgressRecentLimit+11), total)
	for _, recent := range snapshot.EgressRecent {
		if recent.Port == 1000 {
			require.Equal(t, uint64(2), recent.Blocked)
		}
	}
}

func TestEgressRecentPrunesOnInsert(t *testing.T) {
	t.Parallel()
	registry := NewRegistry()
	for port := range EgressRecentLimit {
		registry.EgressBlocked("direct", "tcp", netip.AddrPortFrom(netip.MustParseAddr("1.1.1.1"), uint16(1000+port)), "", "")
	}
	// Age every held destination past the window, as if nobody scraped.
	registry.egressRecent.access.Lock()
	for _, recent := range registry.egressRecent.entries {
		recent.last = time.Now().Add(-EgressRecentWindow - time.Minute).UnixNano()
	}
	registry.egressRecent.access.Unlock()

	// A new destination makes room by dropping the expired ones, without a
	// scrape.
	registry.EgressBlocked("direct", "tcp", netip.MustParseAddrPort("8.8.8.8:443"), "", "https://8.8.8.8/")
	registry.egressRecent.access.Lock()
	held := len(registry.egressRecent.entries)
	dropped := registry.egressRecent.dropped
	registry.egressRecent.access.Unlock()
	require.Equal(t, 1, held)
	require.Zero(t, dropped)
}
