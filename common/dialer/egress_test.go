package dialer

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// prefixGuard allows the addresses in one prefix and records every check.
type prefixGuard struct {
	access     sync.Mutex
	allowed    netip.Prefix
	checks     []netip.AddrPort
	suppressed []int
}

func (*prefixGuard) Guards(string) bool {
	return true
}

func (g *prefixGuard) Allowed(address netip.Addr) bool {
	g.access.Lock()
	defer g.access.Unlock()
	return g.allowed.Contains(address)
}

func (g *prefixGuard) allow(prefix netip.Prefix) {
	g.access.Lock()
	defer g.access.Unlock()
	g.allowed = prefix
}

func (g *prefixGuard) Suppressed(_ context.Context, _ string, count int) {
	g.access.Lock()
	defer g.access.Unlock()
	g.suppressed = append(g.suppressed, count)
}

func (g *prefixGuard) Check(_ context.Context, _ string, destination netip.AddrPort) error {
	g.access.Lock()
	defer g.access.Unlock()
	g.checks = append(g.checks, destination)
	if g.allowed.Contains(destination.Addr()) {
		return nil
	}
	return errors.New("refused " + destination.String())
}

func TestAllowedAddresses(t *testing.T) {
	t.Parallel()
	guard := &prefixGuard{allowed: netip.MustParsePrefix("2.144.0.0/14")}
	dialer := &DefaultDialer{egressGuard: guard}
	addresses, err := dialer.allowedAddresses(context.Background(), "tcp", 443, nil)
	require.NoError(t, err)
	require.Empty(t, addresses)

	addresses, err = dialer.allowedAddresses(context.Background(), "tcp", 443, []netip.Addr{
		netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2.144.0.1"), netip.MustParseAddr("2.144.0.2"),
	})
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("2.144.0.1"), netip.MustParseAddr("2.144.0.2")}, addresses)

	_, err = dialer.allowedAddresses(context.Background(), "tcp", 443, []netip.Addr{
		netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8"),
	})
	require.EqualError(t, err, "refused 1.1.1.1:443")
	// A connection that the guard refuses is checked once, whatever the
	// number of its addresses.
	require.Equal(t, []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:443")}, guard.checks)
}

// countingPacketConn counts the packets that reach the socket.
type countingPacketConn struct {
	net.PacketConn
	written int
}

func (c *countingPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.written++
	return len(p), nil
}

func (*countingPacketConn) Close() error {
	return nil
}

func TestEgressPacketConn(t *testing.T) {
	t.Parallel()
	guard := &prefixGuard{allowed: netip.MustParsePrefix("2.144.0.0/14")}
	upstream := &countingPacketConn{}
	conn := newEgressPacketConn(context.Background(), upstream, guard)
	allowed := &net.UDPAddr{IP: net.ParseIP("2.144.0.1"), Port: 443}
	refused := &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 443}

	for range 3 {
		_, err := conn.WriteTo([]byte("x"), allowed)
		require.NoError(t, err)
		_, err = conn.WriteTo([]byte("x"), refused)
		require.ErrorContains(t, err, "refused 1.1.1.1:443")
	}
	require.Equal(t, 3, upstream.written)
	// An allowed destination is not checked one by one; a refused one is
	// checked, and so logged and counted, once in the window.
	require.Equal(t, []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:443")}, guard.checks)
}

// A socket that sprays many refused destinations logs a bounded number of
// them per window and sums up the rest, and keeps no state per destination.
func TestEgressPacketConnBoundsRefusals(t *testing.T) {
	t.Parallel()
	guard := &prefixGuard{allowed: netip.MustParsePrefix("2.144.0.0/14")}
	upstream := &countingPacketConn{}
	conn := newEgressPacketConn(context.Background(), upstream, guard)
	now := time.Unix(1000, 0)
	conn.now = func() time.Time { return now }

	spray := func(first, count int) {
		for i := first; i < first+count; i++ {
			_, err := conn.WriteTo([]byte("x"), &net.UDPAddr{IP: net.IPv4(1, 1, byte(i>>8), byte(i)), Port: 6881})
			require.Error(t, err)
		}
	}
	spray(0, 10000)
	require.Len(t, guard.checks, egressLogLimit)
	require.Len(t, conn.logged, egressLogLimit)
	require.Empty(t, guard.suppressed)

	now = now.Add(egressLogWindow)
	spray(0, 1)
	require.Equal(t, []int{10000 - egressLogLimit}, guard.suppressed)
	require.Len(t, guard.checks, egressLogLimit+1)

	spray(1, 1)
	require.NoError(t, conn.Close())
	require.Equal(t, []int{10000 - egressLogLimit}, guard.suppressed)
	require.Zero(t, upstream.written)
}

// A verdict is never cached: a rule-set update applies to an open socket.
func TestEgressPacketConnFollowsGuard(t *testing.T) {
	t.Parallel()
	guard := &prefixGuard{allowed: netip.MustParsePrefix("2.144.0.0/14")}
	upstream := &countingPacketConn{}
	conn := newEgressPacketConn(context.Background(), upstream, guard)
	destination := &net.UDPAddr{IP: net.ParseIP("2.144.0.1"), Port: 443}

	_, err := conn.WriteTo([]byte("x"), destination)
	require.NoError(t, err)
	guard.allow(netip.MustParsePrefix("5.0.0.0/8"))
	_, err = conn.WriteTo([]byte("x"), destination)
	require.ErrorContains(t, err, "refused 2.144.0.1:443")
	guard.allow(netip.MustParsePrefix("2.144.0.0/14"))
	_, err = conn.WriteTo([]byte("x"), destination)
	require.NoError(t, err)
	require.Equal(t, 2, upstream.written)
}

func BenchmarkEgressPacketConnAllowed(b *testing.B) {
	guard := &prefixGuard{allowed: netip.MustParsePrefix("2.144.0.0/14")}
	conn := newEgressPacketConn(context.Background(), &countingPacketConn{}, guard)
	destination := &net.UDPAddr{IP: net.ParseIP("2.144.0.1"), Port: 443}
	payload := []byte("x")
	b.ReportAllocs()
	for b.Loop() {
		_, _ = conn.WriteTo(payload, destination)
	}
}
