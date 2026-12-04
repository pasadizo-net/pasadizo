package dialer

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// prefixGuard allows the addresses in one prefix and records every check.
type prefixGuard struct {
	allowed netip.Prefix
	access  sync.Mutex
	checks  []netip.AddrPort
}

func (*prefixGuard) Guards(string) bool {
	return true
}

func (g *prefixGuard) Allowed(address netip.Addr) bool {
	return g.allowed.Contains(address)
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
	// Each destination is checked, and so logged and counted, once.
	require.Equal(t, []netip.AddrPort{
		netip.MustParseAddrPort("2.144.0.1:443"), netip.MustParseAddrPort("1.1.1.1:443"),
	}, guard.checks)
}
