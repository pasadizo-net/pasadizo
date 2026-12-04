package dialer

import (
	"context"
	"net"
	"net/netip"
	"sync"

	"github.com/pasadizo-net/pasadizo/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// allowedAddresses keeps the addresses that the egress guard allows, in
// order. When it allows none, the refusal is checked, and so logged and
// counted, once for the connection, with its first address.
func (d *DefaultDialer) allowedAddresses(ctx context.Context, network string, port uint16, addresses []netip.Addr) ([]netip.Addr, error) {
	allowed := make([]netip.Addr, 0, len(addresses))
	for _, address := range addresses {
		if d.egressGuard.Allowed(address) {
			allowed = append(allowed, address)
		}
	}
	if len(allowed) == 0 && len(addresses) > 0 {
		return nil, d.egressGuard.Check(ctx, network, netip.AddrPortFrom(addresses[0], port))
	}
	return allowed, nil
}

// egressPacketConn checks the destination of every packet a direct outbound
// sends on an unconnected UDP socket. A refused destination is checked, and
// so logged and counted, once per socket; its later packets fail with the
// same error without a new log line.
type egressPacketConn struct {
	net.PacketConn
	ctx     context.Context
	guard   adapter.EgressGuard
	access  sync.Mutex
	refused map[netip.AddrPort]error
	allowed map[netip.AddrPort]struct{}
}

func newEgressPacketConn(ctx context.Context, conn net.PacketConn, guard adapter.EgressGuard) net.PacketConn {
	return &egressPacketConn{
		PacketConn: conn,
		ctx:        ctx,
		guard:      guard,
		refused:    make(map[netip.AddrPort]error),
		allowed:    make(map[netip.AddrPort]struct{}),
	}
}

func (c *egressPacketConn) check(addr net.Addr) error {
	destination := M.SocksaddrFromNet(addr)
	if !destination.IsIP() {
		return nil
	}
	addrPort := netip.AddrPortFrom(destination.Addr.Unmap(), destination.Port)
	c.access.Lock()
	defer c.access.Unlock()
	if _, isAllowed := c.allowed[addrPort]; isAllowed {
		return nil
	}
	if err, isRefused := c.refused[addrPort]; isRefused {
		return err
	}
	if err := c.guard.Check(c.ctx, N.NetworkUDP, addrPort); err != nil {
		c.refused[addrPort] = err
		return err
	}
	c.allowed[addrPort] = struct{}{}
	return nil
}

func (c *egressPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if err := c.check(addr); err != nil {
		return 0, err
	}
	return c.PacketConn.WriteTo(p, addr)
}

func (c *egressPacketConn) Upstream() any {
	return c.PacketConn
}
