package dialer

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/pasadizo-net/pasadizo/adapter"
	E "github.com/sagernet/sing/common/exceptions"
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
		return nil, d.egressGuard.Check(d.egressContext(ctx), network, netip.AddrPortFrom(addresses[0], port))
	}
	return allowed, nil
}

// checkEgress returns nil when the guard allows the destination, else the
// error of the refusal, which the guard logs and counts.
func (d *DefaultDialer) checkEgress(ctx context.Context, network string, destination netip.AddrPort) error {
	if d.egressGuard.Allowed(destination.Addr()) {
		return nil
	}
	return d.egressGuard.Check(d.egressContext(ctx), network, destination)
}

// egressContext names the dialer as the outbound of a refusal, when the
// connection's metadata names none: a DNS server, NTP or an HTTP client
// dials without one.
func (d *DefaultDialer) egressContext(ctx context.Context) context.Context {
	if d.egressName == "" {
		return ctx
	}
	if metadata := adapter.ContextFrom(ctx); metadata != nil && metadata.Outbound != "" {
		return ctx
	}
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = d.egressName
	return ctx
}

// A guarded UDP socket logs a refused destination once per window, and at
// most egressLogLimit destinations per window. The refusals past the limit
// are summed up in one line when the window ends or the socket closes. The
// socket keeps no verdict for an allowed destination: the guard's own check
// does not allocate, and so follows each update of its rule sets.
const (
	egressLogLimit  = 8
	egressLogWindow = time.Minute
)

var errEgressRefused = E.New("egress guard: not an allowed address for a direct connection")

// egressPacketConn checks the destination of every packet a guarded dialer
// sends on an unconnected UDP socket.
type egressPacketConn struct {
	net.PacketConn
	ctx   context.Context
	guard adapter.EgressGuard
	now   func() time.Time

	access      sync.Mutex
	windowStart time.Time
	logged      []egressRefusal
	suppressed  int
}

type egressRefusal struct {
	destination netip.AddrPort
	err         error
}

func newEgressPacketConn(ctx context.Context, conn net.PacketConn, guard adapter.EgressGuard) *egressPacketConn {
	return &egressPacketConn{
		PacketConn: conn,
		ctx:        ctx,
		guard:      guard,
		now:        time.Now,
	}
}

func (c *egressPacketConn) check(addr net.Addr) error {
	destination := M.SocksaddrFromNet(addr)
	if !destination.IsIP() {
		return nil
	}
	address := destination.Addr.Unmap()
	if c.guard.Allowed(address) {
		return nil
	}
	return c.refuse(netip.AddrPortFrom(address, destination.Port))
}

// refuse fails a packet to a destination that the guard does not allow. The
// guard logs and counts it when the destination is new in this window and
// the window still has room.
func (c *egressPacketConn) refuse(destination netip.AddrPort) error {
	c.access.Lock()
	defer c.access.Unlock()
	if now := c.now(); now.Sub(c.windowStart) >= egressLogWindow {
		c.reportSuppressed()
		c.windowStart = now
		c.logged = c.logged[:0]
	}
	for _, refusal := range c.logged {
		if refusal.destination == destination {
			return refusal.err
		}
	}
	if len(c.logged) >= egressLogLimit {
		c.suppressed++
		return errEgressRefused
	}
	err := c.guard.Check(c.ctx, N.NetworkUDP, destination)
	if err == nil {
		// The rule sets were updated between the two checks.
		return nil
	}
	c.logged = append(c.logged, egressRefusal{destination, err})
	return err
}

func (c *egressPacketConn) reportSuppressed() {
	if c.suppressed > 0 {
		c.guard.Suppressed(c.ctx, N.NetworkUDP, c.suppressed)
		c.suppressed = 0
	}
}

func (c *egressPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if err := c.check(addr); err != nil {
		return 0, err
	}
	return c.PacketConn.WriteTo(p, addr)
}

func (c *egressPacketConn) Close() error {
	c.access.Lock()
	c.reportSuppressed()
	c.access.Unlock()
	return c.PacketConn.Close()
}

func (c *egressPacketConn) Upstream() any {
	return c.PacketConn
}
