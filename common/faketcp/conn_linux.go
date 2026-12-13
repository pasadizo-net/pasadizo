package faketcp

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Conn is the client side of a fake TCP connection. It is a net.Conn whose
// Read and Write move one datagram each, as a connected UDP socket's do.
//
// Conn does not implement syscall.Conn, on purpose: quic-go then wraps it as
// a basic connection, which sends one QUIC packet per Write, without
// segmentation offload (GSO) or ECN.
type Conn struct {
	kernel     *net.TCPConn
	raw        *rawSocket
	flow       *flow
	localAddr  *net.UDPAddr
	remoteAddr *net.UDPAddr
	logger     logger.ContextLogger

	readAccess sync.Mutex
	readBuffer []byte
	pending    []byte

	closeOnce sync.Once
}

var _ net.Conn = (*Conn)(nil)

// Dial opens a fake TCP connection to destination. dialer makes the kernel's
// handshake, so its options (the routing mark, the interface) apply; it must
// return the kernel's own TCP connection, not one through a proxy.
func Dial(ctx context.Context, dialer N.Dialer, destination M.Socksaddr, logger logger.ContextLogger) (net.Conn, error) {
	// The raw sockets open before the handshake, so that the SYN-ACK is in
	// their queue: its timestamp is what the first segment echoes. The
	// family is known only after the dial when destination is a name.
	families := []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()}
	if destination.IsIP() {
		families = []netip.Addr{netip.IPv4Unspecified()}
		if !destination.Addr.Unmap().Is4() {
			families = []netip.Addr{netip.IPv6Unspecified()}
		}
	}
	var raws []*rawSocket
	closeRaws := func(keep *rawSocket) {
		for _, raw := range raws {
			if raw != keep {
				raw.Close()
			}
		}
	}
	var openErr error
	for _, family := range families {
		raw, err := openRawSocket(ctx, family)
		if err == nil {
			err = raw.filter(destination.Port, 0)
			if err != nil {
				raw.Close()
				err = E.Cause(err, "attach the filter of the raw socket")
			}
		}
		if err != nil {
			// A host without IPv6 cannot open an IPv6 raw socket, which a
			// name that resolves to IPv4 does not need.
			openErr = err
			continue
		}
		raws = append(raws, raw)
	}
	if len(raws) == 0 {
		return nil, openErr
	}
	conn, err := dialer.DialContext(ctx, N.NetworkTCP, destination)
	if err != nil {
		closeRaws(nil)
		return nil, err
	}
	kernel, isTCP := common.Cast[*net.TCPConn](conn)
	if !isTCP {
		conn.Close()
		closeRaws(nil)
		return nil, E.New("fake TCP needs a direct TCP connection, but the dialer returned ", conn)
	}
	local := kernel.LocalAddr().(*net.TCPAddr).AddrPort()
	remote := kernel.RemoteAddr().(*net.TCPAddr).AddrPort()
	local = netip.AddrPortFrom(local.Addr().Unmap(), local.Port())
	remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	var raw *rawSocket
	for _, candidate := range raws {
		if candidate.ipv6 != remote.Addr().Is6() {
			continue
		}
		raw = candidate
	}
	closeRaws(raw)
	if raw == nil {
		kernel.Close()
		return nil, E.New("no raw socket for ", remote)
	}
	return newConn(kernel, raw, local, remote, logger)
}

// newConn takes over the kernel's connection and raw, and closes both if it
// fails.
func newConn(kernel *net.TCPConn, raw *rawSocket, local, remote netip.AddrPort, logger logger.ContextLogger) (*Conn, error) {
	err := acquirePort(local.Port())
	if err != nil {
		kernel.Close()
		raw.Close()
		return nil, err
	}
	fail := func(err error) (*Conn, error) {
		raw.Close()
		closeKernelSocket(kernel)
		releasePort(local.Port())
		return nil, err
	}
	state, err := takeKernelSocket(kernel)
	if err != nil {
		return fail(err)
	}
	err = raw.route(state.mark, state.device)
	if err == nil {
		err = raw.filter(remote.Port(), local.Port())
	}
	if err != nil {
		return fail(err)
	}
	c := &Conn{
		kernel:     kernel,
		raw:        raw,
		flow:       newFlow(local, remote, state),
		localAddr:  net.UDPAddrFromAddrPort(local),
		remoteAddr: net.UDPAddrFromAddrPort(remote),
		logger:     logger,
		readBuffer: make([]byte, rawBufferSize),
	}
	// The SYN-ACK and anything else from the server that arrived before
	// the filter was narrowed.
	raw.drain(c.readBuffer, func(payload []byte) {
		s, ok := parseSegment(payload)
		if ok && s.srcPort == remote.Port() && s.dstPort == local.Port() {
			c.flow.observe(&s)
		}
	})
	err = raw.connect(remote.Addr())
	if err != nil {
		return fail(E.Cause(err, "connect the raw socket"))
	}
	logger.Debug("fake TCP connection from ", local, " to ", remote, " (timestamps: ", state.timestamps, ", window: ", int(c.flow.window)<<state.rcvWscale, ")")
	return c, nil
}

// Read reads the next datagram from the server.
func (c *Conn) Read(p []byte) (int, error) {
	c.readAccess.Lock()
	defer c.readAccess.Unlock()
	for {
		if len(c.pending) > 0 {
			datagram, rest, ok := nextRecord(c.pending)
			if !ok {
				c.pending = nil
				continue
			}
			c.pending = rest
			return copy(p, datagram), nil
		}
		_, payload, err := c.raw.read(c.readBuffer)
		if err != nil {
			return 0, err
		}
		s, ok := parseSegment(payload)
		if !ok || s.srcPort != c.flow.remote.Port() || s.dstPort != c.flow.local.Port() {
			continue
		}
		c.flow.observe(&s)
		// A reset or a FIN is ignored: a censor can forge one, and QUIC
		// finds a dead connection by its own timeout.
		if s.flags&(flagSYN|flagRST|flagFIN) != 0 {
			continue
		}
		c.pending = s.payload
	}
}

// Write sends one datagram to the server in one segment.
func (c *Conn) Write(p []byte) (int, error) {
	err := c.flow.write(p, c.raw.write)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close closes the raw socket and the kernel's socket, and removes the port
// from the nftables set.
func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		c.raw.Close()
		closeKernelSocket(c.kernel)
		releasePort(c.flow.local.Port())
	})
	return nil
}

func (c *Conn) LocalAddr() net.Addr {
	return c.localAddr
}

func (c *Conn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

func (c *Conn) SetDeadline(t time.Time) error {
	return c.raw.conn.SetDeadline(t)
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	return c.raw.conn.SetReadDeadline(t)
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	return c.raw.conn.SetWriteDeadline(t)
}
