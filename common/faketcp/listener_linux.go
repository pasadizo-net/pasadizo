package faketcp

import (
	"context"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// maxDatagramSize is the largest datagram a server passes up; larger records
// are dropped.
const maxDatagramSize = 4096

// PacketConn is the server side of the fake TCP connections of one listener.
// ReadFrom and WriteTo move one datagram each, as an unconnected UDP
// socket's do; the address of a client is its TCP address, as a
// *net.UDPAddr, since QUIC keys its connections by UDP addresses.
//
// Like Conn, it does not implement syscall.Conn, so quic-go sends without
// segmentation offload.
type PacketConn struct {
	logger     logger.ContextLogger
	listener   net.Listener
	listenAddr netip.AddrPort
	localAddr  *net.UDPAddr
	// pktinfo is set when the listener's address is unspecified: each
	// segment then names its source address, the local address of its flow.
	pktinfo bool
	raw4    *rawSocket
	raw6    *rawSocket

	flowAccess sync.RWMutex
	flows      map[netip.AddrPort]*serverFlow

	packets      chan *packet
	readDeadline deadline
	done         chan struct{}
	closeOnce    sync.Once
}

// serverFlow is a flow of the server with its kernel socket.
type serverFlow struct {
	*flow
	kernel   *net.TCPConn
	raw      *rawSocket
	addr     *net.UDPAddr
	sockaddr unix.Sockaddr
	oob      []byte
	// verified is set by the first payload that is a record of the
	// carrier.
	verified atomic.Bool
}

type packet struct {
	buffer [maxDatagramSize]byte
	n      int
	addr   *net.UDPAddr
}

var packetPool = sync.Pool{New: func() any { return new(packet) }}

var _ net.PacketConn = (*PacketConn)(nil)

// Listen serves fake TCP on listener, a kernel TCP listener that the caller
// opened with its options; the PacketConn owns it from now on.
func Listen(ctx context.Context, listener net.Listener, logger logger.ContextLogger) (net.PacketConn, error) {
	tcpListener, isTCP := common.Cast[*net.TCPListener](listener)
	if !isTCP {
		listener.Close()
		return nil, E.New("fake TCP needs a kernel TCP listener, got ", listener)
	}
	listenAddr := tcpListener.Addr().(*net.TCPAddr).AddrPort()
	listenAddr = netip.AddrPortFrom(listenAddr.Addr().Unmap(), listenAddr.Port())
	c := &PacketConn{
		logger:       logger,
		listener:     listener,
		listenAddr:   listenAddr,
		localAddr:    net.UDPAddrFromAddrPort(listenAddr),
		pktinfo:      listenAddr.Addr().IsUnspecified(),
		flows:        make(map[netip.AddrPort]*serverFlow),
		packets:      make(chan *packet, 1024),
		readDeadline: makeDeadline(),
		done:         make(chan struct{}),
	}
	err := acquirePort(listenAddr.Port())
	if err != nil {
		listener.Close()
		return nil, err
	}
	err = c.openRawSockets(ctx, tcpListener)
	if err != nil {
		c.closeRawSockets()
		listener.Close()
		releasePort(listenAddr.Port())
		return nil, err
	}
	go c.loopAccept()
	for _, raw := range []*rawSocket{c.raw4, c.raw6} {
		if raw != nil {
			go c.loopRead(raw)
		}
	}
	go c.loopExpire()
	return c, nil
}

// openRawSockets opens the raw socket of each family the listener serves:
// both for the unspecified IPv6 address, which takes IPv4 connections too.
func (c *PacketConn) openRawSockets(ctx context.Context, listener *net.TCPListener) error {
	rawConn, err := listener.SyscallConn()
	if err != nil {
		return err
	}
	var mark int
	var device string
	_ = rawConn.Control(func(fd uintptr) {
		mark, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
		device, _ = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
	})
	addr := c.listenAddr.Addr()
	var locals []netip.Addr
	switch {
	case addr.Is4():
		locals = []netip.Addr{addr}
	case addr.IsUnspecified():
		locals = []netip.Addr{netip.IPv4Unspecified(), addr}
	default:
		locals = []netip.Addr{addr}
	}
	for _, local := range locals {
		raw, openErr := openRawSocket(ctx, local)
		if openErr != nil {
			return openErr
		}
		if local.Is4() {
			c.raw4 = raw
		} else {
			c.raw6 = raw
		}
		err = raw.route(mark, device)
		if err != nil {
			return err
		}
		err = raw.filter(0, c.listenAddr.Port())
		if err != nil {
			return E.Cause(err, "attach the filter of the raw socket")
		}
	}
	return nil
}

func (c *PacketConn) closeRawSockets() {
	for _, raw := range []*rawSocket{c.raw4, c.raw6} {
		if raw != nil {
			raw.Close()
		}
	}
}

func (c *PacketConn) loopAccept() {
	for {
		conn, err := c.listener.Accept()
		if err != nil {
			select {
			case <-c.done:
				return
			default:
			}
			if E.IsClosed(err) {
				return
			}
			c.logger.Error(E.Cause(err, "accept a fake TCP connection"))
			time.Sleep(100 * time.Millisecond)
			continue
		}
		kernel, isTCP := common.Cast[*net.TCPConn](conn)
		if !isTCP {
			conn.Close()
			continue
		}
		err = c.addFlow(kernel)
		if err != nil {
			c.logger.Warn(E.Cause(err, "fake TCP connection from ", conn.RemoteAddr()))
		}
	}
}

func (c *PacketConn) addFlow(kernel *net.TCPConn) error {
	local := kernel.LocalAddr().(*net.TCPAddr).AddrPort()
	remote := kernel.RemoteAddr().(*net.TCPAddr).AddrPort()
	local = netip.AddrPortFrom(local.Addr().Unmap(), local.Port())
	remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	raw := c.raw6
	if remote.Addr().Is4() {
		raw = c.raw4
	}
	if raw == nil {
		kernel.Close()
		return E.New("no raw socket for ", remote)
	}
	state, err := takeKernelSocket(kernel)
	if err != nil {
		closeKernelSocket(kernel)
		return err
	}
	f := &serverFlow{
		flow:     newFlow(local, remote, state),
		kernel:   kernel,
		raw:      raw,
		addr:     net.UDPAddrFromAddrPort(remote),
		sockaddr: sockaddr(remote.Addr()),
	}
	if c.pktinfo {
		if local.Addr().Is4() {
			f.oob = (&ipv4.ControlMessage{Src: local.Addr().AsSlice()}).Marshal()
		} else {
			f.oob = (&ipv6.ControlMessage{Src: local.Addr().AsSlice()}).Marshal()
		}
	}
	c.flowAccess.Lock()
	old := c.flows[remote]
	c.flows[remote] = f
	c.flowAccess.Unlock()
	if old != nil {
		closeKernelSocket(old.kernel)
	}
	c.logger.Debug("fake TCP connection from ", remote, " (timestamps: ", state.timestamps, ")")
	return nil
}

func (c *PacketConn) loopRead(raw *rawSocket) {
	buffer := make([]byte, rawBufferSize)
	for {
		source, payload, err := raw.read(buffer)
		if err != nil {
			select {
			case <-c.done:
			default:
				c.logger.Error(E.Cause(err, "read the raw socket"))
				c.Close()
			}
			return
		}
		s, ok := parseSegment(payload)
		if !ok || s.dstPort != c.listenAddr.Port() {
			continue
		}
		remote := netip.AddrPortFrom(source.Unmap(), s.srcPort)
		c.flowAccess.RLock()
		f := c.flows[remote]
		c.flowAccess.RUnlock()
		if f == nil {
			// A handshake, or a segment before its connection was accepted:
			// QUIC sends a lost datagram again.
			continue
		}
		f.observe(&s)
		if s.flags&(flagSYN|flagRST|flagFIN) != 0 {
			continue
		}
		if !f.verified.Load() && len(s.payload) > 0 {
			if _, _, isRecord := nextRecord(s.payload); !isRecord {
				c.reject(remote, f)
				continue
			}
			f.verified.Store(true)
		}
		records := s.payload
		for len(records) > 0 {
			var datagram []byte
			datagram, records, ok = nextRecord(records)
			if !ok || len(datagram) > maxDatagramSize {
				break
			}
			p := packetPool.Get().(*packet)
			p.n = copy(p.buffer[:], datagram)
			p.addr = f.addr
			select {
			case c.packets <- p:
			default:
				// The queue is full: drop, as a full socket buffer does.
				packetPool.Put(p)
			}
		}
	}
}

// reject gives a connection whose first payload is not a record of the
// carrier, such as an active probe's, back to the kernel and closes it. The
// kernel then answers as any server that closes a connection without
// reading it, with a reset, rather than leaving the peer without an
// acknowledgment.
func (c *PacketConn) reject(remote netip.AddrPort, f *serverFlow) {
	c.flowAccess.Lock()
	if c.flows[remote] == f {
		delete(c.flows, remote)
	}
	c.flowAccess.Unlock()
	restoreKernelSocket(f.kernel)
	f.kernel.Close()
	c.logger.Debug("fake TCP connection from ", remote, " did not start with a record: closed")
}

// loopExpire closes the flows that have received nothing for
// flowIdleTimeout.
func (c *PacketConn) loopExpire() {
	ticker := time.NewTicker(flowIdleTimeout / 4)
	defer ticker.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-ticker.C:
		}
		oldest := time.Now().Add(-flowIdleTimeout).UnixNano()
		var expired []*serverFlow
		c.flowAccess.Lock()
		for remote, f := range c.flows {
			if f.lastReceive.Load() < oldest {
				delete(c.flows, remote)
				expired = append(expired, f)
			}
		}
		c.flowAccess.Unlock()
		for _, f := range expired {
			c.logger.Debug("fake TCP connection from ", f.remote, " expired")
			closeKernelSocket(f.kernel)
		}
	}
}

// ReadFrom reads the next datagram from any client.
func (c *PacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case packet := <-c.packets:
		n := copy(p, packet.buffer[:packet.n])
		addr := packet.addr
		packet.addr = nil
		packetPool.Put(packet)
		return n, addr, nil
	case <-c.done:
		return 0, nil, net.ErrClosed
	case <-c.readDeadline.wait():
		return 0, nil, os.ErrDeadlineExceeded
	}
}

// WriteTo sends one datagram to a client in one segment of its connection.
// A datagram to an address without a connection is dropped.
func (c *PacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	udpAddr, isUDP := addr.(*net.UDPAddr)
	if !isUDP {
		return 0, E.New("fake TCP: unexpected address ", addr)
	}
	remote := udpAddr.AddrPort()
	remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	c.flowAccess.RLock()
	f := c.flows[remote]
	c.flowAccess.RUnlock()
	if f == nil {
		return len(p), nil
	}
	err := f.write(p, func(segment []byte) error {
		return f.raw.writeTo(segment, f.oob, f.sockaddr)
	})
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close closes the listener, the raw sockets and every connection, and
// removes the listener's port from the nftables set.
func (c *PacketConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.done)
		c.listener.Close()
		c.closeRawSockets()
		c.flowAccess.Lock()
		flows := c.flows
		c.flows = make(map[netip.AddrPort]*serverFlow)
		c.flowAccess.Unlock()
		for _, f := range flows {
			closeKernelSocket(f.kernel)
		}
		releasePort(c.listenAddr.Port())
	})
	return nil
}

func (c *PacketConn) LocalAddr() net.Addr {
	return c.localAddr
}

func (c *PacketConn) SetDeadline(t time.Time) error {
	c.readDeadline.set(t)
	return nil
}

func (c *PacketConn) SetReadDeadline(t time.Time) error {
	c.readDeadline.set(t)
	return nil
}

// SetWriteDeadline does nothing: a write does not wait for a peer.
func (c *PacketConn) SetWriteDeadline(time.Time) error {
	return nil
}
