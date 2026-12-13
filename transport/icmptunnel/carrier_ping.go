//go:build linux || darwin

package icmptunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync/atomic"
	"syscall"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

// PingCarrier is a client carrier on unprivileged ICMP datagram sockets: on
// Linux when net.ipv4.ping_group_range admits the user, on macOS always. The
// kernel delivers only echo replies, so it cannot run in reverse mode. Each
// lane is one socket connected to the server. On Linux the kernel chooses
// each socket's identifier; on macOS the carrier sets them.
type PingCarrier struct {
	lanes   []*pingLane
	idents  []uint16
	options CarrierOptions
	closed  atomic.Bool
}

type pingLane struct {
	conn  net.PacketConn
	raw   syscall.RawConn
	ident uint16
	seq   atomic.Uint32
}

// fdConn lets a control.Func set options on a socket before it is connected,
// which a connected datagram socket needs: connect(2) picks the route.
type fdConn int

func (c fdConn) Control(f func(fd uintptr)) error {
	f(uintptr(c))
	return nil
}

func (c fdConn) Read(func(fd uintptr) bool) error {
	return errors.ErrUnsupported
}

func (c fdConn) Write(func(fd uintptr) bool) error {
	return errors.ErrUnsupported
}

// ListenPing opens one socket per identifier of options.Idents (only their
// number counts on Linux) and starts their readers. It returns the carrier
// and the identifiers to send on.
func ListenPing(ctx context.Context, options CarrierOptions) (Carrier, []uint16, error) {
	if options.Reverse {
		return nil, nil, E.New("icmp-tunnel: reverse mode needs a raw socket")
	}
	if !options.Peer.Is4() {
		return nil, nil, E.New("icmp-tunnel: the server must be an IPv4 address")
	}
	c := &PingCarrier{options: options}
	for _, ident := range options.Idents {
		lane, err := c.openLane(ident)
		if err != nil {
			c.Close()
			return nil, nil, E.Cause(err, "icmp-tunnel: open an ICMP datagram socket")
		}
		c.lanes = append(c.lanes, lane)
		c.idents = append(c.idents, lane.ident)
	}
	for _, lane := range c.lanes {
		go c.read(lane)
	}
	return c, c.idents, nil
}

func (c *PingCarrier) openLane(ident uint16) (*pingLane, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, unix.IPPROTO_ICMP)
	if err != nil {
		return nil, err
	}
	closeFD := true
	defer func() {
		if closeFD {
			unix.Close(fd)
		}
	}()
	unix.CloseOnExec(fd)
	err = unix.SetNonblock(fd, true)
	if err != nil {
		return nil, err
	}
	bind := c.options.Bind
	if !bind.IsValid() {
		bind = netip.IPv4Unspecified()
	}
	if c.options.Control != nil {
		err = c.options.Control("udp4", netip.AddrPortFrom(bind, 0).String(), fdConn(fd))
		if err != nil {
			return nil, err
		}
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, socketBuffer)
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, socketBuffer)
	// On Linux the port of a ping socket is its identifier: 0 lets the
	// kernel choose a free one.
	err = unix.Bind(fd, &unix.SockaddrInet4{Addr: bind.As4()})
	if err != nil {
		return nil, err
	}
	err = unix.Connect(fd, &unix.SockaddrInet4{Addr: c.options.Peer.As4()})
	if err != nil {
		return nil, err
	}
	if runtime.GOOS == "linux" {
		name, err := unix.Getsockname(fd)
		if err != nil {
			return nil, err
		}
		if inet4, ok := name.(*unix.SockaddrInet4); ok {
			ident = uint16(inet4.Port)
		}
	}
	file := os.NewFile(uintptr(fd), "icmp")
	closeFD = false
	conn, err := net.FilePacketConn(file)
	file.Close()
	if err != nil {
		return nil, err
	}
	raw, err := conn.(syscall.Conn).SyscallConn()
	if err != nil {
		conn.Close()
		return nil, err
	}
	return &pingLane{conn: conn, raw: raw, ident: ident}, nil
}

func (c *PingCarrier) read(lane *pingLane) {
	buffer := make([]byte, 64+MaxPayloadSize+icmpHeaderLen)
	var n int
	var readErr error
	readFunc := func(fd uintptr) bool {
		n, readErr = unix.Read(int(fd), buffer)
		return readErr != unix.EAGAIN
	}
	for {
		err := lane.raw.Read(readFunc)
		if err == nil {
			err = readErr
		}
		if err != nil {
			if c.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			if errors.Is(err, unix.EINTR) || errors.Is(err, unix.ECONNREFUSED) || errors.Is(err, unix.EHOSTUNREACH) {
				continue
			}
			c.options.Logger.Error("icmp-tunnel: read: ", err)
			return
		}
		message := buffer[:n]
		// macOS returns the IP header too.
		if runtime.GOOS == "darwin" && len(message) >= 20 && message[0]>>4 == 4 {
			ihl := int(message[0]&0x0f) * 4
			if len(message) < ihl {
				continue
			}
			message = message[ihl:]
		}
		if len(message) < icmpHeaderLen+1 || message[0] != icmpEchoReply {
			continue
		}
		ident := binary.BigEndian.Uint16(message[4:])
		if runtime.GOOS == "darwin" && ident != lane.ident {
			// Every ICMP datagram socket of macOS gets every reply.
			continue
		}
		c.options.Handler(message[icmpHeaderLen:], lane.ident, c.options.Peer)
	}
}

func (c *PingCarrier) lane(ident uint16) *pingLane {
	for _, lane := range c.lanes {
		if lane.ident == ident {
			return lane
		}
	}
	return c.lanes[0]
}

// WritePackets sends each packet on the socket of its identifier. The
// sockets are connected to the server, so a packet's address is not used.
func (c *PingCarrier) WritePackets(packets []OutPacket) error {
	var firstErr error
	for i := range packets {
		p := &packets[i]
		lane := c.lane(p.Ident)
		putHeader(p.Data, icmpEchoRequest, lane.ident, uint16(lane.seq.Add(1)))
		var sendErr error
		err := lane.raw.Write(func(fd uintptr) bool {
			_, sendErr = unix.Write(int(fd), p.Data)
			return sendErr != unix.EAGAIN
		})
		if err == nil {
			err = sendErr
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (c *PingCarrier) Close() error {
	c.closed.Store(true)
	for _, lane := range c.lanes {
		lane.conn.Close()
	}
	return nil
}
