//go:build linux

package icmptunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// RawCarrier sends and receives echo messages on a raw ICMP socket, which
// needs CAP_NET_RAW. A classic BPF filter hands the process only messages of
// the type it receives, and a client's only on its own identifiers, so other
// ping traffic of the host never reaches user space.
type RawCarrier struct {
	conn     *net.IPConn
	raw      syscall.RawConn
	options  CarrierOptions
	sendType byte
	mark     uint32
	seq      [1 << 16]atomic.Uint32
	closed   atomic.Bool
}

// ListenRaw opens a raw carrier and starts its reader.
func ListenRaw(ctx context.Context, options CarrierOptions) (RawSocket, error) {
	if !options.Server && !options.Peer.Is4() {
		return nil, E.New("icmp-tunnel: the server must be an IPv4 address")
	}
	bind := options.Bind
	if !bind.IsValid() {
		bind = netip.IPv4Unspecified()
	}
	listenConfig := net.ListenConfig{Control: options.Control}
	packetConn, err := listenConfig.ListenPacket(ctx, "ip4:icmp", bind.String())
	if err != nil {
		return nil, E.Cause(err, "icmp-tunnel: open a raw ICMP socket (needs CAP_NET_RAW)")
	}
	conn := packetConn.(*net.IPConn)
	c := &RawCarrier{conn: conn, options: options, sendType: options.sendType()}
	c.raw, err = conn.SyscallConn()
	if err != nil {
		conn.Close()
		return nil, err
	}
	err = c.setup()
	if err != nil {
		conn.Close()
		return nil, err
	}
	go c.read()
	return c, nil
}

func (c *RawCarrier) setup() error {
	filter, err := bpf.Assemble(rawFilter(c.options.receiveType(), c.options.Server, c.options.Idents))
	if err != nil {
		return err
	}
	program := make([]unix.SockFilter, len(filter))
	for i, instruction := range filter {
		program[i] = unix.SockFilter{Code: instruction.Op, Jt: instruction.Jt, Jf: instruction.Jf, K: instruction.K}
	}
	var setErr error
	err = c.raw.Control(func(fd uintptr) {
		setErr = unix.SetsockoptSockFprog(int(fd), unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(program)), Filter: &program[0]})
		if setErr != nil {
			return
		}
		// The dial or listen fields, or the route's default, may have set
		// a mark already; the reply filter matches whichever it is.
		mark, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
		if err == nil && mark == 0 && c.options.Mark != 0 {
			setErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(c.options.Mark))
			if setErr != nil {
				setErr = E.Cause(setErr, "set the socket's firewall mark")
				return
			}
			mark = int(c.options.Mark)
		}
		c.mark = uint32(mark)
		// Big buffers absorb bursts; the forced variants need
		// CAP_NET_ADMIN, the plain ones are capped by the host.
		if unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, socketBuffer) != nil {
			_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, socketBuffer)
		}
		if unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, socketBuffer) != nil {
			_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF, socketBuffer)
		}
	})
	if err != nil {
		return err
	}
	return setErr
}

// rawFilter accepts the IPv4 packets whose ICMP type is want and, for a
// client, whose identifier is one of its lanes (contiguous from the first).
// A raw socket's filter sees the packet from its IP header.
func rawFilter(want byte, server bool, idents []uint16) []bpf.Instruction {
	if server || len(idents) == 0 {
		return []bpf.Instruction{
			bpf.LoadMemShift{Off: 0},
			bpf.LoadIndirect{Off: 0, Size: 1},
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: uint32(want), SkipFalse: 1},
			bpf.RetConstant{Val: 0xffff},
			bpf.RetConstant{Val: 0},
		}
	}
	low, high := uint32(idents[0]), uint32(idents[0])+uint32(len(idents))
	return []bpf.Instruction{
		bpf.LoadMemShift{Off: 0},
		bpf.LoadIndirect{Off: 0, Size: 1},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: uint32(want), SkipFalse: 4},
		bpf.LoadIndirect{Off: 4, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpLessThan, Val: low, SkipTrue: 2},
		bpf.JumpIf{Cond: bpf.JumpGreaterOrEqual, Val: high, SkipTrue: 1},
		bpf.RetConstant{Val: 0xffff},
		bpf.RetConstant{Val: 0},
	}
}

// read delivers each received message to the handler, from one buffer and
// without allocating: read(2) returns the packet with its IP header, whose
// source address is the sender's.
func (c *RawCarrier) read() {
	buffer := make([]byte, 64+MaxPayloadSize+icmpHeaderLen)
	var n int
	var readErr error
	readFunc := func(fd uintptr) bool {
		n, readErr = unix.Read(int(fd), buffer)
		return readErr != unix.EAGAIN
	}
	want := c.options.receiveType()
	for {
		err := c.raw.Read(readFunc)
		if err == nil {
			err = readErr
		}
		if err != nil {
			if c.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			if errors.Is(err, unix.EINTR) || errors.Is(err, unix.ENOBUFS) {
				continue
			}
			c.options.Logger.Error("icmp-tunnel: read: ", err)
			return
		}
		packet := buffer[:n]
		if len(packet) < 20 {
			continue
		}
		ihl := int(packet[0]&0x0f) * 4
		if ihl < 20 || len(packet) < ihl+icmpHeaderLen+1 {
			// An empty echo is a knock, or the kernel's answer to one.
			continue
		}
		from := netip.AddrFrom4([4]byte(packet[12:16]))
		message := packet[ihl:]
		if message[0] != want || message[1] != 0 {
			continue
		}
		c.options.Handler(message[icmpHeaderLen:], binary.BigEndian.Uint16(message[4:]), from)
	}
}

// WritePackets sends each packet with one sendto(2). The ICMP header goes
// into each packet's headroom; the kernel adds the IP header.
func (c *RawCarrier) WritePackets(packets []OutPacket) error {
	var to unix.SockaddrInet4
	var sendErr error
	i := 0
	err := c.raw.Write(func(fd uintptr) bool {
		for i < len(packets) {
			p := &packets[i]
			if !p.Addr.Is4() {
				i++
				continue
			}
			seq := uint16(c.seq[p.Ident].Add(1))
			putHeader(p.Data, c.sendType, p.Ident, seq)
			to.Addr = p.Addr.As4()
			err := unix.Sendto(int(fd), p.Data, 0, &to)
			if err == unix.EAGAIN {
				return false
			}
			if err != nil && sendErr == nil {
				sendErr = err
			}
			i++
		}
		return true
	})
	if err != nil {
		return err
	}
	return sendErr
}

// Mark returns the socket's firewall mark.
func (c *RawCarrier) Mark() uint32 {
	return c.mark
}

// Knock sends an empty echo on each identifier to the address.
func (c *RawCarrier) Knock(to netip.Addr, idents []uint16) error {
	return c.WritePackets(knockPackets(to, idents))
}

func (c *RawCarrier) Close() error {
	c.closed.Store(true)
	return c.conn.Close()
}

func (o *CarrierOptions) sendType() byte {
	// The server sends replies, the client requests; reverse swaps them.
	if o.Server != o.Reverse {
		return icmpEchoReply
	}
	return icmpEchoRequest
}

func (o *CarrierOptions) receiveType() byte {
	if o.sendType() == icmpEchoReply {
		return icmpEchoRequest
	}
	return icmpEchoReply
}

// knockPackets returns one empty echo for each identifier, for Knock.
func knockPackets(to netip.Addr, idents []uint16) []OutPacket {
	packets := make([]OutPacket, len(idents))
	for i, ident := range idents {
		packets[i] = OutPacket{Data: make([]byte, Headroom), Addr: to, Ident: ident}
	}
	return packets
}
