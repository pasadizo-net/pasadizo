package faketcp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"unsafe"

	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// The queues of TCP_REPAIR_QUEUE, from include/uapi/linux/tcp.h.
const (
	tcpRecvQueue = 1
	tcpSendQueue = 2
)

// The bits of tcpi_options, from include/uapi/linux/tcp.h.
const (
	tcpiOptTimestamps = 1
	tcpiOptWscale     = 4
)

// kernelState is what the carrier takes from the kernel's socket after the
// handshake.
type kernelState struct {
	// sndNxt and rcvNxt are the next sequence number to send and the next
	// one expected from the peer.
	sndNxt, rcvNxt uint32
	// timestamps is whether the handshake negotiated the timestamp option,
	// and tsVal the socket's timestamp clock now.
	timestamps bool
	tsVal      uint32
	// rcvWscale is the window scale of what this side announces.
	rcvWscale uint8
	// mark and device are the socket's SO_MARK and SO_BINDTODEVICE, which the
	// raw socket copies so that its segments take the same route.
	mark   int
	device string
}

// takeKernelSocket reads the state of the kernel's socket after the
// handshake and silences it: its TTL and hop limit become 1, so that the
// nftables rule drops what it sends, and keep-alive is turned off, so that it
// never times out and leaves the peer's segments to draw resets.
func takeKernelSocket(conn *net.TCPConn) (kernelState, error) {
	var state kernelState
	err := conn.SetKeepAlive(false)
	if err != nil {
		return state, E.Cause(err, "turn off keep-alive")
	}
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return state, err
	}
	err = control.Raw(rawConn, func(fd uintptr) error {
		socket := int(fd)
		domain, domainErr := unix.GetsockoptInt(socket, unix.SOL_SOCKET, unix.SO_DOMAIN)
		if domainErr != nil {
			return E.Cause(domainErr, "read SO_DOMAIN")
		}
		ipv6 := domain == unix.AF_INET6
		// An IPv6 socket of a v4-mapped connection sends with IP_TTL, so set both.
		ttlErr := unix.SetsockoptInt(socket, unix.IPPROTO_IP, unix.IP_TTL, 1)
		if ipv6 {
			hopErr := unix.SetsockoptInt(socket, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, 1)
			if hopErr != nil {
				return E.Cause(hopErr, "set the hop limit of the kernel socket")
			}
		} else if ttlErr != nil {
			return E.Cause(ttlErr, "set the TTL of the kernel socket")
		}
		info, infoErr := unix.GetsockoptTCPInfo(socket, unix.IPPROTO_TCP, unix.TCP_INFO)
		if infoErr != nil {
			return E.Cause(infoErr, "read TCP_INFO")
		}
		state.timestamps = info.Options&tcpiOptTimestamps != 0
		if info.Options&tcpiOptWscale != 0 {
			// tcpi_snd_wscale and tcpi_rcv_wscale are the two nibbles of the
			// byte after tcpi_options, which the Go struct hides in padding.
			state.rcvWscale = (*[8]byte)(unsafe.Pointer(info))[6] >> 4
		}
		var seqErr error
		state.sndNxt, state.rcvNxt, seqErr = readSequence(socket)
		if seqErr != nil {
			return seqErr
		}
		if state.timestamps {
			tsVal, tsErr := unix.GetsockoptInt(socket, unix.IPPROTO_TCP, unix.TCP_TIMESTAMP)
			if tsErr != nil {
				return E.Cause(tsErr, "read TCP_TIMESTAMP")
			}
			state.tsVal = uint32(tsVal)
		}
		state.mark, _ = unix.GetsockoptInt(socket, unix.SOL_SOCKET, unix.SO_MARK)
		state.device, _ = unix.GetsockoptString(socket, unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
		return nil
	})
	return state, err
}

// readSequence reads the next sequence number to send and the next one
// expected on a TCP socket through TCP_REPAIR, which needs CAP_NET_ADMIN, and
// leaves repair mode without the window probe that leaving it sends by
// default.
func readSequence(socket int) (sndNxt uint32, rcvNxt uint32, err error) {
	err = unix.SetsockoptInt(socket, unix.IPPROTO_TCP, unix.TCP_REPAIR, 1)
	if err != nil {
		return 0, 0, E.Cause(err, "enter TCP_REPAIR (needs CAP_NET_ADMIN)")
	}
	defer func() {
		offErr := unix.SetsockoptInt(socket, unix.IPPROTO_TCP, unix.TCP_REPAIR, unix.TCP_REPAIR_OFF_NO_WP)
		if err == nil && offErr != nil {
			err = E.Cause(offErr, "leave TCP_REPAIR")
		}
	}()
	read := func(queue int) (uint32, error) {
		queueErr := unix.SetsockoptInt(socket, unix.IPPROTO_TCP, unix.TCP_REPAIR_QUEUE, queue)
		if queueErr != nil {
			return 0, E.Cause(queueErr, "select the repair queue")
		}
		seq, seqErr := unix.GetsockoptInt(socket, unix.IPPROTO_TCP, unix.TCP_QUEUE_SEQ)
		if seqErr != nil {
			return 0, E.Cause(seqErr, "read TCP_QUEUE_SEQ")
		}
		return uint32(seq), nil
	}
	sndNxt, err = read(tcpSendQueue)
	if err != nil {
		return
	}
	rcvNxt, err = read(tcpRecvQueue)
	return
}

// restoreKernelSocket gives the kernel's socket the system's TTL and hop
// limit again, so that what it sends leaves.
func restoreKernelSocket(conn *net.TCPConn) {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return
	}
	_ = control.Raw(rawConn, func(fd uintptr) error {
		// -1 is the route's default.
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, -1)
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, -1)
		return nil
	})
}

// closeKernelSocket closes the kernel's socket with a reset, which its TTL of
// 1 keeps off the wire, rather than with a FIN that would wait for an answer.
func closeKernelSocket(conn *net.TCPConn) {
	_ = conn.SetLinger(0)
	_ = conn.Close()
}

// rawSocket is a raw IPv4 or IPv6 socket of protocol TCP.
type rawSocket struct {
	conn    *net.IPConn
	rawConn syscall.RawConn
	ipv6    bool
}

// openRawSocket opens a raw socket of the family of local, bound to local
// when it is not the unspecified address. A raw socket receives a copy of
// every TCP packet to the host that its filter lets through.
func openRawSocket(ctx context.Context, local netip.Addr) (*rawSocket, error) {
	network := "ip4:tcp"
	if !local.Is4() {
		network = "ip6:tcp"
	}
	listenConfig := net.ListenConfig{
		Control: func(network, address string, conn syscall.RawConn) error {
			return control.Raw(conn, func(fd uintptr) error {
				setSocketBuffers(int(fd))
				return nil
			})
		},
	}
	address := ""
	if !local.IsUnspecified() {
		address = local.String()
	}
	packetConn, err := listenConfig.ListenPacket(ctx, network, address)
	if err != nil {
		return nil, E.Cause(err, "open a raw socket (needs CAP_NET_RAW)")
	}
	conn := packetConn.(*net.IPConn)
	rawConn, err := conn.SyscallConn()
	if err != nil {
		conn.Close()
		return nil, err
	}
	return &rawSocket{conn: conn, rawConn: rawConn, ipv6: !local.Is4()}, nil
}

// setSocketBuffers raises the buffers of a raw socket above the system's
// limits when CAP_NET_ADMIN allows it, and to the limits otherwise.
func setSocketBuffers(socket int) {
	if unix.SetsockoptInt(socket, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, socketBufferSize) != nil {
		_ = unix.SetsockoptInt(socket, unix.SOL_SOCKET, unix.SO_RCVBUF, socketBufferSize)
	}
	if unix.SetsockoptInt(socket, unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, socketBufferSize) != nil {
		_ = unix.SetsockoptInt(socket, unix.SOL_SOCKET, unix.SO_SNDBUF, socketBufferSize)
	}
}

// route gives the raw socket the mark and the device of the kernel's socket.
func (s *rawSocket) route(mark int, device string) error {
	return control.Raw(s.rawConn, func(fd uintptr) error {
		if mark != 0 {
			err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark)
			if err != nil {
				return E.Cause(err, "set SO_MARK on the raw socket")
			}
		}
		if device != "" {
			err := unix.BindToDevice(int(fd), device)
			if err != nil {
				return E.Cause(err, "bind the raw socket to ", device)
			}
		}
		return nil
	})
}

// connect makes the raw socket send to remote and receive from it only.
func (s *rawSocket) connect(remote netip.Addr) error {
	return control.Raw(s.rawConn, func(fd uintptr) error {
		return unix.Connect(int(fd), sockaddr(remote))
	})
}

// filter attaches a classic BPF program that passes only segments from
// srcPort (any if zero) to dstPort (any if zero).
func (s *rawSocket) filter(srcPort, dstPort uint16) error {
	program, err := bpf.Assemble(portFilter(s.ipv6, srcPort, dstPort))
	if err != nil {
		return err
	}
	filter := make([]unix.SockFilter, len(program))
	for i, instruction := range program {
		filter[i] = unix.SockFilter{Code: instruction.Op, Jt: instruction.Jt, Jf: instruction.Jf, K: instruction.K}
	}
	return control.Raw(s.rawConn, func(fd uintptr) error {
		return unix.SetsockoptSockFprog(int(fd), unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{
			Len:    uint16(len(filter)),
			Filter: &filter[0],
		})
	})
}

// drain reads what the socket has queued without waiting, and passes the
// TCP segment of each packet to handle.
func (s *rawSocket) drain(buffer []byte, handle func(payload []byte)) {
	_ = control.Raw(s.rawConn, func(fd uintptr) error {
		for {
			n, _, err := unix.Recvfrom(int(fd), buffer, unix.MSG_DONTWAIT)
			if err != nil {
				return nil
			}
			if s.ipv6 {
				handle(buffer[:n])
			} else if _, tcp, ok := splitIPv4(buffer[:n]); ok {
				handle(tcp)
			}
		}
	})
}

// read reads one packet and returns its source address and its TCP segment,
// which points into buffer.
func (s *rawSocket) read(buffer []byte) (netip.Addr, []byte, error) {
	var (
		n    int
		from unix.Sockaddr
		err  error
	)
	readErr := s.rawConn.Read(func(fd uintptr) bool {
		if s.ipv6 {
			// IPv6 raw sockets receive no IP header: the source comes from
			// the socket address.
			n, from, err = unix.Recvfrom(int(fd), buffer, 0)
		} else {
			n, err = unix.Read(int(fd), buffer)
		}
		return err != unix.EAGAIN
	})
	if readErr != nil {
		return netip.Addr{}, nil, readErr
	}
	if err != nil {
		return netip.Addr{}, nil, err
	}
	if s.ipv6 {
		inet6, ok := from.(*unix.SockaddrInet6)
		if !ok {
			return netip.Addr{}, nil, nil
		}
		return netip.AddrFrom16(inet6.Addr), buffer[:n], nil
	}
	source, tcp, ok := splitIPv4(buffer[:n])
	if !ok {
		return netip.Addr{}, nil, nil
	}
	return source, tcp, nil
}

// write sends a segment to the address the socket is connected to.
func (s *rawSocket) write(segment []byte) error {
	_, err := s.conn.Write(segment)
	return err
}

// writeTo sends a segment to remote, from the source address that oob
// names if it is not empty.
func (s *rawSocket) writeTo(segment []byte, oob []byte, remote unix.Sockaddr) error {
	var err error
	writeErr := s.rawConn.Write(func(fd uintptr) bool {
		_, err = unix.SendmsgN(int(fd), segment, oob, remote, 0)
		return err != unix.EAGAIN
	})
	if writeErr != nil {
		return writeErr
	}
	return err
}

func (s *rawSocket) Close() error {
	return s.conn.Close()
}

// isMessageTooLong reports whether err is the error of a packet larger than
// the path MTU the kernel knows.
func isMessageTooLong(err error) bool {
	return errors.Is(err, unix.EMSGSIZE)
}

// splitIPv4 returns the source address and the payload of an IPv4 packet.
func splitIPv4(packet []byte) (netip.Addr, []byte, bool) {
	if len(packet) < ipv4HeaderLen || packet[0]>>4 != 4 {
		return netip.Addr{}, nil, false
	}
	headerLen := int(packet[0]&0x0f) * 4
	if headerLen < ipv4HeaderLen || headerLen > len(packet) {
		return netip.Addr{}, nil, false
	}
	return netip.AddrFrom4([4]byte(packet[12:16])), packet[headerLen:], true
}

// sockaddr is the socket address of a raw socket that sends to addr. The
// port of a raw socket is zero.
func sockaddr(addr netip.Addr) unix.Sockaddr {
	if addr.Is4() {
		return &unix.SockaddrInet4{Addr: addr.As4()}
	}
	return &unix.SockaddrInet6{Addr: addr.As16()}
}
