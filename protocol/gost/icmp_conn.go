package gost

import (
	"encoding/binary"
	"net"
	"sync/atomic"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/net/ipv4"
)

// gost's icmp transport (x/internal/util/icmp) carries each datagram in the
// data of an ICMP echo request, and the node answers with echo replies. The
// data starts with a header:
//
//	+-------+-------+----------+--------+---------+
//	| MAGIC | FLAGS | RESERVED | LENGTH | PAYLOAD |
//	+-------+-------+----------+--------+---------+
//	|   4   |   2   |    2     |   2    |   VAR   |
//	+-------+-------+----------+--------+---------+
//
// MAGIC is "GOST". The node sets the ack flag on its replies, which tells
// them apart from the echo replies of the node's kernel. The echo identifier
// names the session on the node.
const (
	icmpMagic     = 0x474F5354
	icmpHeaderLen = 10
	icmpFlagAck   = 1
	icmpBufferLen = 4096
)

// icmpEchoHeaderLen is the header of an ICMP echo message: type, code,
// checksum, identifier and sequence number.
const icmpEchoHeaderLen = 8

// icmpClientConn reads with one buffer of its own, so it takes one reader at
// a time, as quic-go's single read loop is.
type icmpClientConn struct {
	net.PacketConn
	id       int
	sequence atomic.Uint32
	buffer   []byte
	remote   *net.UDPAddr
}

func newICMPClientConn(conn net.PacketConn, id int) *icmpClientConn {
	return &icmpClientConn{PacketConn: conn, id: id, buffer: make([]byte, icmpBufferLen)}
}

// ReadFrom returns the payload of the next echo reply of this session from
// the node. The raw socket receives every ICMP message of the host, so the
// header is checked by hand, without allocating, before anything is copied.
func (c *icmpClientConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(c.buffer)
		if err != nil {
			return 0, addr, err
		}
		packet := c.buffer[:n]
		if len(packet) < icmpEchoHeaderLen || packet[0] != byte(ipv4.ICMPTypeEchoReply) || int(binary.BigEndian.Uint16(packet[4:])) != c.id {
			continue
		}
		data := packet[icmpEchoHeaderLen:]
		if len(data) < icmpHeaderLen || binary.BigEndian.Uint32(data) != icmpMagic {
			continue
		}
		if binary.BigEndian.Uint16(data[4:])&icmpFlagAck == 0 {
			continue
		}
		length := int(binary.BigEndian.Uint16(data[8:]))
		if len(data)-icmpHeaderLen < length {
			continue
		}
		n = copy(p, data[icmpHeaderLen:icmpHeaderLen+length])
		if ipAddr, isIP := addr.(*net.IPAddr); isIP {
			addr = c.remoteAddr(ipAddr)
		}
		return n, addr, nil
	}
}

// remoteAddr returns the node's address as the UDP address quic-go dialed,
// and keeps it, since every reply of the session comes from the node.
func (c *icmpClientConn) remoteAddr(ipAddr *net.IPAddr) *net.UDPAddr {
	if c.remote == nil || !c.remote.IP.Equal(ipAddr.IP) || c.remote.Zone != ipAddr.Zone {
		c.remote = &net.UDPAddr{IP: ipAddr.IP, Port: c.id, Zone: ipAddr.Zone}
	}
	return c.remote
}

// WriteTo sends p in one echo request, built in a single allocation.
func (c *icmpClientConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if udpAddr, isUDP := addr.(*net.UDPAddr); isUDP {
		addr = &net.IPAddr{IP: udpAddr.IP, Zone: udpAddr.Zone}
	}
	if len(p) > 0xFFFF-icmpHeaderLen {
		return 0, E.New("icmp: datagram too large")
	}
	packet := make([]byte, icmpEchoHeaderLen+icmpHeaderLen+len(p))
	packet[0] = byte(ipv4.ICMPTypeEcho)
	binary.BigEndian.PutUint16(packet[4:], uint16(c.id))
	binary.BigEndian.PutUint16(packet[6:], uint16(c.sequence.Add(1)))
	data := packet[icmpEchoHeaderLen:]
	binary.BigEndian.PutUint32(data, icmpMagic)
	binary.BigEndian.PutUint16(data[8:], uint16(len(p)))
	copy(data[icmpHeaderLen:], p)
	binary.BigEndian.PutUint16(packet[2:], icmpChecksum(packet))
	_, err := c.PacketConn.WriteTo(packet, addr)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

// icmpChecksum is the Internet checksum (RFC 1071) of an ICMP message whose
// checksum field is zero.
func icmpChecksum(b []byte) uint16 {
	var sum uint32
	for len(b) >= 2 {
		sum += uint32(b[0])<<8 | uint32(b[1])
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xFFFF + sum>>16
	}
	return ^uint16(sum)
}
