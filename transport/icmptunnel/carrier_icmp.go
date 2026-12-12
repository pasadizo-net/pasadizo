//go:build linux || darwin

package icmptunnel

import "encoding/binary"

const (
	icmpEchoReply   = 0
	icmpEchoRequest = 8
	icmpHeaderLen   = 8
	socketBuffer    = 8 << 20
)

// checksum is the Internet checksum of b, RFC 1071.
func checksum(b []byte) uint16 {
	var sum uint32
	for len(b) >= 2 {
		sum += uint32(b[0])<<8 | uint32(b[1])
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

// putHeader writes the ICMP echo header into the headroom of p.
func putHeader(p []byte, kind byte, ident, seq uint16) {
	p[0], p[1], p[2], p[3] = kind, 0, 0, 0
	binary.BigEndian.PutUint16(p[4:], ident)
	binary.BigEndian.PutUint16(p[6:], seq)
	binary.BigEndian.PutUint16(p[2:], checksum(p))
}
