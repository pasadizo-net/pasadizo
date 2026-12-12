// Package faketcp carries datagrams as TCP segments, for a path that drops
// UDP but passes TCP. It is the carrier of the fake_tcp option of Hysteria 2,
// in the style of xtaci/tcpraw (MIT).
//
// The kernel makes a real three-way handshake, so every NAT and connection
// tracker on the path sees a valid TCP connection. After it, each datagram
// goes out through a raw socket as one segment, with sequence and
// acknowledgment numbers that follow that connection: the sequence number
// starts where the kernel's handshake left it and grows by the bytes sent,
// and the acknowledgment number is the end of the last segment received from
// the peer. Each segment carries one TLS application data record that holds
// the datagram, and the timestamp option when the handshake negotiated it.
//
// The kernel's own socket stays open, so that its port stays taken and the
// peer's segments find a socket and draw no reset. What the kernel would
// send on it (acknowledgments of the peer's segments, which it cannot
// follow) must not reach the wire: the socket's TTL (hop limit) is set to 1,
// and a rule in an nftables table of this process drops the segments with
// TTL 1 from the carrier's ports before connection tracking sees them.
//
// Linux only; it needs CAP_NET_RAW for the raw sockets and CAP_NET_ADMIN for
// the nftables table and for TCP_REPAIR, which reads the sequence numbers of
// the handshake.
package faketcp

import (
	E "github.com/sagernet/sing/common/exceptions"
)

// ErrUnsupported is the error of Dial and Listen on a system other than
// Linux.
var ErrUnsupported = E.New("fake TCP is only supported on Linux")

// MaxDatagramSize is the largest datagram that the carrier sends in every
// case: in one segment with timestamps in an IPv6 packet of 1500 bytes. Over
// IPv4 it is 20 bytes more.
const MaxDatagramSize = outerMTU - ipv6HeaderLen - tcpHeaderLen - tcpTimestampLen - recordHeaderLen
