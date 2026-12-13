package faketcp

import (
	"encoding/binary"
	"net/netip"
)

// TCP flags.
const (
	flagFIN = 0x01
	flagSYN = 0x02
	flagRST = 0x04
	flagPSH = 0x08
	flagACK = 0x10
)

const (
	tcpHeaderLen = 20
	// tcpTimestampLen is the length of the options of a segment with
	// timestamps, as Linux sends them: NOP, NOP and the 10 bytes of the
	// timestamp option.
	tcpTimestampLen = 12
	tcpOptionNOP    = 1
	tcpOptionTS     = 8
	tcpOptionTSLen  = 10

	// recordHeaderLen is the header of the TLS record that carries each
	// datagram: content type, version and length.
	recordHeaderLen = 5
	// recordTypeApplicationData and recordVersion make the record look like
	// TLS 1.2 and 1.3 application data.
	recordTypeApplicationData = 0x17
	recordVersion             = 0x0303

	ipv4HeaderLen = 20
	ipv6HeaderLen = 40
	// outerMTU is the largest IP packet the carrier sends. A larger datagram
	// is dropped as a path with that MTU would drop it, so the path MTU
	// discovery of QUIC settles under it.
	outerMTU = 1500
)

// segment is a parsed TCP segment. Payload points into the buffer it was
// parsed from.
type segment struct {
	srcPort, dstPort uint16
	seq, ack         uint32
	flags            uint8
	window           uint16
	hasTimestamp     bool
	tsVal, tsEcr     uint32
	payload          []byte
}

// parseSegment parses a TCP header and its options. It does not check the
// checksum: the payload is authenticated by QUIC, or by the obfuscation of
// Hysteria 2, above the carrier.
func parseSegment(b []byte) (segment, bool) {
	var s segment
	if len(b) < tcpHeaderLen {
		return s, false
	}
	dataOffset := int(b[12]>>4) * 4
	if dataOffset < tcpHeaderLen || dataOffset > len(b) {
		return s, false
	}
	s.srcPort = binary.BigEndian.Uint16(b[0:2])
	s.dstPort = binary.BigEndian.Uint16(b[2:4])
	s.seq = binary.BigEndian.Uint32(b[4:8])
	s.ack = binary.BigEndian.Uint32(b[8:12])
	s.flags = b[13]
	s.window = binary.BigEndian.Uint16(b[14:16])
	options := b[tcpHeaderLen:dataOffset]
	for len(options) > 0 {
		kind := options[0]
		if kind == 0 {
			break
		}
		if kind == tcpOptionNOP {
			options = options[1:]
			continue
		}
		if len(options) < 2 || int(options[1]) < 2 || int(options[1]) > len(options) {
			break
		}
		if kind == tcpOptionTS && options[1] == tcpOptionTSLen {
			s.hasTimestamp = true
			s.tsVal = binary.BigEndian.Uint32(options[2:6])
			s.tsEcr = binary.BigEndian.Uint32(options[6:10])
		}
		options = options[options[1]:]
	}
	s.payload = b[dataOffset:]
	return s, true
}

// segmentHeader is what a sender needs to write the header of one segment.
type segmentHeader struct {
	srcPort, dstPort uint16
	seq, ack         uint32
	window           uint16
	timestamps       bool
	tsVal, tsEcr     uint32
}

// headerLen is the length of the TCP header with its options.
func (h *segmentHeader) headerLen() int {
	if h.timestamps {
		return tcpHeaderLen + tcpTimestampLen
	}
	return tcpHeaderLen
}

// putDataSegment writes a segment with flags ACK and PSH that carries
// datagram in one TLS record into b, and returns its length. b must hold
// headerLen()+recordHeaderLen+len(datagram) bytes. The checksum is left zero.
func (h *segmentHeader) putDataSegment(b []byte, datagram []byte) int {
	headerLen := h.headerLen()
	binary.BigEndian.PutUint16(b[0:2], h.srcPort)
	binary.BigEndian.PutUint16(b[2:4], h.dstPort)
	binary.BigEndian.PutUint32(b[4:8], h.seq)
	binary.BigEndian.PutUint32(b[8:12], h.ack)
	b[12] = byte(headerLen/4) << 4
	b[13] = flagACK | flagPSH
	binary.BigEndian.PutUint16(b[14:16], h.window)
	b[16], b[17] = 0, 0
	b[18], b[19] = 0, 0
	if h.timestamps {
		b[20] = tcpOptionNOP
		b[21] = tcpOptionNOP
		b[22] = tcpOptionTS
		b[23] = tcpOptionTSLen
		binary.BigEndian.PutUint32(b[24:28], h.tsVal)
		binary.BigEndian.PutUint32(b[28:32], h.tsEcr)
	}
	record := b[headerLen:]
	record[0] = recordTypeApplicationData
	binary.BigEndian.PutUint16(record[1:3], recordVersion)
	binary.BigEndian.PutUint16(record[3:5], uint16(len(datagram)))
	copy(record[recordHeaderLen:], datagram)
	return headerLen + recordHeaderLen + len(datagram)
}

// nextRecord returns the datagram of the first TLS record in b and what
// follows it. A segment carries one record, but the receiver's generic
// receive offload may join consecutive segments of the flow into one, so a
// payload can hold several. ok is false when b does not start with a whole
// record, and the rest of b is then useless.
func nextRecord(b []byte) (datagram []byte, rest []byte, ok bool) {
	if len(b) < recordHeaderLen || b[0] != recordTypeApplicationData || binary.BigEndian.Uint16(b[1:3]) != recordVersion {
		return nil, nil, false
	}
	length := int(binary.BigEndian.Uint16(b[3:5]))
	if recordHeaderLen+length > len(b) {
		return nil, nil, false
	}
	return b[recordHeaderLen : recordHeaderLen+length], b[recordHeaderLen+length:], true
}

// maxDatagram is the largest datagram the carrier sends in one segment
// between addresses of the family of addr, so that the IP packet stays at
// outerMTU.
func maxDatagram(addr netip.Addr, timestamps bool) int {
	n := outerMTU - tcpHeaderLen - recordHeaderLen
	if addr.Is4() || addr.Is4In6() {
		n -= ipv4HeaderLen
	} else {
		n -= ipv6HeaderLen
	}
	if timestamps {
		n -= tcpTimestampLen
	}
	return n
}

// tcpChecksum writes the checksum of the TCP segment b between src and dst
// into its header.
func tcpChecksum(b []byte, src, dst netip.Addr) {
	b[16], b[17] = 0, 0
	var sum uint32
	if src.Is4() {
		s, d := src.As4(), dst.As4()
		sum = sumBytes(sum, s[:])
		sum = sumBytes(sum, d[:])
	} else {
		s, d := src.As16(), dst.As16()
		sum = sumBytes(sum, s[:])
		sum = sumBytes(sum, d[:])
	}
	sum += 6 // protocol TCP
	sum += uint32(len(b))
	sum = sumBytes(sum, b)
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	binary.BigEndian.PutUint16(b[16:18], ^uint16(sum))
}

// sumBytes adds b to the one's complement sum, as 16-bit big-endian words.
func sumBytes(sum uint32, b []byte) uint32 {
	wide := uint64(sum)
	for len(b) >= 8 {
		v := binary.BigEndian.Uint64(b)
		wide += v >> 48
		wide += (v >> 32) & 0xffff
		wide += (v >> 16) & 0xffff
		wide += v & 0xffff
		b = b[8:]
	}
	for len(b) >= 2 {
		wide += uint64(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		wide += uint64(b[0]) << 8
	}
	for wide > 0xffffffff {
		wide = (wide >> 32) + (wide & 0xffffffff)
	}
	return uint32(wide>>16) + uint32(wide&0xffff)
}

// seqAfter reports whether sequence number a comes after b.
func seqAfter(a, b uint32) bool {
	return int32(a-b) > 0
}
