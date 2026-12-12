package faketcp

import (
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/bpf"
)

func TestSegmentRoundTrip(t *testing.T) {
	t.Parallel()
	for _, timestamps := range []bool{false, true} {
		header := segmentHeader{
			srcPort:    40000,
			dstPort:    443,
			seq:        0xfffffff0,
			ack:        12345,
			window:     0xffff,
			timestamps: timestamps,
			tsVal:      111,
			tsEcr:      222,
		}
		datagram := []byte("a QUIC packet")
		buffer := make([]byte, outerMTU)
		n := header.putDataSegment(buffer, datagram)
		require.Equal(t, header.headerLen()+recordHeaderLen+len(datagram), n)
		s, ok := parseSegment(buffer[:n])
		require.True(t, ok)
		require.Equal(t, header.srcPort, s.srcPort)
		require.Equal(t, header.dstPort, s.dstPort)
		require.Equal(t, header.seq, s.seq)
		require.Equal(t, header.ack, s.ack)
		require.Equal(t, uint8(flagACK|flagPSH), s.flags)
		require.Equal(t, header.window, s.window)
		require.Equal(t, timestamps, s.hasTimestamp)
		if timestamps {
			require.Equal(t, uint32(111), s.tsVal)
			require.Equal(t, uint32(222), s.tsEcr)
		}
		got, rest, ok := nextRecord(s.payload)
		require.True(t, ok)
		require.Equal(t, datagram, got)
		require.Empty(t, rest)
	}
}

// TestFirstPayloadLooksLikeTLS checks the first bytes of every payload
// against the exemption of the fully-encrypted-traffic rule published in
// 2023 for a TLS prefix: a record type 0x14 to 0x17, then version 0x03 0x00
// to 0x03.
func TestFirstPayloadLooksLikeTLS(t *testing.T) {
	t.Parallel()
	header := segmentHeader{timestamps: true}
	buffer := make([]byte, outerMTU)
	random := make([]byte, 1200)
	_, err := rand.Read(random)
	require.NoError(t, err)
	n := header.putDataSegment(buffer, random)
	s, ok := parseSegment(buffer[:n])
	require.True(t, ok)
	require.GreaterOrEqual(t, s.payload[0], byte(0x14))
	require.LessOrEqual(t, s.payload[0], byte(0x17))
	require.Equal(t, byte(0x03), s.payload[1])
	require.LessOrEqual(t, s.payload[2], byte(0x03))
}

// TestJoinedRecords splits a payload that generic receive offload joined
// from several segments.
func TestJoinedRecords(t *testing.T) {
	t.Parallel()
	var joined []byte
	datagrams := [][]byte{[]byte("one"), make([]byte, 1400), []byte("three")}
	for _, datagram := range datagrams {
		buffer := make([]byte, outerMTU)
		header := segmentHeader{}
		n := header.putDataSegment(buffer, datagram)
		joined = append(joined, buffer[tcpHeaderLen:n]...)
	}
	for _, want := range datagrams {
		got, rest, ok := nextRecord(joined)
		require.True(t, ok)
		require.Equal(t, want, got)
		joined = rest
	}
	require.Empty(t, joined)
	_, _, ok := nextRecord([]byte{0x17, 0x03, 0x03, 0x00, 0x10, 1, 2})
	require.False(t, ok, "a truncated record")
	_, _, ok = nextRecord([]byte{0x16, 0x03, 0x03, 0x00, 0x01, 1})
	require.False(t, ok, "not application data")
}

func TestParseSegmentRejects(t *testing.T) {
	t.Parallel()
	_, ok := parseSegment(make([]byte, 19))
	require.False(t, ok)
	b := make([]byte, 20)
	b[12] = 6 << 4 // a data offset past the end
	_, ok = parseSegment(b)
	require.False(t, ok)
}

// referenceChecksum is the checksum of RFC 1071 in its plainest form.
func referenceChecksum(pseudo []byte, segment []byte) uint16 {
	data := append(append([]byte{}, pseudo...), segment...)
	if len(data)%2 == 1 {
		data = append(data, 0)
	}
	var sum uint32
	for i := 0; i < len(data); i += 2 {
		sum += uint32(data[i])<<8 | uint32(data[i+1])
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

func TestChecksum(t *testing.T) {
	t.Parallel()
	pairs := [][2]netip.Addr{
		{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.7")},
		{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8:ffff::2")},
	}
	for _, pair := range pairs {
		for _, size := range []int{20, 21, 33, 1000, 1443} {
			segment := make([]byte, size)
			_, err := rand.Read(segment)
			require.NoError(t, err)
			tcpChecksum(segment, pair[0], pair[1])
			got := binary.BigEndian.Uint16(segment[16:18])
			segment[16], segment[17] = 0, 0
			pseudo := append(pair[0].AsSlice(), pair[1].AsSlice()...)
			if pair[0].Is4() {
				pseudo = append(pseudo, 0, 6, byte(size>>8), byte(size))
			} else {
				pseudo = append(pseudo, 0, 0, byte(size>>8), byte(size), 0, 0, 0, 6)
			}
			require.Equal(t, referenceChecksum(pseudo, segment), got, "%v size %d", pair[0], size)
		}
	}
}

func TestMaxDatagram(t *testing.T) {
	t.Parallel()
	require.Equal(t, 1443, maxDatagram(netip.MustParseAddr("192.0.2.1"), true))
	require.Equal(t, 1455, maxDatagram(netip.MustParseAddr("192.0.2.1"), false))
	require.Equal(t, 1423, maxDatagram(netip.MustParseAddr("2001:db8::1"), true))
	require.Equal(t, MaxDatagramSize, maxDatagram(netip.MustParseAddr("2001:db8::1"), true))
}

func TestSeqAfter(t *testing.T) {
	t.Parallel()
	require.True(t, seqAfter(2, 1))
	require.False(t, seqAfter(1, 2))
	require.True(t, seqAfter(5, 0xfffffff0), "across the wrap")
	require.False(t, seqAfter(7, 7))
}

func TestPortFilter(t *testing.T) {
	t.Parallel()
	tcp := func(src, dst uint16) []byte {
		b := make([]byte, 20)
		binary.BigEndian.PutUint16(b[0:2], src)
		binary.BigEndian.PutUint16(b[2:4], dst)
		return b
	}
	ipv4 := func(options int, segment []byte) []byte {
		header := make([]byte, 20+options)
		header[0] = 0x40 | byte((20+options)/4)
		return append(header, segment...)
	}
	run := func(ipv6 bool, src, dst uint16, packet []byte) bool {
		vm, err := bpf.NewVM(portFilter(ipv6, src, dst))
		require.NoError(t, err)
		n, err := vm.Run(packet)
		require.NoError(t, err)
		return n > 0
	}
	// IPv4, from the IP header, with and without IP options.
	require.True(t, run(false, 443, 40000, ipv4(0, tcp(443, 40000))))
	require.True(t, run(false, 443, 40000, ipv4(8, tcp(443, 40000))))
	require.False(t, run(false, 443, 40000, ipv4(0, tcp(443, 40001))))
	require.False(t, run(false, 443, 40000, ipv4(0, tcp(444, 40000))))
	require.True(t, run(false, 0, 443, ipv4(0, tcp(1234, 443))))
	require.False(t, run(false, 0, 443, ipv4(0, tcp(443, 1234))))
	require.True(t, run(false, 443, 0, ipv4(0, tcp(443, 1))))
	// IPv6, from the TCP header.
	require.True(t, run(true, 443, 40000, tcp(443, 40000)))
	require.False(t, run(true, 443, 40000, tcp(40000, 443)))
	require.True(t, run(true, 0, 443, tcp(9, 443)))
}
