package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"time"
)

// Link types of the classic pcap format that the reader decodes.
const (
	linkTypeNull     = 0
	linkTypeEthernet = 1
	linkTypeRaw      = 101
	linkTypeLoop     = 108
	linkTypeLinuxSLL = 113
	linkTypeIPv4     = 228
	linkTypeIPv6     = 229
	linkTypeSLL2     = 276
)

// tcpPacket is one TCP segment of a capture.
type tcpPacket struct {
	time    time.Time
	src     netip.AddrPort
	dst     netip.AddrPort
	seq     uint32
	syn     bool
	fin     bool
	rst     bool
	mss     int
	stamps  bool
	payload []byte
}

// readPcap reads the TCP segments of a classic pcap file, as tcpdump -w
// writes it. Segments that are not TCP over IPv4 or IPv6 are skipped.
func readPcap(path string) ([]tcpPacket, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	reader := bufio.NewReader(file)
	var header [24]byte
	_, err = io.ReadFull(reader, header[:])
	if err != nil {
		return nil, fmt.Errorf("%s: read pcap header: %w", path, err)
	}
	var order binary.ByteOrder
	nanoseconds := false
	switch magic := binary.LittleEndian.Uint32(header[:4]); magic {
	case 0xa1b2c3d4:
		order = binary.LittleEndian
	case 0xa1b23c4d:
		order, nanoseconds = binary.LittleEndian, true
	case 0xd4c3b2a1:
		order = binary.BigEndian
	case 0x4d3cb2a1:
		order, nanoseconds = binary.BigEndian, true
	case 0x0a0d0d0a:
		return nil, fmt.Errorf("%s: pcapng is not supported; write the capture with tcpdump -w or convert it with editcap -F pcap", path)
	default:
		return nil, fmt.Errorf("%s: not a pcap file (magic %08x)", path, magic)
	}
	linkType := order.Uint32(header[20:24]) & 0x0fffffff
	var packets []tcpPacket
	var record [16]byte
	for {
		_, err = io.ReadFull(reader, record[:])
		if errors.Is(err, io.EOF) {
			return packets, nil
		}
		if err != nil {
			return nil, fmt.Errorf("%s: read record header: %w", path, err)
		}
		seconds := int64(order.Uint32(record[0:4]))
		fraction := int64(order.Uint32(record[4:8]))
		if !nanoseconds {
			fraction *= 1000
		}
		data := make([]byte, order.Uint32(record[8:12]))
		_, err = io.ReadFull(reader, data)
		if err != nil {
			return nil, fmt.Errorf("%s: read record: %w", path, err)
		}
		packet, ok := decodeLink(linkType, data)
		if !ok {
			continue
		}
		packet.time = time.Unix(seconds, fraction)
		packets = append(packets, packet)
	}
}

func decodeLink(linkType uint32, data []byte) (tcpPacket, bool) {
	switch linkType {
	case linkTypeEthernet:
		if len(data) < 14 {
			return tcpPacket{}, false
		}
		etherType := binary.BigEndian.Uint16(data[12:14])
		data = data[14:]
		for etherType == 0x8100 || etherType == 0x88a8 {
			if len(data) < 4 {
				return tcpPacket{}, false
			}
			etherType = binary.BigEndian.Uint16(data[2:4])
			data = data[4:]
		}
		return decodeIP(data)
	case linkTypeRaw, linkTypeIPv4, linkTypeIPv6:
		return decodeIP(data)
	case linkTypeNull, linkTypeLoop:
		// decodeIP reads the IP version from the packet, so the 4-byte
		// address family (in either byte order) is skipped.
		if len(data) < 4 {
			return tcpPacket{}, false
		}
		return decodeIP(data[4:])
	case linkTypeLinuxSLL:
		if len(data) < 16 {
			return tcpPacket{}, false
		}
		return decodeIP(data[16:])
	case linkTypeSLL2:
		if len(data) < 20 {
			return tcpPacket{}, false
		}
		return decodeIP(data[20:])
	default:
		return tcpPacket{}, false
	}
}

func decodeIP(data []byte) (tcpPacket, bool) {
	if len(data) < 1 {
		return tcpPacket{}, false
	}
	var src, dst netip.Addr
	switch data[0] >> 4 {
	case 4:
		if len(data) < 20 {
			return tcpPacket{}, false
		}
		headerLen := int(data[0]&0x0f) * 4
		totalLen := int(binary.BigEndian.Uint16(data[2:4]))
		fragment := binary.BigEndian.Uint16(data[6:8])
		if data[9] != 6 || fragment&0x3fff != 0 || headerLen < 20 || totalLen < headerLen || len(data) < headerLen {
			return tcpPacket{}, false
		}
		// A capture with TSO or GRO can hold a segment longer than
		// the IP length field says (0 or wrong), so the length is
		// taken from the field only when it fits.
		if totalLen > headerLen && totalLen <= len(data) {
			data = data[:totalLen]
		}
		src = netip.AddrFrom4([4]byte(data[12:16]))
		dst = netip.AddrFrom4([4]byte(data[16:20]))
		data = data[headerLen:]
	case 6:
		if len(data) < 40 || data[6] != 6 {
			return tcpPacket{}, false
		}
		payloadLen := int(binary.BigEndian.Uint16(data[4:6]))
		src = netip.AddrFrom16([16]byte(data[8:24]))
		dst = netip.AddrFrom16([16]byte(data[24:40]))
		data = data[40:]
		if payloadLen > 0 && payloadLen <= len(data) {
			data = data[:payloadLen]
		}
	default:
		return tcpPacket{}, false
	}
	return decodeTCP(src, dst, data)
}

func decodeTCP(src, dst netip.Addr, data []byte) (tcpPacket, bool) {
	if len(data) < 20 {
		return tcpPacket{}, false
	}
	headerLen := int(data[12]>>4) * 4
	if headerLen < 20 || len(data) < headerLen {
		return tcpPacket{}, false
	}
	flags := data[13]
	packet := tcpPacket{
		src:     netip.AddrPortFrom(src, binary.BigEndian.Uint16(data[0:2])),
		dst:     netip.AddrPortFrom(dst, binary.BigEndian.Uint16(data[2:4])),
		seq:     binary.BigEndian.Uint32(data[4:8]),
		fin:     flags&0x01 != 0,
		syn:     flags&0x02 != 0,
		rst:     flags&0x04 != 0,
		payload: data[headerLen:],
	}
	options := data[20:headerLen]
	for len(options) > 0 {
		kind := options[0]
		if kind == 0 {
			break
		}
		if kind == 1 {
			options = options[1:]
			continue
		}
		if len(options) < 2 || int(options[1]) < 2 || int(options[1]) > len(options) {
			break
		}
		switch {
		case kind == 2 && options[1] == 4:
			packet.mss = int(binary.BigEndian.Uint16(options[2:4]))
		case kind == 8:
			packet.stamps = true
		}
		options = options[options[1]:]
	}
	return packet, true
}
