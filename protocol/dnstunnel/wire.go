package dnstunnel

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"net"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

// The payload of a query, the bytes its name carries, is a client ID and then
// records. The format is dnstt's, plus a fragment record:
//
//	n < 0xe0          a packet of n bytes follows
//	0xe0 + n, n < 16  n bytes of random padding follow
//	0xf0              a fragment: id (2), offset (2), total (2), length (1),
//	                  then length bytes of the packet from offset
//
// The payload of an answer is records too, with a 16-bit length:
//
//	n < 0x8000        a packet of n bytes follows
//	0x8000 | n        a fragment: id (2), offset (2), total (2), then n bytes
//
// A packet that does not fit the room left in a query or an answer is sent in
// fragments, each sized to the room of the message that carries it, and put
// together again by the peer. All numbers are big-endian.
const (
	clientIDLength = 8

	upPacketLimit    = 0xe0
	upPaddingBase    = 0xe0
	upPaddingLimit   = 0x10
	upFragment       = 0xf0
	upFragmentHeader = 1 + 2 + 2 + 2 + 1

	downFragmentFlag   = 0x8000
	downPacketLimit    = downFragmentFlag
	downPacketHeader   = 2
	downFragmentHeader = 2 + 2 + 2 + 2

	// Padding keeps a query name from being one a resolver has cached. A
	// poll gets more, since it carries nothing else that changes.
	numPadding        = 3
	numPaddingForPoll = 8

	// The smallest name capacity that still carries a fragment of a few
	// bytes after the client ID and the padding.
	minNameCapacity = clientIDLength + 1 + numPadding + upFragmentHeader + 8
)

type clientID [clientIDLength]byte

func newClientID() clientID {
	var id clientID
	_, _ = rand.Read(id[:])
	return id
}

func (id clientID) String() string {
	return hex.EncodeToString(id[:])
}

// clientIDPrefix is the first half of the address of a client ID. KCP keys its
// sessions by a *net.UDPAddr, so each client ID gets an address of its own in
// fd00::/8, which no real peer of the tunnel has.
var clientIDPrefix = [8]byte{0xfd, 'd', 'n', 's', 't', 'u', 'n', 0}

// addr returns the address that stands for the client ID.
func (id clientID) addr() *net.UDPAddr {
	ip := make(net.IP, net.IPv6len)
	copy(ip, clientIDPrefix[:])
	copy(ip[8:], id[:])
	return &net.UDPAddr{IP: ip, Port: 53}
}

// clientIDFromAddr reverses addr.
func clientIDFromAddr(addr net.Addr) (clientID, bool) {
	var id clientID
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return id, false
	}
	ip := udpAddr.IP.To16()
	if ip == nil || [8]byte(ip[:8]) != clientIDPrefix {
		return id, false
	}
	copy(id[:], ip[8:])
	return id, true
}

func appendPadding(buffer []byte, n int) []byte {
	buffer = append(buffer, byte(upPaddingBase+n))
	start := len(buffer)
	buffer = append(buffer, make([]byte, n)...)
	_, _ = rand.Read(buffer[start:])
	return buffer
}

func appendUpPacket(buffer []byte, packet []byte) []byte {
	buffer = append(buffer, byte(len(packet)))
	return append(buffer, packet...)
}

func appendUpFragment(buffer []byte, fragment fragment) []byte {
	buffer = append(buffer, upFragment)
	buffer = binary.BigEndian.AppendUint16(buffer, fragment.id)
	buffer = binary.BigEndian.AppendUint16(buffer, fragment.offset)
	buffer = binary.BigEndian.AppendUint16(buffer, fragment.total)
	buffer = append(buffer, byte(len(fragment.data)))
	return append(buffer, fragment.data...)
}

// parseUpstream splits the payload of a query into its client ID, its packets
// and its fragments.
func parseUpstream(payload []byte, onPacket func([]byte), onFragment func(fragment)) (clientID, error) {
	var id clientID
	if len(payload) < clientIDLength {
		return id, E.New("payload of ", len(payload), " bytes has no client ID")
	}
	copy(id[:], payload)
	payload = payload[clientIDLength:]
	for len(payload) > 0 {
		prefix := payload[0]
		payload = payload[1:]
		switch {
		case prefix < upPacketLimit:
			if len(payload) < int(prefix) {
				return id, E.New("packet of ", prefix, " bytes in ", len(payload))
			}
			onPacket(payload[:prefix])
			payload = payload[prefix:]
		case prefix < upPaddingBase+upPaddingLimit:
			n := int(prefix - upPaddingBase)
			if len(payload) < n {
				return id, E.New("padding of ", n, " bytes in ", len(payload))
			}
			payload = payload[n:]
		case prefix == upFragment:
			if len(payload) < upFragmentHeader-1 {
				return id, E.New("short fragment header")
			}
			f := fragment{
				id:     binary.BigEndian.Uint16(payload),
				offset: binary.BigEndian.Uint16(payload[2:]),
				total:  binary.BigEndian.Uint16(payload[4:]),
			}
			n := int(payload[6])
			payload = payload[upFragmentHeader-1:]
			if len(payload) < n {
				return id, E.New("fragment of ", n, " bytes in ", len(payload))
			}
			f.data = payload[:n]
			payload = payload[n:]
			onFragment(f)
		default:
			return id, E.New("unknown record ", prefix)
		}
	}
	return id, nil
}

func appendDownPacket(buffer []byte, packet []byte) []byte {
	buffer = binary.BigEndian.AppendUint16(buffer, uint16(len(packet)))
	return append(buffer, packet...)
}

func appendDownFragment(buffer []byte, fragment fragment) []byte {
	buffer = binary.BigEndian.AppendUint16(buffer, downFragmentFlag|uint16(len(fragment.data)))
	buffer = binary.BigEndian.AppendUint16(buffer, fragment.id)
	buffer = binary.BigEndian.AppendUint16(buffer, fragment.offset)
	buffer = binary.BigEndian.AppendUint16(buffer, fragment.total)
	return append(buffer, fragment.data...)
}

// parseDownstream splits the payload of an answer into its packets and its
// fragments.
func parseDownstream(payload []byte, onPacket func([]byte), onFragment func(fragment)) error {
	for len(payload) > 0 {
		if len(payload) < downPacketHeader {
			return E.New("short record")
		}
		prefix := binary.BigEndian.Uint16(payload)
		payload = payload[downPacketHeader:]
		if prefix&downFragmentFlag == 0 {
			if len(payload) < int(prefix) {
				return E.New("packet of ", prefix, " bytes in ", len(payload))
			}
			onPacket(payload[:prefix])
			payload = payload[prefix:]
			continue
		}
		n := int(prefix &^ downFragmentFlag)
		if len(payload) < downFragmentHeader-downPacketHeader+n {
			return E.New("fragment of ", n, " bytes in ", len(payload))
		}
		f := fragment{
			id:     binary.BigEndian.Uint16(payload),
			offset: binary.BigEndian.Uint16(payload[2:]),
			total:  binary.BigEndian.Uint16(payload[4:]),
		}
		payload = payload[downFragmentHeader-downPacketHeader:]
		f.data = payload[:n]
		payload = payload[n:]
		onFragment(f)
	}
	return nil
}

// fragment is a piece of a packet that did not fit one message.
type fragment struct {
	id     uint16
	offset uint16
	total  uint16
	data   []byte
}

// splitter cuts one packet into fragments sized to the room of each message
// that carries the next one.
type splitter struct {
	packet []byte
	id     uint16
	offset int
}

func (s *splitter) active() bool {
	return s.packet != nil
}

func (s *splitter) start(packet []byte, id uint16) {
	s.packet = packet
	s.id = id
	s.offset = 0
}

// next returns the next fragment of at most room bytes of data.
func (s *splitter) next(room int) fragment {
	n := min(room, len(s.packet)-s.offset)
	f := fragment{
		id:     s.id,
		offset: uint16(s.offset),
		total:  uint16(len(s.packet)),
		data:   s.packet[s.offset : s.offset+n],
	}
	s.offset += n
	if s.offset >= len(s.packet) {
		s.packet = nil
	}
	return f
}

const (
	reassemblyTimeout = 15 * time.Second
	maxPartialPackets = 1024
)

type reassemblyKey struct {
	client clientID
	id     uint16
}

type partialPacket struct {
	data     []byte
	offsets  map[uint16]struct{}
	received int
	created  time.Time
}

// reassembler puts fragments back together. A fragment that is lost loses its
// packet, which KCP sends again in a packet of its own; a packet that is not
// complete within reassemblyTimeout is dropped.
type reassembler struct {
	access  sync.Mutex
	partial map[reassemblyKey]*partialPacket
}

func newReassembler() *reassembler {
	return &reassembler{partial: make(map[reassemblyKey]*partialPacket)}
}

// add stores a fragment and returns its packet when the packet is complete.
func (r *reassembler) add(client clientID, f fragment, now time.Time) []byte {
	total := int(f.total)
	end := int(f.offset) + len(f.data)
	if total == 0 || len(f.data) == 0 || end > total {
		return nil
	}
	key := reassemblyKey{client, f.id}
	r.access.Lock()
	defer r.access.Unlock()
	partial := r.partial[key]
	if partial != nil && (len(partial.data) != total || now.Sub(partial.created) > reassemblyTimeout) {
		delete(r.partial, key)
		partial = nil
	}
	if partial == nil {
		if len(r.partial) >= maxPartialPackets {
			r.expire(now)
			if len(r.partial) >= maxPartialPackets {
				return nil
			}
		}
		partial = &partialPacket{
			data:    make([]byte, total),
			offsets: make(map[uint16]struct{}),
			created: now,
		}
		r.partial[key] = partial
	}
	if _, seen := partial.offsets[f.offset]; seen {
		return nil
	}
	partial.offsets[f.offset] = struct{}{}
	copy(partial.data[f.offset:], f.data)
	partial.received += len(f.data)
	if partial.received < total {
		return nil
	}
	delete(r.partial, key)
	return partial.data
}

func (r *reassembler) expire(now time.Time) {
	for key, partial := range r.partial {
		if now.Sub(partial.created) > reassemblyTimeout {
			delete(r.partial, key)
		}
	}
}
