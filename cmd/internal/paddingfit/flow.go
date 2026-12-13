package main

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"time"
)

// TLS record content types.
const (
	recordChangeCipherSpec = 20
	recordHandshake        = 22
	recordApplicationData  = 23
)

// tls13Overhead is what TLS 1.3 adds to the plaintext of an application data
// record with an AEAD cipher: the inner content type and the 16-byte tag.
// The 5-byte record header is not part of the record length.
const tls13Overhead = 17

// record is one TLS record of a direction, as the length field gives it.
type record struct {
	typ    byte
	length int
	// end is the stream offset just after the record.
	end int64
}

// segment is the new data of one TCP segment, in capture order.
type segment struct {
	time   time.Time
	offset int64
	size   int
}

// halfStream is one direction of a TCP connection.
type halfStream struct {
	started  bool
	next     uint32
	data     []byte
	pending  map[uint32][]byte
	segments []segment
	// limit is the largest segment payload the sender can put on the wire:
	// the peer's MSS, less 12 bytes when both sides use TCP timestamps.
	limit   int
	mss     int
	stamps  bool
	records []record
}

// add appends the part of a segment that is new to the stream, and records
// it as one segment. Retransmissions add nothing.
func (h *halfStream) add(packet tcpPacket) {
	if packet.syn {
		h.started = true
		h.next = packet.seq + 1
		h.mss = packet.mss
		h.stamps = packet.stamps
	}
	payload := packet.payload
	if len(payload) == 0 {
		return
	}
	if !h.started {
		h.started = true
		h.next = packet.seq
	}
	seq := packet.seq
	if delta := int32(h.next - seq); delta > 0 {
		if int(delta) >= len(payload) {
			return
		}
		payload = payload[delta:]
		seq = h.next
	}
	h.segments = append(h.segments, segment{time: packet.time, offset: int64(len(h.data)) + int64(int32(seq-h.next)), size: len(payload)})
	if seq != h.next {
		if h.pending == nil {
			h.pending = make(map[uint32][]byte)
		}
		h.pending[seq] = payload
		return
	}
	h.data = append(h.data, payload...)
	h.next += uint32(len(payload))
	for {
		next, found := h.pending[h.next]
		if !found {
			break
		}
		delete(h.pending, h.next)
		h.data = append(h.data, next...)
		h.next += uint32(len(next))
	}
}

// parseRecords splits the stream into TLS records and stops at the first
// byte that is not a record header or at a record that was not captured
// whole.
func (h *halfStream) parseRecords() {
	var offset int64
	data := h.data
	for len(data) >= 5 {
		typ := data[0]
		if typ < recordChangeCipherSpec || typ > recordApplicationData || data[1] != 3 {
			return
		}
		length := int(binary.BigEndian.Uint16(data[3:5]))
		if len(data) < 5+length {
			return
		}
		offset += int64(5 + length)
		h.records = append(h.records, record{typ: typ, length: length, end: offset})
		data = data[5+length:]
	}
}

// wireSegments returns the segments as they were on the wire: a segment
// longer than the sender's limit, which a capture with TSO or GRO shows as
// one, is split into segments of the limit and a remainder.
func (h *halfStream) wireSegments() []segment {
	limit := h.limit
	var out []segment
	for _, item := range h.segments {
		if limit <= 0 || item.size <= limit {
			out = append(out, item)
			continue
		}
		for done := 0; done < item.size; done += limit {
			out = append(out, segment{time: item.time, offset: item.offset + int64(done), size: min(limit, item.size-done)})
		}
	}
	return out
}

// flow is one TCP connection of a capture with its TLS view.
type flow struct {
	client, server netip.AddrPort
	start          time.Time
	sni            string
	tls13          bool
	up, down       *halfStream
	// finished is the client stream offset just after the client's
	// Finished, or -1 when the handshake was not seen whole.
	finished int64
	// finishedAt is the time of the segment that completed it.
	finishedAt time.Time
}

// packet is one post-handshake data segment: positive sizes go from the
// client to the server, negative ones back.
type packet int

// assembleFlows groups the segments of the captures into TCP connections
// to port, in the order the connections started.
func assembleFlows(packets []tcpPacket, port uint16, defaultLimit int) []*flow {
	type key struct{ client, server netip.AddrPort }
	flows := make(map[key]*flow)
	var order []*flow
	for _, item := range packets {
		var fromClient bool
		switch {
		case item.dst.Port() == port:
			fromClient = true
		case item.src.Port() == port:
		default:
			continue
		}
		k := key{client: item.src, server: item.dst}
		if !fromClient {
			k = key{client: item.dst, server: item.src}
		}
		f := flows[k]
		if f == nil {
			if item.rst || item.fin && len(item.payload) == 0 {
				continue
			}
			f = &flow{client: k.client, server: k.server, start: item.time, up: &halfStream{}, down: &halfStream{}, finished: -1}
			flows[k] = f
			order = append(order, f)
		}
		if fromClient {
			f.up.add(item)
		} else {
			f.down.add(item)
		}
	}
	for _, f := range order {
		f.up.limit = segmentLimit(f.down, f.up, defaultLimit)
		f.down.limit = segmentLimit(f.up, f.down, defaultLimit)
		f.up.parseRecords()
		f.down.parseRecords()
		f.inspectHandshake()
	}
	return order
}

// segmentLimit is the largest payload the sender of h can put in one
// segment, from the MSS that the receiver announced.
func segmentLimit(receiver, sender *halfStream, defaultLimit int) int {
	if receiver.mss == 0 {
		return defaultLimit
	}
	if receiver.stamps && sender.stamps {
		return receiver.mss - 12
	}
	return receiver.mss
}

// inspectHandshake reads the SNI and the TLS version from the hellos and
// finds the end of the client's Finished.
func (f *flow) inspectHandshake() {
	if len(f.up.records) == 0 || f.up.records[0].typ != recordHandshake {
		return
	}
	f.sni = clientHelloSNI(f.up.data[5:f.up.records[0].end])
	if len(f.down.records) > 0 && f.down.records[0].typ == recordHandshake {
		f.tls13 = serverHelloIsTLS13(f.down.data[5:f.down.records[0].end])
	}
	changeCipherSpec := false
	for _, item := range f.up.records[1:] {
		switch {
		case f.tls13 && item.typ == recordApplicationData:
			// The first encrypted record of a TLS 1.3 client is
			// its Finished.
			f.finished = item.end
		case !f.tls13 && changeCipherSpec && item.typ == recordHandshake:
			f.finished = item.end
		case item.typ == recordChangeCipherSpec:
			changeCipherSpec = true
			continue
		default:
			continue
		}
		break
	}
	if f.finished < 0 {
		return
	}
	for _, item := range f.up.segments {
		if item.offset+int64(item.size) >= f.finished {
			f.finishedAt = item.time
			break
		}
	}
}

// clientRecords returns the plaintext sizes of the client's application
// data records after its Finished, in order. Only TLS 1.3 records have a
// known overhead, so it returns nothing for other versions.
func (f *flow) clientRecords() []int {
	if !f.tls13 || f.finished < 0 {
		return nil
	}
	var sizes []int
	for _, item := range f.up.records {
		if item.end > f.finished && item.typ == recordApplicationData {
			sizes = append(sizes, item.length-tls13Overhead)
		}
	}
	return sizes
}

// serverRecords returns the plaintext sizes of the server's application
// data records that it sent after the client's Finished.
func (f *flow) serverRecords() []int {
	if !f.tls13 || f.finished < 0 {
		return nil
	}
	start := f.serverOffsetAt(f.finishedAt)
	var sizes []int
	for _, item := range f.down.records {
		if item.end-int64(5+item.length) >= start && item.typ == recordApplicationData {
			sizes = append(sizes, item.length-tls13Overhead)
		}
	}
	return sizes
}

// serverOffsetAt is the server stream offset of the first segment captured
// at or after t.
func (f *flow) serverOffsetAt(t time.Time) int64 {
	for _, item := range f.down.segments {
		if !item.time.Before(t) {
			return item.offset
		}
	}
	return int64(len(f.down.data))
}

// packets returns the data segments after the client's Finished in capture
// order, in both directions, as they were on the wire.
func (f *flow) packets() []packet {
	if f.finished < 0 {
		return nil
	}
	type timed struct {
		time time.Time
		size packet
	}
	var all []timed
	for _, item := range f.up.wireSegments() {
		end := item.offset + int64(item.size)
		if end <= f.finished {
			continue
		}
		size := item.size
		if item.offset < f.finished {
			size = int(end - f.finished)
		}
		all = append(all, timed{item.time, packet(size)})
	}
	for _, item := range f.down.wireSegments() {
		if item.time.Before(f.finishedAt) {
			continue
		}
		all = append(all, timed{item.time, packet(-item.size)})
	}
	slices.SortStableFunc(all, func(a, b timed) int { return a.time.Compare(b.time) })
	sizes := make([]packet, len(all))
	for index, item := range all {
		sizes[index] = item.size
	}
	return sizes
}

// tlsReader reads the vectors of a handshake message.
type tlsReader struct {
	b  []byte
	ok bool
}

func (r *tlsReader) take(n int) []byte {
	if !r.ok || n < 0 || len(r.b) < n {
		r.ok = false
		return nil
	}
	value := r.b[:n]
	r.b = r.b[n:]
	return value
}

func (r *tlsReader) u8() int {
	value := r.take(1)
	if value == nil {
		return 0
	}
	return int(value[0])
}

func (r *tlsReader) u16() int {
	value := r.take(2)
	if value == nil {
		return 0
	}
	return int(binary.BigEndian.Uint16(value))
}

func (r *tlsReader) vec8() *tlsReader  { return &tlsReader{b: r.take(r.u8()), ok: r.ok} }
func (r *tlsReader) vec16() *tlsReader { return &tlsReader{b: r.take(r.u16()), ok: r.ok} }

// helloExtensions skips a hello up to its extensions and returns them.
func helloExtensions(message []byte, handshakeType byte, client bool) *tlsReader {
	r := &tlsReader{b: message, ok: true}
	if r.u8() != int(handshakeType) {
		return nil
	}
	r.take(3)
	r.take(2 + 32)
	r.vec8()
	if client {
		r.vec16()
		r.vec8()
	} else {
		r.take(3)
	}
	extensions := r.vec16()
	if !extensions.ok {
		return nil
	}
	return extensions
}

// clientHelloSNI returns the server name of a ClientHello, or "".
func clientHelloSNI(message []byte) string {
	extensions := helloExtensions(message, 1, true)
	for extensions != nil && extensions.ok && len(extensions.b) > 0 {
		typ := extensions.u16()
		data := extensions.vec16()
		if typ != 0 {
			continue
		}
		list := data.vec16()
		for list.ok && len(list.b) > 0 {
			nameType := list.u8()
			name := list.vec16()
			if nameType == 0 && name.ok {
				return string(name.b)
			}
		}
	}
	return ""
}

// serverHelloIsTLS13 reports whether a ServerHello selects TLS 1.3.
func serverHelloIsTLS13(message []byte) bool {
	extensions := helloExtensions(message, 2, false)
	for extensions != nil && extensions.ok && len(extensions.b) > 0 {
		typ := extensions.u16()
		data := extensions.vec16()
		if typ == 43 && data.ok && len(data.b) == 2 {
			return binary.BigEndian.Uint16(data.b) == 0x0304
		}
	}
	return false
}
