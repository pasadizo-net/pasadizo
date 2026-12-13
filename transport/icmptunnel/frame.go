package icmptunnel

import (
	"encoding/binary"
	"errors"
)

// The plaintext of a packet is a list of frames. Each starts with its type:
//
//	PAD     0x00                              the rest of the packet is padding
//	HELLO   0x01 version(1) unix time(8)      the client opens the session
//	ACK     0x02 largest delay_us count first (gap length)...
//	STREAM  0x03 id offset flags(1) length data
//	WINDOW  0x04 id max_offset                the receiver's flow control limit
//	RESET   0x05 id                           both directions of a stream end now
//	STOP    0x06 id                           the receiver reads no more
//	PING    0x07                              asks for an acknowledgment
//	CLOSE   0x08                              the session ends
//	PARITY  0x09 base mask(2) parity          XOR of the packets in mask
//
// Numbers are unsigned varints. ACK lists received packet number ranges from
// the highest down, as QUIC does. PARITY is alone in its packet; see fec.go.
const (
	framePad    = 0x00
	frameHello  = 0x01
	frameAck    = 0x02
	frameStream = 0x03
	frameWindow = 0x04
	frameReset  = 0x05
	frameStop   = 0x06
	framePing   = 0x07
	frameClose  = 0x08
	frameParity = 0x09
)

const (
	protocolVersion = 1
	streamFlagFin   = 1
	// maxAckRanges bounds an ACK frame: the newest ranges are enough, older
	// holes were declared lost long ago.
	maxAckRanges = 32
)

var errFrame = errors.New("icmp-tunnel: malformed frame")

type reader struct {
	b   []byte
	err error
}

func (r *reader) uvarint() uint64 {
	if r.err != nil {
		return 0
	}
	v, n := binary.Uvarint(r.b)
	if n <= 0 {
		r.err = errFrame
		return 0
	}
	r.b = r.b[n:]
	return v
}

func (r *reader) byte() byte {
	if r.err != nil || len(r.b) == 0 {
		r.err = errFrame
		return 0
	}
	c := r.b[0]
	r.b = r.b[1:]
	return c
}

func (r *reader) bytes(n uint64) []byte {
	if r.err != nil || n > uint64(len(r.b)) {
		r.err = errFrame
		return nil
	}
	p := r.b[:n]
	r.b = r.b[n:]
	return p
}

func appendUvarint(b []byte, v uint64) []byte {
	return binary.AppendUvarint(b, v)
}

// appendAck writes an ACK frame of the newest limit ranges of rs.
func appendAck(b []byte, rs rangeSet, delayMicros uint64, limit int) []byte {
	if len(rs) == 0 {
		return b
	}
	if len(rs) > limit {
		rs = rs[len(rs)-limit:]
	}
	top := rs[len(rs)-1]
	b = append(b, frameAck)
	b = appendUvarint(b, top.hi-1)
	b = appendUvarint(b, delayMicros)
	b = appendUvarint(b, uint64(len(rs)))
	b = appendUvarint(b, top.hi-top.lo)
	lo := top.lo
	for i := len(rs) - 2; i >= 0; i-- {
		b = appendUvarint(b, lo-rs[i].hi)
		b = appendUvarint(b, rs[i].hi-rs[i].lo)
		lo = rs[i].lo
	}
	return b
}

// readAck reads an ACK frame after its type into buf, which it reuses, and
// returns the ranges from the highest down.
func readAck(r *reader, buf rangeSet) (delayMicros uint64, ranges rangeSet) {
	largest := r.uvarint()
	delayMicros = r.uvarint()
	count := r.uvarint()
	first := r.uvarint()
	if r.err != nil || count == 0 || count > maxAckRanges || first == 0 || first > largest+1 {
		r.err = errFrame
		return 0, nil
	}
	ranges = buf[:0]
	hi := largest + 1
	lo := hi - first
	ranges = append(ranges, rng{lo, hi})
	for i := uint64(1); i < count; i++ {
		gap := r.uvarint()
		length := r.uvarint()
		// gap >= lo would wrap below zero; a gap of zero would merge two
		// ranges, which no sender writes.
		if r.err != nil || gap == 0 || gap >= lo || length == 0 || length > lo-gap {
			r.err = errFrame
			return 0, nil
		}
		hi = lo - gap
		lo = hi - length
		ranges = append(ranges, rng{lo, hi})
	}
	return delayMicros, ranges
}
