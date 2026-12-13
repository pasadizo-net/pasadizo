package icmptunnel

import (
	"encoding/binary"
	"time"
)

// Forward error correction after WatTunnel's (fec.go): one XOR parity packet
// after every k packets that carry data, so the receiver rebuilds a single
// lost packet of the group at once instead of waiting a round trip for the
// resend. Parity costs 1/k of the rate, so a loss gate sends it only while the
// measured loss is high: it turns on above 2 % and off below 0.5 %, and holds
// each decision for 2 s. k follows the loss: 0.2/loss, between 4 and 16.
//
// Unlike WatTunnel, the group covers full-size packets too, so parity helps a
// bulk transfer on a lossy line. A group spans at most 16 packet numbers; the
// PARITY frame names its first packet number and a 16-bit mask of the packets
// it covers, and carries the XOR of each covered plaintext behind its 2-byte
// length. Data packets leave room for that frame, so a parity packet is never
// larger than the packets it covers.
const (
	fecMaxK       = 16
	fecMinK       = 4
	fecInitLoss   = 0.01
	fecOnLoss     = 0.02
	fecOffLoss    = 0.005
	fecDwell      = 2 * time.Second
	fecKeepAfter  = 15 * time.Second
	fecRing       = 64
	fecLengthSize = 2
	// fecFrameMax is the PARITY frame's header: type, base and mask.
	fecFrameMax = 1 + 10 + 2
	// fecReserve is what a data packet leaves free for the parity frame.
	fecReserve = fecFrameMax + fecLengthSize
)

type fecSender struct {
	enabled bool
	on      bool
	since   time.Time
	loss    float64
	base    uint64
	mask    uint16
	count   int
	length  int // the longest covered plaintext, with its length prefix
	parity  []byte
}

func newFECSender(enabled bool, maxPlain int) fecSender {
	f := fecSender{enabled: enabled, loss: fecInitLoss}
	if enabled {
		f.parity = make([]byte, maxPlain)
	}
	return f
}

func (f *fecSender) onAcked() {
	f.loss -= f.loss / 256
}

func (f *fecSender) onLost() {
	f.loss += (1 - f.loss) / 256
}

// step decides whether parity is sent now.
func (f *fecSender) step(now time.Time) bool {
	if !f.enabled {
		return false
	}
	if !f.since.IsZero() && now.Sub(f.since) < fecDwell {
		return f.on
	}
	switch {
	case !f.on && f.loss > fecOnLoss:
		f.on, f.since = true, now
	case f.on && f.loss < fecOffLoss:
		f.on, f.since = false, now
		f.count = 0
	}
	return f.on
}

func (f *fecSender) k() int {
	return min(max(int(0.2/f.loss), fecMinK), fecMaxK)
}

// add folds a sent data packet into the group. It returns true when the group
// is full and its parity is due; a packet that would not fit the group's span
// is refused with full = true, and the caller sends the parity and adds again.
func (f *fecSender) add(pn uint64, plaintext []byte) (full bool, added bool) {
	if f.count > 0 && pn-f.base >= fecMaxK {
		return true, false
	}
	if f.count == 0 {
		f.base, f.mask, f.length = pn, 0, 0
		clear(f.parity)
	}
	n := fecLengthSize + len(plaintext)
	if n > len(f.parity) {
		return false, false
	}
	f.parity[0] ^= byte(len(plaintext) >> 8)
	f.parity[1] ^= byte(len(plaintext))
	xorInto(f.parity[fecLengthSize:], plaintext)
	f.length = max(f.length, n)
	f.mask |= 1 << (pn - f.base)
	f.count++
	return f.count >= f.k(), true
}

// appendParity writes the group's PARITY frame and starts a new group.
func (f *fecSender) appendParity(b []byte) []byte {
	b = append(b, frameParity)
	b = appendUvarint(b, f.base)
	b = binary.BigEndian.AppendUint16(b, f.mask)
	b = append(b, f.parity[:f.length]...)
	f.count = 0
	return b
}

func xorInto(dst, src []byte) {
	for i := range src {
		dst[i] ^= src[i]
	}
}

type fecEntry struct {
	pn  uint64 // the packet number plus one; zero is empty
	buf []byte
}

// fecReceiver keeps the plaintexts of recent packets while parity arrives.
type fecReceiver struct {
	keepUntil time.Time
	ring      [fecRing]fecEntry
	rebuilt   []byte
}

func (f *fecReceiver) keep(pn uint64, plaintext []byte, now time.Time) {
	if now.After(f.keepUntil) {
		return
	}
	e := &f.ring[pn%fecRing]
	e.pn = pn + 1
	e.buf = append(e.buf[:0], plaintext...)
}

// rebuild returns the plaintext of the one packet of a PARITY frame that did
// not arrive, or ok = false when none or more than one is missing.
func (f *fecReceiver) rebuild(r *reader, received func(uint64) bool, now time.Time) (pn uint64, plaintext []byte, ok bool) {
	base := r.uvarint()
	maskBytes := r.bytes(2)
	parity := r.b
	r.b = nil
	if r.err != nil || len(parity) < fecLengthSize {
		return 0, nil, false
	}
	f.keepUntil = now.Add(fecKeepAfter)
	mask := binary.BigEndian.Uint16(maskBytes)
	missing := -1
	for i := range fecMaxK {
		if mask&(1<<i) == 0 {
			continue
		}
		if received(base + uint64(i)) {
			e := &f.ring[(base+uint64(i))%fecRing]
			if e.pn != base+uint64(i)+1 {
				return 0, nil, false
			}
			continue
		}
		if missing >= 0 {
			return 0, nil, false
		}
		missing = i
	}
	if missing < 0 {
		return 0, nil, false
	}
	f.rebuilt = append(f.rebuilt[:0], parity...)
	for i := range fecMaxK {
		if mask&(1<<i) == 0 || i == missing {
			continue
		}
		e := &f.ring[(base+uint64(i))%fecRing]
		if len(e.buf)+fecLengthSize > len(f.rebuilt) {
			return 0, nil, false
		}
		f.rebuilt[0] ^= byte(len(e.buf) >> 8)
		f.rebuilt[1] ^= byte(len(e.buf))
		xorInto(f.rebuilt[fecLengthSize:], e.buf)
	}
	length := int(binary.BigEndian.Uint16(f.rebuilt))
	if length > len(f.rebuilt)-fecLengthSize {
		return 0, nil, false
	}
	return base + uint64(missing), f.rebuilt[fecLengthSize : fecLengthSize+length], true
}
