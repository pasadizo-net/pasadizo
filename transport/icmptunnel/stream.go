package icmptunnel

import (
	"errors"
	"io"
	"net"
	"os"
	"time"
)

const (
	// streamWindow is how far past what its reader consumed a stream accepts
	// data, and how much a writer may have unacknowledged. 4 MiB covers the
	// bandwidth-delay product of 25 MB/s over a 100 ms round trip.
	streamWindow = 4 << 20
	// maxStreams bounds the open streams of one session.
	maxStreams = 1024
)

var (
	ErrStreamReset = errors.New("icmp-tunnel: stream reset")
	ErrSessionDone = errors.New("icmp-tunnel: session closed")
)

const (
	ctlWindow = 1 << iota
	ctlReset
	ctlStop
)

// Stream is one TCP connection carried by a session. Its state is guarded by
// the session's mutex.
type Stream struct {
	session *Session
	id      uint64

	// send side
	sendBuf    []byte // the bytes of [sendBase, sendEnd)
	sendBase   uint64 // the lowest unacknowledged offset
	sendEnd    uint64
	sendNext   uint64 // the lowest offset never sent
	sendAcked  rangeSet
	sendLost   rangeSet
	sendFin    bool // the writer closed
	finSent    bool
	finAcked   bool
	peerMax    uint64 // the peer's flow control limit
	sendClosed bool   // the peer stopped reading, or the stream was reset

	// receive side
	recvBuf    []byte
	recvPos    int
	recvNext   uint64 // the next offset in order
	recvGot    rangeSet
	recvOOO    map[uint64][]byte
	recvFinAt  uint64
	recvFin    bool
	consumed   uint64
	advertised uint64
	recvClosed bool // the local side stopped reading

	queued    bool
	ctl       uint8
	reset     bool
	closed    bool
	removed   bool
	readTime  time.Time
	writeTime time.Time

	readable chan struct{}
	writable chan struct{}
}

func newStream(session *Session, id uint64) *Stream {
	return &Stream{
		session:    session,
		id:         id,
		peerMax:    streamWindow,
		advertised: streamWindow,
		readable:   make(chan struct{}, 1),
		writable:   make(chan struct{}, 1),
	}
}

func signal(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// ID returns the stream's number in its session.
func (st *Stream) ID() uint64 {
	return st.id
}

func (st *Stream) Read(p []byte) (int, error) {
	s := st.session
	for {
		s.access.Lock()
		if st.recvPos < len(st.recvBuf) {
			n := copy(p, st.recvBuf[st.recvPos:])
			st.recvPos += n
			if st.recvPos == len(st.recvBuf) {
				st.recvBuf, st.recvPos = st.recvBuf[:0], 0
			} else if st.recvPos > 64<<10 && st.recvPos > len(st.recvBuf)/2 {
				st.recvBuf = st.recvBuf[:copy(st.recvBuf, st.recvBuf[st.recvPos:])]
				st.recvPos = 0
			}
			st.consumed += uint64(n)
			if !st.recvFin && st.consumed+streamWindow-st.advertised >= streamWindow/2 {
				st.advertised = st.consumed + streamWindow
				st.ctl |= ctlWindow
				s.enqueue(st)
			}
			s.access.Unlock()
			return n, nil
		}
		if st.reset {
			s.access.Unlock()
			return 0, ErrStreamReset
		}
		if st.recvFin && st.recvNext == st.recvFinAt {
			s.access.Unlock()
			return 0, io.EOF
		}
		if st.closed {
			s.access.Unlock()
			return 0, net.ErrClosed
		}
		if s.closed {
			s.access.Unlock()
			return 0, s.closeErr()
		}
		deadline := st.readTime
		s.access.Unlock()
		if err := st.wait(st.readable, deadline); err != nil {
			return 0, err
		}
	}
}

func (st *Stream) Write(p []byte) (int, error) {
	s := st.session
	written := 0
	for written < len(p) {
		s.access.Lock()
		switch {
		case st.reset || st.sendClosed:
			s.access.Unlock()
			return written, ErrStreamReset
		case st.sendFin || st.closed:
			s.access.Unlock()
			return written, net.ErrClosed
		case s.closed:
			s.access.Unlock()
			return written, s.closeErr()
		}
		room := int(streamWindow - (st.sendEnd - st.sendBase))
		if room <= 0 {
			deadline := st.writeTime
			s.access.Unlock()
			if err := st.wait(st.writable, deadline); err != nil {
				return written, err
			}
			continue
		}
		n := min(room, len(p)-written)
		st.sendBuf = append(st.sendBuf, p[written:written+n]...)
		st.sendEnd += uint64(n)
		written += n
		s.enqueue(st)
		s.access.Unlock()
	}
	return written, nil
}

func (st *Stream) wait(c chan struct{}, deadline time.Time) error {
	s := st.session
	if deadline.IsZero() {
		select {
		case <-c:
			return nil
		case <-s.done:
			return nil
		}
	}
	d := time.Until(deadline)
	if d <= 0 {
		return os.ErrDeadlineExceeded
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-c:
		return nil
	case <-s.done:
		return nil
	case <-timer.C:
		return os.ErrDeadlineExceeded
	}
}

// CloseWrite sends the end of the stream after the data already written.
func (st *Stream) CloseWrite() error {
	s := st.session
	s.access.Lock()
	defer s.access.Unlock()
	if !st.sendFin {
		st.sendFin = true
		s.enqueue(st)
	}
	return nil
}

// Close ends the writing side after the data already written and stops the
// reading side: data the peer still sends is dropped, and the peer is told to
// stop sending.
func (st *Stream) Close() error {
	s := st.session
	s.access.Lock()
	defer s.access.Unlock()
	if st.closed {
		return nil
	}
	st.closed = true
	if !st.sendFin {
		st.sendFin = true
	}
	if !st.recvFin && !st.reset {
		st.ctl |= ctlStop
	}
	st.recvClosed = true
	st.recvBuf, st.recvPos, st.recvOOO = nil, 0, nil
	s.enqueue(st)
	signal(st.readable)
	signal(st.writable)
	s.maybeRemove(st)
	return nil
}

// Reset ends both directions at once, without delivering what is buffered.
func (st *Stream) Reset() {
	s := st.session
	s.access.Lock()
	defer s.access.Unlock()
	if st.reset {
		return
	}
	st.reset = true
	st.closed = true
	st.ctl |= ctlReset
	st.sendBuf = nil
	st.sendLost = nil
	st.recvBuf, st.recvOOO = nil, nil
	s.enqueue(st)
	signal(st.readable)
	signal(st.writable)
}

func (st *Stream) LocalAddr() net.Addr {
	return st.session.localAddr()
}

func (st *Stream) RemoteAddr() net.Addr {
	return st.session.remoteAddr()
}

func (st *Stream) SetDeadline(t time.Time) error {
	st.SetReadDeadline(t)
	return st.SetWriteDeadline(t)
}

func (st *Stream) SetReadDeadline(t time.Time) error {
	st.session.access.Lock()
	st.readTime = t
	st.session.access.Unlock()
	signal(st.readable)
	return nil
}

func (st *Stream) SetWriteDeadline(t time.Time) error {
	st.session.access.Lock()
	st.writeTime = t
	st.session.access.Unlock()
	signal(st.writable)
	return nil
}

// hasWork reports whether the stream has a frame to send. Called under the
// session's mutex.
func (st *Stream) hasWork() bool {
	if st.ctl != 0 {
		return true
	}
	if st.reset || st.sendClosed {
		return false
	}
	if len(st.sendLost) > 0 {
		return true
	}
	if st.sendNext < st.sendEnd && st.sendNext < st.peerMax {
		return true
	}
	return st.sendFin && !st.finSent && st.sendNext == st.sendEnd
}

// nextChunk returns the next range to send of at most n bytes: a lost range
// first, then new data within the peer's window. fin is set when the range
// ends the stream.
func (st *Stream) nextChunk(n int) (off uint64, data []byte, fin bool, ok bool) {
	if st.reset || st.sendClosed {
		return 0, nil, false, false
	}
	for len(st.sendLost) > 0 {
		r := st.sendLost[0]
		if r.hi <= st.sendBase {
			st.sendLost = st.sendLost[1:]
			continue
		}
		lo := max(r.lo, st.sendBase)
		hi := min(r.hi, lo+uint64(n))
		st.sendLost.remove(lo, hi)
		data = st.sendBuf[lo-st.sendBase : hi-st.sendBase]
		return lo, data, st.sendFin && hi == st.sendEnd && st.sendNext == st.sendEnd, true
	}
	limit := min(st.sendEnd, st.peerMax, st.sendNext+uint64(n))
	if st.sendNext < limit {
		off = st.sendNext
		data = st.sendBuf[off-st.sendBase : limit-st.sendBase]
		st.sendNext = limit
		fin = st.sendFin && limit == st.sendEnd
		if fin {
			st.finSent = true
		}
		return off, data, fin, true
	}
	if st.sendFin && !st.finSent && st.sendNext == st.sendEnd {
		st.finSent = true
		return st.sendEnd, nil, true, true
	}
	return 0, nil, false, false
}

// onAcked records that the peer received [off, off+n).
func (st *Stream) onAcked(off uint64, n uint32, fin bool) {
	if fin {
		st.finAcked = true
	}
	if n == 0 || st.sendBuf == nil && st.reset {
		return
	}
	end := off + uint64(n)
	if end <= st.sendBase {
		return
	}
	st.sendAcked.add(max(off, st.sendBase), end)
	st.sendLost.remove(off, end)
	if len(st.sendAcked) > 0 && st.sendAcked[0].lo <= st.sendBase {
		newBase := st.sendAcked[0].hi
		drop := int(newBase - st.sendBase)
		st.sendBuf = st.sendBuf[drop:]
		st.sendBase = newBase
		st.sendAcked.dropBelow(newBase)
		st.sendLost.dropBelow(newBase)
		signal(st.writable)
	}
}

// onLost queues [off, off+n) to be sent again.
func (st *Stream) onLost(off uint64, n uint32, fin bool) {
	if st.reset || st.sendClosed {
		return
	}
	if fin && !st.finAcked {
		if off+uint64(n) == st.sendEnd {
			st.finSent = false
			if n == 0 {
				return
			}
		}
	}
	end := off + uint64(n)
	if end <= st.sendBase {
		return
	}
	// Queue only what the peer has not acknowledged meanwhile.
	st.sendAcked.gaps(max(off, st.sendBase), end, func(lo, hi uint64) {
		st.sendLost.add(lo, hi)
	})
}

// onData takes a STREAM frame. It returns false when the frame breaks the
// flow control limit.
func (st *Stream) onData(off uint64, data []byte, fin bool) bool {
	end := off + uint64(len(data))
	if end > st.advertised {
		return false
	}
	if fin {
		if st.recvFin && st.recvFinAt != end {
			return false
		}
		st.recvFin, st.recvFinAt = true, end
	}
	if st.recvClosed || st.reset {
		return true
	}
	if end > st.recvNext {
		if off < st.recvNext {
			data = data[st.recvNext-off:]
			off = st.recvNext
		}
		if off == st.recvNext {
			// Deliver up to the first chunk already stored, and store the
			// rest beside it.
			hi := end
			if len(st.recvGot) > 0 && st.recvGot[0].lo < hi {
				hi = st.recvGot[0].lo
			}
			st.recvBuf = append(st.recvBuf, data[:hi-off]...)
			st.recvNext = hi
			if end > hi {
				st.storeOOO(hi, data[hi-off:])
			}
			st.drainOOO()
		} else {
			st.storeOOO(off, data)
		}
	}
	signal(st.readable)
	return true
}

func (st *Stream) storeOOO(off uint64, data []byte) {
	end := off + uint64(len(data))
	if st.recvOOO == nil {
		st.recvOOO = make(map[uint64][]byte)
	}
	// Store only the parts not received yet, so stored chunks never overlap.
	st.recvGot.gaps(off, end, func(lo, hi uint64) {
		st.recvOOO[lo] = append([]byte(nil), data[lo-off:hi-off]...)
	})
	st.recvGot.add(off, end)
}

func (st *Stream) drainOOO() {
	for len(st.recvOOO) > 0 {
		chunk, ok := st.recvOOO[st.recvNext]
		if !ok {
			break
		}
		delete(st.recvOOO, st.recvNext)
		st.recvBuf = append(st.recvBuf, chunk...)
		st.recvNext += uint64(len(chunk))
	}
	st.recvGot.dropBelow(st.recvNext)
}

// done reports whether nothing is left to do on either side.
func (st *Stream) done() bool {
	if st.reset {
		return st.ctl&ctlReset == 0
	}
	sendDone := st.sendClosed || st.sendFin && st.finAcked && st.sendBase == st.sendEnd
	recvDone := st.recvClosed && st.ctl&ctlStop == 0 || st.recvFin && st.recvNext == st.recvFinAt && st.recvPos == len(st.recvBuf)
	return sendDone && recvDone && st.closed
}
