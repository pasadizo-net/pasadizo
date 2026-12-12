// Package icmptunnel carries TCP streams in ICMP echo messages, on the design
// of WatTunnel's ICMP carrier (github.com/JohnWatsoon/WatTunnel, MIT, by
// Amirreza): several ICMP identifiers as lanes, delay-based pacing, selective
// acknowledgments with retransmission of lost ranges, XOR forward error
// correction behind a loss gate, ChaCha20-Poly1305 with a masked header, and
// a total rate cap under the reroute threshold reported for the ICMP routes
// out of Iran. The code is written for Pasadizo; the design notes of each part
// name the WatTunnel file it follows.
package icmptunnel

import (
	"context"
	"crypto/cipher"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

// Headroom is the free space at the start of each OutPacket's Data, where the
// carrier writes the ICMP header.
const Headroom = 8

// OutPacket is one tunnel packet to send in an ICMP message.
type OutPacket struct {
	Data  []byte // Headroom free bytes, then the tunnel packet
	Addr  netip.Addr
	Ident uint16
}

// Carrier sends tunnel packets in ICMP messages. WritePackets may be called
// from several sessions at once.
type Carrier interface {
	WritePackets(packets []OutPacket) error
	Close() error
}

// Handler receives the data of an ICMP message of the tunnel: the bytes after
// the ICMP header, its identifier and its source. packet is valid only during
// the call.
type Handler func(packet []byte, ident uint16, from netip.Addr)

const (
	DefaultPayloadSize = 640
	MinPayloadSize     = 256
	// MaxPayloadSize keeps an ICMP message with its IPv4 header within 1500
	// bytes.
	MaxPayloadSize = 1472
	// DefaultMaxRate is 25 MB/s, under the 27 MB/s that no route was seen to
	// reroute at.
	DefaultMaxRate = 25e6

	defaultIdleTimeout      = 60 * time.Second
	defaultKeepAlive        = 5 * time.Second
	defaultHandshakeTimeout = 10 * time.Second
	clientIdleSession       = 2 * time.Minute

	ackEvery         = 6
	ackDelay         = 2 * time.Millisecond
	batchSize        = 64
	maxTrackedFrames = 4
	rxRanges         = 256
	maxLanes         = 16
	helloMaxSkew     = 2 * time.Minute
)

// Config is shared by the sessions of a client or a server.
type Config struct {
	Password    string
	PayloadSize int     // bytes after the ICMP header; DefaultPayloadSize if 0
	MaxRate     float64 // bytes per second of one session; DefaultMaxRate if 0
	// Limiter caps the total rate of every session that shares it.
	Limiter          *Limiter
	FEC              bool
	Logger           logger.ContextLogger
	IdleTimeout      time.Duration
	KeepAlive        time.Duration
	HandshakeTimeout time.Duration
}

func (c *Config) normalize() error {
	if c.PayloadSize == 0 {
		c.PayloadSize = DefaultPayloadSize
	}
	if c.PayloadSize < MinPayloadSize || c.PayloadSize > MaxPayloadSize {
		return E.New("icmp-tunnel: payload size must be between ", MinPayloadSize, " and ", MaxPayloadSize)
	}
	if c.MaxRate <= 0 {
		c.MaxRate = DefaultMaxRate
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = defaultIdleTimeout
	}
	if c.KeepAlive <= 0 {
		c.KeepAlive = defaultKeepAlive
	}
	if c.HandshakeTimeout <= 0 {
		c.HandshakeTimeout = defaultHandshakeTimeout
	}
	if c.Logger == nil {
		c.Logger = logger.NOP()
	}
	return nil
}

type frameRef struct {
	kind   uint8
	fin    bool
	length uint32
	id     uint64
	off    uint64
}

type sentPacket struct {
	pn      uint64
	at      time.Time
	size    int
	tracked bool
	done    bool
	lost    bool
	count   uint8
	frames  [maxTrackedFrames]frameRef
}

// Session is one tunnel between a client and the server.
type Session struct {
	config  *Config
	keys    *keyring
	client  bool
	sid     uint64
	sealer  cipher.AEAD
	opener  cipher.AEAD
	carrier Carrier
	onClose func(*Session)
	accept  func(*Stream)

	access   sync.Mutex
	peer     netip.Addr
	idents   []uint16
	identAt  int
	streams  map[uint64]*Stream
	opened   rangeSet
	nextID   uint64
	sendQ    []*Stream
	maxPlain int
	maxData  int
	// ackRangeLimit keeps an ACK frame within a third of a packet.
	ackRangeLimit int

	// sent packets, in packet number order
	nextPN       uint64
	sent         []sentPacket
	head         int
	scanFrom     int
	acked        rangeSet
	inflight     int
	largestAcked uint64
	anyAcked     bool
	ackRanges    rangeSet
	ackLargest   uint64
	ackDelayed   time.Duration
	ackAt        time.Time
	markAcked    func(lo, hi uint64)
	pacer        pacer

	// received packets
	rx          rangeSet
	rxFloor     uint64
	rxLargestAt time.Time
	ackPending  int
	ackSince    time.Time
	ackNow      bool
	lastRx      time.Time
	lastSend    time.Time
	lastStream  time.Time
	created     time.Time

	helloPending bool
	established  bool
	pingPending  bool
	closeFrame   bool
	closed       bool
	err          error
	fecTx        fecSender
	fecRx        fecReceiver
	parityDue    bool

	plain   []byte
	rxPlain []byte
	outBufs [batchSize][]byte
	out     []OutPacket

	wake  chan struct{}
	done  chan struct{}
	ready chan struct{}
}

func newSession(config *Config, keys *keyring, client bool, sid uint64, sealer, opener cipher.AEAD, now time.Time) *Session {
	maxPlain := config.PayloadSize - overhead
	maxData := maxPlain
	if config.FEC {
		maxData -= fecReserve
	}
	s := &Session{
		config:   config,
		keys:     keys,
		client:   client,
		sid:      sid,
		sealer:   sealer,
		opener:   opener,
		streams:  make(map[uint64]*Stream),
		nextID:   1,
		maxPlain: maxPlain,
		maxData:  maxData,
		// An ACK frame takes at most 34 bytes, and each range 20 more.
		ackRangeLimit: min(maxAckRanges, max(1, (maxPlain/3-34)/20+1)),
		pacer:         newPacer(config.MaxRate, now),
		lastRx:        now,
		lastSend:      now,
		lastStream:    now,
		created:       now,
		helloPending:  client,
		fecTx:         newFECSender(config.FEC, maxPlain),
		plain:         make([]byte, 0, maxPlain),
		rxPlain:       make([]byte, 0, MaxPayloadSize),
		out:           make([]OutPacket, 0, batchSize),
		wake:          make(chan struct{}, 1),
		done:          make(chan struct{}),
		ready:         make(chan struct{}),
	}
	for i := range s.outBufs {
		s.outBufs[i] = make([]byte, Headroom+config.PayloadSize)
	}
	s.markAcked = s.markAckedRange
	return s
}

func (s *Session) start() {
	go s.run()
}

func (s *Session) localAddr() net.Addr {
	return &net.IPAddr{}
}

func (s *Session) remoteAddr() net.Addr {
	s.access.Lock()
	defer s.access.Unlock()
	return &net.IPAddr{IP: s.peer.AsSlice()}
}

func (s *Session) closeErr() error {
	if s.err != nil {
		return s.err
	}
	return ErrSessionDone
}

// Done is closed when the session ends.
func (s *Session) Done() <-chan struct{} {
	return s.done
}

// WaitReady waits until the server answered the session's hello.
func (s *Session) WaitReady(ctx context.Context) error {
	select {
	case <-s.ready:
		return nil
	case <-s.done:
		return s.closeErr()
	case <-ctx.Done():
		return ctx.Err()
	}
}

// IsClosed reports whether the session ended.
func (s *Session) IsClosed() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

// Close ends the session and tells the peer.
func (s *Session) Close() error {
	s.access.Lock()
	s.closeLocked(ErrSessionDone, true)
	s.access.Unlock()
	return nil
}

func (s *Session) closeLocked(err error, tellPeer bool) {
	if s.closed {
		return
	}
	s.closed = true
	s.err = err
	s.closeFrame = tellPeer
	close(s.done)
	for _, st := range s.streams {
		signal(st.readable)
		signal(st.writable)
	}
	signal(s.wake)
}

// OpenStream opens a stream to the server. Only a client opens streams.
func (s *Session) OpenStream() (*Stream, error) {
	s.access.Lock()
	defer s.access.Unlock()
	if s.closed {
		return nil, s.closeErr()
	}
	if len(s.streams) >= maxStreams {
		return nil, E.New("icmp-tunnel: too many streams")
	}
	st := newStream(s, s.nextID)
	s.nextID++
	s.streams[st.id] = st
	s.lastStream = time.Now()
	return st, nil
}

// NumStreams returns the number of open streams.
func (s *Session) NumStreams() int {
	s.access.Lock()
	defer s.access.Unlock()
	return len(s.streams)
}

func (s *Session) enqueue(st *Stream) {
	if st.queued || st.removed || !st.hasWork() {
		return
	}
	st.queued = true
	s.sendQ = append(s.sendQ, st)
	signal(s.wake)
}

func (s *Session) maybeRemove(st *Stream) {
	if st.removed || st.queued || !st.done() {
		return
	}
	st.removed = true
	delete(s.streams, st.id)
	s.lastStream = time.Now()
}

// input takes a packet whose header unmask read.
func (s *Session) input(pn uint64, packet []byte, ident uint16, from netip.Addr) {
	s.access.Lock()
	defer s.access.Unlock()
	if s.closed {
		return
	}
	if pn < s.rxFloor || s.rx.contains(pn) {
		// A duplicate: the acknowledgment of the first copy may be lost.
		s.ackNow = true
		signal(s.wake)
		return
	}
	plaintext, err := open(s.rxPlain, s.opener, s.sid, pn, packet)
	if err != nil {
		return
	}
	s.rxPlain = plaintext[:0]
	now := time.Now()
	if !s.client {
		s.peer = from
		s.noteIdent(ident)
	}
	s.receive(pn, plaintext, now)
}

func (s *Session) noteIdent(ident uint16) {
	if slices.Contains(s.idents, ident) {
		return
	}
	if len(s.idents) < maxLanes {
		s.idents = append(s.idents, ident)
		return
	}
	copy(s.idents, s.idents[1:])
	s.idents[maxLanes-1] = ident
}

func (s *Session) receive(pn uint64, plaintext []byte, now time.Time) {
	s.rx.add(pn, pn+1)
	if len(s.rx) > rxRanges {
		s.rx.keepLast(rxRanges)
		s.rxFloor = s.rx[0].lo
	}
	s.lastRx = now
	if s.client && !s.established {
		s.established = true
		s.helloPending = false
		close(s.ready)
	}
	if s.config.FEC {
		s.fecRx.keep(pn, plaintext, now)
	}
	if !s.parse(plaintext, now) {
		return
	}
	if s.ackPending == 0 {
		s.ackSince = now
	}
	s.ackPending++
	if pn+1 == s.rx[len(s.rx)-1].hi {
		s.rxLargestAt = now
	}
	if s.ackPending == 1 || s.ackPending >= ackEvery {
		signal(s.wake)
	}
}

// parse handles the frames of a plaintext and reports whether the packet asks
// for an acknowledgment.
func (s *Session) parse(plaintext []byte, now time.Time) bool {
	r := reader{b: plaintext}
	eliciting := false
	for len(r.b) > 0 && r.err == nil {
		switch r.byte() {
		case framePad:
			return eliciting
		case frameHello:
			r.bytes(9)
			eliciting = true
		case frameAck:
			delay, ranges := readAck(&r, s.ackRanges)
			if r.err != nil {
				return eliciting
			}
			s.ackRanges = ranges
			s.onAck(ranges, time.Duration(min(delay, uint64(time.Second/time.Microsecond)))*time.Microsecond, now)
		case frameStream:
			id := r.uvarint()
			off := r.uvarint()
			flags := r.byte()
			data := r.bytes(r.uvarint())
			if r.err != nil {
				return eliciting
			}
			eliciting = true
			s.onStream(id, off, data, flags&streamFlagFin != 0)
		case frameWindow:
			id := r.uvarint()
			limit := r.uvarint()
			if r.err != nil {
				return eliciting
			}
			eliciting = true
			if st := s.streams[id]; st != nil && limit > st.peerMax {
				st.peerMax = limit
				s.enqueue(st)
			}
		case frameReset:
			id := r.uvarint()
			if r.err != nil {
				return eliciting
			}
			eliciting = true
			if st := s.streams[id]; st != nil && !st.reset {
				st.reset = true
				st.sendBuf, st.sendLost, st.recvBuf, st.recvOOO = nil, nil, nil, nil
				signal(st.readable)
				signal(st.writable)
				s.maybeRemove(st)
			}
		case frameStop:
			id := r.uvarint()
			if r.err != nil {
				return eliciting
			}
			eliciting = true
			if st := s.streams[id]; st != nil && !st.sendClosed {
				st.sendClosed = true
				st.sendBuf, st.sendLost = nil, nil
				signal(st.writable)
				s.maybeRemove(st)
			}
		case framePing:
			eliciting = true
		case frameClose:
			s.closeLocked(E.New("icmp-tunnel: closed by peer"), false)
			return false
		case frameParity:
			pn, plaintext, ok := s.fecRx.rebuild(&r, s.received, now)
			if ok && pn >= s.rxFloor && !s.rx.contains(pn) {
				s.receive(pn, plaintext, now)
			}
			return eliciting
		default:
			// A frame of a later version: the rest cannot be read.
			return eliciting
		}
	}
	return eliciting
}

func (s *Session) received(pn uint64) bool {
	return pn < s.rxFloor || s.rx.contains(pn)
}

func (s *Session) onStream(id uint64, off uint64, data []byte, fin bool) {
	st := s.streams[id]
	if st == nil {
		if s.client || id == 0 || s.opened.contains(id) {
			return
		}
		s.opened.add(id, id+1)
		st = newStream(s, id)
		s.streams[id] = st
		s.lastStream = time.Now()
		if len(s.streams) > maxStreams || s.accept == nil {
			st.reset, st.closed = true, true
			st.ctl |= ctlReset
			s.enqueue(st)
			return
		}
		go s.accept(st)
	}
	if !st.onData(off, data, fin) {
		st.reset, st.closed = true, true
		st.ctl |= ctlReset
		st.sendBuf, st.recvBuf, st.recvOOO = nil, nil, nil
		signal(st.readable)
		signal(st.writable)
		s.enqueue(st)
		return
	}
	s.maybeRemove(st)
}

func (s *Session) packetIndex(pn uint64) (int, bool) {
	if s.head >= len(s.sent) {
		return 0, false
	}
	first := s.sent[s.head].pn
	if pn < first || pn-first >= uint64(len(s.sent)-s.head) {
		return 0, false
	}
	return s.head + int(pn-first), true
}

func (s *Session) onAck(ranges rangeSet, delay time.Duration, now time.Time) {
	if len(ranges) == 0 || s.head >= len(s.sent) {
		return
	}
	first := s.sent[s.head].pn
	largest := ranges[0].hi - 1
	if largest >= s.nextPN {
		// An acknowledgment of a packet never sent.
		return
	}
	s.ackLargest, s.ackDelayed, s.ackAt = largest, delay, now
	for _, r := range ranges {
		lo := max(r.lo, first)
		if lo >= r.hi {
			continue
		}
		s.acked.gaps(lo, r.hi, s.markAcked)
		s.acked.add(lo, r.hi)
	}
	if !s.anyAcked || largest > s.largestAcked {
		s.largestAcked, s.anyAcked = largest, true
	}
	if len(s.acked) > rxRanges {
		s.acked.keepLast(rxRanges)
	}
	s.popAcked(now)
	signal(s.wake)
}

func (s *Session) markAckedRange(lo, hi uint64) {
	for pn := lo; pn < hi; pn++ {
		i, ok := s.packetIndex(pn)
		if !ok {
			continue
		}
		e := &s.sent[i]
		if !e.tracked || e.done {
			continue
		}
		e.done = true
		if !e.lost {
			s.inflight -= e.size
			s.fecTx.onAcked()
			if pn == s.ackLargest {
				s.pacer.sample(s.ackAt.Sub(e.at)-s.ackDelayed, s.ackAt)
			}
		}
		for f := range e.frames[:e.count] {
			ref := &e.frames[f]
			st := s.streams[ref.id]
			if st == nil {
				continue
			}
			switch ref.kind {
			case frameStream:
				st.onAcked(ref.off, ref.length, ref.fin)
				s.maybeRemove(st)
			case frameReset, frameStop:
				s.maybeRemove(st)
			}
		}
	}
}

// popAcked drops settled packets from the front of the list.
func (s *Session) popAcked(now time.Time) {
	pto := s.pacer.pto()
	for s.head < len(s.sent) {
		e := &s.sent[s.head]
		if e.tracked && !e.done && (!e.lost || now.Sub(e.at) < 4*pto) {
			break
		}
		s.head++
	}
	if s.head == len(s.sent) {
		s.sent, s.head, s.scanFrom = s.sent[:0], 0, 0
	} else if s.head > 1024 && s.head > len(s.sent)/2 {
		n := copy(s.sent, s.sent[s.head:])
		s.sent = s.sent[:n]
		s.scanFrom = max(s.scanFrom-s.head, 0)
		s.head = 0
	}
	s.scanFrom = max(s.scanFrom, s.head)
	if s.head < len(s.sent) {
		s.acked.dropBelow(s.sent[s.head].pn)
	}
}

// detectLoss declares lost the packets unacknowledged for too long: after
// lossTime when a later packet was acknowledged, after the probe timeout
// otherwise.
func (s *Session) detectLoss(now time.Time) {
	lossTime := s.pacer.lossTime()
	pto := s.pacer.pto()
	for i := s.scanFrom; i < len(s.sent); i++ {
		e := &s.sent[i]
		if !e.tracked || e.done || e.lost {
			if i == s.scanFrom {
				s.scanFrom++
			}
			continue
		}
		age := now.Sub(e.at)
		if age < lossTime {
			break
		}
		if !(s.anyAcked && e.pn < s.largestAcked) && age < pto {
			break
		}
		s.declareLost(e)
		if i == s.scanFrom {
			s.scanFrom++
		}
	}
	s.popAcked(now)
}

func (s *Session) declareLost(e *sentPacket) {
	e.lost = true
	s.inflight -= e.size
	s.fecTx.onLost()
	for f := range e.frames[:e.count] {
		ref := &e.frames[f]
		switch ref.kind {
		case frameHello:
			if !s.established {
				s.helloPending = true
			}
			continue
		case frameClose, framePing:
			continue
		}
		st := s.streams[ref.id]
		if st == nil {
			continue
		}
		switch ref.kind {
		case frameStream:
			st.onLost(ref.off, ref.length, ref.fin)
		case frameWindow:
			if !st.recvFin && !st.recvClosed {
				st.ctl |= ctlWindow
			}
		case frameReset:
			st.ctl |= ctlReset
		case frameStop:
			st.ctl |= ctlStop
		}
		s.enqueue(st)
	}
}

func (s *Session) run() {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	defer s.finish()
	for {
		s.access.Lock()
		now := time.Now()
		if s.closed {
			if s.closeFrame {
				s.closeFrame = false
				s.out = s.out[:0]
				s.plain = append(s.plain[:0], frameClose)
				s.emit(now)
				out := s.out
				s.access.Unlock()
				_ = s.carrier.WritePackets(out)
				return
			}
			s.access.Unlock()
			return
		}
		s.housekeeping(now)
		if s.closed {
			s.access.Unlock()
			continue
		}
		wait := s.fill(now)
		out := s.out
		s.access.Unlock()
		if len(out) > 0 {
			err := s.carrier.WritePackets(out)
			if err != nil {
				s.config.Logger.Debug("icmp-tunnel: write: ", err)
			}
			if len(out) == batchSize {
				continue
			}
		}
		if wait <= 0 {
			continue
		}
		timer.Reset(wait)
		select {
		case <-s.wake:
			if !timer.Stop() {
				<-timer.C
			}
		case <-timer.C:
		}
	}
}

func (s *Session) finish() {
	if s.client {
		s.carrier.Close()
	}
	if s.onClose != nil {
		s.onClose(s)
	}
}

func (s *Session) housekeeping(now time.Time) {
	idle := now.Sub(s.lastRx)
	switch {
	case s.client && !s.established && now.Sub(s.created) > s.config.HandshakeTimeout:
		s.closeLocked(E.New("icmp-tunnel: no answer from the server in ", s.config.HandshakeTimeout), false)
		return
	case idle > s.config.IdleTimeout:
		s.closeLocked(E.New("icmp-tunnel: no packet from the peer in ", s.config.IdleTimeout), false)
		return
	case s.client && len(s.streams) == 0 && now.Sub(s.lastStream) > clientIdleSession:
		s.closeLocked(ErrSessionDone, true)
		return
	}
	s.detectLoss(now)
	s.pacer.refill(now)
	s.pacer.tick(now)
	if s.client && now.Sub(s.lastSend) >= s.config.KeepAlive {
		s.pingPending = true
	}
}

func (s *Session) hasWork() bool {
	return len(s.sendQ) > 0 || s.helloPending || s.pingPending
}

// fill builds up to batchSize packets into s.out and returns how long to wait
// before the next round, or 0 to go again at once.
func (s *Session) fill(now time.Time) time.Duration {
	s.out = s.out[:0]
	cost := s.config.PayloadSize + wireOverhead
	var wait time.Duration
	for len(s.out) < batchSize {
		if s.parityDue {
			s.parityDue = false
			s.emitParity(now)
			continue
		}
		needAck := s.ackNow || s.ackPending >= ackEvery || s.ackPending > 0 && now.Sub(s.ackSince) >= ackDelay
		work := s.hasWork()
		if work {
			blocked := true
			if s.inflight >= s.pacer.window(s.config.PayloadSize) {
				s.pacer.limited = true
				wait = s.pacer.lossTime()
			} else if s.pacer.tokens < float64(cost) {
				s.pacer.limited = true
				wait = time.Duration((float64(cost) - s.pacer.tokens) / s.pacer.rate * float64(time.Second))
			} else if d, ok := s.config.Limiter.take(cost, now); !ok {
				wait = d
			} else {
				blocked = false
			}
			if blocked {
				work = false
			}
		}
		if !work && !needAck {
			if s.fecTx.count >= 2 && len(s.sendQ) == 0 {
				s.emitParity(now)
			}
			break
		}
		if s.fecTx.count > 0 && s.nextPN-s.fecTx.base >= fecMaxK {
			s.emitParity(now)
			continue
		}
		if !s.build(now, work) {
			break
		}
	}
	if len(s.out) == batchSize {
		return 0
	}
	// The next deadline: the pacer above, the delayed acknowledgment, the
	// loss timer, the keepalive and the idle timeout.
	deadline := s.lastRx.Add(s.config.IdleTimeout).Sub(now)
	if wait > 0 {
		deadline = min(deadline, wait)
	} else if s.hasWork() {
		deadline = 0
	}
	if s.ackPending > 0 {
		deadline = min(deadline, s.ackSince.Add(ackDelay).Sub(now))
	}
	if s.scanFrom < len(s.sent) {
		deadline = min(deadline, s.sent[s.scanFrom].at.Add(s.pacer.lossTime()).Sub(now))
	}
	if s.client {
		deadline = min(deadline, s.lastSend.Add(s.config.KeepAlive).Sub(now))
		if !s.established {
			deadline = min(deadline, s.created.Add(s.config.HandshakeTimeout).Sub(now))
		}
	}
	return max(deadline, 50*time.Microsecond)
}

// build assembles one packet: the acknowledgment, then, when work is set,
// the hello, a ping and stream frames. It returns false when there was
// nothing to send.
func (s *Session) build(now time.Time, work bool) bool {
	plain := s.plain[:0]
	var e sentPacket
	if s.ackPending > 0 || s.ackNow {
		delay := uint64(now.Sub(s.rxLargestAt) / time.Microsecond)
		plain = appendAck(plain, s.rx, delay, s.ackRangeLimit)
		s.ackPending, s.ackNow = 0, false
	}
	if work {
		// Every packet carries the hello until the server answers: packets
		// may arrive out of order, and the server opens the session only on
		// a hello.
		if s.client && !s.established {
			plain = append(plain, frameHello, protocolVersion)
			plain = binary.BigEndian.AppendUint64(plain, uint64(now.Unix()))
			s.helloPending = false
			e.frames[e.count] = frameRef{kind: frameHello}
			e.count++
		}
		if s.pingPending {
			plain = append(plain, framePing)
			s.pingPending = false
			e.frames[e.count] = frameRef{kind: framePing}
			e.count++
		}
		plain = s.appendStreams(plain, &e)
	}
	if len(plain) == 0 {
		return false
	}
	s.plain = plain
	pn := s.emitTracked(now, &e)
	if e.count > 0 && s.fecTx.step(now) {
		full, added := s.fecTx.add(pn, plain)
		if full && added {
			s.parityDue = true
		}
	}
	return true
}

func (s *Session) appendStreams(plain []byte, e *sentPacket) []byte {
	for len(s.sendQ) > 0 && e.count < maxTrackedFrames {
		st := s.sendQ[0]
		if st.removed {
			s.sendQ = s.sendQ[1:]
			st.queued = false
			continue
		}
		room := s.maxData - len(plain)
		if st.ctl != 0 {
			if room < 1+2*binary.MaxVarintLen64 {
				break
			}
			switch {
			case st.ctl&ctlReset != 0:
				plain = append(plain, frameReset)
				plain = appendUvarint(plain, st.id)
				st.ctl = 0
				e.frames[e.count] = frameRef{kind: frameReset, id: st.id}
			case st.ctl&ctlStop != 0:
				plain = append(plain, frameStop)
				plain = appendUvarint(plain, st.id)
				st.ctl &^= ctlStop
				e.frames[e.count] = frameRef{kind: frameStop, id: st.id}
			default:
				plain = append(plain, frameWindow)
				plain = appendUvarint(plain, st.id)
				plain = appendUvarint(plain, st.advertised)
				st.ctl &^= ctlWindow
				e.frames[e.count] = frameRef{kind: frameWindow, id: st.id}
			}
			e.count++
		} else {
			header := 1 + uvarintLen(st.id) + binary.MaxVarintLen64 + 1 + 3
			if room-header < 64 && len(plain) > 0 {
				break
			}
			if room <= header {
				break
			}
			off, data, fin, ok := st.nextChunk(room - header)
			if ok {
				plain = append(plain, frameStream)
				plain = appendUvarint(plain, st.id)
				plain = appendUvarint(plain, off)
				var flags byte
				if fin {
					flags |= streamFlagFin
				}
				plain = append(plain, flags)
				plain = appendUvarint(plain, uint64(len(data)))
				plain = append(plain, data...)
				e.frames[e.count] = frameRef{kind: frameStream, id: st.id, off: off, length: uint32(len(data)), fin: fin}
				e.count++
			}
		}
		s.sendQ = s.sendQ[1:]
		if st.hasWork() {
			s.sendQ = append(s.sendQ, st)
		} else {
			st.queued = false
			s.maybeRemove(st)
		}
	}
	return plain
}

func uvarintLen(v uint64) int {
	n := 1
	for v >= 0x80 {
		v >>= 7
		n++
	}
	return n
}

// emitTracked seals s.plain as the next packet, remembers it for loss
// detection when it asks for an acknowledgment, and returns its number.
func (s *Session) emitTracked(now time.Time, e *sentPacket) uint64 {
	pn := s.nextPN
	size := s.emit(now)
	e.pn, e.at, e.size, e.tracked = pn, now, size, e.count > 0
	s.sent = append(s.sent, *e)
	if e.tracked {
		s.inflight += size
	}
	return pn
}

// emit seals s.plain into the next output buffer and returns its wire size.
func (s *Session) emit(now time.Time) int {
	buf := s.outBufs[len(s.out)]
	packet := s.keys.seal(buf[Headroom:], s.sealer, s.sid, s.nextPN, s.plain)
	s.nextPN++
	s.out = append(s.out, OutPacket{
		Data:  buf[:Headroom+len(packet)],
		Addr:  s.peer,
		Ident: s.nextIdent(),
	})
	size := len(packet) + wireOverhead
	s.pacer.tokens -= float64(size)
	s.lastSend = now
	return size
}

func (s *Session) emitParity(now time.Time) {
	if s.fecTx.count == 0 {
		return
	}
	s.plain = s.fecTx.appendParity(s.plain[:0])
	var e sentPacket
	s.emitTracked(now, &e)
}

func (s *Session) nextIdent() uint16 {
	if len(s.idents) == 0 {
		return 0
	}
	ident := s.idents[s.identAt%len(s.idents)]
	s.identAt++
	return ident
}
