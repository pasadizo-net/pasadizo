package dnstunnel

// The query loop follows dnstt-client's DNSPacketConn (dnstt-client/dns.go, by
// David Fifield, CC0 1.0): one packet per query, a poll after each answer that
// carried data, and polls that back off while the tunnel is idle. Spreading
// the queries over several resolvers by health, and sending them twice when
// many are lost, are this package's.

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"math"
	mrand "math/rand/v2"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/pasadizo-net/pasadizo/log"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/time/rate"
)

const (
	// queueSize bounds the queues of packets between KCP and the DNS
	// messages, in both directions.
	queueSize = 128

	initPollDelay       = 500 * time.Millisecond
	maxPollDelay        = 10 * time.Second
	pollDelayMultiplier = 2
	// pollLimit bounds the polls that answers with data may ask for at once.
	pollLimit = 16

	defaultQueryTimeout = 4 * time.Second

	// A resolver whose last resetLosses queries were all lost gets a new
	// socket or connection, at most once per resetInterval: a filter that
	// cuts one flow, as Iran's cuts a flow of base32 names, or a NAT that
	// lost the flow, does not hold the next one.
	resetLosses   = 8
	resetInterval = 5 * time.Second

	// A resolver's score is the share of its recent queries that got an
	// answer, an exponentially weighted average.
	scoreWeight = 0.1
	minScore    = 0.05
	// lossWeight weighs the loss over all resolvers that decides on
	// duplicates in the auto mode.
	lossWeight         = 0.05
	duplicateThreshold = 0.15

	DuplicateAuto   = "auto"
	DuplicateAlways = "always"
	DuplicateNever  = "never"
)

// tunnelAddr is the address KCP sends to on the client side: the tunnel
// itself, whichever resolver carries a query.
var tunnelAddr = &net.UDPAddr{IP: net.IPv4(192, 0, 2, 53), Port: 53}

type clientOptions struct {
	codec        *nameCodec
	recordTypes  []dnsmessage.Type
	udpSize      uint16
	duplicate    string
	queryTimeout time.Duration
	maxQueryRate int
}

type pendingQuery struct {
	resolver int
	sent     time.Time
}

// clientConn is the net.PacketConn that KCP runs on at the client: it sends
// each packet in the name of a query through one of the resolvers and reads
// the packets that the answers carry.
type clientConn struct {
	ctx     context.Context
	cancel  context.CancelFunc
	logger  log.ContextLogger
	id      clientID
	options clientOptions
	limiter *rate.Limiter

	resolvers []*resolverState

	outgoing    chan []byte
	incoming    chan []byte
	poll        chan struct{}
	reassembler *reassembler

	pendingAccess sync.Mutex
	pending       map[uint16]pendingQuery
	loss          float64

	// Used by sendLoop only.
	splitter   splitter
	fragmentID uint16

	closeOnce sync.Once
}

func newClientConn(ctx context.Context, logger log.ContextLogger, options clientOptions, transports []resolverTransport) *clientConn {
	ctx, cancel := context.WithCancel(ctx)
	c := &clientConn{
		ctx:         ctx,
		cancel:      cancel,
		logger:      logger,
		id:          newClientID(),
		options:     options,
		outgoing:    make(chan []byte, queueSize),
		incoming:    make(chan []byte, queueSize),
		poll:        make(chan struct{}, pollLimit),
		reassembler: newReassembler(),
		pending:     make(map[uint16]pendingQuery),
	}
	if options.maxQueryRate > 0 {
		c.limiter = rate.NewLimiter(rate.Limit(options.maxQueryRate), options.maxQueryRate)
	}
	for index, transport := range transports {
		c.resolvers = append(c.resolvers, &resolverState{transport: transport, score: 1})
		transport.start(ctx, func(response []byte) {
			c.handleResponse(index, response)
		})
	}
	go c.sendLoop()
	go c.expireLoop()
	return c
}

func (c *clientConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case packet := <-c.incoming:
		return copy(p, packet), tunnelAddr, nil
	case <-c.ctx.Done():
		return 0, nil, net.ErrClosed
	}
}

func (c *clientConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	if c.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	packet := make([]byte, len(p))
	copy(packet, p)
	select {
	case c.outgoing <- packet:
	default:
		// A full queue drops the packet, as a full link would.
	}
	return len(p), nil
}

func (c *clientConn) Close() error {
	c.closeOnce.Do(func() {
		c.cancel()
		for _, resolver := range c.resolvers {
			resolver.transport.close()
		}
	})
	return nil
}

func (c *clientConn) LocalAddr() net.Addr                { return c.id.addr() }
func (c *clientConn) SetDeadline(t time.Time) error      { return nil }
func (c *clientConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *clientConn) SetWriteDeadline(t time.Time) error { return nil }

// packetRoom is the most bytes of a packet that fit one query whole, after
// the client ID and the padding of a data query.
func (c *clientConn) packetRoom() int {
	return min(c.options.codec.capacity-clientIDLength-1-numPadding-1, upPacketLimit-1)
}

func (c *clientConn) sendLoop() {
	pollDelay := initPollDelay
	pollTimer := time.NewTimer(pollDelay)
	defer pollTimer.Stop()
	for {
		var packet []byte
		var poll, pollTimerExpired bool
		if !c.splitter.active() {
			// A packet to send comes first; a poll only when there is
			// none.
			select {
			case packet = <-c.outgoing:
			default:
				select {
				case packet = <-c.outgoing:
				case <-c.poll:
					poll = true
				case <-pollTimer.C:
					poll, pollTimerExpired = true, true
				case <-c.ctx.Done():
					return
				}
			}
			if packet != nil {
				// A packet takes the place of a poll.
				select {
				case <-c.poll:
				default:
				}
			}
		}
		if pollTimerExpired {
			pollDelay = min(pollDelay*pollDelayMultiplier, maxPollDelay)
		} else {
			if !pollTimer.Stop() {
				select {
				case <-pollTimer.C:
				default:
				}
			}
			pollDelay = initPollDelay
		}
		pollTimer.Reset(pollDelay)

		payload := append(make([]byte, 0, c.options.codec.capacity), c.id[:]...)
		switch {
		case poll:
			payload = appendPadding(payload, min(numPaddingForPoll, c.options.codec.capacity-len(payload)-1))
		case packet != nil && len(packet) <= c.packetRoom():
			payload = appendPadding(payload, numPadding)
			payload = appendUpPacket(payload, packet)
		default:
			if packet != nil {
				c.fragmentID++
				c.splitter.start(packet, c.fragmentID)
			}
			payload = appendPadding(payload, numPadding)
			payload = appendUpFragment(payload, c.splitter.next(c.options.codec.capacity-len(payload)-upFragmentHeader))
		}
		copies := 1
		if !poll && c.duplicateData() {
			copies = 2
		}
		first := -1
		for range copies {
			if c.limiter != nil && c.limiter.Wait(c.ctx) != nil {
				return
			}
			first = c.send(payload, first)
		}
	}
}

func (c *clientConn) duplicateData() bool {
	switch c.options.duplicate {
	case DuplicateAlways:
		return true
	case DuplicateNever:
		return false
	}
	c.pendingAccess.Lock()
	defer c.pendingAccess.Unlock()
	return c.loss > duplicateThreshold
}

// send sends payload in a query through a resolver other than exclude, when
// there is one, and returns the resolver it chose.
func (c *clientConn) send(payload []byte, exclude int) int {
	recordType := c.options.recordTypes[mrand.IntN(len(c.options.recordTypes))]
	name, err := c.options.codec.encode(payload)
	if err != nil {
		c.logger.Error("encode query: ", err)
		return exclude
	}
	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	id := binary.BigEndian.Uint16(idBytes[:])
	message := dnsmessage.Message{
		Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  name,
			Type:  recordType,
			Class: dnsmessage.ClassINET,
		}},
	}
	if c.options.udpSize > 0 {
		var opt dnsmessage.ResourceHeader
		if err = opt.SetEDNS0(int(c.options.udpSize), dnsmessage.RCodeSuccess, false); err != nil {
			c.logger.Error("encode query: ", err)
			return exclude
		}
		message.Additionals = []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}}
	}
	query, err := message.Pack()
	if err != nil {
		c.logger.Error("encode query: ", err)
		return exclude
	}
	index := c.pick(exclude)
	resolver := c.resolvers[index]
	c.pendingAccess.Lock()
	c.pending[id] = pendingQuery{resolver: index, sent: time.Now()}
	c.pendingAccess.Unlock()
	resolver.access.Lock()
	resolver.sent++
	resolver.access.Unlock()
	if !resolver.transport.send(query) {
		c.finish(id, false)
	}
	return index
}

// pick draws a resolver at random, weighted by the square of its score, so a
// resolver that answers little gets few queries but is still probed.
func (c *clientConn) pick(exclude int) int {
	if len(c.resolvers) == 1 {
		return 0
	}
	weights := make([]float64, len(c.resolvers))
	var total float64
	for i, resolver := range c.resolvers {
		if i == exclude {
			continue
		}
		resolver.access.Lock()
		score := max(resolver.score, minScore)
		resolver.access.Unlock()
		weights[i] = score * score
		total += weights[i]
	}
	r := mrand.Float64() * total
	for i, weight := range weights {
		if r < weight {
			return i
		}
		r -= weight
	}
	for i, weight := range slices.Backward(weights) {
		if weight > 0 {
			return i
		}
	}
	return 0
}

// finish records the outcome of the query with the given ID, if it is still
// pending.
func (c *clientConn) finish(id uint16, answered bool) {
	c.pendingAccess.Lock()
	query, ok := c.pending[id]
	if ok {
		delete(c.pending, id)
		outcome := 1.0
		if answered {
			outcome = 0
		}
		c.loss += lossWeight * (outcome - c.loss)
	}
	c.pendingAccess.Unlock()
	if ok && c.resolvers[query.resolver].record(answered, time.Since(query.sent)) {
		c.logger.Debug("resolver ", c.resolvers[query.resolver].transport.name(), ": ", resetLosses, " queries lost in a row, reconnect")
		c.resolvers[query.resolver].transport.reset()
	}
}

func (c *clientConn) expireLoop() {
	ticker := time.NewTicker(c.options.queryTimeout / 4)
	defer ticker.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case now := <-ticker.C:
			var expired []uint16
			c.pendingAccess.Lock()
			for id, query := range c.pending {
				if now.Sub(query.sent) > c.options.queryTimeout {
					expired = append(expired, id)
				}
			}
			c.pendingAccess.Unlock()
			for _, id := range expired {
				c.finish(id, false)
				// A lost query no longer waits for data at the
				// server: send another in its place, so loss does
				// not shrink the queries in flight.
				select {
				case c.poll <- struct{}{}:
				default:
				}
			}
		}
	}
}

func (c *clientConn) handleResponse(resolver int, response []byte) {
	var message dnsmessage.Message
	if err := message.Unpack(response); err != nil {
		return
	}
	if !message.Header.Response || len(message.Questions) != 1 {
		return
	}
	question := message.Questions[0]
	if !c.options.codec.inZone(question.Name) {
		return
	}
	if message.Header.RCode != dnsmessage.RCodeSuccess {
		c.finish(message.Header.ID, false)
		return
	}
	payload, ok := answerPayload(question.Type, message.Answers, c.options.codec)
	if !ok {
		c.finish(message.Header.ID, false)
		return
	}
	c.finish(message.Header.ID, true)
	var received bool
	err := parseDownstream(payload, func(packet []byte) {
		received = true
		c.queueIncoming(packet)
	}, func(f fragment) {
		if packet := c.reassembler.add(c.id, f, time.Now()); packet != nil {
			received = true
			c.queueIncoming(packet)
		}
	})
	if err != nil {
		c.logger.Debug("answer from ", c.resolvers[resolver].transport.name(), ": ", err)
	}
	if received {
		// The server may have more to send, and it can only send in an
		// answer: poll at once.
		select {
		case c.poll <- struct{}{}:
		default:
		}
	}
}

func (c *clientConn) queueIncoming(packet []byte) {
	buffer := make([]byte, len(packet))
	copy(buffer, packet)
	select {
	case c.incoming <- buffer:
	default:
	}
}

// resolverState is a resolver and its health.
type resolverState struct {
	transport resolverTransport

	access    sync.Mutex
	score     float64
	rtt       time.Duration
	sent      uint64
	answered  uint64
	losses    int
	lastReset time.Time
}

// record adds the outcome of a query to the resolver's health, and reports
// whether the resolver should reconnect.
func (r *resolverState) record(answered bool, rtt time.Duration) bool {
	r.access.Lock()
	defer r.access.Unlock()
	outcome := 0.0
	if answered {
		outcome = 1
		r.losses = 0
		r.answered++
		if r.rtt == 0 {
			r.rtt = rtt
		} else {
			r.rtt += time.Duration(scoreWeight * float64(rtt-r.rtt))
		}
	}
	r.score += scoreWeight * (outcome - r.score)
	if answered {
		return false
	}
	r.losses++
	if r.losses < resetLosses || time.Since(r.lastReset) < resetInterval {
		return false
	}
	r.losses = 0
	r.lastReset = time.Now()
	return true
}

// ResolverStats is the health of one resolver of a DNS tunnel.
type ResolverStats struct {
	Name     string
	Score    float64
	RTT      time.Duration
	Sent     uint64
	Answered uint64
}

func (c *clientConn) stats() []ResolverStats {
	stats := make([]ResolverStats, 0, len(c.resolvers))
	for _, resolver := range c.resolvers {
		resolver.access.Lock()
		stats = append(stats, ResolverStats{
			Name:     resolver.transport.name(),
			Score:    math.Round(resolver.score*100) / 100,
			RTT:      resolver.rtt,
			Sent:     resolver.sent,
			Answered: resolver.answered,
		})
		resolver.access.Unlock()
	}
	return stats
}

var errNoResolvers = E.New("missing resolvers")
