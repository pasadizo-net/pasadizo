package dnstunnel

// The answer loop follows dnstt-server (dnstt-server/main.go, by David
// Fifield, CC0 1.0): each query that may carry data waits up to
// maxResponseDelay for a packet to the client, and its answer takes as many
// packets as fit, while a new query ends the wait at once. What fits depends
// here on the question's record type and the requester's UDP size, and a
// packet that does not fit goes in fragments.

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/pasadizo-net/pasadizo/log"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	// maxResponseDelay is how long a query waits for downstream data. It is
	// below the 2 s a resolver may wait for an authority.
	maxResponseDelay = time.Second
	// minFragmentRoom is the least room for a fragment after other packets in
	// an answer; with less, the packet waits for the next answer.
	minFragmentRoom = 32
	clientExpiry    = 4 * time.Minute
	responseBacklog = 128
)

type serverOptions struct {
	codec       *nameCodec
	recordTypes []dnsmessage.Type
	udpSize     int
}

type taggedPacket struct {
	data []byte
	addr net.Addr
}

// response is a query that may carry data, on its way to the answer loop.
type response struct {
	query    dnsmessage.Message
	edns     bool
	capacity int
	client   clientID
	addr     net.Addr
}

// serverClient holds the packets waiting for one client.
type serverClient struct {
	queue    chan []byte
	lastSeen time.Time
	// Used by the answer loop only.
	stash      []byte
	splitter   splitter
	fragmentID uint16
}

// serverConn is the net.PacketConn that KCP runs on at the server: it reads
// the packets that queries carry and puts the packets that KCP writes into
// the answers.
type serverConn struct {
	ctx     context.Context
	cancel  context.CancelFunc
	logger  log.ContextLogger
	conn    net.PacketConn
	options serverOptions

	incoming    chan taggedPacket
	responses   chan *response
	reassembler *reassembler

	clientAccess sync.Mutex
	clients      map[clientID]*serverClient

	closeOnce sync.Once
}

func newServerConn(ctx context.Context, logger log.ContextLogger, conn net.PacketConn, options serverOptions) *serverConn {
	ctx, cancel := context.WithCancel(ctx)
	c := &serverConn{
		ctx:         ctx,
		cancel:      cancel,
		logger:      logger,
		conn:        conn,
		options:     options,
		incoming:    make(chan taggedPacket, queueSize),
		responses:   make(chan *response, responseBacklog),
		reassembler: newReassembler(),
		clients:     make(map[clientID]*serverClient),
	}
	go c.receiveLoop()
	go c.answerLoop()
	go c.expireLoop()
	return c
}

func (c *serverConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case packet := <-c.incoming:
		return copy(p, packet.data), packet.addr, nil
	case <-c.ctx.Done():
		return 0, nil, net.ErrClosed
	}
}

func (c *serverConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	id, ok := clientIDFromAddr(addr)
	if !ok {
		return 0, net.InvalidAddrError("not a tunnel client: " + addr.String())
	}
	packet := make([]byte, len(p))
	copy(packet, p)
	select {
	case c.client(id, true).queue <- packet:
	default:
	}
	return len(p), nil
}

func (c *serverConn) Close() error {
	c.closeOnce.Do(func() {
		c.cancel()
		c.conn.Close()
	})
	return nil
}

func (c *serverConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *serverConn) SetDeadline(t time.Time) error      { return nil }
func (c *serverConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *serverConn) SetWriteDeadline(t time.Time) error { return nil }

// client returns the state of a client. Only KCP, through WriteTo, creates
// it: a query with a client ID that has no session gets an empty answer, so
// random client IDs cost no memory.
func (c *serverConn) client(id clientID, create bool) *serverClient {
	c.clientAccess.Lock()
	defer c.clientAccess.Unlock()
	client := c.clients[id]
	if client == nil {
		if !create {
			return nil
		}
		client = &serverClient{queue: make(chan []byte, queueSize)}
		c.clients[id] = client
	}
	client.lastSeen = time.Now()
	return client
}

func (c *serverConn) expireLoop() {
	ticker := time.NewTicker(clientExpiry / 4)
	defer ticker.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case now := <-ticker.C:
			c.clientAccess.Lock()
			for id, client := range c.clients {
				if now.Sub(client.lastSeen) > clientExpiry {
					delete(c.clients, id)
				}
			}
			c.clientAccess.Unlock()
			c.reassembler.access.Lock()
			c.reassembler.expire(now)
			c.reassembler.access.Unlock()
		}
	}
}

func (c *serverConn) receiveLoop() {
	buffer := make([]byte, maxMessageSize)
	for {
		n, addr, err := c.conn.ReadFrom(buffer)
		if err != nil {
			if c.ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				c.logger.Error("read: ", err)
				c.Close()
			}
			return
		}
		c.handleQuery(buffer[:n], addr)
	}
}

func (c *serverConn) handleQuery(packet []byte, addr net.Addr) {
	var query dnsmessage.Message
	if err := query.Unpack(packet); err != nil || query.Header.Response {
		return
	}
	reply := func(rcode dnsmessage.RCode, authoritative bool) {
		c.writeResponse(&query, rcode, authoritative, nil, false, addr)
	}
	if query.Header.OpCode != 0 {
		reply(dnsmessage.RCodeNotImplemented, false)
		return
	}
	if len(query.Questions) != 1 {
		reply(dnsmessage.RCodeFormatError, false)
		return
	}
	size := minUDPSize
	edns := false
	for _, additional := range query.Additionals {
		if additional.Header.Type != dnsmessage.TypeOPT {
			continue
		}
		if edns {
			reply(dnsmessage.RCodeFormatError, false)
			return
		}
		edns = true
		size = min(max(int(additional.Header.Class), minUDPSize), maxUDPSize)
	}
	size = min(size, c.options.udpSize)
	question := query.Questions[0]
	if !c.options.codec.inZone(question.Name) {
		reply(dnsmessage.RCodeRefused, false)
		return
	}
	// Any other name or type in the zone exists without records, so a
	// resolver that minimizes query names (RFC 9156) goes on.
	nodata := func() {
		c.writeResponse(&query, dnsmessage.RCodeSuccess, true, nil, edns, addr)
	}
	if question.Class != dnsmessage.ClassINET || !slices.Contains(c.options.recordTypes, question.Type) {
		nodata()
		return
	}
	payload, ok := c.options.codec.decode(question.Name)
	if !ok || len(payload) < clientIDLength {
		nodata()
		return
	}
	client := clientID(payload[:clientIDLength])
	var carried bool
	_, err := parseUpstream(payload, func(packet []byte) {
		carried = true
		c.queueIncoming(packet, client)
	}, func(f fragment) {
		if packet := c.reassembler.add(client, f, time.Now()); packet != nil {
			carried = true
			c.queueIncoming(packet, client)
		}
	})
	if err != nil {
		c.logger.Debug("query from ", addr, ": ", err)
	}
	if carried {
		// KCP answers what the query carried: wait for it.
		c.client(client, true)
	}
	capacity := answerCapacity(question.Type, question.Name, size, edns, c.options.codec)
	if capacity < minAnswerCapacity {
		nodata()
		return
	}
	select {
	case c.responses <- &response{query: query, edns: edns, capacity: capacity, client: client, addr: addr}:
	default:
		// Too many queries wait; the resolver asks again.
	}
}

func (c *serverConn) queueIncoming(packet []byte, id clientID) {
	buffer := make([]byte, len(packet))
	copy(buffer, packet)
	select {
	case c.incoming <- taggedPacket{data: buffer, addr: id.addr()}:
	default:
	}
}

func (c *serverConn) answerLoop() {
	timer := time.NewTimer(maxResponseDelay)
	timer.Stop()
	var next *response
	for {
		current := next
		next = nil
		if current == nil {
			select {
			case current = <-c.responses:
			case <-c.ctx.Done():
				return
			}
		}
		client := c.client(current.client, false)
		if client == nil {
			c.writeResponse(&current.query, dnsmessage.RCodeSuccess, true, []byte{}, current.edns, current.addr)
			continue
		}
		payload := make([]byte, 0, current.capacity)
		room := func() int { return current.capacity - len(payload) }
		timer.Reset(maxResponseDelay)
	fill:
		for {
			if client.splitter.active() {
				if room()-downFragmentHeader < minFragmentRoom && len(payload) > 0 {
					break
				}
				payload = appendDownFragment(payload, client.splitter.next(room()-downFragmentHeader))
				continue
			}
			var packet []byte
			if client.stash != nil {
				packet, client.stash = client.stash, nil
			} else {
				select {
				case packet = <-client.queue:
				default:
					if len(payload) > 0 {
						break fill
					}
					// Wait for the first packet only.
					select {
					case packet = <-client.queue:
					case <-timer.C:
						break fill
					case next = <-c.responses:
						break fill
					case <-c.ctx.Done():
						return
					}
				}
			}
			if downPacketHeader+len(packet) <= room() {
				payload = appendDownPacket(payload, packet)
				continue
			}
			if len(payload) > 0 && room()-downFragmentHeader < minFragmentRoom {
				client.stash = packet
				break
			}
			client.fragmentID++
			client.splitter.start(packet, client.fragmentID)
		}
		timer.Stop()
		c.writeResponse(&current.query, dnsmessage.RCodeSuccess, true, payload, current.edns, current.addr)
	}
}

// writeResponse answers query with rcode, and with payload in answer records
// when payload is not nil.
func (c *serverConn) writeResponse(query *dnsmessage.Message, rcode dnsmessage.RCode, authoritative bool, payload []byte, edns bool, addr net.Addr) {
	message := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               query.Header.ID,
			Response:         true,
			Authoritative:    authoritative,
			RecursionDesired: query.Header.RecursionDesired,
			RCode:            rcode,
		},
		Questions: query.Questions,
	}
	if payload != nil {
		answers, err := answerRecords(query.Questions[0], payload, c.options.codec)
		if err != nil {
			c.logger.Error("answer: ", err)
			return
		}
		message.Answers = answers
	}
	if edns {
		var opt dnsmessage.ResourceHeader
		_ = opt.SetEDNS0(c.options.udpSize, dnsmessage.RCodeSuccess, false)
		message.Additionals = []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}}
	}
	packet, err := message.Pack()
	if err != nil {
		c.logger.Error("answer: ", err)
		return
	}
	if _, err = c.conn.WriteTo(packet, addr); err != nil && c.ctx.Err() == nil {
		// A failed send loses one answer, not the server (dnstt
		// v1.20260501.0).
		c.logger.Debug("answer to ", addr, ": ", err)
	}
}
