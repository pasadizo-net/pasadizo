// Package dnstunnel implements a tunnel in DNS queries and answers, on the
// design of dnstt (https://www.bamsoftware.com/software/dnstt/, by David
// Fifield, dedicated to the public domain under CC0 1.0): the client sends
// its data in the names of queries for a zone whose authority is the server,
// through recursive resolvers, and the server answers with its data. KCP makes
// the messages a reliable stream, Noise NK encrypts it and authenticates the
// server, and smux carries one stream per connection.
//
// From Xray's XDNS come an alphabet for the names that need not look like
// base32, caps on the length of labels and names, and answers in A, AAAA and
// CNAME records besides TXT.
package dnstunnel

import (
	"context"
	"net"
	"os"
	"sync"
	"time"

	"github.com/pasadizo-net/pasadizo/adapter"
	"github.com/pasadizo-net/pasadizo/adapter/outbound"
	"github.com/pasadizo-net/pasadizo/common/dialer"
	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/pasadizo-net/pasadizo/log"
	"github.com/pasadizo-net/pasadizo/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/net/dns/dnsmessage"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.DNSTunnelOutboundOptions](registry, C.TypeDNSTunnel, NewOutbound)
}

var _ adapter.InterfaceUpdateListener = (*Outbound)(nil)

const defaultOpenTimeout = 60 * time.Second

type Outbound struct {
	outbound.Adapter
	ctx           context.Context
	logger        log.ContextLogger
	publicKey     []byte
	options       clientOptions
	newTransports func() ([]resolverTransport, error)
	idleTimeout   time.Duration

	access  sync.Mutex
	session *clientSession
	pending *pendingSession
	closed  bool
}

type pendingSession struct {
	done    chan struct{}
	session *clientSession
	err     error
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.DNSTunnelOutboundOptions) (adapter.Outbound, error) {
	publicKey, err := DecodeKey(options.PublicKey)
	if err != nil {
		return nil, E.Cause(err, "public_key")
	}
	codec, err := newNameCodec(options.Domain, options.Alphabet, options.MaxNameLength, options.MaxLabelLength)
	if err != nil {
		return nil, err
	}
	recordTypes, err := parseRecordTypes(options.RecordTypes, []dnsmessage.Type{dnsmessage.TypeTXT})
	if err != nil {
		return nil, err
	}
	udpSize := options.UDPSize
	if udpSize == 0 {
		udpSize = defaultUDPSize
	}
	if udpSize < minUDPSize || udpSize > maxUDPSize {
		return nil, E.New("udp_size must be between ", minUDPSize, " and ", maxUDPSize)
	}
	duplicate := options.Duplicate
	switch duplicate {
	case "":
		duplicate = DuplicateAuto
	case DuplicateAuto, DuplicateAlways, DuplicateNever:
	default:
		return nil, E.New("unknown duplicate mode: ", duplicate)
	}
	queryTimeout := time.Duration(options.QueryTimeout)
	if queryTimeout <= 0 {
		queryTimeout = defaultQueryTimeout
	}
	if options.MaxQueryRate < 0 {
		return nil, E.New("max_query_rate must not be negative")
	}
	idleTimeout := time.Duration(options.IdleTimeout)
	if idleTimeout <= 0 {
		idleTimeout = defaultIdleTimeout
	}
	if len(options.Resolvers) == 0 {
		return nil, errNoResolvers
	}
	outboundDialer, err := dialer.New(ctx, options.DialerOptions, common.Any(options.Resolvers, resolverIsDomain))
	if err != nil {
		return nil, err
	}
	newTransports := func() ([]resolverTransport, error) {
		transports := make([]resolverTransport, 0, len(options.Resolvers))
		for _, address := range options.Resolvers {
			transport, err := newResolverTransport(ctx, logger, outboundDialer, address, options.TLS)
			if err != nil {
				return nil, err
			}
			transports = append(transports, transport)
		}
		return transports, nil
	}
	// Check the resolvers now, so a typo fails the configuration.
	if _, err = newTransports(); err != nil {
		return nil, err
	}
	return &Outbound{
		Adapter:   outbound.NewAdapterWithDialerOptions(C.TypeDNSTunnel, tag, []string{N.NetworkTCP}, options.DialerOptions),
		ctx:       ctx,
		logger:    logger,
		publicKey: publicKey,
		options: clientOptions{
			codec:        codec,
			recordTypes:  recordTypes,
			udpSize:      udpSize,
			duplicate:    duplicate,
			queryTimeout: queryTimeout,
			maxQueryRate: options.MaxQueryRate,
		},
		newTransports: newTransports,
		idleTimeout:   idleTimeout,
	}, nil
}

func (h *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	scope.Add(h.Close)
	return nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if N.NetworkName(network) != N.NetworkTCP {
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	h.logger.InfoContext(ctx, "outbound connection to ", destination)
	var lastErr error
	for range 2 {
		session, err := h.getSession(ctx)
		if err != nil {
			return nil, err
		}
		stream, err := awaitStream(ctx, session)
		if err == nil {
			return openConn(stream, destination)
		}
		if ctx.Err() != nil {
			return nil, err
		}
		lastErr = err
		h.logger.DebugContext(ctx, "drop session: open stream: ", err)
		h.dropSession(session)
	}
	return nil, lastErr
}

// awaitStream opens a stream, which blocks while KCP's send window is full,
// for at most defaultOpenTimeout.
func awaitStream(ctx context.Context, session *clientSession) (net.Conn, error) {
	type result struct {
		stream net.Conn
		err    error
	}
	done := make(chan result, 1)
	go func() {
		stream, err := session.OpenStream()
		done <- result{stream, err}
	}()
	timer := time.NewTimer(defaultOpenTimeout)
	defer timer.Stop()
	select {
	case r := <-done:
		return r.stream, r.err
	case <-timer.C:
	case <-ctx.Done():
	}
	go func() {
		if r := <-done; r.err == nil {
			r.stream.Close()
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, E.New("open stream: timeout after ", defaultOpenTimeout)
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

func (h *Outbound) InterfaceUpdated(ctx context.Context) {
	h.reset(false)
}

func (h *Outbound) Close() error {
	h.reset(true)
	return nil
}

// ResolverStats returns the health of each resolver of the current session.
func (h *Outbound) ResolverStats() []ResolverStats {
	h.access.Lock()
	current := h.session
	h.access.Unlock()
	if current == nil {
		return nil
	}
	return current.packetConn.stats()
}

func (h *Outbound) reset(closed bool) {
	h.access.Lock()
	current := h.session
	h.session = nil
	if closed {
		h.closed = true
	}
	h.access.Unlock()
	if current != nil {
		current.Close()
	}
}

func (h *Outbound) dropSession(current *clientSession) {
	h.access.Lock()
	if h.session == current {
		h.session = nil
	}
	h.access.Unlock()
	current.Close()
}

// getSession returns the live session, or dials one. Concurrent callers share
// one dial; each waits for it only as long as its own context allows.
func (h *Outbound) getSession(ctx context.Context) (*clientSession, error) {
	h.access.Lock()
	if h.closed {
		h.access.Unlock()
		return nil, net.ErrClosed
	}
	if h.session != nil {
		if !h.session.IsClosed() {
			current := h.session
			h.access.Unlock()
			return current, nil
		}
		h.session.Close()
		h.session = nil
	}
	pending := h.pending
	if pending == nil {
		pending = &pendingSession{done: make(chan struct{})}
		h.pending = pending
		go h.dialSession(pending)
	}
	h.access.Unlock()
	select {
	case <-pending.done:
		return pending.session, pending.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// dialSession dials with a context of its own: the caller that started it may
// give up, while others still wait for it.
func (h *Outbound) dialSession(pending *pendingSession) {
	ctx, cancel := context.WithTimeout(h.ctx, defaultOpenTimeout)
	defer cancel()
	current, err := h.newSession(ctx)
	h.access.Lock()
	h.pending = nil
	if err == nil && h.closed {
		current.Close()
		current, err = nil, net.ErrClosed
	}
	if err == nil {
		h.session = current
	}
	h.access.Unlock()
	if err != nil {
		h.logger.Error("dial session: ", err)
	}
	pending.session, pending.err = current, err
	close(pending.done)
}

func (h *Outbound) newSession(ctx context.Context) (*clientSession, error) {
	transports, err := h.newTransports()
	if err != nil {
		return nil, err
	}
	return dialSession(ctx, h.logger, h.publicKey, h.options, transports, h.idleTimeout)
}
