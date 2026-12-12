package dnstunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pasadizo-net/pasadizo/common/tls"
	"github.com/pasadizo-net/pasadizo/dns/transport"
	"github.com/pasadizo-net/pasadizo/log"
	"github.com/pasadizo-net/pasadizo/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/net/http2"
)

const (
	// resolverQueueSize bounds the queries waiting for a resolver; a query
	// that finds the queue full is lost.
	resolverQueueSize = 64
	// dohWorkers is the number of DoH requests in flight per resolver.
	dohWorkers     = 16
	maxMessageSize = 65535
	redialDelay    = time.Second
	dialTimeout    = 15 * time.Second
	dohMimeType    = "application/dns-message"
)

// resolverTransport carries queries to one resolver and hands its answers to
// the function given to start.
type resolverTransport interface {
	name() string
	start(ctx context.Context, onResponse func([]byte))
	// send queues a query and reports false when the queue is full.
	send(query []byte) bool
	// reset closes the socket or the connection, so the next query goes on
	// a new one.
	reset()
	close()
}

// newResolverTransport parses a resolver of the form udp://host[:port],
// tcp://host[:port], tls://host[:port], https://host[:port][/path] or
// host[:port], which is UDP.
func newResolverTransport(ctx context.Context, logger log.ContextLogger, dialer N.Dialer, address string, tlsOptions *option.OutboundTLSOptions) (resolverTransport, error) {
	scheme := "udp"
	rest := address
	if before, after, found := strings.Cut(address, "://"); found {
		scheme, rest = strings.ToLower(before), after
	}
	switch scheme {
	case "udp", "tcp", "tls":
		defaultPort := uint16(53)
		if scheme == "tls" {
			defaultPort = 853
		}
		server, err := parseHostPort(rest, defaultPort)
		if err != nil {
			return nil, E.Cause(err, "resolver ", address)
		}
		base := &streamBase{label: scheme + "://" + server.String(), queue: make(chan []byte, resolverQueueSize), logger: logger}
		switch scheme {
		case "udp":
			return &udpResolver{streamBase: base, dialer: dialer, server: server}, nil
		case "tcp":
			return &tcpResolver{streamBase: base, dialer: dialer, server: server}, nil
		default:
			tlsConfig, err := newTLSConfig(ctx, logger, server, tlsOptions, false)
			if err != nil {
				return nil, E.Cause(err, "resolver ", address)
			}
			return &tcpResolver{streamBase: base, dialer: tls.NewDialer(dialer, tlsConfig), server: server}, nil
		}
	case "https":
		parsed, err := url.Parse(address)
		if err != nil {
			return nil, E.Cause(err, "resolver ", address)
		}
		server, err := parseHostPort(parsed.Host, 443)
		if err != nil {
			return nil, E.Cause(err, "resolver ", address)
		}
		if parsed.Path == "" {
			parsed.Path = "/dns-query"
		}
		tlsConfig, err := newTLSConfig(ctx, logger, server, tlsOptions, true)
		if err != nil {
			return nil, E.Cause(err, "resolver ", address)
		}
		return &dohResolver{
			streamBase: &streamBase{label: parsed.String(), queue: make(chan []byte, resolverQueueSize), logger: logger},
			url:        parsed.String(),
			transport:  transport.NewHTTPSTransportWrapper(tls.NewDialer(dialer, tlsConfig), server, new(atomic.Bool)),
		}, nil
	}
	return nil, E.New("resolver ", address, ": unknown scheme ", scheme, "; use udp, tcp, tls or https")
}

// resolverIsDomain reports whether a resolver is given by a domain name.
func resolverIsDomain(address string) bool {
	rest := address
	if before, after, found := strings.Cut(address, "://"); found {
		rest = after
		if strings.EqualFold(before, "https") {
			if parsed, err := url.Parse(address); err == nil {
				rest = parsed.Host
			}
		}
	}
	server, err := parseHostPort(rest, 53)
	return err == nil && !server.IsIP()
}

func parseHostPort(hostPort string, defaultPort uint16) (M.Socksaddr, error) {
	host, portString, err := net.SplitHostPort(hostPort)
	if err != nil {
		host, portString = strings.Trim(hostPort, "[]"), ""
	}
	port := defaultPort
	if portString != "" {
		value, err := strconv.ParseUint(portString, 10, 16)
		if err != nil {
			return M.Socksaddr{}, E.Cause(err, "port")
		}
		port = uint16(value)
	}
	server := M.ParseSocksaddrHostPort(host, port)
	if !server.IsValid() {
		return M.Socksaddr{}, E.New("invalid address: ", hostPort)
	}
	return server, nil
}

func newTLSConfig(ctx context.Context, logger log.ContextLogger, server M.Socksaddr, options *option.OutboundTLSOptions, http bool) (tls.Config, error) {
	tlsOptions := common.PtrValueOrDefault(options)
	tlsOptions.Enabled = true
	config, err := tls.NewClientWithOptions(tls.ClientOptions{
		Context:       ctx,
		Logger:        logger,
		ServerAddress: server.AddrString(),
		Options:       tlsOptions,
	})
	if err != nil {
		return nil, err
	}
	if http && len(config.NextProtos()) == 0 {
		config.SetNextProtos([]string{http2.NextProtoTLS, "http/1.1"})
	}
	return config, nil
}

// streamBase holds what every transport has: the queue, the logger and the
// connection in use, if any.
type streamBase struct {
	label  string
	queue  chan []byte
	logger log.ContextLogger
	ctx    context.Context

	connAccess sync.Mutex
	conn       net.Conn
}

func (b *streamBase) name() string { return b.label }

func (b *streamBase) setConn(conn net.Conn) {
	b.connAccess.Lock()
	b.conn = conn
	b.connAccess.Unlock()
}

func (b *streamBase) reset() {
	b.connAccess.Lock()
	conn := b.conn
	b.connAccess.Unlock()
	if conn != nil {
		conn.Close()
	}
}

func (b *streamBase) send(query []byte) bool {
	select {
	case b.queue <- query:
		return true
	default:
		return false
	}
}

func (b *streamBase) close() {}

// wait sleeps for d or until the context ends, and reports whether the
// context is still live.
func (b *streamBase) wait(d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-b.ctx.Done():
		return false
	}
}

// udpResolver sends each query in a datagram of one connected socket, which
// is dialed again after an error.
type udpResolver struct {
	*streamBase
	dialer N.Dialer
	server M.Socksaddr
}

func (r *udpResolver) start(ctx context.Context, onResponse func([]byte)) {
	r.ctx = ctx
	go r.loop(onResponse)
}

func (r *udpResolver) loop(onResponse func([]byte)) {
	for r.ctx.Err() == nil {
		dialCtx, cancel := context.WithTimeout(r.ctx, dialTimeout)
		conn, err := r.dialer.DialContext(dialCtx, N.NetworkUDP, r.server)
		cancel()
		if err != nil {
			r.logger.Debug("resolver ", r.label, ": ", err)
			if !r.wait(redialDelay) {
				return
			}
			continue
		}
		r.setConn(conn)
		r.serve(conn, onResponse)
		r.setConn(nil)
		conn.Close()
	}
}

func (r *udpResolver) serve(conn net.Conn, onResponse func([]byte)) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		buffer := make([]byte, maxMessageSize)
		for {
			n, err := conn.Read(buffer)
			if err != nil {
				return
			}
			onResponse(buffer[:n])
		}
	}()
	for {
		select {
		case query := <-r.queue:
			if _, err := conn.Write(query); err != nil {
				r.logger.Debug("resolver ", r.label, ": ", err)
				return
			}
		case <-done:
			return
		case <-r.ctx.Done():
			conn.Close()
			<-done
			return
		}
	}
}

// tcpResolver sends queries over one TCP or TLS connection, each with a
// two-byte length (RFC 7766 and RFC 7858), without waiting for answers.
type tcpResolver struct {
	*streamBase
	dialer N.Dialer
	server M.Socksaddr
}

func (r *tcpResolver) start(ctx context.Context, onResponse func([]byte)) {
	r.ctx = ctx
	go r.loop(onResponse)
}

func (r *tcpResolver) loop(onResponse func([]byte)) {
	for r.ctx.Err() == nil {
		// Dial only when there is a query to send.
		var first []byte
		select {
		case first = <-r.queue:
		case <-r.ctx.Done():
			return
		}
		dialCtx, cancel := context.WithTimeout(r.ctx, dialTimeout)
		conn, err := r.dialer.DialContext(dialCtx, N.NetworkTCP, r.server)
		cancel()
		if err != nil {
			r.logger.Debug("resolver ", r.label, ": ", err)
			if !r.wait(redialDelay) {
				return
			}
			continue
		}
		r.setConn(conn)
		r.serve(conn, first, onResponse)
		r.setConn(nil)
		conn.Close()
	}
}

func (r *tcpResolver) serve(conn net.Conn, first []byte, onResponse func([]byte)) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		var length [2]byte
		for {
			if _, err := io.ReadFull(conn, length[:]); err != nil {
				return
			}
			response := make([]byte, binary.BigEndian.Uint16(length[:]))
			if _, err := io.ReadFull(conn, response); err != nil {
				return
			}
			onResponse(response)
		}
	}()
	query := first
	for {
		message := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(query)), uint16(len(query)))
		if _, err := conn.Write(append(message, query...)); err != nil {
			r.logger.Debug("resolver ", r.label, ": ", err)
			return
		}
		select {
		case query = <-r.queue:
		case <-done:
			return
		case <-r.ctx.Done():
			conn.Close()
			<-done
			return
		}
	}
}

// dohResolver posts each query to a DoH server (RFC 8484), with a few
// requests in flight.
type dohResolver struct {
	*streamBase
	url       string
	transport *transport.HTTPSTransportWrapper
}

func (r *dohResolver) start(ctx context.Context, onResponse func([]byte)) {
	r.ctx = ctx
	var wait sync.WaitGroup
	for range dohWorkers {
		wait.Go(func() {
			for {
				select {
				case query := <-r.queue:
					r.exchange(query, onResponse)
				case <-ctx.Done():
					return
				}
			}
		})
	}
	go func() {
		wait.Wait()
		r.transport.Close()
	}()
}

// reset drops the idle connections; requests in flight keep theirs.
func (r *dohResolver) reset() {
	r.transport.CloseIdleConnections()
}

func (r *dohResolver) exchange(query []byte, onResponse func([]byte)) {
	ctx, cancel := context.WithTimeout(r.ctx, dialTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, r.url, bytes.NewReader(query))
	if err != nil {
		return
	}
	request.Header.Set("Content-Type", dohMimeType)
	request.Header.Set("Accept", dohMimeType)
	response, err := r.transport.RoundTrip(request)
	if err != nil {
		r.logger.Debug("resolver ", r.label, ": ", err)
		return
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		r.logger.Debug("resolver ", r.label, ": ", response.Status)
		return
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxMessageSize))
	if err != nil {
		return
	}
	onResponse(body)
}
