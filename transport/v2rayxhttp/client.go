package v2rayxhttp

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pasadizo-net/pasadizo/adapter"
	"github.com/pasadizo-net/pasadizo/common/badhttp"
	"github.com/pasadizo-net/pasadizo/common/tls"
	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/pasadizo-net/pasadizo/option"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/gofrs/uuid/v5"
	"golang.org/x/net/http2"
)

const (
	// The health check of an idle HTTP/2 connection. Without it a connection
	// that died silently keeps its streaming GET requests until the kernel
	// gives up.
	http2PingInterval = 30 * time.Second
	// Idle HTTP/1.1 connections kept for the POST requests of all sessions.
	// The server closes a connection after the same idle time.
	maxIdleConnections = 32
	idleConnTimeout    = 90 * time.Second
	// The longest time a post has to send its body and get its response.
	// Without it a post on a connection that died silently waits for the
	// kernel to give up, about 15 minutes, and holds the uplink; HTTP/1.1 has
	// no health check like the HTTP/2 ping. A post of the largest default size
	// needs about 17 KB/s to finish in time. The GET request has no such
	// limit: its response stays silent as long as the proxied connection does.
	postTimeout = time.Minute
	// The window of the uplink: a post is sent only when fewer than this many
	// posts before it wait for their response. It bounds the memory of a
	// connection and stays far below the 30 posts a server buffers by default.
	// Xray-core does not wait for responses at all; it only spaces the posts
	// with scMinPostsIntervalMs.
	uploadWindow = 4
	// After Close, the time the posts that are written but not yet sent have
	// to reach the server.
	closeLinger = 5 * time.Second
)

var _ adapter.V2RayClientTransport = (*Client)(nil)

type Client struct {
	config      config
	postTimeout time.Duration
	transport   atomic.Pointer[http.Transport]
	requestURL  url.URL
	host        string
	headers     http.Header
	referer     string

	access sync.Mutex
	conns  map[*clientConn]struct{}
}

func NewClient(ctx context.Context, dialer N.Dialer, serverAddr M.Socksaddr, options option.V2RayXHTTPOptions, tlsConfig tls.Config) (*Client, error) {
	config, err := newConfig(options)
	if err != nil {
		return nil, err
	}
	client := &Client{
		config:      config,
		postTimeout: postTimeout,
		headers:     options.Headers.Build(),
		conns:       make(map[*clientConn]struct{}),
	}
	// net/http takes the HTTP version from the ALPN result of each connection,
	// so the server (a CDN) chooses between HTTP/2 and HTTP/1.1. Without TLS
	// the client uses HTTP/1.1, as Xray-core does.
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, N.NetworkTCP, serverAddr)
		},
		ForceAttemptHTTP2:   true,
		DisableCompression:  true,
		MaxIdleConnsPerHost: maxIdleConnections,
		IdleConnTimeout:     idleConnTimeout,
		HTTP2: &http.HTTP2Config{
			SendPingTimeout: http2PingInterval,
		},
	}
	if tlsConfig != nil {
		if len(tlsConfig.NextProtos()) == 0 {
			tlsConfig.SetNextProtos([]string{http2.NextProtoTLS, "http/1.1"})
		}
		tlsDialer := tls.NewDialer(dialer, tlsConfig)
		transport.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return tlsDialer.DialTLSContext(adapter.ContextForMultiplexSession(ctx), serverAddr)
		}
		client.requestURL.Scheme = "https"
	} else {
		client.requestURL.Scheme = "http"
	}
	if options.Host != "" {
		client.host = options.Host
	} else if tlsConfig != nil && tlsConfig.ServerName() != "" {
		serverName := M.ParseSocksaddrHostPort(tlsConfig.ServerName(), 0)
		if serverName.IsIPv6() {
			client.host = "[" + serverName.AddrString() + "]"
		} else {
			client.host = serverName.AddrString()
		}
	} else {
		client.host = serverAddr.String()
	}
	client.transport.Store(transport)
	client.requestURL.Host = serverAddr.String()
	client.requestURL.RawQuery = config.query
	err = badhttp.URLSetPath(&client.requestURL, config.path)
	if err != nil {
		return nil, E.Cause(err, "parse path")
	}
	// Xray-core sends the padding as the query of a Referer that is the URL
	// of the request without the session.
	refererURL := client.requestURL
	refererURL.Host = client.host
	refererURL.RawQuery = ""
	client.referer = refererURL.String() + "?" + paddingQueryKey + "="
	return client, nil
}

func (c *Client) newRequest(ctx context.Context, method string, sessionID string, seq string, payload []byte) (*http.Request, error) {
	requestURL := c.requestURL
	path := c.config.path + sessionID
	if seq != "" {
		path += "/" + seq
	}
	err := badhttp.URLSetPath(&requestURL, path)
	if err != nil {
		return nil, err
	}
	request := &http.Request{
		Method: method,
		URL:    &requestURL,
		Header: c.headers.Clone(),
		Host:   c.host,
	}
	if request.Header == nil {
		request.Header = make(http.Header)
	}
	request.Header.Set(paddingRequestHeader, c.referer+c.config.newPadding())
	if payload != nil {
		request.Body = io.NopCloser(bytes.NewReader(payload))
		request.ContentLength = int64(len(payload))
		// net/http sends the request again on a new connection when an idle
		// connection was closed by the server before the request was written.
		request.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(payload)), nil
		}
	}
	return request.WithContext(ctx), nil
}

func (c *Client) DialContext(ctx context.Context) (net.Conn, error) {
	sessionID, err := uuid.NewV4()
	if err != nil {
		return nil, err
	}
	connCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	conn := newClientConn(c, connCtx, cancel, sessionID.String())
	c.access.Lock()
	c.conns[conn] = struct{}{}
	c.access.Unlock()

	// The dial returns when the connection of the GET request is ready, not
	// when its response arrives: a CDN can hold the response headers back
	// until the server sends data, and the server sends data only after the
	// first POST. Xray-core waits for the same event.
	gotConn := make(chan struct{})
	var gotConnOnce sync.Once
	traceCtx := httptrace.WithClientTrace(connCtx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) {
			gotConnOnce.Do(func() {
				close(gotConn)
			})
		},
	})
	request, err := c.newRequest(traceCtx, http.MethodGet, conn.sessionID, "", nil)
	if err != nil {
		conn.shutdown(err)
		return nil, err
	}
	go conn.download(request)
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancelTimeout context.CancelFunc
		ctx, cancelTimeout = context.WithTimeout(ctx, C.TCPTimeout)
		defer cancelTimeout()
	}
	select {
	case <-gotConn:
	case <-conn.downloadReady:
		if conn.downloadErr != nil {
			conn.shutdown(conn.downloadErr)
			return nil, conn.downloadErr
		}
	case <-ctx.Done():
		conn.shutdown(ctx.Err())
		return nil, ctx.Err()
	}
	go conn.upload()
	return conn, nil
}

func (c *Client) post(ctx context.Context, sessionID string, seq uint64, payload []byte) error {
	ctx, cancel := context.WithTimeout(ctx, c.postTimeout)
	defer cancel()
	request, err := c.newRequest(ctx, http.MethodPost, sessionID, strconv.FormatUint(seq, 10), payload)
	if err != nil {
		return err
	}
	response, err := c.transport.Load().RoundTrip(request)
	if err != nil {
		return err
	}
	// Read the body to its end so that an HTTP/1.1 connection is used again.
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64*1024))
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return E.New("unexpected status: ", response.Status)
	}
	return nil
}

func (c *Client) removeConn(conn *clientConn) {
	c.access.Lock()
	delete(c.conns, conn)
	c.access.Unlock()
}

// Close closes every connection. The client can dial again after it, which
// an outbound does after a change of the network, so the connections that are
// still in use go away with the old transport.
func (c *Client) Close() error {
	c.access.Lock()
	conns := c.conns
	c.conns = make(map[*clientConn]struct{})
	c.access.Unlock()
	for conn := range conns {
		conn.shutdown(net.ErrClosed)
	}
	transport := c.transport.Load()
	c.transport.Store(transport.Clone())
	transport.CloseIdleConnections()
	return nil
}
