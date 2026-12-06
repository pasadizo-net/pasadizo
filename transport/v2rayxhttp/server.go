package v2rayxhttp

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pasadizo-net/pasadizo/adapter"
	"github.com/pasadizo-net/pasadizo/common/badhttp"
	"github.com/pasadizo-net/pasadizo/common/tls"
	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/pasadizo-net/pasadizo/log"
	"github.com/pasadizo-net/pasadizo/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"

	"golang.org/x/net/http2"
)

var _ adapter.V2RayServerTransport = (*Server)(nil)

type Server struct {
	ctx         context.Context
	logger      logger.ContextLogger
	tlsConfig   tls.ServerConfig
	handler     adapter.V2RayServerTransportHandler
	httpServer  *http.Server
	config      config
	host        string
	headers     http.Header
	noSSEHeader bool
	sessionTTL  time.Duration
	// postTimeout is the longest wait for the next bytes of a POST body.
	postTimeout time.Duration
	// The limits of the sessions that have POST requests but no GET request:
	// no inner protocol has checked their bytes yet.
	maxUnconnectedSessions int
	maxUnconnectedBytes    int
	closed                 chan struct{}
	closeOnce              sync.Once

	access   sync.Mutex
	sessions map[string]*serverSession
	// unconnected and unconnectedBytes count the sessions without a GET
	// request and the bytes of the posts they hold.
	unconnected      int
	unconnectedBytes int
}

type serverSession struct {
	queue *uploadQueue
	// connected, unconnectedBytes and expire are guarded by Server.access.
	connected        bool
	unconnectedBytes int
	expire           *time.Timer
}

var (
	errSessionConnected        = E.New("session is already connected")
	errTooManySessions         = E.New("too many sessions without a GET request")
	errTooManyUnconnectedBytes = E.New("too many bytes buffered in sessions without a GET request")
)

func NewServer(ctx context.Context, logger logger.ContextLogger, options option.V2RayXHTTPOptions, tlsConfig tls.ServerConfig, handler adapter.V2RayServerTransportHandler) (*Server, error) {
	config, err := newConfig(options)
	if err != nil {
		return nil, err
	}
	server := &Server{
		ctx:         ctx,
		logger:      logger,
		tlsConfig:   tlsConfig,
		handler:     handler,
		config:      config,
		host:        options.Host,
		headers:     options.Headers.Build(),
		noSSEHeader: options.NoSSEHeader,
		sessionTTL:  sessionTTL,
		postTimeout: C.TCPTimeout,

		maxUnconnectedSessions: maxUnconnectedSessions,
		maxUnconnectedBytes:    maxUnconnectedBytes,
		closed:                 make(chan struct{}),
		sessions:               make(map[string]*serverSession),
	}
	// A CDN or a reverse proxy can send HTTP/1.1 or HTTP/2 without TLS to the
	// origin, and a TLS connection of sing is not a *tls.Conn, so net/http
	// finds HTTP/2 by the connection preface.
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	protocols.SetUnencryptedHTTP2(true)
	server.httpServer = &http.Server{
		Handler:           server,
		ReadHeaderTimeout: C.TCPTimeout,
		// No ReadTimeout: on HTTP/1.1 it would also end the streaming GET
		// requests. serveUpload sets the deadline of each POST body.
		IdleTimeout:    idleConnTimeout,
		MaxHeaderBytes: http.DefaultMaxHeaderBytes,
		Protocols:      protocols,
		BaseContext: func(net.Listener) context.Context {
			return ctx
		},
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return log.ContextWithNewID(ctx)
		},
	}
	return server, nil
}

func (s *Server) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if s.host != "" && !sameHost(request.Host, s.host) {
		s.invalidRequest(writer, request, http.StatusNotFound, E.New("bad host: ", request.Host))
		return
	}
	if !strings.HasPrefix(request.URL.Path, s.config.path) {
		s.invalidRequest(writer, request, http.StatusNotFound, E.New("bad path: ", request.URL.Path))
		return
	}
	for key, values := range s.headers {
		for _, value := range values {
			writer.Header().Set(key, value)
		}
	}
	writer.Header().Set(paddingResponseHeader, s.config.newPadding())
	if padding := requestPadding(request); !s.config.validPadding(padding) {
		s.invalidRequest(writer, request, http.StatusBadRequest, E.New("bad padding length: ", len(padding)))
		return
	}
	sessionID, seq, hasSeq := strings.Cut(request.URL.Path[len(s.config.path):], "/")
	if sessionID == "" || len(sessionID) > maxSessionIDLength || strings.Contains(seq, "/") {
		s.invalidRequest(writer, request, http.StatusBadRequest, E.New("bad session path: ", request.URL.Path))
		return
	}
	switch {
	case request.Method == http.MethodGet && !hasSeq:
		s.serveDownload(writer, request, sessionID)
	case request.Method == http.MethodPost && hasSeq:
		s.serveUpload(writer, request, sessionID, seq)
	case request.Method == http.MethodPost:
		s.invalidRequest(writer, request, http.StatusBadRequest, E.New("stream-up mode is not supported"))
	default:
		s.invalidRequest(writer, request, http.StatusMethodNotAllowed, E.New("bad method: ", request.Method))
	}
}

// uploadSession returns the session with this id and creates it when there
// is none: the first POST of a session can arrive before its GET.
func (s *Server) uploadSession(sessionID string) (*serverSession, error) {
	s.access.Lock()
	defer s.access.Unlock()
	select {
	case <-s.closed:
		return nil, net.ErrClosed
	default:
	}
	session, loaded := s.sessions[sessionID]
	if loaded {
		return session, nil
	}
	if s.unconnected >= s.maxUnconnectedSessions {
		return nil, errTooManySessions
	}
	return s.newSessionLocked(sessionID), nil
}

// downloadSession returns the session with this id, created when there is
// none, and marks it connected.
func (s *Server) downloadSession(sessionID string) (*serverSession, error) {
	s.access.Lock()
	defer s.access.Unlock()
	select {
	case <-s.closed:
		return nil, net.ErrClosed
	default:
	}
	session, loaded := s.sessions[sessionID]
	if !loaded {
		session = s.newSessionLocked(sessionID)
	}
	if session.connected {
		return nil, errSessionConnected
	}
	session.connected = true
	s.unconnected--
	s.unconnectedBytes -= session.unconnectedBytes
	session.unconnectedBytes = 0
	return session, nil
}

func (s *Server) newSessionLocked(sessionID string) *serverSession {
	session := &serverSession{
		queue: newUploadQueue(s.config.maxBufferedPosts),
	}
	session.expire = time.AfterFunc(s.sessionTTL, func() {
		s.access.Lock()
		expired := !session.connected && s.sessions[sessionID] == session
		if expired {
			s.deleteSessionLocked(sessionID, session)
		}
		s.access.Unlock()
		if expired {
			session.queue.close(E.New("session expired"))
		}
	})
	s.sessions[sessionID] = session
	s.unconnected++
	return session
}

func (s *Server) deleteSessionLocked(sessionID string, session *serverSession) {
	if s.sessions[sessionID] != session {
		return
	}
	delete(s.sessions, sessionID)
	if !session.connected {
		s.unconnected--
		s.unconnectedBytes -= session.unconnectedBytes
		session.unconnectedBytes = 0
	}
}

// chargeUpload counts the bytes of a post against the limit of the sessions
// without a GET request. A connected session is not limited here: its reader
// is the inner protocol, which checks the bytes and drains the queue.
func (s *Server) chargeUpload(sessionID string, session *serverSession, size int) error {
	s.access.Lock()
	defer s.access.Unlock()
	if session.connected || s.sessions[sessionID] != session {
		// A session that is gone fails in push.
		return nil
	}
	if s.unconnectedBytes+size > s.maxUnconnectedBytes {
		return errTooManyUnconnectedBytes
	}
	s.unconnectedBytes += size
	session.unconnectedBytes += size
	return nil
}

func (s *Server) removeSession(sessionID string, session *serverSession, err error) {
	s.access.Lock()
	s.deleteSessionLocked(sessionID, session)
	s.access.Unlock()
	session.expire.Stop()
	session.queue.close(err)
}

func (s *Server) serveUpload(writer http.ResponseWriter, request *http.Request, sessionID string, seqString string) {
	seq, err := strconv.ParseUint(seqString, 10, 64)
	if err != nil {
		s.invalidRequest(writer, request, http.StatusBadRequest, E.New("bad sequence number: ", seqString))
		return
	}
	maxBytes := int64(s.config.maxEachPostBytes.To)
	if request.ContentLength > maxBytes {
		s.invalidRequest(writer, request, http.StatusRequestEntityTooLarge, E.New("request body too large: ", request.ContentLength))
		return
	}
	session, err := s.uploadSession(sessionID)
	if err == errTooManySessions {
		s.invalidRequest(writer, request, http.StatusServiceUnavailable, err)
		return
	} else if err != nil {
		s.invalidRequest(writer, request, http.StatusInternalServerError, err)
		return
	}
	err = session.queue.admit(request.Context(), seq)
	if err == errDuplicatePost {
		writer.WriteHeader(http.StatusOK)
		return
	} else if err != nil {
		s.invalidRequest(writer, request, http.StatusInternalServerError, E.Cause(err, "upload ", seq))
		return
	}
	payload, err := s.readPost(writer, request, maxBytes)
	if err != nil {
		s.invalidRequest(writer, request, http.StatusBadRequest, E.Cause(err, "read request"))
		return
	}
	if int64(len(payload)) > maxBytes {
		s.invalidRequest(writer, request, http.StatusRequestEntityTooLarge, E.New("request body too large"))
		return
	}
	err = s.chargeUpload(sessionID, session, len(payload))
	if err != nil {
		s.invalidRequest(writer, request, http.StatusServiceUnavailable, err)
		return
	}
	err = session.queue.push(seq, payload)
	if err != nil {
		s.invalidRequest(writer, request, http.StatusInternalServerError, E.Cause(err, "upload ", seq))
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusOK)
}

// readPost reads a POST body as its bytes arrive, at most maxBytes+1 of them.
// The declared Content-Length does not size the buffer: a peer that declares a
// large body and sends nothing must not make the server allocate it. The read
// fails when no bytes arrive for postTimeout.
func (s *Server) readPost(writer http.ResponseWriter, request *http.Request, maxBytes int64) ([]byte, error) {
	controller := http.NewResponseController(writer)
	payload, err := io.ReadAll(io.LimitReader(&postReader{
		body:       request.Body,
		controller: controller,
		timeout:    s.postTimeout,
	}, maxBytes+1))
	if err != nil {
		// The deadline stays: net/http reads the rest of a short body before
		// it answers, which must not wait for a peer that stopped sending.
		return nil, err
	}
	return payload, controller.SetReadDeadline(time.Time{})
}

// postReader moves the read deadline of a request forward before each read.
type postReader struct {
	body       io.Reader
	controller *http.ResponseController
	timeout    time.Duration
}

func (r *postReader) Read(p []byte) (int, error) {
	err := r.controller.SetReadDeadline(time.Now().Add(r.timeout))
	if err != nil {
		return 0, err
	}
	return r.body.Read(p)
}

func (s *Server) serveDownload(writer http.ResponseWriter, request *http.Request, sessionID string) {
	session, err := s.downloadSession(sessionID)
	if err == errSessionConnected {
		s.invalidRequest(writer, request, http.StatusConflict, err)
		return
	} else if err != nil {
		s.invalidRequest(writer, request, http.StatusInternalServerError, err)
		return
	}
	session.expire.Stop()
	// The session lives as long as this request.
	defer s.removeSession(sessionID, session, nil)

	// These three headers are what Xray-core sends to keep a reverse proxy or
	// a CDN from buffering or caching the response: nginx and Apache read
	// X-Accel-Buffering, and a server-sent event stream is not buffered.
	writer.Header().Set("X-Accel-Buffering", "no")
	writer.Header().Set("Cache-Control", "no-store")
	if !s.noSSEHeader {
		writer.Header().Set("Content-Type", "text/event-stream")
	}
	writer.WriteHeader(http.StatusOK)
	controller := http.NewResponseController(writer)
	err = controller.Flush()
	if err != nil {
		s.logger.ErrorContext(request.Context(), E.Cause(err, "process connection from ", request.RemoteAddr, ": flush response"))
		return
	}
	source := badhttp.SourceAddress(request)
	conn := &serverConn{
		queue:      session.queue,
		writer:     writer,
		controller: controller,
		source:     source,
		closed:     make(chan struct{}),
	}
	defer conn.finish()
	done := make(chan struct{})
	ctx := log.ContextWithNewID(request.Context())
	s.handler.NewConnectionEx(ctx, conn, source, M.Socksaddr{}, N.OnceClose(func(it error) {
		close(done)
	}))
	select {
	case <-done:
	case <-conn.closed:
	case <-request.Context().Done():
	case <-s.closed:
	}
	// The reader takes the posts that are already in order, then the end of
	// the stream.
	session.queue.close(nil)
}

func (s *Server) invalidRequest(writer http.ResponseWriter, request *http.Request, statusCode int, err error) {
	if statusCode > 0 {
		writer.WriteHeader(statusCode)
	}
	s.logger.ErrorContext(request.Context(), E.Cause(err, "process connection from ", request.RemoteAddr))
}

func (s *Server) Network() []string {
	return []string{N.NetworkTCP}
}

func (s *Server) Serve(listener net.Listener) error {
	if s.tlsConfig != nil {
		if len(s.tlsConfig.NextProtos()) == 0 {
			s.tlsConfig.SetNextProtos([]string{http2.NextProtoTLS, "http/1.1"})
		}
		listener = aTLS.NewListener(listener, s.tlsConfig)
	}
	return s.httpServer.Serve(listener)
}

func (s *Server) ServePacket(listener net.PacketConn) error {
	return os.ErrInvalid
}

func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		s.access.Lock()
		close(s.closed)
		sessions := s.sessions
		s.sessions = make(map[string]*serverSession)
		s.unconnected = 0
		s.unconnectedBytes = 0
		s.access.Unlock()
		for _, session := range sessions {
			session.expire.Stop()
			session.queue.close(net.ErrClosed)
		}
	})
	return common.Close(common.PtrOrNil(s.httpServer))
}

// serverConn is the server side of a session: it reads the ordered POST bodies
// and writes to the response of the GET request.
type serverConn struct {
	queue      *uploadQueue
	writer     http.ResponseWriter
	controller *http.ResponseController
	source     M.Socksaddr
	closeOnce  sync.Once
	closed     chan struct{}

	writeAccess sync.Mutex
	finished    bool
}

func (c *serverConn) Read(b []byte) (n int, err error) {
	return c.queue.Read(b)
}

func (c *serverConn) Write(b []byte) (n int, err error) {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	if c.finished {
		return 0, net.ErrClosed
	}
	n, err = c.writer.Write(b)
	if err != nil {
		return n, err
	}
	// The peer must see each write at once: the stream has no other framing.
	return n, c.controller.Flush()
}

func (c *serverConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		c.queue.close(net.ErrClosed)
	})
	return nil
}

// finish runs before ServeHTTP returns, after which the response writer must
// not be used. It refuses new writes. A Write that still waits for the peer is
// stopped with a deadline; without one the deadline stays unset, because it
// would turn the clean end of the response into a reset of the stream.
func (c *serverConn) finish() {
	c.Close()
	if !c.writeAccess.TryLock() {
		_ = c.controller.SetWriteDeadline(time.Now())
		c.writeAccess.Lock()
	}
	c.finished = true
	c.writeAccess.Unlock()
}

func (c *serverConn) LocalAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *serverConn) RemoteAddr() net.Addr {
	return c.source
}

func (c *serverConn) SetDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *serverConn) SetReadDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *serverConn) SetWriteDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *serverConn) NeedAdditionalReadDeadline() bool {
	return true
}
