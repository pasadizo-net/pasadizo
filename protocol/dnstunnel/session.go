package dnstunnel

// The layers are dnstt's (by David Fifield, CC0 1.0): KCP on the DNS
// messages, a Noise NK channel on KCP, and smux streams on the channel. Each
// stream starts with its destination as a SOCKS address, so one server
// serves every destination.

import (
	"context"
	"encoding/binary"
	"net"
	"time"

	"github.com/pasadizo-net/pasadizo/log"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	defaultIdleTimeout  = 2 * time.Minute
	handshakeTimeout    = 60 * time.Second
	streamHeaderTimeout = 60 * time.Second

	// The client's handshake payload: a version and the largest KCP packet
	// the server may send it.
	handshakeVersion = 1
	handshakeLength  = 3

	// The KCP packet size bounds. A packet larger than the room in a
	// message goes in fragments; one much smaller wastes the message on
	// KCP's 24-byte header.
	minUpstreamMTU   = 96
	minDownstreamMTU = 200
	maxMTU           = 1400
	kcpWindow        = queueSize / 2
)

func newMuxConfig(idleTimeout time.Duration) *smux.Config {
	config := smux.DefaultConfig()
	config.Version = 2
	config.KeepAliveTimeout = idleTimeout
	config.MaxStreamBuffer = 1 << 20
	return config
}

func configureKCP(conn *kcp.UDPSession, mtu int) {
	// Coalesce small writes, and limit the rate by the windows only, as
	// dnstt does: the DNS path, not KCP, sets the pace.
	//nolint:staticcheck // dnstt sets stream mode, deprecated or not.
	conn.SetStreamMode(true)
	conn.SetNoDelay(0, 0, 0, 1)
	conn.SetWindowSize(kcpWindow, kcpWindow)
	conn.SetMtu(mtu)
}

// downstreamMTU is the largest KCP packet that fits an answer of each of the
// record types to the longest query name, at the client's UDP size.
func downstreamMTU(options clientOptions) int {
	longest, _ := options.codec.encode(make([]byte, options.codec.capacity))
	size := minUDPSize
	if options.udpSize > 0 {
		size = int(options.udpSize)
	}
	capacity := maxMTU + downPacketHeader
	for _, recordType := range options.recordTypes {
		capacity = min(capacity, answerCapacity(recordType, longest, size, options.udpSize > 0, options.codec))
	}
	return min(max(capacity-downPacketHeader, minDownstreamMTU), maxMTU)
}

// clientSession is one tunnel from the client: the DNS messages, KCP, Noise
// and smux.
type clientSession struct {
	packetConn *clientConn
	kcpConn    *kcp.UDPSession
	mux        *smux.Session
}

func (s *clientSession) OpenStream() (net.Conn, error) {
	return s.mux.OpenStream()
}

func (s *clientSession) IsClosed() bool {
	return s.mux.IsClosed()
}

func (s *clientSession) Close() error {
	s.mux.Close()
	s.kcpConn.Close()
	return s.packetConn.Close()
}

func dialSession(ctx context.Context, logger log.ContextLogger, publicKey []byte, options clientOptions, transports []resolverTransport, idleTimeout time.Duration) (*clientSession, error) {
	packetConn := newClientConn(context.WithoutCancel(ctx), logger, options, transports)
	kcpConn, err := kcp.NewConn2(tunnelAddr, nil, 0, 0, packetConn)
	if err != nil {
		packetConn.Close()
		return nil, err
	}
	configureKCP(kcpConn, max(packetConn.packetRoom(), minUpstreamMTU))
	type result struct {
		conn net.Conn
		err  error
	}
	done := make(chan result, 1)
	go func() {
		payload := make([]byte, handshakeLength)
		payload[0] = handshakeVersion
		binary.BigEndian.PutUint16(payload[1:], uint16(downstreamMTU(options)))
		conn, err := noiseClient(kcpConn, publicKey, payload)
		done <- result{conn, err}
	}()
	var noiseResult result
	select {
	case noiseResult = <-done:
	case <-ctx.Done():
		noiseResult.err = ctx.Err()
	}
	if noiseResult.err != nil {
		kcpConn.Close()
		packetConn.Close()
		return nil, E.Cause(noiseResult.err, "handshake")
	}
	mux, err := smux.Client(noiseResult.conn, newMuxConfig(idleTimeout))
	if err != nil {
		kcpConn.Close()
		packetConn.Close()
		return nil, err
	}
	return &clientSession{packetConn: packetConn, kcpConn: kcpConn, mux: mux}, nil
}

// openConn opens a stream to destination on the session.
func openConn(stream net.Conn, destination M.Socksaddr) (net.Conn, error) {
	if err := M.SocksaddrSerializer.WriteAddrPort(stream, destination); err != nil {
		stream.Close()
		return nil, err
	}
	return stream, nil
}

// Handler receives the streams of a tunnel server.
type Handler interface {
	NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc)
}

// Service is the server of a DNS tunnel: the authority for its domain.
type Service struct {
	ctx         context.Context
	logger      log.ContextLogger
	privateKey  []byte
	options     serverOptions
	idleTimeout time.Duration
	handler     Handler

	conn     *serverConn
	listener *kcp.Listener
}

// ServiceOptions are the settings of a Service.
type ServiceOptions struct {
	Context     context.Context
	Logger      log.ContextLogger
	Domain      string
	PrivateKey  []byte
	Alphabet    string
	RecordTypes []string
	MaxName     int
	MaxLabel    int
	UDPSize     int
	IdleTimeout time.Duration
	Handler     Handler
}

var allRecordTypes = []dnsmessage.Type{dnsmessage.TypeTXT, dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeCNAME}

func NewService(options ServiceOptions) (*Service, error) {
	if len(options.PrivateKey) != KeyLength {
		return nil, E.New("missing private_key")
	}
	codec, err := newNameCodec(options.Domain, options.Alphabet, options.MaxName, options.MaxLabel)
	if err != nil {
		return nil, err
	}
	recordTypes, err := parseRecordTypes(options.RecordTypes, allRecordTypes)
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
	idleTimeout := options.IdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = defaultIdleTimeout
	}
	return &Service{
		ctx:         options.Context,
		logger:      options.Logger,
		privateKey:  options.PrivateKey,
		options:     serverOptions{codec: codec, recordTypes: recordTypes, udpSize: udpSize},
		idleTimeout: idleTimeout,
		handler:     options.Handler,
	}, nil
}

// Start serves the tunnel on conn, the socket of UDP port 53, and owns conn.
func (s *Service) Start(conn net.PacketConn) error {
	s.conn = newServerConn(s.ctx, s.logger, conn, s.options)
	listener, err := kcp.ServeConn(nil, 0, 0, s.conn)
	if err != nil {
		s.conn.Close()
		return err
	}
	s.listener = listener
	go s.acceptLoop()
	return nil
}

func (s *Service) Close() error {
	if s.listener != nil {
		s.listener.Close()
	}
	if s.conn != nil {
		s.conn.Close()
	}
	return nil
}

func (s *Service) acceptLoop() {
	for {
		conn, err := s.listener.AcceptKCP()
		if err != nil {
			if s.ctx.Err() == nil && !E.IsClosed(err) {
				s.logger.Error("accept: ", err)
			}
			return
		}
		go s.serveSession(conn)
	}
}

func (s *Service) serveSession(conn *kcp.UDPSession) {
	defer conn.Close()
	configureKCP(conn, minDownstreamMTU)
	source := M.SocksaddrFromNet(conn.RemoteAddr())
	conn.SetDeadline(time.Now().Add(handshakeTimeout))
	noiseConn, err := noiseServer(conn, s.privateKey, func(payload []byte) error {
		if len(payload) < handshakeLength || payload[0] != handshakeVersion {
			return E.New("unknown handshake payload")
		}
		mtu := int(binary.BigEndian.Uint16(payload[1:]))
		conn.SetMtu(min(max(mtu, minDownstreamMTU), maxMTU))
		return nil
	})
	if err != nil {
		s.logger.Debug("session from ", source, ": ", err)
		return
	}
	conn.SetDeadline(time.Time{})
	mux, err := smux.Server(noiseConn, newMuxConfig(s.idleTimeout))
	if err != nil {
		return
	}
	defer mux.Close()
	s.logger.Debug("session from ", source)
	for {
		stream, err := mux.AcceptStream()
		if err != nil {
			return
		}
		go s.serveStream(stream, source)
	}
}

func (s *Service) serveStream(stream *smux.Stream, source M.Socksaddr) {
	stream.SetReadDeadline(time.Now().Add(streamHeaderTimeout))
	destination, err := M.SocksaddrSerializer.ReadAddrPort(stream)
	if err != nil {
		stream.Close()
		s.logger.Debug("stream from ", source, ": ", err)
		return
	}
	stream.SetReadDeadline(time.Time{})
	s.handler.NewConnectionEx(s.ctx, stream, source, destination, func(error) {
		stream.Close()
	})
}
