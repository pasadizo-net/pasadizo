//go:build with_quic

package gost

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/netip"
	"time"

	"github.com/pasadizo-net/pasadizo/common/dialer"
	"github.com/pasadizo-net/pasadizo/common/listener"
	aTLS "github.com/pasadizo-net/pasadizo/common/tls"
	"github.com/pasadizo-net/pasadizo/option"
	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

// The defaults of gost's icmp dialer.
const (
	defaultICMPKeepAlivePeriod = 10 * time.Second
	defaultICMPIdleTimeout     = 90 * time.Second
)

var defaultICMPNextProtos = []string{"h3", "quic/v1"}

func (h *Outbound) icmpSessionDialer(ctx context.Context, options option.GostOutboundOptions) (func(ctx context.Context) (session, error), error) {
	if !h.serverAddr.IsIPv4() {
		return nil, E.New("icmp transport: server must be an IPv4 address")
	}
	if options.Detour != "" {
		return nil, E.New("icmp transport: `detour` is not supported, the raw ICMP socket cannot go through another outbound")
	}
	listen, err := icmpListener(ctx, options.DialerOptions)
	if err != nil {
		return nil, err
	}
	var tlsConfig *tls.Config
	if options.TLS != nil && options.TLS.Enabled {
		clientConfig, err := aTLS.NewClientWithOptions(aTLS.ClientOptions{
			Context:       ctx,
			Logger:        h.logger,
			ServerAddress: options.Server,
			Options:       *options.TLS,
		})
		if err != nil {
			return nil, err
		}
		tlsConfig, err = clientConfig.STDConfig()
		if err != nil {
			return nil, err
		}
	} else {
		// A gost node without a certificate presents a self-signed one,
		// and a gost client does not verify it by default. NewOutbound
		// accepts this only with allow_insecure.
		tlsConfig = &tls.Config{
			ServerName:         h.serverAddr.AddrString(),
			InsecureSkipVerify: true,
		}
	}
	if len(tlsConfig.NextProtos) == 0 {
		tlsConfig.NextProtos = defaultICMPNextProtos
	}
	icmpOptions := common.PtrValueOrDefault(options.ICMP)
	quicConfig := &quic.Config{
		KeepAlivePeriod:      time.Duration(icmpOptions.KeepAlivePeriod),
		MaxIdleTimeout:       time.Duration(icmpOptions.IdleTimeout),
		HandshakeIdleTimeout: h.openTimeout,
		Versions:             []quic.Version{quic.Version1, quic.Version2},
	}
	if quicConfig.KeepAlivePeriod <= 0 {
		quicConfig.KeepAlivePeriod = defaultICMPKeepAlivePeriod
	}
	if quicConfig.MaxIdleTimeout <= 0 {
		quicConfig.MaxIdleTimeout = defaultICMPIdleTimeout
	}
	return func(ctx context.Context) (session, error) {
		return h.newICMPSession(ctx, listen, tlsConfig, quicConfig)
	}, nil
}

// icmpListener returns a function that opens the raw ICMP socket with the
// controls of the dial fields, as a direct dialer applies them:
// bind_interface, routing_mark, the automatic interface and default mark of
// the route, inet4_bind_address and netns. Without them the echo requests
// would follow the default route, which a TUN with auto_route points back
// into Pasadizo.
func icmpListener(ctx context.Context, options option.DialerOptions) (func(ctx context.Context) (net.PacketConn, error), error) {
	defaultDialer, err := dialer.NewDefault(ctx, options)
	if err != nil {
		return nil, err
	}
	listenConfig := net.ListenConfig{Control: defaultDialer.ICMPControl()}
	address := netip.IPv4Unspecified()
	if options.Inet4BindAddress != nil {
		address = options.Inet4BindAddress.Build(address)
	}
	return func(ctx context.Context) (net.PacketConn, error) {
		return listener.ListenNetworkNamespace[net.PacketConn](ctx, options.NetNs, func() (net.PacketConn, error) {
			return listenConfig.ListenPacket(ctx, "ip4:icmp", address.String())
		})
	}, nil
}

// newICMPSession opens a QUIC connection to the node over ICMP echo, as
// gost's icmp dialer does. The raw ICMP socket needs CAP_NET_RAW.
func (h *Outbound) newICMPSession(ctx context.Context, listen func(ctx context.Context) (net.PacketConn, error), tlsConfig *tls.Config, quicConfig *quic.Config) (session, error) {
	rawConn, err := listen(ctx)
	if err != nil {
		return nil, E.Cause(err, "listen icmp")
	}
	var identifier [2]byte
	rand.Read(identifier[:])
	id := int(binary.BigEndian.Uint16(identifier[:])%0xFFFF) + 1
	packetConn := newICMPClientConn(rawConn, id)
	remoteAddr := &net.UDPAddr{IP: h.serverAddr.Addr.AsSlice(), Port: id}
	quicConn, err := quic.DialEarly(ctx, packetConn, remoteAddr, tlsConfig, quicConfig)
	if err != nil {
		rawConn.Close()
		return nil, err
	}
	return &quicSession{conn: quicConn, packetConn: rawConn}, nil
}

type quicSession struct {
	conn       *quic.Conn
	packetConn net.PacketConn
}

func (s *quicSession) OpenStream() (net.Conn, error) {
	stream, err := s.conn.OpenStream()
	if err != nil {
		return nil, err
	}
	return &quicStreamConn{
		Stream:     stream,
		localAddr:  s.conn.LocalAddr(),
		remoteAddr: s.conn.RemoteAddr(),
	}, nil
}

func (s *quicSession) IsClosed() bool {
	return s.conn.Context().Err() != nil
}

func (s *quicSession) Close() error {
	err := s.conn.CloseWithError(0, "")
	s.packetConn.Close()
	return err
}

type quicStreamConn struct {
	*quic.Stream
	localAddr  net.Addr
	remoteAddr net.Addr
}

func (c *quicStreamConn) LocalAddr() net.Addr {
	return c.localAddr
}

func (c *quicStreamConn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

// Close closes both directions. Stream.Close only closes the sending one, and
// data the node already sent would hold the flow control window of the
// connection.
func (c *quicStreamConn) Close() error {
	c.Stream.CancelRead(0)
	return c.Stream.Close()
}
