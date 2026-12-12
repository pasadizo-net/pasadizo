package hysteria2

import (
	"context"
	"net"

	"github.com/pasadizo-net/pasadizo/common/faketcp"
	"github.com/pasadizo-net/pasadizo/common/listener"
	"github.com/pasadizo-net/pasadizo/option"
	"github.com/sagernet/sing-quic/hysteria2"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// obfsOverhead is what Salamander, and Gecko for a short-header packet, add
// to a QUIC packet.
const obfsOverhead = 8

// fakeTCPEnabled reports whether the options turn fake TCP on.
func fakeTCPEnabled(options *option.Hysteria2FakeTCPOptions) bool {
	return options != nil && options.Enabled
}

// checkFakeTCPPacketSizes refuses packet sizes that do not fit one segment
// in a packet of 1500 bytes. The QUIC packets of the path MTU discovery do
// not need a check: one too large is dropped, as on a path with that MTU.
func checkFakeTCPPacketSizes(initialPacketSize int, obfs *option.Hysteria2Obfs) error {
	overhead := 0
	if obfs != nil {
		overhead = obfsOverhead
	}
	if initialPacketSize > 0 && initialPacketSize+overhead > faketcp.MaxDatagramSize {
		return E.New("fake_tcp: initial_packet_size must be at most ", faketcp.MaxDatagramSize-overhead)
	}
	if obfs != nil && obfs.Type == hysteria2.ObfsTypeGecko && obfs.GeckoOptions.MaxPacketSize > faketcp.MaxDatagramSize {
		return E.New("fake_tcp: obfs.max_packet_size must be at most ", faketcp.MaxDatagramSize)
	}
	return nil
}

func checkFakeTCPOutbound(options option.Hysteria2OutboundOptions) error {
	switch {
	case options.Realm != nil:
		return E.New("fake_tcp conflicts with realm")
	case options.Multipath != nil:
		return E.New("fake_tcp conflicts with multipath")
	case len(options.ServerPorts) > 0:
		return E.New("fake_tcp conflicts with server_ports")
	case options.Detour != "":
		return E.New("fake_tcp needs a direct connection and conflicts with detour")
	case options.NetNs != "":
		return E.New("fake_tcp conflicts with netns")
	case options.TCPFastOpen:
		return E.New("fake_tcp conflicts with tcp_fast_open")
	case options.TCPMultiPath:
		return E.New("fake_tcp conflicts with tcp_multi_path")
	}
	return checkFakeTCPPacketSizes(options.InitialPacketSize, options.Obfs)
}

func checkFakeTCPInbound(options option.Hysteria2InboundOptions) error {
	switch {
	case options.Realm != nil:
		return E.New("fake_tcp conflicts with realm")
	case options.Multipath != nil && options.Multipath.Enabled:
		return E.New("fake_tcp conflicts with multipath")
	case options.NetNs != "":
		return E.New("fake_tcp conflicts with netns")
	case options.TCPFastOpen:
		return E.New("fake_tcp conflicts with tcp_fast_open")
	case options.TCPMultiPath:
		return E.New("fake_tcp conflicts with tcp_multi_path")
	}
	return checkFakeTCPPacketSizes(options.InitialPacketSize, options.Obfs)
}

// fakeTCPDialer opens the UDP socket of the Hysteria2 client as a fake TCP
// connection, through the outbound's own dialer for the handshake.
type fakeTCPDialer struct {
	N.Dialer
	logger logger.ContextLogger
}

func (d *fakeTCPDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if N.NetworkName(network) != N.NetworkUDP {
		return d.Dialer.DialContext(ctx, network, destination)
	}
	return faketcp.Dial(ctx, d.Dialer, destination, d.logger)
}

func (d *fakeTCPDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, E.New("fake_tcp: unconnected packet sockets are not supported")
}

// listenFakeTCP opens the inbound's TCP listener and serves fake TCP on it.
func listenFakeTCP(ctx context.Context, inboundListener *listener.Listener, logger logger.ContextLogger) (net.PacketConn, error) {
	tcpListener, err := inboundListener.ListenTCP()
	if err != nil {
		return nil, err
	}
	return faketcp.Listen(ctx, tcpListener, logger)
}
