package hysteria2

import (
	"context"
	"net"
	"testing"

	"github.com/pasadizo-net/pasadizo/common/faketcp"
	"github.com/pasadizo-net/pasadizo/option"
	"github.com/sagernet/sing-quic/hysteria2"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestCheckFakeTCPOutbound(t *testing.T) {
	t.Parallel()
	valid := option.Hysteria2OutboundOptions{FakeTCP: &option.Hysteria2FakeTCPOptions{Enabled: true}}
	require.NoError(t, checkFakeTCPOutbound(valid))

	conflicts := map[string]func(*option.Hysteria2OutboundOptions){
		"realm":          func(o *option.Hysteria2OutboundOptions) { o.Realm = &option.Hysteria2Realm{} },
		"multipath":      func(o *option.Hysteria2OutboundOptions) { o.Multipath = &option.Hysteria2OutboundMultipath{} },
		"server_ports":   func(o *option.Hysteria2OutboundOptions) { o.ServerPorts = []string{"1000:2000"} },
		"detour":         func(o *option.Hysteria2OutboundOptions) { o.Detour = "other" },
		"netns":          func(o *option.Hysteria2OutboundOptions) { o.NetNs = "ns" },
		"tcp_fast_open":  func(o *option.Hysteria2OutboundOptions) { o.TCPFastOpen = true },
		"tcp_multi_path": func(o *option.Hysteria2OutboundOptions) { o.TCPMultiPath = true },
		"initial_packet_size": func(o *option.Hysteria2OutboundOptions) {
			o.InitialPacketSize = faketcp.MaxDatagramSize + 1
		},
		"initial_packet_size with obfs": func(o *option.Hysteria2OutboundOptions) {
			o.InitialPacketSize = faketcp.MaxDatagramSize
			o.Obfs = &option.Hysteria2Obfs{Type: hysteria2.ObfsTypeSalamander}
		},
		"gecko max_packet_size": func(o *option.Hysteria2OutboundOptions) {
			o.Obfs = &option.Hysteria2Obfs{Type: hysteria2.ObfsTypeGecko}
			o.Obfs.GeckoOptions.MaxPacketSize = faketcp.MaxDatagramSize + 1
		},
	}
	for name, conflict := range conflicts {
		options := valid
		conflict(&options)
		require.Error(t, checkFakeTCPOutbound(options), name)
	}

	sizes := valid
	sizes.InitialPacketSize = faketcp.MaxDatagramSize - obfsOverhead
	sizes.Obfs = &option.Hysteria2Obfs{Type: hysteria2.ObfsTypeGecko}
	sizes.Obfs.GeckoOptions.MaxPacketSize = faketcp.MaxDatagramSize
	require.NoError(t, checkFakeTCPOutbound(sizes))
}

func TestCheckFakeTCPInbound(t *testing.T) {
	t.Parallel()
	valid := option.Hysteria2InboundOptions{FakeTCP: &option.Hysteria2FakeTCPOptions{Enabled: true}}
	require.NoError(t, checkFakeTCPInbound(valid))
	// A multipath option that is off does not conflict.
	valid.Multipath = &option.Hysteria2InboundMultipath{}
	require.NoError(t, checkFakeTCPInbound(valid))

	conflicts := map[string]func(*option.Hysteria2InboundOptions){
		"realm": func(o *option.Hysteria2InboundOptions) { o.Realm = &option.Hysteria2InboundRealm{} },
		"multipath": func(o *option.Hysteria2InboundOptions) {
			o.Multipath = &option.Hysteria2InboundMultipath{Enabled: true}
		},
		"netns":          func(o *option.Hysteria2InboundOptions) { o.NetNs = "ns" },
		"tcp_fast_open":  func(o *option.Hysteria2InboundOptions) { o.TCPFastOpen = true },
		"tcp_multi_path": func(o *option.Hysteria2InboundOptions) { o.TCPMultiPath = true },
		"initial_packet_size": func(o *option.Hysteria2InboundOptions) {
			o.InitialPacketSize = faketcp.MaxDatagramSize + 1
		},
	}
	for name, conflict := range conflicts {
		options := valid
		conflict(&options)
		require.Error(t, checkFakeTCPInbound(options), name)
	}
}

type recordingDialer struct {
	N.Dialer
	network string
}

func (d *recordingDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.network = network
	return nil, context.Canceled
}

// TestFakeTCPDialerPassesTCP checks that the dialer leaves a TCP dial (the
// realm's HTTP client, for example) to the outbound's own dialer.
func TestFakeTCPDialerPassesTCP(t *testing.T) {
	t.Parallel()
	inner := &recordingDialer{}
	dialer := &fakeTCPDialer{Dialer: inner}
	_, err := dialer.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("192.0.2.1:443"))
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, N.NetworkTCP, inner.network)
	_, err = dialer.ListenPacket(context.Background(), M.ParseSocksaddr("192.0.2.1:443"))
	require.Error(t, err)
}
