package icmptunnel

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"runtime"

	"github.com/pasadizo-net/pasadizo/adapter"
	"github.com/pasadizo-net/pasadizo/adapter/outbound"
	"github.com/pasadizo-net/pasadizo/common/dialer"
	"github.com/pasadizo-net/pasadizo/common/listener"
	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/pasadizo-net/pasadizo/log"
	"github.com/pasadizo-net/pasadizo/option"
	"github.com/pasadizo-net/pasadizo/transport/icmptunnel"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	socketRaw  = "raw"
	socketPing = "ping"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.ICMPTunnelOutboundOptions](registry, C.TypeICMPTunnel, NewOutbound)
}

var _ adapter.InterfaceUpdateListener = (*Outbound)(nil)

type Outbound struct {
	outbound.Adapter
	logger log.ContextLogger
	client *icmptunnel.Client
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.ICMPTunnelOutboundOptions) (adapter.Outbound, error) {
	server, err := netip.ParseAddr(options.Server)
	if err != nil || !server.Is4() {
		return nil, E.New("server must be an IPv4 address")
	}
	if options.Detour != "" {
		return nil, E.New("`detour` is not supported: the ICMP socket cannot go through another outbound")
	}
	config, err := tunnelConfig(options.ICMPTunnelOptions, logger)
	if err != nil {
		return nil, err
	}
	lanes := options.Lanes
	if lanes == 0 {
		lanes = defaultLanes
	}
	if lanes < 1 || lanes > maxLanes {
		return nil, E.New("lanes must be between 1 and ", maxLanes)
	}
	socket := options.Socket
	if socket == "" {
		socket = socketRaw
		if runtime.GOOS != "linux" {
			socket = socketPing
		}
	}
	switch socket {
	case socketRaw, socketPing:
	default:
		return nil, E.New("unknown socket: ", socket)
	}
	if options.Reverse && socket == socketPing {
		return nil, E.New("reverse needs a raw socket")
	}
	filterReplies := options.Reverse && options.KernelReplies != kernelRepliesKeep && runtime.GOOS == "linux"
	// The ICMP socket gets the controls of the dial fields, as a direct
	// dialer applies them: bind_interface, routing_mark, the automatic
	// interface and default mark of the route, inet4_bind_address and netns.
	// Without them the echo requests would follow the default route, which a
	// TUN with auto_route points back into Pasadizo.
	defaultDialer, err := dialer.NewDefault(ctx, options.DialerOptions)
	if err != nil {
		return nil, err
	}
	bind := netip.IPv4Unspecified()
	if options.Inet4BindAddress != nil {
		bind = options.Inet4BindAddress.Build(bind)
	}
	carrierOptions := icmptunnel.CarrierOptions{
		Reverse: options.Reverse,
		Peer:    server,
		Bind:    bind,
		Control: defaultDialer.ICMPControl(),
		Logger:  logger,
	}
	if filterReplies {
		carrierOptions.Mark = defaultMark
	}
	reverseBase := icmptunnel.IdentBase(options.Password)
	dial := func(ctx context.Context, handler icmptunnel.Handler) (icmptunnel.Carrier, []uint16, error) {
		carrierOptions := carrierOptions
		carrierOptions.Handler = handler
		opened, err := listener.ListenNetworkNamespace(ctx, options.NetNs, func() (carrierWithLanes, error) {
			if socket == socketPing {
				carrierOptions.Idents = icmptunnel.Lanes(randomBase(), lanes)
				carrier, idents, err := icmptunnel.ListenPing(ctx, carrierOptions)
				return carrierWithLanes{carrier, idents}, err
			}
			base := randomBase()
			if options.Reverse {
				// The server knocks on these before the client spoke.
				base = reverseBase
			}
			carrierOptions.Idents = icmptunnel.Lanes(base, lanes)
			carrier, err := icmptunnel.ListenRaw(ctx, carrierOptions)
			if err != nil {
				return carrierWithLanes{}, err
			}
			if !filterReplies {
				return carrierWithLanes{carrier, carrierOptions.Idents}, nil
			}
			// In reverse mode this host receives the echo requests, and its
			// kernel would answer each one.
			filter, err := icmptunnel.NewReplyFilter(filterTable(tag), carrier.Mark())
			if err == nil {
				err = filter.Add([]netip.Addr{server}, 0)
			}
			if err != nil {
				if filter != nil {
					filter.Close()
				}
				carrier.Close()
				return carrierWithLanes{}, E.Cause(err, "kernel_replies: set `keep` and net.ipv4.icmp_echo_ignore_all instead if nftables cannot be used")
			}
			return carrierWithLanes{&filteredCarrier{RawSocket: carrier, filter: filter}, carrierOptions.Idents}, nil
		})
		return opened.carrier, opened.idents, err
	}
	client, err := icmptunnel.NewClient(config, server, dial)
	if err != nil {
		return nil, err
	}
	return &Outbound{
		Adapter: outbound.NewAdapterWithDialerOptions(C.TypeICMPTunnel, tag, []string{N.NetworkTCP}, options.DialerOptions),
		logger:  logger,
		client:  client,
	}, nil
}

type carrierWithLanes struct {
	carrier icmptunnel.Carrier
	idents  []uint16
}

type filteredCarrier struct {
	icmptunnel.RawSocket
	filter *icmptunnel.ReplyFilter
}

func (c *filteredCarrier) Close() error {
	return E.Errors(c.RawSocket.Close(), c.filter.Close())
}

func randomBase() uint16 {
	var random [2]byte
	rand.Read(random[:])
	return 0x1000 + binary.BigEndian.Uint16(random[:])%0xD000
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
	stream, err := h.client.OpenStream(ctx)
	if err != nil {
		return nil, err
	}
	// The destination goes first in the stream, with the first data.
	err = M.SocksaddrSerializer.WriteAddrPort(stream, destination)
	if err != nil {
		stream.Close()
		return nil, err
	}
	return stream, nil
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

func (h *Outbound) InterfaceUpdated(ctx context.Context) {
	h.client.Reset()
}

func (h *Outbound) Close() error {
	return h.client.Close()
}

// filterTable is the name of the nftables table of an inbound or outbound.
func filterTable(tag string) string {
	name := []byte("pasadizo_icmp_")
	for i := 0; i < len(tag) && len(name) < 48; i++ {
		c := tag[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' {
			name = append(name, c)
		} else {
			name = append(name, '_')
		}
	}
	return string(name)
}
