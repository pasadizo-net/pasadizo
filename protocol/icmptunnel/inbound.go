package icmptunnel

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"time"

	"github.com/pasadizo-net/pasadizo/adapter"
	"github.com/pasadizo-net/pasadizo/adapter/inbound"
	"github.com/pasadizo-net/pasadizo/common/listener"
	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/pasadizo-net/pasadizo/log"
	"github.com/pasadizo-net/pasadizo/option"
	"github.com/pasadizo-net/pasadizo/transport/icmptunnel"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[option.ICMPTunnelInboundOptions](registry, C.TypeICMPTunnel, NewInbound)
}

type Inbound struct {
	inbound.Adapter
	ctx           context.Context
	router        adapter.ConnectionRouterEx
	logger        log.ContextLogger
	options       option.ICMPTunnelInboundOptions
	bind          netip.Addr
	reversePeers  []netip.Addr
	filterReplies bool
	server        *icmptunnel.Server
	carrier       icmptunnel.RawSocket
	filter        *icmptunnel.ReplyFilter
	done          chan struct{}
}

func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.ICMPTunnelInboundOptions) (adapter.Inbound, error) {
	config, err := tunnelConfig(options.ICMPTunnelOptions, logger)
	if err != nil {
		return nil, err
	}
	bind := netip.IPv4Unspecified()
	if options.Listen != nil {
		bind = options.Listen.Build(bind)
	}
	if !bind.Is4() {
		return nil, E.New("listen must be an IPv4 address")
	}
	if options.ListenPort != 0 {
		return nil, E.New("listen_port has no meaning for ICMP")
	}
	var reversePeers []netip.Addr
	for _, peer := range options.ReversePeers {
		addr, err := netip.ParseAddr(peer)
		if err != nil || !addr.Is4() {
			return nil, E.New("reverse_peers: not an IPv4 address: ", peer)
		}
		reversePeers = append(reversePeers, addr)
	}
	if len(reversePeers) > 0 && !options.Reverse {
		return nil, E.New("reverse_peers needs reverse")
	}
	// The total cap holds for every session together.
	config.Limiter = icmptunnel.NewLimiter(config.MaxRate)
	h := &Inbound{
		Adapter:       inbound.NewAdapter(C.TypeICMPTunnel, tag),
		ctx:           ctx,
		router:        router,
		logger:        logger,
		options:       options,
		bind:          bind,
		reversePeers:  reversePeers,
		filterReplies: !options.Reverse && options.KernelReplies != kernelRepliesKeep && runtime.GOOS == "linux",
		done:          make(chan struct{}),
	}
	h.server, err = icmptunnel.NewServer(config, h.newStream)
	if err != nil {
		return nil, err
	}
	return h, nil
}

func (h *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	// The raw socket honours bind_interface and routing_mark, as the
	// inbound's TCP and UDP listeners do.
	var controlFunc control.Func
	if h.options.BindInterface != "" {
		if h.options.NetNs != "" {
			name := h.options.BindInterface
			controlFunc = func(network, address string, conn syscall.RawConn) error {
				return control.BindToInterface0(nil, conn, network, address, name, -1, true)
			}
		} else {
			networkManager := service.FromContext[adapter.NetworkManager](h.ctx)
			controlFunc = control.BindToInterface(networkManager.InterfaceFinder(), h.options.BindInterface, -1)
		}
	}
	if h.options.RoutingMark != 0 {
		controlFunc = control.Append(controlFunc, control.RoutingMark(uint32(h.options.RoutingMark)))
	}
	carrierOptions := icmptunnel.CarrierOptions{
		Server:  true,
		Reverse: h.options.Reverse,
		Bind:    h.bind,
		Control: controlFunc,
		Handler: h.server.Input,
		Logger:  h.logger,
	}
	if h.filterReplies {
		carrierOptions.Mark = defaultMark
	}
	type opened struct {
		carrier icmptunnel.RawSocket
		filter  *icmptunnel.ReplyFilter
	}
	result, err := listener.ListenNetworkNamespace(h.ctx, h.options.NetNs, func() (opened, error) {
		carrier, err := icmptunnel.ListenRaw(h.ctx, carrierOptions)
		if err != nil {
			return opened{}, err
		}
		if !h.filterReplies {
			return opened{carrier: carrier}, nil
		}
		filter, err := icmptunnel.NewReplyFilter(filterTable(h.Tag()), carrier.Mark())
		if err != nil {
			carrier.Close()
			return opened{}, E.Cause(err, "kernel_replies: set `keep` and net.ipv4.icmp_echo_ignore_all instead if nftables cannot be used")
		}
		return opened{carrier: carrier, filter: filter}, nil
	})
	if err != nil {
		return err
	}
	h.carrier, h.filter = result.carrier, result.filter
	h.server.Start(h.carrier, h.onSession)
	scope.Add(h.Close)
	if h.filter != nil || h.options.Reverse {
		go h.maintain()
	}
	return nil
}

// onSession puts a new client into the reply filter at once, before the
// kernel answers more of its packets.
func (h *Inbound) onSession(peer netip.Addr) {
	if h.filter == nil {
		return
	}
	err := h.filter.Add([]netip.Addr{peer}, peerTimeout)
	if err != nil {
		h.logger.Warn("kernel_replies: ", err)
	}
}

// maintain refreshes the reply filter and, in reverse mode, knocks on the
// clients' lanes.
func (h *Inbound) maintain() {
	ticker := time.NewTicker(knockEvery)
	defer ticker.Stop()
	lastRefresh := time.Now()
	reverseLanes := icmptunnel.Lanes(icmptunnel.IdentBase(h.options.Password), maxLanes)
	for {
		select {
		case <-h.done:
			return
		case <-ticker.C:
		}
		peers := h.server.PeerLanes()
		if h.options.Reverse {
			for peer, idents := range peers {
				_ = h.carrier.Knock(peer, idents)
			}
			for _, peer := range h.reversePeers {
				if _, known := peers[peer]; !known {
					_ = h.carrier.Knock(peer, reverseLanes)
				}
			}
		}
		if h.filter != nil && time.Since(lastRefresh) >= refreshEvery && len(peers) > 0 {
			lastRefresh = time.Now()
			addrs := make([]netip.Addr, 0, len(peers))
			for peer := range peers {
				addrs = append(addrs, peer)
			}
			err := h.filter.Add(addrs, peerTimeout)
			if err != nil {
				h.logger.Warn("kernel_replies: ", err)
			}
		}
	}
}

func (h *Inbound) newStream(stream *icmptunnel.Stream) {
	ctx := log.ContextWithNewID(h.ctx)
	stream.SetReadDeadline(time.Now().Add(destinationTTL))
	destination, err := M.SocksaddrSerializer.ReadAddrPort(stream)
	if err != nil {
		h.logger.DebugContext(ctx, "process stream: read destination: ", err)
		stream.Reset()
		return
	}
	stream.SetReadDeadline(time.Time{})
	var metadata adapter.InboundContext
	metadata.Inbound = h.Tag()
	metadata.InboundType = h.Type()
	//nolint:staticcheck
	metadata.InboundDetour = h.options.Detour
	if addr, ok := netip.AddrFromSlice(stream.RemoteAddr().(*net.IPAddr).IP); ok {
		metadata.Source = M.SocksaddrFrom(addr.Unmap(), 0)
	}
	metadata.Destination = destination.Unwrap()
	h.logger.InfoContext(ctx, "inbound connection from ", metadata.Source, " to ", metadata.Destination)
	h.router.RouteConnectionEx(ctx, stream, metadata, func(error) {
		stream.Close()
	})
}

func (h *Inbound) Close() error {
	select {
	case <-h.done:
		return nil
	default:
	}
	close(h.done)
	var err error
	if h.server != nil {
		err = h.server.Close()
	}
	if h.carrier != nil {
		err = E.Errors(err, h.carrier.Close())
	}
	if h.filter != nil {
		err = E.Errors(err, h.filter.Close())
	}
	return err
}
