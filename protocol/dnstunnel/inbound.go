package dnstunnel

import (
	"context"
	"net"
	"time"

	"github.com/pasadizo-net/pasadizo/adapter"
	"github.com/pasadizo-net/pasadizo/adapter/inbound"
	"github.com/pasadizo-net/pasadizo/common/listener"
	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/pasadizo-net/pasadizo/log"
	"github.com/pasadizo-net/pasadizo/option"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[option.DNSTunnelInboundOptions](registry, C.TypeDNSTunnel, NewInbound)
}

type Inbound struct {
	inbound.Adapter
	router   adapter.ConnectionRouterEx
	logger   log.ContextLogger
	listener *listener.Listener
	service  *Service
}

func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.DNSTunnelInboundOptions) (adapter.Inbound, error) {
	privateKey, err := DecodeKey(options.PrivateKey)
	if err != nil {
		return nil, E.Cause(err, "private_key")
	}
	if options.ListenPort == 0 {
		options.ListenPort = 53
	}
	h := &Inbound{
		Adapter: inbound.NewAdapter(C.TypeDNSTunnel, tag),
		router:  router,
		logger:  logger,
		listener: listener.New(listener.Options{
			Context: ctx,
			Logger:  logger,
			Listen:  options.ListenOptions,
		}),
	}
	h.service, err = NewService(ServiceOptions{
		Context:     ctx,
		Logger:      logger,
		Domain:      options.Domain,
		PrivateKey:  privateKey,
		Alphabet:    options.Alphabet,
		RecordTypes: options.RecordTypes,
		MaxName:     options.MaxNameLength,
		MaxLabel:    options.MaxLabelLength,
		UDPSize:     int(options.UDPSize),
		IdleTimeout: time.Duration(options.IdleTimeout),
		Handler:     h,
	})
	if err != nil {
		return nil, err
	}
	return h, nil
}

func (h *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	packetConn, err := h.listener.ListenUDP()
	if err != nil {
		return err
	}
	scope.Add(h.listener.Close)
	err = h.service.Start(packetConn)
	if err != nil {
		return err
	}
	scope.Add(h.service.Close)
	return nil
}

func (h *Inbound) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	ctx = log.ContextWithNewID(ctx)
	var metadata adapter.InboundContext
	metadata.Inbound = h.Tag()
	metadata.InboundType = h.Type()
	metadata.Source = source
	metadata.Destination = destination
	h.logger.InfoContext(ctx, "inbound connection from ", source)
	h.logger.InfoContext(ctx, "inbound connection to ", destination)
	h.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}
