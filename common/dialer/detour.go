package dialer

import (
	"context"
	"net"
	"sync"

	"github.com/pasadizo-net/pasadizo/adapter"
	"github.com/pasadizo-net/pasadizo/common/metrics"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type DirectDialer interface {
	IsEmpty() bool
}

type DetourDialer struct {
	outboundManager         adapter.OutboundManager
	detour                  string
	defaultOutbound         bool
	disableEmptyDirectCheck bool
	outbound                adapter.Outbound
	metrics                 *metrics.Registry
	initOnce                sync.Once
	initErr                 error
}

func NewDetour(outboundManager adapter.OutboundManager, detour string, disableEmptyDirectCheck bool) N.Dialer {
	return &DetourDialer{
		outboundManager:         outboundManager,
		detour:                  detour,
		disableEmptyDirectCheck: disableEmptyDirectCheck,
	}
}

func NewDefaultOutboundDetour(outboundManager adapter.OutboundManager) N.Dialer {
	return &DetourDialer{
		outboundManager: outboundManager,
		defaultOutbound: true,
	}
}

func InitializeDetour(dialer N.Dialer) error {
	detourDialer, isDetour := common.Cast[*DetourDialer](dialer)
	if !isDetour {
		return nil
	}
	return common.Error(detourDialer.Dialer())
}

func (d *DetourDialer) Dialer() (N.Dialer, error) {
	return d.detourOutbound()
}

// detourOutbound returns the outbound the detour names now, which is not the
// one it found first when a reload replaced that one.
func (d *DetourDialer) detourOutbound() (adapter.Outbound, error) {
	d.initOnce.Do(d.init)
	if d.initErr != nil {
		return nil, d.initErr
	}
	if d.detour == "" {
		return d.outboundManager.Default(), nil
	}
	if outbound, loaded := d.outboundManager.Outbound(d.detour); loaded {
		return outbound, nil
	}
	return d.outbound, nil
}

func (d *DetourDialer) init() {
	var dialer adapter.Outbound
	if d.detour != "" {
		var loaded bool
		dialer, loaded = d.outboundManager.Outbound(d.detour)
		if !loaded {
			d.initErr = E.New("outbound detour not found: ", d.detour)
			return
		}
	} else {
		dialer = d.outboundManager.Default()
	}
	if !d.defaultOutbound && !d.disableEmptyDirectCheck {
		if directDialer, isDirect := dialer.(DirectDialer); isDirect {
			if directDialer.IsEmpty() {
				d.initErr = E.New("detour to an empty direct outbound makes no sense")
				return
			}
		}
	}
	d.outbound = dialer
}

func (d *DetourDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	outbound, err := d.detourOutbound()
	if err != nil {
		return nil, err
	}
	// A destination error behind this detour is an error of the hop that
	// dialed through it, not of the final destination.
	conn, err := d.metrics.DialContext(ctx, outbound, network, destination)
	if err != nil {
		return nil, adapter.AsServerError(err)
	}
	return conn, nil
}

func (d *DetourDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	outbound, err := d.detourOutbound()
	if err != nil {
		return nil, err
	}
	return d.metrics.ListenPacket(ctx, outbound, destination)
}

func (d *DetourDialer) Upstream() any {
	detour, _ := d.Dialer()
	return detour
}
