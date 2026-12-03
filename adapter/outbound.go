package adapter

import (
	"context"
	"net/netip"

	"github.com/pasadizo-net/pasadizo/log"
	"github.com/pasadizo-net/pasadizo/option"
	"github.com/sagernet/sing-tun"
	N "github.com/sagernet/sing/common/network"
)

// Note: for proxy protocols, outbound creates early connections by default.

type Outbound interface {
	Type() string
	Tag() string
	Network() []string
	Dependencies() []string
	N.Dialer
}

type OutboundWithPreferredRoutes interface {
	Outbound
	PreferredDomain(metadata *InboundContext, domain string) bool
	PreferredAddress(metadata *InboundContext, address netip.Addr) bool
}

type OutboundWithMultiplex interface {
	Outbound
	MultiplexEnabled() bool
}

type FlowOutbound interface {
	Outbound
	tun.Port
	PreMatchFlow(network string, destination netip.Addr) PreMatchAction
}

type OutboundRegistry interface {
	option.OutboundOptionsRegistry
	CreateOutbound(ctx context.Context, router Router, logger log.ContextLogger, tag string, outboundType string, options any) (Outbound, error)
}

type OutboundManager interface {
	Lifecycle
	Outbounds() []Outbound
	Outbound(tag string) (Outbound, bool)
	Default() Outbound
	Create(ctx context.Context, router Router, logger log.ContextLogger, tag string, outboundType string, options any) error
}

// OutboundConnectionTracker counts the routed connections that each outbound
// instance carries, so that an instance a reload replaced is closed when the
// last of them has ended. TrackConnection counts one connection on every
// outbound of its chain; release ends the count and may be called more than
// once. It returns nil when it counted nothing.
type OutboundConnectionTracker interface {
	TrackConnection(chain ...Outbound) (release func())
}

// OutboundStateInheritor is an outbound that takes over the state of the
// instance of the same tag that a reload replaced, such as the member a group
// selected. InheritState is called after the start stage, before the new
// instance is used.
type OutboundStateInheritor interface {
	InheritState(previous Outbound)
}

type IdleConnectionKeeper interface {
	SetKeepIdleConnections(keep bool)
	CloseIdleConnections()
}

type Referrer interface {
	References() (outbounds []string, dnsServers []string)
}
