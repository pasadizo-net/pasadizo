package route_test

import (
	"context"
	"net/netip"
	"testing"

	box "github.com/pasadizo-net/pasadizo"
	"github.com/pasadizo-net/pasadizo/adapter"
	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/pasadizo-net/pasadizo/include"
	"github.com/pasadizo-net/pasadizo/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// An ICMP flow that the guard refuses stays refused under a bypass rule:
// bypassing it would answer the echo for a destination that the direct
// outbound may not reach.
func TestEgressGuardRefusalSurvivesBypass(t *testing.T) {
	ctx, cancel := context.WithCancel(include.Context(context.Background()))
	t.Cleanup(cancel)
	instance, err := box.New(box.Options{
		Context: ctx,
		Options: option.Options{
			Log:       &option.LogOptions{Disabled: true},
			Outbounds: []option.Outbound{{Type: C.TypeDirect, Tag: "direct", Options: &option.DirectOutboundOptions{}}},
			Route: &option.RouteOptions{
				EgressGuard: &option.EgressGuardOptions{IPCIDR: badoption.Listable[netip.Prefix]{netip.MustParsePrefix("2.144.0.0/14")}},
				Rules: []option.Rule{{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{
					RawDefaultRule: option.RawDefaultRule{Network: badoption.Listable[string]{N.NetworkICMP}},
					RuleAction:     option.RuleAction{Action: C.RuleActionTypeBypass, BypassOptions: option.RouteActionOptions{Outbound: "direct"}},
				}}},
			},
		},
	})
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	t.Cleanup(func() { instance.Close() })

	preMatch := func(destination string) adapter.PreMatchAction {
		return instance.Router().PreMatch(adapter.InboundContext{
			Network:     N.NetworkICMP,
			Source:      M.ParseSocksaddr("192.168.80.10:0"),
			Destination: M.ParseSocksaddr(destination + ":0"),
		}, nil).Action
	}
	require.Equal(t, adapter.PreMatchReject, preMatch("1.1.1.1"))
	require.Equal(t, adapter.PreMatchBypass, preMatch("2.144.0.1"))
}
