package icmptunnel_test

import (
	"context"
	"net/netip"
	"testing"

	box "github.com/pasadizo-net/pasadizo"
	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/pasadizo-net/pasadizo/include"
	"github.com/pasadizo-net/pasadizo/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

func newBox(t *testing.T, options option.Options) error {
	t.Helper()
	ctx, cancel := context.WithCancel(include.Context(context.Background()))
	t.Cleanup(cancel)
	options.Log = &option.LogOptions{Disabled: true}
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err == nil {
		instance.Close()
	}
	return err
}

func outbound(options option.ICMPTunnelOutboundOptions) option.Options {
	return option.Options{Outbounds: []option.Outbound{
		{Type: C.TypeDirect, Tag: "direct", Options: &option.DirectOutboundOptions{}},
		{Type: C.TypeICMPTunnel, Tag: "icmp", Options: &options},
	}}
}

func inbound(options option.ICMPTunnelInboundOptions) option.Options {
	return option.Options{Inbounds: []option.Inbound{{Type: C.TypeICMPTunnel, Tag: "icmp-in", Options: &options}}}
}

func TestOutboundOptions(t *testing.T) {
	t.Parallel()
	valid := option.ICMPTunnelOutboundOptions{
		Server:            "192.0.2.1",
		ICMPTunnelOptions: option.ICMPTunnelOptions{Password: "secret"},
		Socket:            "ping",
	}
	require.NoError(t, newBox(t, outbound(valid)))

	cases := map[string]func(*option.ICMPTunnelOutboundOptions){
		"server must be an IPv4 address":        func(o *option.ICMPTunnelOutboundOptions) { o.Server = "2001:db8::1" },
		"`detour` is not supported":             func(o *option.ICMPTunnelOutboundOptions) { o.Detour = "direct" },
		"lanes must be between 1 and 16":        func(o *option.ICMPTunnelOutboundOptions) { o.Lanes = 17 },
		"unknown kernel_replies":                func(o *option.ICMPTunnelOutboundOptions) { o.KernelReplies = "off" },
		"reverse needs a raw socket":            func(o *option.ICMPTunnelOutboundOptions) { o.Reverse = true },
		"missing password":                      func(o *option.ICMPTunnelOutboundOptions) { o.Password = "" },
		"payload size must be between 256 and ": func(o *option.ICMPTunnelOutboundOptions) { o.PayloadSize = 100 },
	}
	for want, edit := range cases {
		options := valid
		edit(&options)
		require.ErrorContains(t, newBox(t, outbound(options)), want)
	}
}

func TestInboundOptions(t *testing.T) {
	t.Parallel()
	listen := func(addr string) *badoption.Addr {
		a := badoption.Addr(netip.MustParseAddr(addr))
		return &a
	}
	cases := map[string]option.ICMPTunnelInboundOptions{
		"listen must be an IPv4 address": {
			ListenOptions:     option.ListenOptions{Listen: listen("::1")},
			ICMPTunnelOptions: option.ICMPTunnelOptions{Password: "secret"},
		},
		"listen_port has no meaning for ICMP": {
			ListenOptions:     option.ListenOptions{ListenPort: 443},
			ICMPTunnelOptions: option.ICMPTunnelOptions{Password: "secret"},
		},
		"reverse_peers needs reverse": {
			ICMPTunnelOptions: option.ICMPTunnelOptions{Password: "secret"},
			ReversePeers:      []string{"192.0.2.2"},
		},
		"missing password": {},
	}
	for want, options := range cases {
		require.ErrorContains(t, newBox(t, inbound(options)), want)
	}
}
