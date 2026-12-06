package dns

import (
	"context"

	"github.com/pasadizo-net/pasadizo/adapter"
	"github.com/pasadizo-net/pasadizo/common/dialer"
	"github.com/pasadizo-net/pasadizo/option"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func NewLocalDialer(ctx context.Context, tag string, options option.LocalDNSServerOptions) (N.Dialer, error) {
	return dialer.NewWithOptions(dialer.Options{
		Context:        ctx,
		Options:        options.DialerOptions,
		DirectResolver: true,
		GuardEgress:    guardsServer(ctx, tag),
		EgressName:     egressName(tag),
	})
}

func NewRemoteDialer(ctx context.Context, tag string, options option.RemoteDNSServerOptions) (N.Dialer, error) {
	return dialer.NewWithOptions(dialer.Options{
		Context:        ctx,
		Options:        options.DialerOptions,
		RemoteIsDomain: options.ServerIsDomain(),
		DirectResolver: true,
		GuardEgress:    guardsServer(ctx, tag),
		EgressName:     egressName(tag),
	})
}

// guardsServer reports whether route.egress_guard checks the server when it
// has no detour.
func guardsServer(ctx context.Context, tag string) bool {
	guard := service.FromContext[adapter.EgressGuard](ctx)
	return guard != nil && guard.GuardsDNSServer(tag)
}

func egressName(tag string) string {
	return "dns/" + tag
}
