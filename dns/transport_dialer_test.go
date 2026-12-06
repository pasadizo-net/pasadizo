package dns

import (
	"context"
	"net/netip"
	"testing"

	"github.com/pasadizo-net/pasadizo/adapter"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type excludingDNSGuard struct{ excluded string }

func (excludingDNSGuard) Guards(string) bool { return true }

func (g excludingDNSGuard) GuardsDNSServer(tag string) bool { return tag != g.excluded }

func (excludingDNSGuard) Allowed(netip.Addr) bool { return false }

func (excludingDNSGuard) Check(context.Context, string, netip.AddrPort) error { return nil }

func (excludingDNSGuard) Suppressed(context.Context, string, int) {}

func TestGuardsServer(t *testing.T) {
	t.Parallel()
	require.False(t, guardsServer(context.Background(), "dns-plain"))
	ctx := service.ContextWith[adapter.EgressGuard](context.Background(), excludingDNSGuard{excluded: "dns-plain"})
	require.True(t, guardsServer(ctx, "dns-remote"))
	require.False(t, guardsServer(ctx, "dns-plain"))
}
