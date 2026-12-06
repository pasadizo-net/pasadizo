package direct

import (
	"context"
	"net/netip"
	"testing"

	"github.com/pasadizo-net/pasadizo/adapter"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type excludingGuard struct{ excluded string }

func (g excludingGuard) Guards(outbound string) bool { return outbound != g.excluded }

func (g excludingGuard) GuardsDNSServer(tag string) bool { return tag != g.excluded }

func (excludingGuard) Allowed(netip.Addr) bool { return false }

func (excludingGuard) Check(context.Context, string, netip.AddrPort) error { return nil }

func (excludingGuard) Suppressed(context.Context, string, int) {}

func TestEgressGuardFor(t *testing.T) {
	t.Parallel()
	require.Nil(t, egressGuardFor(context.Background(), "direct"))
	ctx := service.ContextWith[adapter.EgressGuard](context.Background(), excludingGuard{excluded: "starlink"})
	require.NotNil(t, egressGuardFor(ctx, "direct"))
	require.Nil(t, egressGuardFor(ctx, "starlink"))
}
