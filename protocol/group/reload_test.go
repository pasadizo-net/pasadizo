package group

import (
	"context"
	"testing"

	"github.com/pasadizo-net/pasadizo/adapter"
	"github.com/pasadizo-net/pasadizo/adapter/outbound"
	"github.com/pasadizo-net/pasadizo/common/urltest"
	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func TestSelectorInheritState(t *testing.T) {
	t.Parallel()
	previous := newTestSelector(nil, "a", "b")
	require.True(t, previous.SelectOutbound("b"))
	next := newTestSelector(nil, "c", "b")
	next.InheritState(previous)
	require.Same(t, next.outbounds["b"], next.Selected(N.NetworkTCP), "the new instance of the selected member")

	gone := newTestSelector(nil, "a", "b")
	require.True(t, gone.SelectOutbound("a"))
	next = newTestSelector(nil, "c", "b")
	next.InheritState(gone)
	require.Equal(t, "c", next.Selected(N.NetworkTCP).Tag(), "a member that left is not selected")
}

// A fallback group that replaces another one stays on the member the old
// one had selected, with the streaks it had counted, instead of starting on
// its first member as a new group does before its first test round.
func TestFallbackInheritState(t *testing.T) {
	t.Parallel()
	f := newFallbackTest(t, 3, "a", "b")
	f.round("b")
	f.round("a", "b")
	f.requireSelected("b")

	next := newFallbackTest(t, 3, "a", "b")
	next.group.history = f.group.history
	next.now = f.now
	nextFallback := &URLTest{Adapter: outbound.NewAdapter(C.TypeFallback, "f", nil, nil), group: next.group}
	nextFallback.InheritState(&URLTest{Adapter: outbound.NewAdapter(C.TypeFallback, "f", nil, nil), group: f.group})
	require.Same(t, next.group.outbounds[1], next.group.selectedOutboundTCP.Load())
	require.True(t, next.group.tested.Load())
	next.requireSelected("b")
	next.round("a", "b")
	next.requireSelected("b")
	next.round("a", "b")
	next.requireSelected("a")

	// urltest does not inherit from fallback
	other := newFallbackTest(t, 3, "a", "b")
	(&URLTest{Adapter: outbound.NewAdapter(C.TypeURLTest, "f", nil, nil), group: other.group}).
		InheritState(&URLTest{Adapter: outbound.NewAdapter(C.TypeFallback, "f", nil, nil), group: f.group})
	require.False(t, other.group.tested.Load())
}

// A load balance group that replaces another one does not report a change of
// healthy members that did not happen, which would interrupt connections.
func TestLoadBalanceInheritState(t *testing.T) {
	t.Parallel()
	outbounds := newTestOutbounds(3)
	previous := newTestLoadBalance(C.LoadBalanceStrategyConsistentHashing, outbounds...)
	markTested(previous, outbounds[1], outbounds[2])
	require.True(t, previous.performUpdateCheck(context.Background(), adapter.OutboundGroupEventReasonURLTest))

	next := newTestLoadBalance(C.LoadBalanceStrategyConsistentHashing, newTestOutbounds(3)...)
	next.group.history = previous.group.history
	next.InheritState(previous)
	require.True(t, next.group.tested.Load())
	require.False(t, next.performUpdateCheck(context.Background(), adapter.OutboundGroupEventReasonURLTest))
	require.Equal(t, []string{"lane-1", "lane-2"}, tags(next.candidates(N.NetworkTCP)))
}

func tags(outbounds []adapter.Outbound) []string {
	result := make([]string, 0, len(outbounds))
	for _, detour := range outbounds {
		result = append(result, detour.Tag())
	}
	return result
}

type memberTestManager struct {
	adapter.OutboundManager
	outbounds map[string]adapter.Outbound
}

func (m memberTestManager) Outbound(tag string) (adapter.Outbound, bool) {
	outbound, loaded := m.outbounds[tag]
	return outbound, loaded
}

// A fallback group stops following the health of a member group when it
// closes, so that the member group a reload kept does not notify every old
// instance of the fallback group that held it.
func TestFallbackRemovesHealthListenerOnClose(t *testing.T) {
	t.Parallel()
	_, balance, backup := newTestFallbackOverLoadBalance(t)
	balance.listeners.listeners = nil
	ctx := service.ContextWithPtr(context.Background(), urltest.NewHistoryStorage())
	manager := memberTestManager{outbounds: map[string]adapter.Outbound{"balance": balance, "backup": backup}}
	for range 2 {
		fallback := &URLTest{
			Adapter:  outbound.NewAdapter(C.TypeFallback, "f", nil, nil),
			ctx:      ctx,
			outbound: manager,
			logger:   logger.NOP(),
			tags:     []string{"balance", "backup"},
			fallback: newFallbackStrategy(3),
		}
		scope := adapter.NewScope(ctx, logger.NOP())
		require.NoError(t, fallback.Start(adapter.StartStateStart, scope))
		require.Len(t, balance.listeners.listeners, 1)
		scope.Close()
		require.Empty(t, balance.listeners.listeners)
	}
}
