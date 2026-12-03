package outbound

import (
	"context"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pasadizo-net/pasadizo/adapter"
	"github.com/pasadizo-net/pasadizo/adapter/endpoint"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type testOutbound struct {
	Adapter
	startErr error
	closed   atomic.Bool
}

func newTestOutbound(tag string, dependencies ...string) *testOutbound {
	return &testOutbound{Adapter: NewAdapter("test", tag, []string{N.NetworkTCP}, dependencies)}
}

func (o *testOutbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	if o.startErr != nil {
		return o.startErr
	}
	scope.Add(func() error {
		o.closed.Store(true)
		return nil
	})
	return nil
}

func (o *testOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return nil, os.ErrInvalid
}

func (o *testOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

type testGroup struct {
	*testOutbound
}

func (g testGroup) All() []string {
	return g.Dependencies()
}

func (g testGroup) Selected(network string) adapter.Outbound {
	return nil
}

func (g testGroup) AttachConnection(closer io.Closer) func() {
	return func() {}
}

func newTestManager(t *testing.T, outbounds ...adapter.Outbound) *Manager {
	t.Helper()
	m := NewManager(nil, endpoint.NewManager(nil), "")
	for _, outbound := range outbounds {
		m.outbounds = append(m.outbounds, outbound)
		m.outboundByTag[outbound.Tag()] = outbound
		m.uses[outbound] = new(outboundUse)
	}
	m.defaultOutbound = outbounds[0]
	require.NoError(t, m.Initialize(nil))
	scope := adapter.NewScope(context.Background(), logger.NOP())
	for _, stage := range adapter.ListStartStages {
		require.NoError(t, scope.Start("outbound", m, stage))
	}
	t.Cleanup(func() {
		scope.Close()
	})
	return m
}

func requireClosed(t *testing.T, outbound *testOutbound) {
	t.Helper()
	require.Eventually(t, outbound.closed.Load, 5*time.Second, 10*time.Millisecond, "%s is not closed", outbound.Tag())
}

func TestReplaceKeepsOpenConnection(t *testing.T) {
	t.Parallel()
	a, b := newTestOutbound("a"), newTestOutbound("b")
	m := newTestManager(t, a, b)
	release := m.TrackConnection(a)
	require.NotNil(t, release)

	a2 := newTestOutbound("a")
	require.NoError(t, m.Replace(logger.NOP(), []string{"a", "b"}, []adapter.Outbound{a2}, time.Hour))
	current, _ := m.Outbound("a")
	require.Same(t, a2, current, "new connections use the new instance")
	require.Same(t, a2, m.Default())
	current, _ = m.Outbound("b")
	require.Same(t, b, current)
	time.Sleep(50 * time.Millisecond)
	require.False(t, a.closed.Load(), "the old instance carries a connection")

	release()
	release()
	requireClosed(t, a)
	require.False(t, a2.closed.Load())
	require.False(t, b.closed.Load())
}

func TestReplaceDrainTimeout(t *testing.T) {
	t.Parallel()
	a := newTestOutbound("a")
	m := newTestManager(t, a)
	release := m.TrackConnection(a)
	defer release()
	require.NoError(t, m.Replace(logger.NOP(), []string{"a"}, []adapter.Outbound{newTestOutbound("a")}, 100*time.Millisecond))
	requireClosed(t, a)
}

func TestReplaceRemoveAndAdd(t *testing.T) {
	t.Parallel()
	a, b := newTestOutbound("a"), newTestOutbound("b")
	m := newTestManager(t, a, b)
	c := newTestOutbound("c")
	require.NoError(t, m.Replace(logger.NOP(), []string{"c", "a"}, []adapter.Outbound{c}, time.Hour))
	requireClosed(t, b)
	_, loaded := m.Outbound("b")
	require.False(t, loaded)
	require.Equal(t, []adapter.Outbound{c, a}, m.Outbounds())
	require.Same(t, c, m.Default(), "without route.final the first outbound is the default")
	require.False(t, a.closed.Load())
}

// An old instance that another old one dials through, as its detour, stays
// open until that one is closed. A group does not hold its members for its
// own connections, which are counted on the members.
func TestReplaceDependents(t *testing.T) {
	t.Parallel()
	a := newTestOutbound("a")
	d := newTestOutbound("d", "a")
	g := testGroup{newTestOutbound("g", "a")}
	m := newTestManager(t, a, d, g)
	releaseDetour := m.TrackConnection(d)
	releaseGroup := m.TrackConnection(g, a)
	a2, d2, g2 := newTestOutbound("a"), newTestOutbound("d", "a"), testGroup{newTestOutbound("g", "a")}
	require.NoError(t, m.Replace(logger.NOP(), []string{"a", "d", "g"}, []adapter.Outbound{a2, d2, g2}, time.Hour))
	requireClosed(t, g.testOutbound)

	releaseGroup()
	time.Sleep(50 * time.Millisecond)
	require.False(t, a.closed.Load(), "the old detour is still used")
	require.False(t, d.closed.Load())

	releaseDetour()
	requireClosed(t, d)
	requireClosed(t, a)
}

func TestReplaceUndoneWhenStartFails(t *testing.T) {
	t.Parallel()
	a, b := newTestOutbound("a"), newTestOutbound("b")
	m := newTestManager(t, a, b)
	a2, b2 := newTestOutbound("a"), newTestOutbound("b")
	b2.startErr = os.ErrInvalid
	err := m.Replace(logger.NOP(), []string{"a", "b", "c"}, []adapter.Outbound{a2, b2, newTestOutbound("c")}, time.Hour)
	require.ErrorIs(t, err, os.ErrInvalid)
	current, _ := m.Outbound("a")
	require.Same(t, a, current)
	current, _ = m.Outbound("b")
	require.Same(t, b, current)
	_, loaded := m.Outbound("c")
	require.False(t, loaded)
	require.True(t, a2.closed.Load(), "a started new instance is closed")
	require.False(t, a.closed.Load())
	require.False(t, b.closed.Load())
	require.Equal(t, []adapter.Outbound{a, b}, m.Outbounds())
}
