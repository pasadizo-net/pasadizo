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

// plainOutbound has no Lifecycle, like socks or direct: closing it ends
// nothing, so a drain timeout must close its connections itself.
type plainOutbound struct {
	Adapter
}

func newPlainOutbound(tag string, dependencies ...string) *plainOutbound {
	return &plainOutbound{Adapter: NewAdapter("test", tag, []string{N.NetworkTCP}, dependencies)}
}

func (o *plainOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return nil, os.ErrInvalid
}

func (o *plainOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

type testOutbound struct {
	plainOutbound
	startHook func() error
	closeHook func()
	closed    atomic.Bool
}

func newTestOutbound(tag string, dependencies ...string) *testOutbound {
	return &testOutbound{plainOutbound: *newPlainOutbound(tag, dependencies...)}
}

func (o *testOutbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	if o.startHook != nil {
		err := o.startHook()
		if err != nil {
			return err
		}
	}
	scope.Add(func() error {
		if o.closeHook != nil {
			o.closeHook()
		}
		o.closed.Store(true)
		return nil
	})
	return nil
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

type testCloser struct {
	closed atomic.Bool
}

func (c *testCloser) Close() error {
	c.closed.Store(true)
	return nil
}

func newTestManager(t *testing.T, outbounds ...adapter.Outbound) *Manager {
	t.Helper()
	m := NewManager(nil, endpoint.NewManager(nil), "")
	for _, outbound := range outbounds {
		m.outbounds = append(m.outbounds, outbound)
		m.outboundByTag[outbound.Tag()] = outbound
		m.uses[outbound] = newOutboundUse()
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

func track(t *testing.T, m *Manager, chain ...adapter.Outbound) adapter.CountedConnection {
	t.Helper()
	counted, current := m.TrackConnection(new(testCloser), chain...)
	require.True(t, current)
	require.NotNil(t, counted)
	return counted
}

func requireClosed(t *testing.T, outbound *testOutbound) {
	t.Helper()
	require.Eventually(t, outbound.closed.Load, 5*time.Second, 10*time.Millisecond, "%s is not closed", outbound.Tag())
}

func requireOpen(t *testing.T, outbounds ...*testOutbound) {
	t.Helper()
	time.Sleep(100 * time.Millisecond)
	for _, outbound := range outbounds {
		require.False(t, outbound.closed.Load(), "%s is closed", outbound.Tag())
	}
}

func TestReplaceKeepsOpenConnection(t *testing.T) {
	t.Parallel()
	a, b := newTestOutbound("a"), newTestOutbound("b")
	m := newTestManager(t, a, b)
	counted := track(t, m, a)

	a2 := newTestOutbound("a")
	require.NoError(t, m.Replace(logger.NOP(), []string{"a", "b"}, []adapter.Outbound{a2}, time.Hour))
	current, _ := m.Outbound("a")
	require.Same(t, a2, current, "new connections use the new instance")
	require.Same(t, a2, m.Default())
	current, _ = m.Outbound("b")
	require.Same(t, b, current)
	requireOpen(t, a)

	counted.Release()
	counted.Release()
	requireClosed(t, a)
	requireOpen(t, a2, b)
}

// A connection that resolved an instance before a reload replaced it is not
// counted on it, retired or closed, so that the router resolves it again.
func TestTrackConnectionReportsReplacedInstance(t *testing.T) {
	t.Parallel()
	a, b := newTestOutbound("a"), newTestOutbound("b")
	m := newTestManager(t, a, b)
	held := track(t, m, b)
	require.NoError(t, m.Replace(logger.NOP(), []string{"a", "b"}, []adapter.Outbound{newTestOutbound("a"), newTestOutbound("b")}, time.Hour))
	requireClosed(t, a)
	for _, outbound := range []adapter.Outbound{a, b} {
		counted, current := m.TrackConnection(new(testCloser), outbound)
		require.False(t, current, outbound.Tag())
		require.Nil(t, counted)
	}
	held.Release()
	requireClosed(t, b)
}

// At the drain timeout the connections an old instance still carries are
// closed, also for an outbound that has nothing to close itself.
func TestReplaceDrainTimeoutClosesConnections(t *testing.T) {
	t.Parallel()
	a, b := newPlainOutbound("a"), newTestOutbound("b")
	m := newTestManager(t, a, b)
	connectionA, connectionB := new(testCloser), new(testCloser)
	countedA, _ := m.TrackConnection(connectionA, a)
	countedB, _ := m.TrackConnection(connectionB, b)
	defer countedA.Release()
	defer countedB.Release()
	require.NoError(t, m.Replace(logger.NOP(), []string{"a", "b"}, []adapter.Outbound{newPlainOutbound("a"), newTestOutbound("b")}, 100*time.Millisecond))
	require.False(t, connectionA.closed.Load())
	requireClosed(t, b)
	require.True(t, connectionA.closed.Load())
	require.True(t, connectionB.closed.Load())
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
	requireOpen(t, a)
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
	countedDetour := track(t, m, d)
	countedGroup := track(t, m, g, a)
	a2, d2, g2 := newTestOutbound("a"), newTestOutbound("d", "a"), testGroup{newTestOutbound("g", "a")}
	require.NoError(t, m.Replace(logger.NOP(), []string{"a", "d", "g"}, []adapter.Outbound{a2, d2, g2}, time.Hour))
	requireClosed(t, g.testOutbound)

	countedGroup.Release()
	requireOpen(t, a, d)

	countedDetour.Release()
	requireClosed(t, d)
	requireClosed(t, a)
}

// An old detour is closed only after the old outbound that dials through it
// has finished closing, even when its own last connection ends meanwhile.
func TestReplaceClosesDetourAfterDependent(t *testing.T) {
	t.Parallel()
	c := newTestOutbound("c")
	d := newTestOutbound("d", "c")
	m := newTestManager(t, c, d)
	countedC, countedD := track(t, m, c), track(t, m, d)
	closing, finish := make(chan struct{}), make(chan struct{})
	d.closeHook = func() {
		close(closing)
		<-finish
	}
	require.NoError(t, m.Replace(logger.NOP(), []string{"c", "d"}, []adapter.Outbound{newTestOutbound("c"), newTestOutbound("d", "c")}, time.Hour))
	countedD.Release()
	<-closing
	countedC.Release()
	requireOpen(t, c)
	close(finish)
	requireClosed(t, d)
	requireClosed(t, c)
}

// A connection that another member of a race carries is counted on that
// member's chain down to the outbound it was dialed through, and no longer on
// the chain it was resolved with.
func TestCountedConnectionAddRemove(t *testing.T) {
	t.Parallel()
	a, z := newTestOutbound("a"), newTestOutbound("z")
	lb := testGroup{newTestOutbound("lb", "z")}
	g := testGroup{newTestOutbound("g", "a", "lb")}
	m := newTestManager(t, a, z, lb, g)
	counted := track(t, m, g, a)
	require.True(t, counted.Add(lb, z))
	counted.Remove(a)
	require.NoError(t, m.Replace(logger.NOP(), []string{"a", "z", "lb", "g"}, []adapter.Outbound{
		newTestOutbound("a"), newTestOutbound("z"), testGroup{newTestOutbound("lb", "z")}, testGroup{newTestOutbound("g", "a", "lb")},
	}, time.Hour))
	requireClosed(t, a)
	requireOpen(t, z)
	require.False(t, counted.Add(z), "a retired instance is not counted")
	counted.Release()
	requireClosed(t, z)
}

// An outbound that is in two chains of one connection, such as a leaf shared
// by two members of a race, stays counted until both chains are removed.
func TestCountedConnectionCountsSharedOutboundTwice(t *testing.T) {
	t.Parallel()
	a := newTestOutbound("a")
	m := newTestManager(t, a)
	counted := track(t, m, a)
	require.True(t, counted.Add(a))
	counted.Remove(a)
	require.NoError(t, m.Replace(logger.NOP(), []string{"a"}, []adapter.Outbound{newTestOutbound("a")}, time.Hour))
	requireOpen(t, a)
	counted.Remove(a)
	requireClosed(t, a)
}

func TestReplaceUndoneWhenStartFails(t *testing.T) {
	t.Parallel()
	a, b := newTestOutbound("a"), newTestOutbound("b")
	m := newTestManager(t, a, b)
	a2, b2, c := newTestOutbound("a"), newTestOutbound("b"), newTestOutbound("c")
	// a connection routed to a2 while the reload still runs
	var counted adapter.CountedConnection
	b2.startHook = func() error {
		current, _ := m.Outbound("a")
		require.Same(t, a2, current)
		counted = track(t, m, a2)
		return os.ErrInvalid
	}
	err := m.Replace(logger.NOP(), []string{"a", "b", "c"}, []adapter.Outbound{a2, b2, c}, time.Hour)
	require.ErrorIs(t, err, os.ErrInvalid)
	current, _ := m.Outbound("a")
	require.Same(t, a, current)
	current, _ = m.Outbound("b")
	require.Same(t, b, current)
	_, loaded := m.Outbound("c")
	require.False(t, loaded)
	require.Equal(t, []adapter.Outbound{a, b}, m.Outbounds())
	requireOpen(t, a2, a, b)
	counted.Release()
	requireClosed(t, a2)
	requireOpen(t, a, b)
}
