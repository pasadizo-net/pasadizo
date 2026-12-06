package group

import (
	"context"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pasadizo-net/pasadizo/adapter"
	"github.com/pasadizo-net/pasadizo/adapter/outbound"
	"github.com/pasadizo-net/pasadizo/common/interrupt"
	"github.com/pasadizo-net/pasadizo/common/urltest"
	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/pasadizo-net/pasadizo/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

const (
	testRaceDelay = 100 * time.Millisecond
	// testRaceGrace is the test timeout of the groups in these tests, which
	// is how long a dial that lost a race goes on
	testRaceGrace = 10 * testRaceDelay
)

type raceTestConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *raceTestConn) Close() error {
	c.closed.Store(true)
	return nil
}

// raceTestOutbound is a member whose dial takes delay and then fails with
// err or returns a connection. With hang it has no answer until its context
// ends; with deaf it does not look at its context while it waits.
type raceTestOutbound struct {
	outbound.Adapter
	delay    time.Duration
	err      error
	hang     bool
	deaf     bool
	access   sync.Mutex
	starts   []time.Time
	contexts []context.Context
	conns    []*raceTestConn
}

func newRaceTestOutbound(tag string) *raceTestOutbound {
	return &raceTestOutbound{
		Adapter: outbound.NewAdapter(C.TypeDirect, tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
	}
}

func (o *raceTestOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	o.access.Lock()
	o.starts = append(o.starts, time.Now())
	o.contexts = append(o.contexts, ctx)
	o.access.Unlock()
	switch {
	case o.hang:
		<-ctx.Done()
		return nil, ctx.Err()
	case o.deaf:
		time.Sleep(o.delay)
	case o.delay > 0:
		select {
		case <-time.After(o.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if o.err != nil {
		return nil, o.err
	}
	conn := &raceTestConn{}
	o.access.Lock()
	o.conns = append(o.conns, conn)
	o.access.Unlock()
	return conn, nil
}

func (o *raceTestOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	o.access.Lock()
	o.starts = append(o.starts, time.Now())
	o.access.Unlock()
	return nil, errTestDial
}

func (o *raceTestOutbound) dials() int {
	return len(o.startTimes())
}

func (o *raceTestOutbound) startTimes() []time.Time {
	o.access.Lock()
	defer o.access.Unlock()
	return slices.Clone(o.starts)
}

func (o *raceTestOutbound) connections() []*raceTestConn {
	o.access.Lock()
	defer o.access.Unlock()
	return slices.Clone(o.conns)
}

// conn is the connection of the member's first dial that opened one.
func (o *raceTestOutbound) conn() *raceTestConn {
	return o.connections()[0]
}

// dialContext is the context of the member's first dial.
func (o *raceTestOutbound) dialContext() context.Context {
	o.access.Lock()
	defer o.access.Unlock()
	return o.contexts[0]
}

func raceTestMembers(members ...*raceTestOutbound) []adapter.Outbound {
	outbounds := make([]adapter.Outbound, 0, len(members))
	for _, member := range members {
		outbounds = append(outbounds, member)
	}
	return outbounds
}

func raceTestDial(ctx context.Context, member adapter.Outbound) (net.Conn, error) {
	return member.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("example.com", 443))
}

func raceTestIgnoreLate(int, raceOutcome) {}

// raceTestLate records what the dials that lost a race showed after it.
type raceTestLate struct {
	access   sync.Mutex
	outcomes map[int]raceOutcome
	times    map[int]time.Time
}

func newRaceTestLate() *raceTestLate {
	return &raceTestLate{outcomes: make(map[int]raceOutcome), times: make(map[int]time.Time)}
}

func (l *raceTestLate) late(index int, outcome raceOutcome) {
	l.access.Lock()
	defer l.access.Unlock()
	l.outcomes[index] = outcome
	l.times[index] = time.Now()
}

func (l *raceTestLate) take() (map[int]raceOutcome, map[int]time.Time) {
	l.access.Lock()
	defer l.access.Unlock()
	return l.outcomes, l.times
}

func TestRaceSelectedWins(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, b := newRaceTestOutbound("a"), newRaceTestOutbound("b")
		a.delay = testRaceDelay - time.Millisecond
		start := time.Now()
		conn, winner, outcomes, err := raceDial(context.Background(), raceTestMembers(a, b), testRaceDelay, testRaceGrace, raceTestDial, raceTestIgnoreLate)
		require.NoError(t, err)
		require.Equal(t, 0, winner)
		require.Same(t, a.conn(), conn)
		require.Equal(t, a.delay, time.Since(start))
		require.Zero(t, b.dials(), "a member is not dialed before the delay has passed")
		require.Equal(t, []raceOutcome{{}, {}}, outcomes)
		require.False(t, a.conn().closed.Load())
	})
}

func TestRaceDelay(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, b, c, d := newRaceTestOutbound("a"), newRaceTestOutbound("b"), newRaceTestOutbound("c"), newRaceTestOutbound("d")
		a.hang = true
		b.hang = true
		c.delay = 30 * time.Millisecond
		start := time.Now()
		conn, winner, outcomes, err := raceDial(context.Background(), raceTestMembers(a, b, c, d), testRaceDelay, testRaceGrace, raceTestDial, raceTestIgnoreLate)
		require.NoError(t, err)
		require.Equal(t, 2, winner)
		require.Same(t, c.conn(), conn)
		require.Equal(t, 2*testRaceDelay+c.delay, time.Since(start))
		require.Equal(t, []time.Time{start}, a.startTimes())
		require.Equal(t, []time.Time{start.Add(testRaceDelay)}, b.startTimes())
		require.Equal(t, []time.Time{start.Add(2 * testRaceDelay)}, c.startTimes())
		require.Zero(t, d.dials())
		require.Equal(t, []raceOutcome{{pending: true}, {pending: true}, {}, {}}, outcomes)

		// the dials that lost go on, the one that won is not canceled
		synctest.Wait()
		require.NoError(t, a.dialContext().Err())
		require.NoError(t, b.dialContext().Err())
		require.NoError(t, c.dialContext().Err())
		require.False(t, c.conn().closed.Load())
		time.Sleep(testRaceGrace)
	})
}

func TestRaceLoserGraceEnds(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		// a and b have no answer: each is ended and told when the grace
		// time since its own start has passed, also after the caller left
		a, b, c := newRaceTestOutbound("a"), newRaceTestOutbound("b"), newRaceTestOutbound("c")
		a.hang = true
		b.hang = true
		late := newRaceTestLate()
		ctx, cancel := context.WithCancel(context.Background())
		start := time.Now()
		_, winner, _, err := raceDial(ctx, raceTestMembers(a, b, c), testRaceDelay, testRaceGrace, raceTestDial, late.late)
		require.NoError(t, err)
		require.Equal(t, 2, winner)
		cancel()
		time.Sleep(time.Until(start.Add(testRaceGrace)) - time.Millisecond)
		synctest.Wait()
		require.NoError(t, a.dialContext().Err(), "a dial that lost outlives the caller until its grace time ends")
		time.Sleep(2 * testRaceGrace)
		require.ErrorIs(t, a.dialContext().Err(), context.Canceled)
		require.ErrorIs(t, b.dialContext().Err(), context.Canceled)
		require.NoError(t, c.dialContext().Err())
		outcomes, times := late.take()
		require.Equal(t, map[int]raceOutcome{0: {pending: true}, 1: {pending: true}}, outcomes)
		require.Equal(t, map[int]time.Time{0: start.Add(testRaceGrace), 1: start.Add(testRaceDelay + testRaceGrace)}, times)
	})
}

func TestRaceLoserAnswersLate(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		// a lost a SYN and answers after b won, within its grace time: its
		// connection is closed, and nothing is told
		a, b := newRaceTestOutbound("a"), newRaceTestOutbound("b")
		a.delay = time.Second - time.Millisecond
		b.delay = 30 * time.Millisecond
		late := newRaceTestLate()
		_, winner, outcomes, err := raceDial(context.Background(), raceTestMembers(a, b), testRaceDelay, testRaceGrace, raceTestDial, late.late)
		require.NoError(t, err)
		require.Equal(t, 1, winner)
		require.Equal(t, []raceOutcome{{pending: true}, {}}, outcomes)
		time.Sleep(2 * testRaceGrace)
		require.Len(t, a.connections(), 1)
		require.True(t, a.conn().closed.Load())
		lateOutcomes, _ := late.take()
		require.Empty(t, lateOutcomes)
	})
}

func TestRaceLoserFailsLate(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		// a fails after b won: the error is told
		a, b := newRaceTestOutbound("a"), newRaceTestOutbound("b")
		a.delay = 300 * time.Millisecond
		a.err = errTestDial
		b.delay = 30 * time.Millisecond
		late := newRaceTestLate()
		_, winner, _, err := raceDial(context.Background(), raceTestMembers(a, b), testRaceDelay, testRaceGrace, raceTestDial, late.late)
		require.NoError(t, err)
		require.Equal(t, 1, winner)
		time.Sleep(2 * testRaceGrace)
		lateOutcomes, times := late.take()
		require.Equal(t, map[int]raceOutcome{0: {err: errTestDial}}, lateOutcomes)
		require.Len(t, times, 1)
	})
}

func TestRaceFailureStartsNextAtOnce(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, b, c := newRaceTestOutbound("a"), newRaceTestOutbound("b"), newRaceTestOutbound("c")
		a.delay = 20 * time.Millisecond
		a.err = errTestDial
		b.hang = true
		start := time.Now()
		_, winner, outcomes, err := raceDial(context.Background(), raceTestMembers(a, b, c), testRaceDelay, testRaceGrace, raceTestDial, raceTestIgnoreLate)
		require.NoError(t, err)
		require.Equal(t, 2, winner)
		require.Equal(t, []time.Time{start.Add(a.delay)}, b.startTimes())
		// the delay counts again from the member that started last
		require.Equal(t, []time.Time{start.Add(a.delay + testRaceDelay)}, c.startTimes())
		require.Equal(t, []raceOutcome{{err: errTestDial}, {pending: true}, {}}, outcomes)
		time.Sleep(testRaceGrace)
	})
}

func TestRaceAllFail(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		errLast := E.New("last")
		a, b, c := newRaceTestOutbound("a"), newRaceTestOutbound("b"), newRaceTestOutbound("c")
		a.delay = 250 * time.Millisecond
		a.err = errTestDial
		b.delay = 10 * time.Millisecond
		b.err = errTestDial
		c.delay = 300 * time.Millisecond
		c.err = errLast
		start := time.Now()
		conn, winner, outcomes, err := raceDial(context.Background(), raceTestMembers(a, b, c), testRaceDelay, testRaceGrace, raceTestDial, raceTestIgnoreLate)
		require.Nil(t, conn)
		require.Equal(t, -1, winner)
		require.ErrorIs(t, err, errLast, "the last error is returned")
		// b started after the delay and failed, which started c at once
		require.Equal(t, []time.Time{start.Add(testRaceDelay + b.delay)}, c.startTimes())
		require.Equal(t, testRaceDelay+b.delay+c.delay, time.Since(start))
		require.Equal(t, []raceOutcome{{err: errTestDial}, {err: errTestDial}, {err: errLast}}, outcomes)
	})
}

func TestRaceDestinationError(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		// the destination error of a ends the starts, and is the answer
		destinationErr := adapter.NewDestinationError(errTestDial)
		a, b := newRaceTestOutbound("a"), newRaceTestOutbound("b")
		a.err = destinationErr
		_, winner, _, err := raceDial(context.Background(), raceTestMembers(a, b), testRaceDelay, testRaceGrace, raceTestDial, raceTestIgnoreLate)
		require.Equal(t, -1, winner)
		require.True(t, adapter.IsDestinationError(err))
		require.Zero(t, b.dials())

		// a dial that already runs can still win
		a, b, c := newRaceTestOutbound("a"), newRaceTestOutbound("b"), newRaceTestOutbound("c")
		a.delay = 150 * time.Millisecond
		a.err = destinationErr
		b.delay = 80 * time.Millisecond
		_, winner, _, err = raceDial(context.Background(), raceTestMembers(a, b, c), testRaceDelay, testRaceGrace, raceTestDial, raceTestIgnoreLate)
		require.NoError(t, err)
		require.Equal(t, 1, winner)
		require.Zero(t, c.dials())

		// and when it fails, the destination error is the answer
		a, b = newRaceTestOutbound("a"), newRaceTestOutbound("b")
		a.delay = 150 * time.Millisecond
		a.err = destinationErr
		b.delay = 80 * time.Millisecond
		b.err = errTestDial
		_, _, _, err = raceDial(context.Background(), raceTestMembers(a, b), testRaceDelay, testRaceGrace, raceTestDial, raceTestIgnoreLate)
		require.True(t, adapter.IsDestinationError(err))
	})
}

func TestRaceCanceled(t *testing.T) {
	t.Parallel()
	// synctest.Test fails when a goroutine of the race is left behind
	synctest.Test(t, func(t *testing.T) {
		a, b, c := newRaceTestOutbound("a"), newRaceTestOutbound("b"), newRaceTestOutbound("c")
		a.hang = true
		// b connects after the caller has gone
		b.deaf = true
		b.delay = time.Second
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(150*time.Millisecond, cancel)
		start := time.Now()
		conn, winner, outcomes, err := raceDial(ctx, raceTestMembers(a, b, c), testRaceDelay, testRaceGrace, raceTestDial, raceTestIgnoreLate)
		require.Nil(t, conn)
		require.Equal(t, -1, winner)
		require.ErrorIs(t, err, context.Canceled)
		require.Equal(t, 150*time.Millisecond, time.Since(start))
		require.Zero(t, c.dials())
		require.Equal(t, []raceOutcome{{pending: true}, {pending: true}, {}}, outcomes)
		time.Sleep(2 * time.Second)
		require.Len(t, b.connections(), 1)
		require.True(t, b.conn().closed.Load(), "a connection that opens after the caller has gone must be closed")
	})
}

func TestRaceDeadline(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, b := newRaceTestOutbound("a"), newRaceTestOutbound("b")
		a.hang = true
		b.hang = true
		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, _, _, err := raceDial(ctx, raceTestMembers(a, b), testRaceDelay, testRaceGrace, raceTestDial, raceTestIgnoreLate)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Equal(t, 250*time.Millisecond, time.Since(start))
		deadline, hasDeadline := a.dialContext().Deadline()
		require.True(t, hasDeadline, "a dial sees the deadline of the caller")
		require.Equal(t, start.Add(250*time.Millisecond), deadline)
	})
}

func TestRaceLoserClosed(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, b := newRaceTestOutbound("a"), newRaceTestOutbound("b")
		// a connects late, and does not stop when its context is canceled
		a.deaf = true
		a.delay = 500 * time.Millisecond
		b.delay = 10 * time.Millisecond
		conn, winner, _, err := raceDial(context.Background(), raceTestMembers(a, b), testRaceDelay, testRaceGrace, raceTestDial, raceTestIgnoreLate)
		require.NoError(t, err)
		require.Equal(t, 1, winner)
		require.Same(t, b.conn(), conn)
		time.Sleep(time.Second)
		require.Len(t, a.connections(), 1)
		require.True(t, a.conn().closed.Load(), "the connection of a dial that lost must be closed")
		require.False(t, b.conn().closed.Load())
	})
}

func TestRaceBothConnect(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		// a and b connect at the same instant: one carries the connection,
		// the other is closed, whichever the race took
		a, b := newRaceTestOutbound("a"), newRaceTestOutbound("b")
		a.delay = testRaceDelay + 50*time.Millisecond
		b.delay = 50 * time.Millisecond
		conn, winner, _, err := raceDial(context.Background(), raceTestMembers(a, b), testRaceDelay, testRaceGrace, raceTestDial, raceTestIgnoreLate)
		require.NoError(t, err)
		synctest.Wait()
		winnerConn, loserConn := a.conn(), b.conn()
		if winner == 1 {
			winnerConn, loserConn = loserConn, winnerConn
		}
		require.Same(t, winnerConn, conn)
		require.False(t, winnerConn.closed.Load())
		require.True(t, loserConn.closed.Load())
	})
}

func TestRaceWinnerContextLeavesCaller(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := newRaceTestOutbound("a")
		b := newRaceTestOutbound("b")
		ctx, cancel := context.WithCancel(context.WithValue(context.Background(), raceTestKey{}, "value"))
		_, winner, _, err := raceDial(ctx, raceTestMembers(a, b), testRaceDelay, testRaceGrace, raceTestDial, raceTestIgnoreLate)
		require.NoError(t, err)
		require.Equal(t, 0, winner)
		require.Equal(t, "value", a.dialContext().Value(raceTestKey{}))
		// the connection may be bound to the context of its dial, and lives
		// on after the dial: the end of the caller's context must not end it
		cancel()
		synctest.Wait()
		require.NoError(t, a.dialContext().Err())
	})
}

type raceTestKey struct{}

// newRaceTestFallback builds a fallback group over the members that races,
// and runs its first test round with every member available.
func newRaceTestFallback(listener adapter.OutboundGroupEventListener, members ...*raceTestOutbound) *URLTest {
	history := urltest.NewHistoryStorage()
	strategy := newFallbackStrategy(3)
	fallback := &URLTest{
		ctx:         context.Background(),
		logger:      logger.NOP(),
		fallback:    strategy,
		raceDelay:   testRaceDelay,
		raceBreaker: newFailureBreaker(raceFailureThreshold, raceFailureWindow),
		group: &URLTestGroup{
			tag:            "fallback",
			outbounds:      raceTestMembers(members...),
			history:        history,
			interruptGroup: interrupt.NewGroup(),
			fallback:       strategy,
			eventListener:  listener,
			timeout:        testRaceGrace,
		},
	}
	fallback.group.listeners = &fallback.listeners
	fallback.group.started.Store(true)
	// A ticker already set makes Touch skip the background test loop.
	fallback.group.ticker = time.NewTicker(time.Hour)
	fallback.group.ticker.Stop()
	for _, member := range members {
		storeAll(history, member.Tag())
	}
	fallback.group.tested.Store(true)
	fallback.group.performUpdateCheck(context.Background(), adapter.OutboundGroupEventReasonURLTest)
	return fallback
}

func TestFallbackRaceLostCountsDestinations(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		listener := &testEventListener{}
		a, b := newRaceTestOutbound("a"), newRaceTestOutbound("b")
		a.hang = true
		fallback := newRaceTestFallback(listener, a, b)
		history := fallback.group.history
		destinations := testDestinations(raceFailureThreshold)

		// a dial that lost counts once its grace time has passed
		dial := func(destination M.Socksaddr) {
			conn, err := fallback.DialContext(context.Background(), N.NetworkTCP, destination)
			require.NoError(t, err)
			require.NoError(t, conn.Close())
			time.Sleep(testRaceGrace)
			synctest.Wait()
		}

		// one destination, however often, does not mark a member down
		for range 5 {
			dial(destinations[0])
		}
		require.Len(t, b.connections(), 5, "the next member carries the connection")
		require.NotNil(t, history.LoadURLTestHistory("a"))
		require.Equal(t, "a", fallback.Selected(N.NetworkTCP).Tag())
		require.Empty(t, listener.take(), "a lost race must report nothing")

		dial(destinations[1])
		require.Equal(t, "a", fallback.Selected(N.NetworkTCP).Tag())
		require.Empty(t, listener.take())

		// the third destination does
		dial(destinations[2])
		require.Nil(t, history.LoadURLTestHistory("a"))
		require.Equal(t, "b", fallback.Selected(N.NetworkTCP).Tag())
		require.Equal(t, []adapter.OutboundGroupEvent{
			{
				Type:   adapter.OutboundGroupEventSelected,
				Group:  "fallback",
				From:   "a",
				To:     "b",
				Reason: adapter.OutboundGroupEventReasonHistoryUpdate,
			},
			{
				Type:     adapter.OutboundGroupEventHealth,
				Group:    "fallback",
				Outbound: "a",
				From:     adapter.OutboundGroupHealthAvailable,
				To:       adapter.OutboundGroupHealthUnavailable,
				Reason:   adapter.OutboundGroupEventReasonHistoryUpdate,
			},
		}, listener.take())

		// a is no longer dialed: nothing is left to race with
		dials := a.dials()
		_, err := fallback.DialContext(context.Background(), N.NetworkTCP, destinations[0])
		require.NoError(t, err)
		require.Equal(t, dials, a.dials())
	})
}

func TestFallbackRaceLostOutsideWindow(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, b := newRaceTestOutbound("a"), newRaceTestOutbound("b")
		a.hang = true
		fallback := newRaceTestFallback(nil, a, b)
		for _, destination := range testDestinations(2 * raceFailureThreshold) {
			_, err := fallback.DialContext(context.Background(), N.NetworkTCP, destination)
			require.NoError(t, err)
			time.Sleep(raceFailureWindow)
		}
		require.NotNil(t, fallback.group.history.LoadURLTestHistory("a"))
		require.Equal(t, "a", fallback.Selected(N.NetworkTCP).Tag())
	})
}

func TestFallbackRaceFailedDial(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		// a failed dial marks its member down at once, as without a race,
		// and the connection still opens
		a, b, c := newRaceTestOutbound("a"), newRaceTestOutbound("b"), newRaceTestOutbound("c")
		a.err = errTestDial
		fallback := newRaceTestFallback(nil, a, b, c)
		conn, err := fallback.DialContext(context.Background(), N.NetworkTCP, testDestinations(1)[0])
		require.NoError(t, err)
		require.NotNil(t, conn)
		require.Len(t, b.connections(), 1)
		require.Zero(t, c.dials())
		require.Nil(t, fallback.group.history.LoadURLTestHistory("a"))
		require.NotNil(t, fallback.group.history.LoadURLTestHistory("b"))
		require.Equal(t, "b", fallback.Selected(N.NetworkTCP).Tag())
	})
}

func TestFallbackRaceSelectedWinsLate(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		// a is slow but first, and b answers after it: neither is counted
		a, b := newRaceTestOutbound("a"), newRaceTestOutbound("b")
		a.delay = testRaceDelay + 20*time.Millisecond
		b.delay = 5 * testRaceDelay
		fallback := newRaceTestFallback(nil, a, b)
		for _, destination := range testDestinations(2 * raceFailureThreshold) {
			_, err := fallback.DialContext(context.Background(), N.NetworkTCP, destination)
			require.NoError(t, err)
		}
		time.Sleep(testRaceGrace)
		require.Equal(t, 2*raceFailureThreshold, b.dials())
		require.Len(t, b.connections(), 2*raceFailureThreshold)
		require.NotNil(t, fallback.group.history.LoadURLTestHistory("a"))
		require.NotNil(t, fallback.group.history.LoadURLTestHistory("b"))
	})
}

func TestFallbackRaceSlowSelectedKept(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		// a lost a SYN on every connection and answers after b won, but
		// within the test timeout: it is slow, not dead, and stays selected
		listener := &testEventListener{}
		a, b := newRaceTestOutbound("a"), newRaceTestOutbound("b")
		a.delay = time.Second - time.Millisecond
		b.delay = 30 * time.Millisecond
		fallback := newRaceTestFallback(listener, a, b)
		listener.take()
		for _, destination := range testDestinations(4 * raceFailureThreshold) {
			_, err := fallback.DialContext(context.Background(), N.NetworkTCP, destination)
			require.NoError(t, err)
		}
		time.Sleep(testRaceGrace)
		require.Len(t, b.connections(), 4*raceFailureThreshold, "b carries the connections")
		require.Len(t, a.connections(), 4*raceFailureThreshold)
		for _, conn := range a.connections() {
			require.True(t, conn.closed.Load(), "the late connections of a are closed")
		}
		require.NotNil(t, fallback.group.history.LoadURLTestHistory("a"))
		require.Equal(t, "a", fallback.Selected(N.NetworkTCP).Tag())
		require.Empty(t, listener.take())
	})
}

func TestFallbackRaceLaterLoserCounted(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		// b is dialed beside the slow a and never answers: once its grace
		// time ends for three destinations, b is unavailable
		a, b, c := newRaceTestOutbound("a"), newRaceTestOutbound("b"), newRaceTestOutbound("c")
		a.delay = testRaceDelay + 20*time.Millisecond
		b.hang = true
		fallback := newRaceTestFallback(nil, a, b, c)
		for _, destination := range testDestinations(raceFailureThreshold) {
			_, err := fallback.DialContext(context.Background(), N.NetworkTCP, destination)
			require.NoError(t, err)
		}
		time.Sleep(testRaceGrace)
		require.Nil(t, fallback.group.history.LoadURLTestHistory("b"))
		require.NotNil(t, fallback.group.history.LoadURLTestHistory("a"))
		require.Equal(t, "a", fallback.Selected(N.NetworkTCP).Tag())
	})
}

func TestFallbackRaceAllFail(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, b := newRaceTestOutbound("a"), newRaceTestOutbound("b")
		a.err = errTestDial
		b.err = errTestDial
		fallback := newRaceTestFallback(nil, a, b)
		_, err := fallback.DialContext(context.Background(), N.NetworkTCP, testDestinations(1)[0])
		require.ErrorIs(t, err, errTestDial)
		require.Nil(t, fallback.group.history.LoadURLTestHistory("a"))
		require.Nil(t, fallback.group.history.LoadURLTestHistory("b"))
	})
}

func TestFallbackRaceDestinationErrorKeepsMember(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, b := newRaceTestOutbound("a"), newRaceTestOutbound("b")
		a.err = adapter.NewDestinationError(errTestDial)
		fallback := newRaceTestFallback(nil, a, b)
		_, err := fallback.DialContext(context.Background(), N.NetworkTCP, testDestinations(1)[0])
		require.True(t, adapter.IsDestinationError(err))
		require.Zero(t, b.dials())
		require.NotNil(t, fallback.group.history.LoadURLTestHistory("a"))
		require.Equal(t, "a", fallback.Selected(N.NetworkTCP).Tag())
	})
}

func TestFallbackRaceCanceledCountsNothing(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, b := newRaceTestOutbound("a"), newRaceTestOutbound("b")
		a.hang = true
		b.hang = true
		fallback := newRaceTestFallback(nil, a, b)
		for _, destination := range testDestinations(2 * raceFailureThreshold) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*testRaceDelay)
			_, err := fallback.DialContext(ctx, N.NetworkTCP, destination)
			cancel()
			require.ErrorIs(t, err, context.DeadlineExceeded)
		}
		require.NotNil(t, fallback.group.history.LoadURLTestHistory("a"))
		require.NotNil(t, fallback.group.history.LoadURLTestHistory("b"))
	})
}

func TestFallbackRaceMembers(t *testing.T) {
	t.Parallel()
	tags := func(members []adapter.Outbound) []string {
		result := make([]string, 0, len(members))
		for _, member := range members {
			result = append(result, member.Tag())
		}
		return result
	}
	a, b, c, d := newRaceTestOutbound("a"), newRaceTestOutbound("b"), newRaceTestOutbound("c"), newRaceTestOutbound("d")
	fallback := newRaceTestFallback(nil, a, b, c, d)
	group := fallback.group
	require.Equal(t, []string{"a", "b", "c", "d"}, tags(group.raceMembers(N.NetworkTCP)))

	// an unavailable member is not raced with
	group.history.DeleteURLTestHistory("b")
	require.Equal(t, []string{"a", "c", "d"}, tags(group.raceMembers(N.NetworkTCP)))

	// the selected member is first, then those after it, then those before
	group.history.DeleteURLTestHistory("a")
	fallback.PerformUpdateCheck()
	require.Equal(t, "c", fallback.Selected(N.NetworkTCP).Tag())
	storeAll(group.history, "a")
	require.Equal(t, []string{"c", "d", "a"}, tags(group.raceMembers(N.NetworkTCP)))

	// a lazy member that is not being tested is not raced with
	group.setLazy([]string{"d"})
	require.Equal(t, []string{"c", "a"}, tags(group.raceMembers(N.NetworkTCP)))
	group.setDormant("d", false)
	require.Equal(t, []string{"c", "d", "a"}, tags(group.raceMembers(N.NetworkTCP)))

	// before the first test round every member that is tested counts
	fresh := newRaceTestFallback(nil, newRaceTestOutbound("a"), newRaceTestOutbound("b"))
	fresh.group.tested.Store(false)
	fresh.group.history.DeleteURLTestHistory("b")
	require.Equal(t, []string{"a", "b"}, tags(fresh.group.raceMembers(N.NetworkTCP)))
}

func TestFallbackRaceOff(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		// without race_delay the selected member is the only one dialed
		a, b := newRaceTestOutbound("a"), newRaceTestOutbound("b")
		a.delay = 5 * testRaceDelay
		fallback := newRaceTestFallback(nil, a, b)
		fallback.raceDelay = 0
		fallback.raceBreaker = nil
		_, err := fallback.DialContext(context.Background(), N.NetworkTCP, testDestinations(1)[0])
		require.NoError(t, err)
		require.Zero(t, b.dials())
	})
}

func TestFallbackRaceLeavesUDP(t *testing.T) {
	t.Parallel()
	a, b := newRaceTestOutbound("a"), newRaceTestOutbound("b")
	fallback := newRaceTestFallback(nil, a, b)
	_, err := fallback.ListenPacket(context.Background(), testDestinations(1)[0])
	require.ErrorIs(t, err, errTestDial)
	require.Equal(t, 1, a.dials())
	require.Zero(t, b.dials(), "a packet connection is not raced")
	require.Nil(t, fallback.group.history.LoadURLTestHistory("a"))
}

func TestNewFallbackRaceDelay(t *testing.T) {
	t.Parallel()
	newFallback := func(raceDelay time.Duration) (adapter.Outbound, error) {
		return NewFallback(context.Background(), nil, nil, "fallback", option.FallbackOutboundOptions{
			Outbounds: []string{"a", "b"},
			RaceDelay: badoption.Duration(raceDelay),
		})
	}
	detour, err := newFallback(0)
	require.NoError(t, err)
	require.Zero(t, detour.(*URLTest).RaceDelay())
	require.Nil(t, detour.(*URLTest).raceBreaker)

	detour, err = newFallback(250 * time.Millisecond)
	require.NoError(t, err)
	require.Equal(t, 250*time.Millisecond, detour.(*URLTest).RaceDelay())
	require.NotNil(t, detour.(*URLTest).raceBreaker)

	_, err = newFallback(minRaceDelay)
	require.NoError(t, err)
	_, err = newFallback(minRaceDelay - time.Millisecond)
	require.Error(t, err)
	_, err = newFallback(-time.Second)
	require.Error(t, err)
}
