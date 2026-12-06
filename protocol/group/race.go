package group

import (
	"context"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/pasadizo-net/pasadizo/adapter"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// A fallback group with a race delay opens a TCP connection as Happy Eyeballs
// (draft-ietf-happy-happyeyeballs-v3) opens one over several addresses, with
// its members in place of the addresses: the selected member is dialed first,
// and each time the delay passes without an answer the next available member
// is dialed beside the ones before it. The first dial that succeeds carries
// the connection. A member that died between two URL tests then costs a new
// connection the delay, not the time until the next test.
//
// A member that lost the race is not dead for that alone: on a lossy path one
// lost SYN costs a second, and the next member wins. The dials that lost go on
// after the race, for as long as a URL test of the group may take, and only a
// dial that fails or has no answer in that time counts against its member.

const (
	minRaceDelay = 10 * time.Millisecond
	// A member that lost races for this many different destinations within
	// the window, while its own dial had no answer within the group's test
	// timeout, is unavailable until its next successful test. They are the numbers the documentation of the
	// loadbalance circuit breaker suggests.
	raceFailureThreshold = 3
	raceFailureWindow    = defaultLoadBalanceFailureWindow
)

func checkRaceDelay(raceDelay time.Duration) error {
	if raceDelay != 0 && raceDelay < minRaceDelay {
		return E.New("race_delay must be at least ", minRaceDelay)
	}
	return nil
}

// raceDialFunc opens the connection through one member.
type raceDialFunc func(ctx context.Context, member adapter.Outbound) (net.Conn, error)

// raceOutcome is what the race knew of one member when it ended, or, for a
// dial that lost it, what that dial showed after it.
type raceOutcome struct {
	// pending is set when the member's dial had started and not returned;
	// for a dial that lost, when it had no answer within the grace time.
	pending bool
	// err is the error of the member's dial, when it returned one.
	err error
}

type raceResult struct {
	index int
	conn  net.Conn
	err   error
}

// raceMembers returns the members a new connection may race over: the
// selected one, then the other available members that are being tested, those
// after it in the list before those before it. Until the first test round has
// finished every member counts as available, as it does for the group's
// health events.
func (g *URLTestGroup) raceMembers(network string) []adapter.Outbound {
	var selected adapter.Outbound
	if network == N.NetworkUDP {
		selected = g.selectedOutboundUDP.Load()
	} else {
		selected = g.selectedOutboundTCP.Load()
	}
	if selected == nil {
		selected, _ = g.Select(network)
	}
	if selected == nil {
		return nil
	}
	members := []adapter.Outbound{selected}
	index := slices.Index(g.outbounds, selected)
	tested := g.tested.Load()
	for offset := 1; offset < len(g.outbounds); offset++ {
		detour := g.outbounds[(index+offset)%len(g.outbounds)]
		if !common.Contains(detour.Network(), network) || g.isDormant(detour.Tag()) {
			continue
		}
		if tested {
			realTag := RealTag(detour, network)
			if realTag == "" || g.history.LoadURLTestHistory(realTag) == nil {
				continue
			}
		}
		members = append(members, detour)
	}
	return members
}

// newRaceContext returns a context for one dial of a race. It carries the
// values and the deadline of parent and is canceled when parent is. cancel
// ends it and releases it. detach is for the dial that won: it leaves the
// context alive, because some transports bind the connection they return to
// the context of its dial, and takes it off parent, so that a parent that
// lives as long as the program does not keep one context for every
// connection. The deadline of parent still ends it.
func newRaceContext(parent context.Context) (ctx context.Context, cancel func(), detach func()) {
	ctx = context.WithoutCancel(parent)
	cancelDeadline := func() {}
	if deadline, hasDeadline := parent.Deadline(); hasDeadline {
		ctx, cancelDeadline = context.WithDeadline(ctx, deadline)
	}
	ctx, cancelDial := context.WithCancel(ctx)
	stop := context.AfterFunc(parent, cancelDial)
	return ctx, func() {
			stop()
			cancelDial()
			cancelDeadline()
		}, func() {
			stop()
		}
}

// raceLateFunc is told what a dial that lost the race showed after it: an
// error, or, with pending, no answer within the grace time.
type raceLateFunc func(index int, outcome raceOutcome)

// raceDial dials members[0] and, each time delay passes while no dial has
// succeeded, the next member beside the ones that still run. A dial that
// fails starts the next member at once. It returns the connection of the
// first dial that succeeds with the index of its member. When ctx ends first
// the result is its error, and when every dial failed it is the last error,
// or the first destination error: after one, the members that have not
// started are left alone, since a member that reached its server says the
// destination is the problem, and a group does not fail over for that. The
// index is -1 without a connection.
//
// The dials that lost to a winner go on after raceDial returned, no longer
// bound to the end of ctx, until grace has passed since each started. A
// connection one of them returns is closed, and late is called for one that
// fails or reaches the end of its grace time, which then ends it. A dial that
// lost to the end of ctx is canceled at once, as is every dial when no dial
// won.
func raceDial(ctx context.Context, members []adapter.Outbound, delay time.Duration, grace time.Duration, dial raceDialFunc, late raceLateFunc) (net.Conn, int, []raceOutcome, error) {
	var (
		access  sync.Mutex
		decided bool
	)
	// every dial has room for its result, so none ever waits to send it
	results := make(chan raceResult, len(members))
	outcomes := make([]raceOutcome, len(members))
	cancels := make([]func(), len(members))
	detaches := make([]func(), len(members))
	starts := make([]time.Time, len(members))
	// the grace timers of the dials that lost, and whether each has fired
	graces := make([]*time.Timer, len(members))
	expired := make([]bool, len(members))
	start := func(index int) {
		dialCtx, cancel, detach := newRaceContext(ctx)
		cancels[index] = cancel
		detaches[index] = detach
		starts[index] = time.Now()
		outcomes[index].pending = true
		go func() {
			conn, err := dial(dialCtx, members[index])
			// an error after the deadline of ctx is not an answer
			answered := dialCtx.Err() == nil
			access.Lock()
			if !decided {
				results <- raceResult{index, conn, err}
				access.Unlock()
				return
			}
			graceTimer, graceExpired := graces[index], expired[index]
			access.Unlock()
			if conn != nil {
				conn.Close()
			}
			if graceTimer == nil {
				// canceled with the race: nothing to tell
				return
			}
			graceTimer.Stop()
			cancel()
			switch {
			case err == nil:
			case graceExpired:
				late(index, raceOutcome{pending: true})
			case answered:
				late(index, raceOutcome{err: err})
			}
		}()
	}
	finish := func(winner int) {
		access.Lock()
		defer access.Unlock()
		decided = true
		// the dials that returned before the race was decided; an error
		// after ctx ended is the end of ctx, not an answer of the member
		returned := make([]bool, len(members))
	drain:
		for {
			select {
			case result := <-results:
				returned[result.index] = true
				if result.err == nil || ctx.Err() == nil {
					outcomes[result.index] = raceOutcome{err: result.err}
				}
				if result.conn != nil {
					result.conn.Close()
				}
			default:
				break drain
			}
		}
		for index, cancel := range cancels {
			switch {
			case cancel == nil:
			case index == winner:
				detaches[index]()
			case returned[index] || !outcomes[index].pending:
				cancel()
			case winner >= 0:
				// a dial that lost to a winner gets the rest of its
				// grace time, whatever happens to ctx
				detaches[index]()
				graces[index] = time.AfterFunc(time.Until(starts[index].Add(grace)), func() {
					access.Lock()
					expired[index] = true
					access.Unlock()
					cancel()
				})
			default:
				cancel()
			}
		}
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	var destinationErr, lastErr error
	started, running := 1, 1
	startMore := true
	start(0)
	for {
		var next <-chan time.Time
		if startMore && started < len(members) {
			next = timer.C
		}
		select {
		case <-ctx.Done():
			finish(-1)
			return nil, -1, outcomes, ctx.Err()
		case <-next:
			if ctx.Err() != nil {
				finish(-1)
				return nil, -1, outcomes, ctx.Err()
			}
			start(started)
			started++
			running++
			timer.Reset(delay)
		case result := <-results:
			if result.err == nil {
				outcomes[result.index] = raceOutcome{}
				finish(result.index)
				return result.conn, result.index, outcomes, nil
			}
			if ctx.Err() != nil {
				// the dial ended because ctx did: that is no failure of
				// its member, and no reason to start another one
				finish(-1)
				return nil, -1, outcomes, ctx.Err()
			}
			running--
			outcomes[result.index] = raceOutcome{err: result.err}
			lastErr = result.err
			if adapter.IsDestinationError(result.err) {
				startMore = false
				if destinationErr == nil {
					destinationErr = result.err
				}
			} else if startMore && started < len(members) {
				start(started)
				started++
				running++
				timer.Reset(delay)
			}
			if running == 0 {
				finish(-1)
				if destinationErr != nil {
					return nil, -1, outcomes, destinationErr
				}
				return nil, -1, outcomes, lastErr
			}
		}
	}
}

// RaceDelay is the delay of the group's connection race; zero when the group
// does not race.
func (s *URLTest) RaceDelay() time.Duration {
	return s.raceDelay
}

// RaceDial opens a TCP connection to the destination through the selected
// member and, when the group races and has other available members, through
// those as raceDial describes. It returns the member that carries the
// connection. dial opens the connection through one member.
//
// A race keeps the account of its members itself, see accountRace. Without a
// race the error of the one dial is returned as it is, and the caller keeps
// the account, as it does for a group that does not race.
func (s *URLTest) RaceDial(ctx context.Context, destination M.Socksaddr, dial func(ctx context.Context, member adapter.Outbound) (net.Conn, error)) (net.Conn, adapter.Outbound, error) {
	s.group.Touch()
	return s.raceDialMembers(ctx, destination, s.group.raceMembers(N.NetworkTCP), dial)
}

// raceDialMembers is RaceDial over members, which raceMembers returned.
func (s *URLTest) raceDialMembers(ctx context.Context, destination M.Socksaddr, members []adapter.Outbound, dial raceDialFunc) (net.Conn, adapter.Outbound, error) {
	if len(members) == 0 {
		return nil, nil, E.New("missing supported outbound")
	}
	if s.raceDelay <= 0 || len(members) == 1 {
		conn, err := dial(ctx, members[0])
		return conn, members[0], err
	}
	conn, winner, outcomes, err := raceDial(ctx, members, s.raceDelay, s.group.timeout, dial, func(index int, outcome raceOutcome) {
		s.accountLostDial(ctx, destination, members[index], outcome)
	})
	s.accountRace(ctx, destination, members, outcomes, winner)
	if err != nil {
		return nil, members[0], err
	}
	return conn, members[winner], nil
}

// accountRace counts what a race showed of the members, in the account the
// group already keeps, which is the URL test history:
//
//   - a member whose dial failed is unavailable at once, as after a failed
//     connection without a race, unless the error is a destination error or
//     the dial was closed or canceled;
//   - a member whose dial lost the race is counted when that dial ends, by
//     accountLostDial.
//
// The group selects again once, and only when a member became unavailable,
// so one lost race changes neither the selected member nor a health event.
func (s *URLTest) accountRace(ctx context.Context, destination M.Socksaddr, members []adapter.Outbound, outcomes []raceOutcome, winner int) {
	var changed bool
	for index, outcome := range outcomes {
		if outcome.pending {
			continue
		}
		// without a winner the caller logs the error it gets
		if s.countRaceOutcome(ctx, destination, members[index], outcome, winner >= 0) {
			changed = true
		}
	}
	if changed {
		s.PerformUpdateCheck()
	}
}

// accountLostDial counts what the dial of a member that lost a race showed
// after it:
//
//   - a dial that failed makes the member unavailable at once, as in
//     accountRace;
//   - a dial that had no answer within the group's test timeout counts as
//     the loadbalance circuit breaker counts failed connections, since one
//     can be one slow destination: the member is unavailable after
//     raceFailureThreshold different destinations within raceFailureWindow.
//
// A dial that opened its connection late counts nothing: the member is slow,
// or lost a packet, not dead.
func (s *URLTest) accountLostDial(ctx context.Context, destination M.Socksaddr, member adapter.Outbound, outcome raceOutcome) {
	if s.group.closed.Load() {
		return
	}
	if s.countRaceOutcome(ctx, destination, member, outcome, true) {
		s.PerformUpdateCheck()
	}
}

// countRaceOutcome drops the URL test history of the member when the outcome
// of its dial makes it unavailable, and reports whether it did. A member that
// picks its own member by destination, a loadbalance group, is left alone: it
// keeps the account of its members, and this group hears of its health from
// it.
func (s *URLTest) countRaceOutcome(ctx context.Context, destination M.Socksaddr, member adapter.Outbound, outcome raceOutcome, logError bool) bool {
	realTag := failedTag(member, N.NetworkTCP)
	if realTag == "" {
		return false
	}
	switch {
	case outcome.err != nil:
		if E.IsClosedOrCanceled(outcome.err) || adapter.IsDestinationError(outcome.err) {
			return false
		}
		if logError {
			s.logger.ErrorContext(ctx, E.Cause(outcome.err, "race: outbound ", member.Tag()))
		}
	case outcome.pending:
		s.logger.DebugContext(ctx, "race: outbound ", member.Tag(), " lost and had no answer for ", destination, " in ", s.group.timeout)
		if !s.raceBreaker.fail(member.Tag(), destination, time.Now()) {
			return false
		}
		s.logger.Warn("outbound ", member.Tag(), " lost the race without an answer for ", raceFailureThreshold, " destinations in ", raceFailureWindow, ", marked unavailable")
	default:
		return false
	}
	s.group.history.DeleteURLTestHistory(realTag)
	return true
}
