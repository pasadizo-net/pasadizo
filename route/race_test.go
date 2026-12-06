package route

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/pasadizo-net/pasadizo/adapter"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

// raceTestMember opens a connection and keeps the outbound chain its dial
// was given.
type raceTestMember struct {
	reportTestOutbound
	err    error
	access sync.Mutex
	chains [][]string
}

func newRaceTestMember(tag string) *raceTestMember {
	return &raceTestMember{reportTestOutbound: newReportTestOutbound(tag)}
}

func (o *raceTestMember) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	var chain []string
	for _, it := range adapter.ContextFrom(ctx).OutboundChain {
		chain = append(chain, it.Tag())
	}
	o.access.Lock()
	o.chains = append(o.chains, chain)
	o.access.Unlock()
	if o.err != nil {
		return nil, o.err
	}
	conn, _ := net.Pipe()
	return conn, nil
}

// raceTestGroup dials every member it holds and gives the connection of the
// one named winner, or the error of its dial.
type raceTestGroup struct {
	reportTestGroup
	delay   time.Duration
	members []adapter.Outbound
	winner  adapter.Outbound
}

func (g *raceTestGroup) RaceDelay() time.Duration { return g.delay }

func (g *raceTestGroup) RaceDial(ctx context.Context, destination M.Socksaddr, dial func(ctx context.Context, member adapter.Outbound) (net.Conn, error)) (net.Conn, adapter.Outbound, error) {
	var winnerConn net.Conn
	for _, member := range g.members {
		conn, err := dial(ctx, member)
		if err != nil {
			if member == g.winner {
				return nil, nil, err
			}
			continue
		}
		if member == g.winner {
			winnerConn = conn
		} else {
			conn.Close()
		}
	}
	return winnerConn, g.winner, nil
}

func TestDialConnectionRace(t *testing.T) {
	t.Parallel()
	destination := M.ParseSocksaddrHostPort("example.com", 443)
	dialConnection := func(chain ...adapter.Outbound) ([]adapter.Outbound, error) {
		metadata := adapter.InboundContext{Destination: destination, OutboundChain: chain}
		ctx := adapter.WithContext(context.Background(), &metadata)
		conn, usedChain, err := (&ConnectionManager{}).dialConnection(ctx, chain[len(chain)-1], &metadata)
		if conn != nil {
			conn.Close()
		}
		require.Equal(t, chain, metadata.OutboundChain, "the metadata of the connection is not changed")
		return usedChain, err
	}
	newGroup := func(delay time.Duration, winner adapter.Outbound, members ...adapter.Outbound) *raceTestGroup {
		return &raceTestGroup{
			reportTestGroup: reportTestGroup{reportTestOutbound: newReportTestOutbound("fallback")},
			delay:           delay,
			members:         members,
			winner:          winner,
		}
	}

	// a group that does not race is not asked: the last outbound is dialed
	primary, backup := newRaceTestMember("primary"), newRaceTestMember("backup")
	group := newGroup(0, backup, primary, backup)
	usedChain, err := dialConnection(group, primary)
	require.NoError(t, err)
	require.Equal(t, []adapter.Outbound{group, primary}, usedChain)
	require.Equal(t, [][]string{{"fallback", "primary"}}, primary.chains)
	require.Empty(t, backup.chains)

	// the selected member wins: the chain is the resolved one
	primary, backup = newRaceTestMember("primary"), newRaceTestMember("backup")
	group = newGroup(time.Second, primary, primary, backup)
	usedChain, err = dialConnection(group, primary)
	require.NoError(t, err)
	require.Equal(t, []adapter.Outbound{group, primary}, usedChain)
	require.Equal(t, [][]string{{"fallback", "primary"}}, primary.chains)
	require.Equal(t, [][]string{{"fallback", "backup"}}, backup.chains, "another member is dialed with its own chain")

	// another member wins: the chain ends at it
	primary, backup = newRaceTestMember("primary"), newRaceTestMember("backup")
	group = newGroup(time.Second, backup, primary, backup)
	usedChain, err = dialConnection(group, primary)
	require.NoError(t, err)
	require.Equal(t, []adapter.Outbound{group, backup}, usedChain)

	// the group is found below a group that does not race, and the selected
	// member is dialed through the last outbound of the chain
	primary, backup = newRaceTestMember("primary"), newRaceTestMember("backup")
	inner := &reportTestGroup{reportTestOutbound: newReportTestOutbound("inner")}
	group = newGroup(time.Second, backup, inner, backup)
	outer := &reportTestGroup{reportTestOutbound: newReportTestOutbound("outer")}
	usedChain, err = dialConnection(outer, group, inner, primary)
	require.NoError(t, err)
	require.Equal(t, []adapter.Outbound{outer, group, backup}, usedChain)
	require.Equal(t, [][]string{{"outer", "fallback", "inner", "primary"}}, primary.chains)
	require.Equal(t, [][]string{{"outer", "fallback", "backup"}}, backup.chains)

	// an error of the race is the error of the dial
	failing := newReportTestOutbound("failing")
	group = newGroup(time.Second, &failing, &failing)
	_, err = dialConnection(group, &failing)
	require.ErrorIs(t, err, net.ErrClosed)

	// a group at the end of the chain has no member to dial
	group = newGroup(time.Second, nil)
	racer, _ := raceGroup([]adapter.Outbound{group})
	require.Nil(t, racer)
	racer, _ = raceGroup(nil)
	require.Nil(t, racer)
}

// raceTestBalancer spreads destinations over its members, and is never
// dialed itself in a race: its member is.
type raceTestBalancer struct {
	reportTestDestinationGroup
	leaf   adapter.Outbound
	dialed bool
}

func (g *raceTestBalancer) SelectedFor(string, M.Socksaddr) adapter.Outbound { return g.leaf }

func (g *raceTestBalancer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	g.dialed = true
	return nil, net.ErrClosed
}

// raceTestCount counts a connection on outbounds by tag. An outbound in
// retired was replaced by a reload.
type raceTestCount struct {
	access  sync.Mutex
	counts  map[string]int
	retired map[string]bool
}

func (c *raceTestCount) Add(chain ...adapter.Outbound) bool {
	c.access.Lock()
	defer c.access.Unlock()
	for _, it := range chain {
		if c.retired[it.Tag()] {
			return false
		}
	}
	for _, it := range chain {
		c.counts[it.Tag()]++
	}
	return true
}

func (c *raceTestCount) Remove(chain ...adapter.Outbound) {
	c.access.Lock()
	defer c.access.Unlock()
	for _, it := range chain {
		c.counts[it.Tag()]--
		if c.counts[it.Tag()] == 0 {
			delete(c.counts, it.Tag())
		}
	}
}

func (c *raceTestCount) Release() {}

// A member of a race that is a group is resolved to the outbound it spreads
// the destination to, which is dialed and counted, so that a reload does not
// close the outbound that carries the connection.
func TestDialConnectionRaceCountsMemberChain(t *testing.T) {
	t.Parallel()
	destination := M.ParseSocksaddrHostPort("example.com", 443)
	type setup struct {
		primary, leaf *raceTestMember
		balancer      *raceTestBalancer
		group         *raceTestGroup
		count         *raceTestCount
	}
	newSetup := func(winBalancer bool, retired ...string) setup {
		primary, leaf := newRaceTestMember("primary"), newRaceTestMember("z")
		balancer := &raceTestBalancer{
			reportTestDestinationGroup: reportTestDestinationGroup{reportTestGroup: reportTestGroup{reportTestOutbound: newReportTestOutbound("lb")}},
			leaf:                       leaf,
		}
		group := &raceTestGroup{
			reportTestGroup: reportTestGroup{reportTestOutbound: newReportTestOutbound("fallback")},
			delay:           time.Second,
			members:         []adapter.Outbound{primary, balancer},
			winner:          primary,
		}
		if winBalancer {
			group.winner = balancer
		}
		count := &raceTestCount{counts: map[string]int{"fallback": 1, "primary": 1}, retired: make(map[string]bool)}
		for _, tag := range retired {
			count.retired[tag] = true
		}
		return setup{primary, leaf, balancer, group, count}
	}
	dialConnection := func(it setup) ([]adapter.Outbound, error) {
		metadata := adapter.InboundContext{Destination: destination, OutboundChain: []adapter.Outbound{it.group, it.primary}}
		ctx := adapter.ContextWithCountedConnection(context.Background(), it.count)
		ctx = adapter.WithContext(ctx, &metadata)
		conn, usedChain, err := (&ConnectionManager{}).dialConnection(ctx, it.primary, &metadata)
		if conn != nil {
			conn.Close()
		}
		return usedChain, err
	}

	// the balancer wins: its member carries the connection and is counted,
	// and the selected member is not
	it := newSetup(true)
	usedChain, err := dialConnection(it)
	require.NoError(t, err)
	require.Equal(t, []adapter.Outbound{it.group, it.balancer, it.leaf}, usedChain)
	require.False(t, it.balancer.dialed, "the member of the balancer is dialed, not the balancer")
	require.Equal(t, [][]string{{"fallback", "lb", "z"}}, it.leaf.chains)
	require.Equal(t, map[string]int{"fallback": 1, "lb": 1, "z": 1}, it.count.counts)

	// the selected member wins: the count on the balancer's chain ends
	it = newSetup(false)
	usedChain, err = dialConnection(it)
	require.NoError(t, err)
	require.Equal(t, []adapter.Outbound{it.group, it.primary}, usedChain)
	require.Equal(t, map[string]int{"fallback": 1, "primary": 1}, it.count.counts)

	// a member a reload replaced is not dialed
	it = newSetup(false, "z")
	_, err = dialConnection(it)
	require.NoError(t, err)
	require.Empty(t, it.leaf.chains)
	require.Equal(t, map[string]int{"fallback": 1, "primary": 1}, it.count.counts)

	// the balancer hears of a failure of its member, and the count ends
	it = newSetup(false)
	it.leaf.err = errors.New("dial failed")
	_, err = dialConnection(it)
	require.NoError(t, err)
	require.Equal(t, []string{"tcp z example.com:443"}, it.balancer.reported)
	require.Equal(t, map[string]int{"fallback": 1, "primary": 1}, it.count.counts)
}
