package route

import (
	"context"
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
	conn, _ := net.Pipe()
	return conn, nil
}

// raceTestGroup dials every member it holds and gives the connection of the
// one named winner.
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
			return nil, nil, err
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
