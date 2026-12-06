package metrics

import (
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// EgressRecentWindow is how long a destination that the egress guard refused
// stays in the recent metric after its last refusal.
const EgressRecentWindow = 10 * time.Minute

// EgressRecentLimit is the most destinations the recent metric holds. A
// client that sweeps addresses or ports would otherwise add one series per
// destination; a refusal of a new destination while the metric is full is
// counted in the total only, and as a dropped destination.
const EgressRecentLimit = 256

type egressKey struct {
	outbound string
	network  string
	port     uint16
}

type egressRecentKey struct {
	outbound string
	network  string
	address  netip.Addr
	port     uint16
	domain   string
	url      string
}

type egressRecent struct {
	count uint64
	last  int64 // unix nanoseconds
}

// egressRecentSet holds the destinations of the recent metric. Refusals are
// rare (misrouted direct traffic), so one mutex is enough.
type egressRecentSet struct {
	access  sync.Mutex
	entries map[egressRecentKey]*egressRecent
	dropped uint64
}

// prune drops the destinations whose last refusal is older than
// EgressRecentWindow. The caller holds access.
func (s *egressRecentSet) prune(now time.Time) {
	oldest := now.Add(-EgressRecentWindow).UnixNano()
	for key, recent := range s.entries {
		if recent.last < oldest {
			delete(s.entries, key)
		}
	}
}

// EgressBlocked counts a connection that the egress guard refused: by
// outbound, network and port for good, and with its address, domain and URL
// for EgressRecentWindow, so an alert can name the destination. At most
// EgressRecentLimit destinations are held at a time.
func (r *Registry) EgressBlocked(outbound string, network string, destination netip.AddrPort, domain string, url string) {
	if r == nil {
		return
	}
	loadCounter(&r.egress, egressKey{outbound, network, destination.Port()}).Add(1)
	key := egressRecentKey{outbound, network, destination.Addr(), destination.Port(), domain, url}
	now := time.Now()
	set := &r.egressRecent
	set.access.Lock()
	defer set.access.Unlock()
	recent, loaded := set.entries[key]
	if !loaded {
		if len(set.entries) >= EgressRecentLimit {
			set.prune(now)
		}
		if len(set.entries) >= EgressRecentLimit {
			set.dropped++
			return
		}
		if set.entries == nil {
			set.entries = make(map[egressRecentKey]*egressRecent)
		}
		recent = new(egressRecent)
		set.entries[key] = recent
	}
	recent.count++
	recent.last = now.UnixNano()
}

type EgressSnapshot struct {
	Outbound string
	Network  string
	Port     uint16
	Blocked  uint64
}

type EgressRecentSnapshot struct {
	Outbound string
	Network  string
	Address  netip.Addr
	Port     uint16
	Domain   string
	URL      string
	Blocked  uint64
}

// egressSnapshot reads the egress counters and the number of dropped recent
// destinations, and drops the recent destinations whose last refusal is older
// than EgressRecentWindow.
func (r *Registry) egressSnapshot(now time.Time) ([]EgressSnapshot, []EgressRecentSnapshot, uint64) {
	var (
		blocked []EgressSnapshot
		recent  []EgressRecentSnapshot
	)
	r.egress.Range(func(key, value any) bool {
		egress := key.(egressKey)
		blocked = append(blocked, EgressSnapshot{
			Outbound: egress.outbound,
			Network:  egress.network,
			Port:     egress.port,
			Blocked:  value.(*atomic.Uint64).Load(),
		})
		return true
	})
	set := &r.egressRecent
	set.access.Lock()
	set.prune(now)
	for destination, statistics := range set.entries {
		recent = append(recent, EgressRecentSnapshot{
			Outbound: destination.outbound,
			Network:  destination.network,
			Address:  destination.address,
			Port:     destination.port,
			Domain:   destination.domain,
			URL:      destination.url,
			Blocked:  statistics.count,
		})
	}
	dropped := set.dropped
	set.access.Unlock()
	sort.Slice(blocked, func(i, j int) bool {
		a, b := blocked[i], blocked[j]
		if a.Outbound != b.Outbound {
			return a.Outbound < b.Outbound
		}
		if a.Network != b.Network {
			return a.Network < b.Network
		}
		return a.Port < b.Port
	})
	sort.Slice(recent, func(i, j int) bool {
		a, b := recent[i], recent[j]
		if a.URL != b.URL {
			return a.URL < b.URL
		}
		if a.Address != b.Address {
			return a.Address.Less(b.Address)
		}
		return a.Outbound < b.Outbound
	})
	return blocked, recent, dropped
}
