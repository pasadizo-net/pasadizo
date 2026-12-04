package metrics

import (
	"net/netip"
	"sort"
	"sync/atomic"
	"time"
)

// EgressRecentWindow is how long a destination that the egress guard refused
// stays in the recent metric after its last refusal.
const EgressRecentWindow = 10 * time.Minute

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
	count atomic.Uint64
	last  atomic.Int64 // unix nanoseconds
}

// EgressBlocked counts a connection that the egress guard refused: by
// outbound, network and port for good, and with its address, domain and URL
// for EgressRecentWindow, so an alert can name the destination.
func (r *Registry) EgressBlocked(outbound string, network string, destination netip.AddrPort, domain string, url string) {
	if r == nil {
		return
	}
	loadCounter(&r.egress, egressKey{outbound, network, destination.Port()}).Add(1)
	key := egressRecentKey{outbound, network, destination.Addr(), destination.Port(), domain, url}
	value, loaded := r.egressRecent.Load(key)
	if !loaded {
		value, _ = r.egressRecent.LoadOrStore(key, new(egressRecent))
	}
	recent := value.(*egressRecent)
	recent.count.Add(1)
	recent.last.Store(time.Now().UnixNano())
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

// egressSnapshot reads the egress counters, and drops the recent
// destinations whose last refusal is older than EgressRecentWindow.
func (r *Registry) egressSnapshot(now time.Time) ([]EgressSnapshot, []EgressRecentSnapshot) {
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
	oldest := now.Add(-EgressRecentWindow).UnixNano()
	r.egressRecent.Range(func(key, value any) bool {
		destination := key.(egressRecentKey)
		statistics := value.(*egressRecent)
		if statistics.last.Load() < oldest {
			r.egressRecent.Delete(key)
			return true
		}
		recent = append(recent, EgressRecentSnapshot{
			Outbound: destination.outbound,
			Network:  destination.network,
			Address:  destination.address,
			Port:     destination.port,
			Domain:   destination.domain,
			URL:      destination.url,
			Blocked:  statistics.count.Load(),
		})
		return true
	})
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
	return blocked, recent
}
