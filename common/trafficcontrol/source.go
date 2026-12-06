package trafficcontrol

import (
	"cmp"
	"net/netip"
	"slices"

	C "github.com/pasadizo-net/pasadizo/constant"

	"github.com/gofrs/uuid/v5"
)

type SourceKey struct {
	Source      netip.Addr
	InboundType string
	Inbound     string
}

type SourceStatistics struct {
	SourceKey
	Upload      int64
	Download    int64
	Connections int
}

// closedSourceLimit is the most sources whose closed traffic the manager
// keeps. When a new source would pass it, the sources whose traffic was
// folded longest ago are forgotten, closedSourceLimit/8 at a time, so that a
// box with many short-lived client addresses does not grow without end.
const closedSourceLimit = 4096

type sourceTraffic struct {
	upload   int64
	download int64
	// folded is the value of Manager.sourceFolds when traffic was last
	// folded into this source; a smaller one is older.
	folded uint64
}

// KeepSourceStatistics makes the manager keep the traffic of closed
// connections per source address, for SourceStatistics. Without it the
// manager keeps only the totals, and SourceStatistics counts only the open
// connections and the closed connections list. Call it before the manager
// tracks a connection.
func (m *Manager) KeepSourceStatistics() {
	m.keepSources = true
}

func newSourceKey(metadata *TrackerMetadata) SourceKey {
	return SourceKey{
		Source:      metadata.Metadata.Source.Addr.Unmap(),
		InboundType: metadata.Metadata.InboundType,
		Inbound:     metadata.Metadata.Inbound,
	}
}

// foldClosed adds the traffic of a closed connection that leaves the closed
// connections list to the running totals. It must be called with
// closedConnectionsAccess held.
func (m *Manager) foldClosed(metadata *TrackerMetadata) {
	upload := metadata.Upload.Load()
	download := metadata.Download.Load()
	m.closedUploadTotal += upload
	m.closedDownloadTotal += download
	if !m.keepSources {
		return
	}
	if m.closedSourceTraffic == nil {
		m.closedSourceTraffic = make(map[SourceKey]sourceTraffic)
	}
	key := newSourceKey(metadata)
	traffic, loaded := m.closedSourceTraffic[key]
	if !loaded && len(m.closedSourceTraffic) >= closedSourceLimit {
		m.forgetOldestSources()
	}
	m.sourceFolds++
	traffic.upload += upload
	traffic.download += download
	traffic.folded = m.sourceFolds
	m.closedSourceTraffic[key] = traffic
}

// forgetOldestSources drops the closedSourceLimit/8 sources whose traffic was
// folded longest ago. It must be called with closedConnectionsAccess held.
func (m *Manager) forgetOldestSources() {
	folds := make([]uint64, 0, len(m.closedSourceTraffic))
	for _, traffic := range m.closedSourceTraffic {
		folds = append(folds, traffic.folded)
	}
	slices.Sort(folds)
	newest := folds[closedSourceLimit/8-1]
	for key, traffic := range m.closedSourceTraffic {
		if traffic.folded <= newest {
			delete(m.closedSourceTraffic, key)
		}
	}
}

// SourceStatistics returns the total traffic and the number of active
// connections of each source address, the same totals that Total reports
// split by client, when KeepSourceStatistics was called and no source was
// forgotten. With byInbound, a source is reported once for every inbound it
// came through. DNS connections count towards the traffic but not towards the
// active connections, as in the connections list.
func (m *Manager) SourceStatistics(byInbound bool) []SourceStatistics {
	statistics := make(map[SourceKey]*SourceStatistics)
	entry := func(key SourceKey) *SourceStatistics {
		if !byInbound {
			key.InboundType = ""
			key.Inbound = ""
		}
		item := statistics[key]
		if item == nil {
			item = &SourceStatistics{SourceKey: key}
			statistics[key] = item
		}
		return item
	}
	m.closedConnectionsAccess.Lock()
	for key, traffic := range m.closedSourceTraffic {
		item := entry(key)
		item.Upload += traffic.upload
		item.Download += traffic.download
	}
	for element := m.closedConnections.Front(); element != nil; element = element.Next() {
		item := entry(newSourceKey(&element.Value))
		item.Upload += element.Value.Upload.Load()
		item.Download += element.Value.Download.Load()
	}
	m.connections.Range(func(_ uuid.UUID, tracker Tracker) bool {
		metadata := tracker.Metadata()
		item := entry(newSourceKey(metadata))
		item.Upload += metadata.Upload.Load()
		item.Download += metadata.Download.Load()
		if metadata.OutboundType != C.TypeDNS {
			item.Connections++
		}
		return true
	})
	m.closedConnectionsAccess.Unlock()
	result := make([]SourceStatistics, 0, len(statistics))
	for _, item := range statistics {
		result = append(result, *item)
	}
	slices.SortFunc(result, func(a, b SourceStatistics) int {
		return cmp.Or(
			a.Source.Compare(b.Source),
			cmp.Compare(a.InboundType, b.InboundType),
			cmp.Compare(a.Inbound, b.Inbound),
		)
	})
	return result
}
