package trafficcontrol

import (
	"context"
	"net/netip"
	"strconv"
	"testing"

	"github.com/pasadizo-net/pasadizo/adapter"
	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"
)

type testOutbound struct {
	adapter.Outbound
	outboundType string
}

func (o testOutbound) Type() string {
	return o.outboundType
}

func (o testOutbound) Tag() string {
	return o.outboundType + "-out"
}

func openFlow(manager *Manager, inbound string, source string, outboundType string, upload int, download int) tun.FlowTracker {
	flow := manager.RoutedFlow(context.Background(), adapter.InboundContext{
		Inbound:       inbound,
		InboundType:   C.TypeTun,
		Source:        M.ParseSocksaddrHostPort(source, 1000),
		OutboundChain: []adapter.Outbound{testOutbound{outboundType: outboundType}},
	}, nil, nil)
	flow.AttachFlow(nil)
	flow.CountForward(upload)
	flow.CountReverse(download)
	return flow
}

func TestSourceStatistics(t *testing.T) {
	manager := NewManager()
	manager.KeepSourceStatistics()
	openFlow(manager, "tun-a", "192.168.80.2", C.TypeDirect, 10, 100)
	openFlow(manager, "tun-a", "::ffff:192.168.80.2", C.TypeDNS, 1, 2)
	openFlow(manager, "tun-b", "192.168.80.2", C.TypeDirect, 20, 200)
	openFlow(manager, "tun-a", "192.168.80.3", C.TypeDirect, 30, 300).CloseFlow(tun.FlowCloseReason(0))
	// Push more connections than the closed list holds, so that some of them
	// are only kept in the folded totals.
	for range closedConnectionsLimit + 5 {
		openFlow(manager, "tun-a", "192.168.80.4", C.TypeDirect, 1, 2).CloseFlow(tun.FlowCloseReason(0))
	}
	expected := []SourceStatistics{
		{SourceKey: SourceKey{Source: netip.MustParseAddr("192.168.80.2")}, Upload: 31, Download: 302, Connections: 2},
		{SourceKey: SourceKey{Source: netip.MustParseAddr("192.168.80.3")}, Upload: 30, Download: 300},
		{SourceKey: SourceKey{Source: netip.MustParseAddr("192.168.80.4")}, Upload: closedConnectionsLimit + 5, Download: 2 * (closedConnectionsLimit + 5)},
	}
	assertSourceStatistics(t, manager.SourceStatistics(false), expected)
	manager.Clear()
	assertSourceStatistics(t, manager.SourceStatistics(false), expected)

	uploadTotal, downloadTotal := manager.Total()
	var uploadSum, downloadSum int64
	for _, item := range manager.SourceStatistics(false) {
		uploadSum += item.Upload
		downloadSum += item.Download
	}
	if uploadSum != uploadTotal || downloadSum != downloadTotal {
		t.Fatalf("source totals %d/%d differ from manager totals %d/%d", uploadSum, downloadSum, uploadTotal, downloadTotal)
	}

	assertSourceStatistics(t, manager.SourceStatistics(true), []SourceStatistics{
		{SourceKey: SourceKey{Source: netip.MustParseAddr("192.168.80.2"), InboundType: C.TypeTun, Inbound: "tun-a"}, Upload: 11, Download: 102, Connections: 1},
		{SourceKey: SourceKey{Source: netip.MustParseAddr("192.168.80.2"), InboundType: C.TypeTun, Inbound: "tun-b"}, Upload: 20, Download: 200, Connections: 1},
		{SourceKey: SourceKey{Source: netip.MustParseAddr("192.168.80.3"), InboundType: C.TypeTun, Inbound: "tun-a"}, Upload: 30, Download: 300},
		{SourceKey: SourceKey{Source: netip.MustParseAddr("192.168.80.4"), InboundType: C.TypeTun, Inbound: "tun-a"}, Upload: closedConnectionsLimit + 5, Download: 2 * (closedConnectionsLimit + 5)},
	})
}

func TestSourceTrafficNotKeptWhenOff(t *testing.T) {
	manager := NewManager()
	for i := range closedConnectionsLimit + 5 {
		openFlow(manager, "tun-a", "10.0."+strconv.Itoa(i/256)+"."+strconv.Itoa(i%256), C.TypeDirect, 1, 2).CloseFlow(tun.FlowCloseReason(0))
	}
	manager.Clear()
	if len(manager.closedSourceTraffic) != 0 {
		t.Fatalf("kept the traffic of %d sources without KeepSourceStatistics", len(manager.closedSourceTraffic))
	}
	uploadTotal, downloadTotal := manager.Total()
	if uploadTotal != closedConnectionsLimit+5 || downloadTotal != 2*(closedConnectionsLimit+5) {
		t.Fatalf("totals %d/%d, expected %d/%d", uploadTotal, downloadTotal, closedConnectionsLimit+5, 2*(closedConnectionsLimit+5))
	}
}

func TestSourceTrafficIsBounded(t *testing.T) {
	manager := NewManager()
	manager.KeepSourceStatistics()
	source := func(i int) string {
		return "10." + strconv.Itoa(i/65536) + "." + strconv.Itoa(i/256%256) + "." + strconv.Itoa(i%256)
	}
	// One connection from each of more client addresses than the manager
	// keeps, as on a public server with roaming clients.
	sources := closedSourceLimit + closedConnectionsLimit + 10
	for i := range sources {
		openFlow(manager, "tun-a", source(i), C.TypeDirect, 1, 2).CloseFlow(tun.FlowCloseReason(0))
	}
	manager.Clear()
	if len(manager.closedSourceTraffic) > closedSourceLimit {
		t.Fatalf("kept the traffic of %d sources, more than %d", len(manager.closedSourceTraffic), closedSourceLimit)
	}
	// The oldest sources are forgotten, the newest are kept.
	if _, kept := manager.closedSourceTraffic[SourceKey{Source: netip.MustParseAddr(source(0)), InboundType: C.TypeTun, Inbound: "tun-a"}]; kept {
		t.Error("kept the oldest source")
	}
	if _, kept := manager.closedSourceTraffic[SourceKey{Source: netip.MustParseAddr(source(sources - 1)), InboundType: C.TypeTun, Inbound: "tun-a"}]; !kept {
		t.Error("forgot the newest source")
	}
	// A source that comes back adds to its traffic and becomes the newest.
	openFlow(manager, "tun-a", source(sources-1), C.TypeDirect, 1, 2).CloseFlow(tun.FlowCloseReason(0))
	manager.Clear()
	traffic := manager.closedSourceTraffic[SourceKey{Source: netip.MustParseAddr(source(sources - 1)), InboundType: C.TypeTun, Inbound: "tun-a"}]
	if traffic.upload != 2 || traffic.download != 4 || traffic.folded != manager.sourceFolds {
		t.Errorf("returning source: %+v, last fold %d", traffic, manager.sourceFolds)
	}
}

func assertSourceStatistics(t *testing.T, actual []SourceStatistics, expected []SourceStatistics) {
	t.Helper()
	if len(actual) != len(expected) {
		t.Fatalf("got %d sources, expected %d: %+v", len(actual), len(expected), actual)
	}
	for i := range expected {
		if actual[i] != expected[i] {
			t.Errorf("source %d: got %+v, expected %+v", i, actual[i], expected[i])
		}
	}
}
