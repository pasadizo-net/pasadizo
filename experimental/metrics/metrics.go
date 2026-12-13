// Package metrics writes the Prometheus metrics that the Clash API and the
// standalone metrics listener serve.
package metrics

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pasadizo-net/pasadizo/adapter"
	boxMetrics "github.com/pasadizo-net/pasadizo/common/metrics"
	"github.com/pasadizo-net/pasadizo/common/trafficcontrol"
	"github.com/pasadizo-net/pasadizo/common/urltest"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// ContentType is the Prometheus text exposition format, version 0.0.4.
const ContentType = "text/plain; version=0.0.4; charset=utf-8"

// processStart stands in for the start time of the process: the package is
// initialized before main runs.
var processStart = time.Now()

// Collector gathers the metrics of a box.
type Collector struct {
	registry       *boxMetrics.Registry
	trafficManager *trafficcontrol.Manager
	urlTestHistory *urltest.HistoryStorage
	inbound        adapter.InboundManager
	outbound       adapter.OutboundManager
	endpoint       adapter.EndpointManager
	sources        bool
}

// NewCollector reads the services it needs from the box context. The traffic
// manager must be registered.
func NewCollector(ctx context.Context) *Collector {
	return &Collector{
		registry:       boxMetrics.FromContext(ctx),
		trafficManager: service.PtrFromContext[trafficcontrol.Manager](ctx),
		urlTestHistory: service.PtrFromContext[urltest.HistoryStorage](ctx),
		inbound:        service.FromContext[adapter.InboundManager](ctx),
		outbound:       service.FromContext[adapter.OutboundManager](ctx),
		endpoint:       service.FromContext[adapter.EndpointManager](ctx),
	}
}

type metricsSnapshot struct {
	StartTime   time.Time
	Counters    boxMetrics.Snapshot
	Connections int
	Upload      int64
	Download    int64
	Memory      uint64
	Outbounds   []outboundMetrics
	Inbounds    []inboundMetrics
	Groups      []groupMetrics
	Budgets     []budgetMetrics
	// Sources is nil unless the collector writes per-source metrics.
	Sources []trafficcontrol.SourceStatistics
}

type outboundMetrics struct {
	Tag         string
	Upload      int64
	Download    int64
	Connections int
	Delay       *adapter.URLTestHistory
	// Transport is nil for an outbound that does not report on its
	// transport connections.
	Transport []adapter.TransportStats
}

// inboundMetrics holds an inbound that reports on the transport connections
// it accepted.
type inboundMetrics struct {
	Tag       string
	Transport []adapter.TransportStats
}

type groupMetrics struct {
	Tag      string
	Selected string
	All      []string
}

// WithSources makes the collector also write the traffic and the open
// connections of each source address, per inbound. One series per client
// address: turn it on only where the clients are known.
func (c *Collector) WithSources(enabled bool) *Collector {
	c.sources = enabled
	return c
}

// ServeHTTP writes the metrics in the Prometheus text format.
func (c *Collector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var buffer bytes.Buffer
	c.Write(&buffer)
	w.Header().Set("Content-Type", ContentType)
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(buffer.Bytes())
	}
}

// Write writes the metrics in the Prometheus text format.
func (c *Collector) Write(writer io.Writer) {
	writeMetrics(writer, c.snapshot())
}

func inuseMemory() uint64 {
	var memStats runtime.MemStats
	runtime.ReadMemStats(&memStats)
	return memStats.StackInuse + memStats.HeapInuse + memStats.HeapIdle - memStats.HeapReleased
}

func (c *Collector) snapshot() *metricsSnapshot {
	upload, download := c.trafficManager.Total()
	snapshot := &metricsSnapshot{
		StartTime:   processStart,
		Counters:    c.registry.Snapshot(),
		Connections: c.trafficManager.ConnectionsLen(),
		Upload:      upload,
		Download:    download,
		Memory:      inuseMemory(),
	}
	outboundTotal := c.trafficManager.OutboundTotal()
	managedOutbounds := c.outbound.Outbounds()
	endpoints := c.endpoint.Endpoints()
	outbounds := make([]adapter.Outbound, 0, len(managedOutbounds)+len(endpoints))
	outbounds = append(outbounds, managedOutbounds...)
	for _, endpoint := range endpoints {
		outbounds = append(outbounds, endpoint)
	}
	for _, detour := range outbounds {
		tag := detour.Tag()
		if tag == "" {
			continue
		}
		if outboundGroup, isGroup := detour.(adapter.OutboundGroup); isGroup {
			groupMetric := groupMetrics{
				Tag: tag,
				All: outboundGroup.All(),
			}
			if selected := outboundGroup.Selected(N.NetworkTCP); selected != nil {
				groupMetric.Selected = selected.Tag()
			}
			snapshot.Groups = append(snapshot.Groups, groupMetric)
			continue
		}
		statistics := outboundTotal[tag]
		delete(outboundTotal, tag)
		outboundMetric := outboundMetrics{
			Tag:         tag,
			Upload:      statistics.Upload,
			Download:    statistics.Download,
			Connections: statistics.Connections,
			Delay:       c.urlTestHistory.LoadURLTestHistory(tag),
		}
		if withStats, hasStats := detour.(adapter.OutboundWithTransportStats); hasStats {
			outboundMetric.Transport = withStats.TransportStats()
			if outboundMetric.Transport == nil {
				outboundMetric.Transport = []adapter.TransportStats{}
			}
		}
		snapshot.Outbounds = append(snapshot.Outbounds, outboundMetric)
	}
	// Traffic of outbounds that are gone or have no tag.
	for tag, statistics := range outboundTotal {
		snapshot.Outbounds = append(snapshot.Outbounds, outboundMetrics{
			Tag:         tag,
			Upload:      statistics.Upload,
			Download:    statistics.Download,
			Connections: statistics.Connections,
		})
	}
	for _, inbound := range c.inbound.Inbounds() {
		withStats, hasStats := inbound.(adapter.InboundWithTransportStats)
		if !hasStats || inbound.Tag() == "" {
			continue
		}
		inboundMetric := inboundMetrics{
			Tag:       inbound.Tag(),
			Transport: withStats.TransportStats(),
		}
		if inboundMetric.Transport == nil {
			inboundMetric.Transport = []adapter.TransportStats{}
		}
		snapshot.Inbounds = append(snapshot.Inbounds, inboundMetric)
	}
	snapshot.Budgets = sharedBudgets()
	if c.sources {
		snapshot.Sources = c.trafficManager.SourceStatistics(true)
	}
	sort.Slice(snapshot.Outbounds, func(i, j int) bool {
		return snapshot.Outbounds[i].Tag < snapshot.Outbounds[j].Tag
	})
	sort.Slice(snapshot.Inbounds, func(i, j int) bool {
		return snapshot.Inbounds[i].Tag < snapshot.Inbounds[j].Tag
	})
	sort.Slice(snapshot.Groups, func(i, j int) bool {
		return snapshot.Groups[i].Tag < snapshot.Groups[j].Tag
	})
	return snapshot
}

func writeMetrics(writer io.Writer, snapshot *metricsSnapshot) {
	w := &metricsWriter{writer: writer}
	w.header("sing_box_connections", "gauge", "Number of open connections.")
	w.sample("sing_box_connections", nil, strconv.Itoa(snapshot.Connections))
	w.header("sing_box_upload_bytes_total", "counter", "Bytes sent through all outbounds.")
	w.sample("sing_box_upload_bytes_total", nil, strconv.FormatInt(snapshot.Upload, 10))
	w.header("sing_box_download_bytes_total", "counter", "Bytes received through all outbounds.")
	w.sample("sing_box_download_bytes_total", nil, strconv.FormatInt(snapshot.Download, 10))
	w.header("sing_box_memory_inuse_bytes", "gauge", "Memory in use by the Go runtime.")
	w.sample("sing_box_memory_inuse_bytes", nil, strconv.FormatUint(snapshot.Memory, 10))

	w.header("sing_box_outbound_connections", "gauge", "Number of open connections per outbound.")
	for _, outbound := range snapshot.Outbounds {
		w.sample("sing_box_outbound_connections", []string{"outbound", outbound.Tag}, strconv.Itoa(outbound.Connections))
	}
	w.header("sing_box_outbound_upload_bytes_total", "counter", "Bytes sent per outbound.")
	for _, outbound := range snapshot.Outbounds {
		w.sample("sing_box_outbound_upload_bytes_total", []string{"outbound", outbound.Tag}, strconv.FormatInt(outbound.Upload, 10))
	}
	w.header("sing_box_outbound_download_bytes_total", "counter", "Bytes received per outbound.")
	for _, outbound := range snapshot.Outbounds {
		w.sample("sing_box_outbound_download_bytes_total", []string{"outbound", outbound.Tag}, strconv.FormatInt(outbound.Download, 10))
	}
	w.header("sing_box_outbound_delay_milliseconds", "gauge", "Delay of the last successful URL test per outbound.")
	for _, outbound := range snapshot.Outbounds {
		if outbound.Delay != nil {
			w.sample("sing_box_outbound_delay_milliseconds", []string{"outbound", outbound.Tag}, strconv.FormatUint(uint64(outbound.Delay.Delay), 10))
		}
	}
	w.header("sing_box_outbound_delay_timestamp_seconds", "gauge", "Unix time of the last successful URL test per outbound.")
	for _, outbound := range snapshot.Outbounds {
		if outbound.Delay != nil {
			w.sample("sing_box_outbound_delay_timestamp_seconds", []string{"outbound", outbound.Tag}, strconv.FormatFloat(float64(outbound.Delay.Time.UnixMilli())/1000, 'f', -1, 64))
		}
	}
	transportCount := func(stats []adapter.TransportStats) string {
		return strconv.Itoa(len(stats))
	}
	transportRTT := func(stats []adapter.TransportStats) string {
		var highest time.Duration
		for _, it := range stats {
			highest = max(highest, it.SmoothedRTT)
		}
		return strconv.FormatFloat(float64(highest.Microseconds())/1000, 'f', -1, 64)
	}
	sum := func(field func(stats adapter.TransportStats) uint64) func(stats []adapter.TransportStats) string {
		return func(stats []adapter.TransportStats) string {
			var total uint64
			for _, it := range stats {
				total += field(it)
			}
			return strconv.FormatUint(total, 10)
		}
	}
	packetsSent := sum(func(stats adapter.TransportStats) uint64 { return stats.PacketsSent })
	packetsReceived := sum(func(stats adapter.TransportStats) uint64 { return stats.PacketsReceived })
	packetsLost := sum(func(stats adapter.TransportStats) uint64 { return stats.PacketsLost })
	writeOutboundTransport := func(name string, kind string, help string, value func(stats []adapter.TransportStats) string) {
		w.header(name, kind, help)
		for _, outbound := range snapshot.Outbounds {
			if outbound.Transport != nil {
				w.sample(name, []string{"outbound", outbound.Tag}, value(outbound.Transport))
			}
		}
	}
	writeOutboundTransport("sing_box_outbound_transport_connections", "gauge", "Open transport connections (QUIC) of the outbound to its server.", transportCount)
	writeOutboundTransport("sing_box_outbound_transport_rtt_milliseconds", "gauge", "Smoothed round trip time of the outbound's transport connections, the highest of them; 0 without a connection.", transportRTT)
	writeOutboundTransport("sing_box_outbound_transport_packets_sent_total", "counter", "Packets sent on the outbound's open transport connections. Starts again at zero with a new connection.", packetsSent)
	writeOutboundTransport("sing_box_outbound_transport_packets_received_total", "counter", "Packets received on the outbound's open transport connections. Starts again at zero with a new connection.", packetsReceived)
	writeOutboundTransport("sing_box_outbound_transport_packets_lost_total", "counter", "Packets declared lost on the outbound's open transport connections. Starts again at zero with a new connection.", packetsLost)
	writeInboundTransport := func(name string, kind string, help string, value func(stats []adapter.TransportStats) string) {
		w.header(name, kind, help)
		for _, inbound := range snapshot.Inbounds {
			w.sample(name, []string{"inbound", inbound.Tag}, value(inbound.Transport))
		}
	}
	writeInboundTransport("sing_box_inbound_transport_connections", "gauge", "Open transport connections (QUIC) that the inbound accepted from its clients.", transportCount)
	writeInboundTransport("sing_box_inbound_transport_rtt_milliseconds", "gauge", "Smoothed round trip time of the inbound's transport connections, the highest of them; 0 without a connection.", transportRTT)
	writeInboundTransport("sing_box_inbound_transport_packets_sent_total", "counter", "Packets sent on the inbound's open transport connections. Starts again at zero with a new connection, and falls when one of them closes.", packetsSent)
	writeInboundTransport("sing_box_inbound_transport_packets_received_total", "counter", "Packets received on the inbound's open transport connections. Starts again at zero with a new connection, and falls when one of them closes.", packetsReceived)
	writeInboundTransport("sing_box_inbound_transport_packets_lost_total", "counter", "Packets declared lost on the inbound's open transport connections. Starts again at zero with a new connection, and falls when one of them closes.", packetsLost)
	w.header("sing_box_group_selected", "gauge", "Whether the member is the selected outbound of the group (1) or not (0).")
	for _, group := range snapshot.Groups {
		for _, member := range group.All {
			value := "0"
			if member == group.Selected {
				value = "1"
			}
			w.sample("sing_box_group_selected", []string{"group", group.Tag, "outbound", member}, value)
		}
	}
	writeBudgetMetrics(w, snapshot.Budgets)

	if snapshot.Sources != nil {
		w.header("sing_box_source_connections", "gauge", "Number of open connections per source address and inbound.")
		for _, source := range snapshot.Sources {
			w.sample("sing_box_source_connections", sourceLabels(source), strconv.Itoa(source.Connections))
		}
		w.header("sing_box_source_upload_bytes_total", "counter", "Bytes sent per source address and inbound.")
		for _, source := range snapshot.Sources {
			w.sample("sing_box_source_upload_bytes_total", sourceLabels(source), strconv.FormatInt(source.Upload, 10))
		}
		w.header("sing_box_source_download_bytes_total", "counter", "Bytes received per source address and inbound.")
		for _, source := range snapshot.Sources {
			w.sample("sing_box_source_download_bytes_total", sourceLabels(source), strconv.FormatInt(source.Download, 10))
		}
	}

	counters := snapshot.Counters
	w.header("sing_box_inbound_connections_total", "counter", "Connections accepted per inbound.")
	for _, inbound := range counters.Inbounds {
		w.sample("sing_box_inbound_connections_total", []string{"inbound", inbound.Inbound, "network", inbound.Network}, strconv.FormatUint(inbound.Connections, 10))
	}
	w.header("sing_box_inbound_errors_total", "counter", "Inbound connections that failed to route or to dial their outbound.")
	for _, inbound := range counters.InboundErrors {
		w.sample("sing_box_inbound_errors_total", []string{"inbound", inbound.Inbound}, strconv.FormatUint(inbound.Errors, 10))
	}
	w.header("sing_box_outbound_dials_total", "counter", "Dials through each outbound.")
	for _, dial := range counters.Dials {
		w.sample("sing_box_outbound_dials_total", []string{"outbound", dial.Outbound}, strconv.FormatUint(dial.Dials, 10))
	}
	w.header("sing_box_outbound_dial_errors_total", "counter", "Failed dials through each outbound; kind is destination when the server answered and could not reach the destination, else path.")
	for _, dial := range counters.Dials {
		w.sample("sing_box_outbound_dial_errors_total", []string{"outbound", dial.Outbound, "kind", "path"}, strconv.FormatUint(dial.Errors-dial.DestinationErrors, 10))
		w.sample("sing_box_outbound_dial_errors_total", []string{"outbound", dial.Outbound, "kind", "destination"}, strconv.FormatUint(dial.DestinationErrors, 10))
	}
	w.header("sing_box_outbound_dial_duration_seconds", "histogram", "Duration of dials through each outbound, failed ones included.")
	for _, dial := range counters.Dials {
		for i, bound := range boxMetrics.DialDurationBuckets {
			w.sample("sing_box_outbound_dial_duration_seconds_bucket", []string{"outbound", dial.Outbound, "le", strconv.FormatFloat(bound, 'f', -1, 64)}, strconv.FormatUint(dial.Buckets[i], 10))
		}
		count := strconv.FormatUint(dial.Buckets[len(dial.Buckets)-1], 10)
		w.sample("sing_box_outbound_dial_duration_seconds_bucket", []string{"outbound", dial.Outbound, "le", "+Inf"}, count)
		w.sample("sing_box_outbound_dial_duration_seconds_sum", []string{"outbound", dial.Outbound}, strconv.FormatFloat(dial.Sum, 'f', -1, 64))
		w.sample("sing_box_outbound_dial_duration_seconds_count", []string{"outbound", dial.Outbound}, count)
	}
	if len(counters.Egress) > 0 {
		w.header("sing_box_egress_guard_blocked_total", "counter", "Direct connections that route.egress_guard refused, per outbound, network and port.")
	}
	for _, egress := range counters.Egress {
		w.sample("sing_box_egress_guard_blocked_total", []string{"outbound", egress.Outbound, "network", egress.Network, "port", strconv.Itoa(int(egress.Port))}, strconv.FormatUint(egress.Blocked, 10))
	}
	if len(counters.EgressRecent) > 0 {
		w.header("sing_box_egress_guard_recent", "gauge", "Refusals of route.egress_guard per destination, while the last one is less than 10 minutes old.")
	}
	for _, recent := range counters.EgressRecent {
		w.sample("sing_box_egress_guard_recent", []string{
			"outbound", recent.Outbound, "network", recent.Network, "address", recent.Address.String(),
			"port", strconv.Itoa(int(recent.Port)), "domain", recent.Domain, "url", recent.URL,
		}, strconv.FormatUint(recent.Blocked, 10))
	}
	if counters.EgressRecentDropped > 0 {
		w.header("sing_box_egress_guard_recent_dropped_total", "counter", "Refusals of route.egress_guard to a new destination that sing_box_egress_guard_recent left out because it was full.")
		w.sample("sing_box_egress_guard_recent_dropped_total", nil, strconv.FormatUint(counters.EgressRecentDropped, 10))
	}
	w.header("process_start_time_seconds", "gauge", "Start time of the process since unix epoch in seconds.")
	w.sample("process_start_time_seconds", nil, strconv.FormatFloat(float64(snapshot.StartTime.UnixMilli())/1000, 'f', -1, 64))
}

func sourceLabels(source trafficcontrol.SourceStatistics) []string {
	return []string{"source", source.Source.String(), "inbound", source.Inbound}
}

type metricsWriter struct {
	writer io.Writer
}

func (w *metricsWriter) header(name string, metricType string, help string) {
	_, _ = io.WriteString(w.writer, "# HELP "+name+" "+metricsHelpEscaper.Replace(help)+"\n# TYPE "+name+" "+metricType+"\n")
}

// sample writes one sample; labels holds name and value pairs.
func (w *metricsWriter) sample(name string, labels []string, value string) {
	var builder strings.Builder
	builder.WriteString(name)
	if len(labels) > 0 {
		builder.WriteByte('{')
		for i := 0; i+1 < len(labels); i += 2 {
			if i > 0 {
				builder.WriteByte(',')
			}
			builder.WriteString(labels[i])
			builder.WriteString(`="`)
			builder.WriteString(metricsLabelEscaper.Replace(labels[i+1]))
			builder.WriteByte('"')
		}
		builder.WriteByte('}')
	}
	builder.WriteByte(' ')
	builder.WriteString(value)
	builder.WriteByte('\n')
	_, _ = io.WriteString(w.writer, builder.String())
}

var (
	metricsHelpEscaper  = strings.NewReplacer(`\`, `\\`, "\n", `\n`)
	metricsLabelEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)
)
