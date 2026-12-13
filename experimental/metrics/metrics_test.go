package metrics

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/pasadizo-net/pasadizo/adapter"
	boxMetrics "github.com/pasadizo-net/pasadizo/common/metrics"
	"github.com/pasadizo-net/pasadizo/common/trafficcontrol"

	"github.com/stretchr/testify/require"
)

func TestWriteMetrics(t *testing.T) {
	t.Parallel()
	var buffer bytes.Buffer
	writeMetrics(&buffer, &metricsSnapshot{
		StartTime: time.UnixMilli(1764230000250),
		Counters: boxMetrics.Snapshot{
			Inbounds: []boxMetrics.InboundSnapshot{
				{Inbound: "in-8080", Network: "tcp", Connections: 120},
				{Inbound: "in-8080", Network: "udp", Connections: 4},
			},
			InboundErrors: []boxMetrics.InboundErrorSnapshot{
				{Inbound: "in-8080", Errors: 7},
			},
			Dials: []boxMetrics.DialSnapshot{
				{
					Outbound:          "hy2-1",
					Dials:             10,
					Errors:            2,
					DestinationErrors: 1,
					Buckets:           []uint64{1, 3, 6, 8, 8, 9, 9, 9, 10, 10},
					Sum:               12.5,
				},
			},
		},
		Connections: 3,
		Upload:      1024,
		Download:    4096,
		Memory:      65536,
		Outbounds: []outboundMetrics{
			{
				Tag:         "hy2-1",
				Upload:      1000,
				Download:    4000,
				Connections: 2,
				Delay: &adapter.URLTestHistory{
					Time:  time.UnixMilli(1764240000500),
					Delay: 85,
				},
				// two QUIC connections of one outbound
				Transport: []adapter.TransportStats{
					{PacketsSent: 100, PacketsReceived: 90, PacketsLost: 3, SmoothedRTT: 204500 * time.Microsecond},
					{PacketsSent: 20, PacketsReceived: 10, PacketsLost: 1, SmoothedRTT: 180 * time.Millisecond},
				},
			},
			{
				Tag:         `odd "tag"` + "\\\n",
				Upload:      24,
				Download:    96,
				Connections: 1,
			},
		},
		Inbounds: []inboundMetrics{
			{
				Tag: "hy2-in",
				// two clients, each on one QUIC connection
				Transport: []adapter.TransportStats{
					{PacketsSent: 900, PacketsReceived: 300, PacketsLost: 45, SmoothedRTT: 95 * time.Millisecond},
					{PacketsSent: 100, PacketsReceived: 50, PacketsLost: 5, SmoothedRTT: 120250 * time.Microsecond},
				},
			},
			{
				// no client connected
				Tag:       "tuic-in",
				Transport: []adapter.TransportStats{},
			},
		},
		Groups: []groupMetrics{
			{
				Tag:      "proxy",
				Selected: "hy2-1",
				All:      []string{"hy2-1", `odd "tag"` + "\\\n"},
			},
		},
	})
	require.Equal(t, `# HELP sing_box_connections Number of open connections.
# TYPE sing_box_connections gauge
sing_box_connections 3
# HELP sing_box_upload_bytes_total Bytes sent through all outbounds.
# TYPE sing_box_upload_bytes_total counter
sing_box_upload_bytes_total 1024
# HELP sing_box_download_bytes_total Bytes received through all outbounds.
# TYPE sing_box_download_bytes_total counter
sing_box_download_bytes_total 4096
# HELP sing_box_memory_inuse_bytes Memory in use by the Go runtime.
# TYPE sing_box_memory_inuse_bytes gauge
sing_box_memory_inuse_bytes 65536
# HELP sing_box_outbound_connections Number of open connections per outbound.
# TYPE sing_box_outbound_connections gauge
sing_box_outbound_connections{outbound="hy2-1"} 2
sing_box_outbound_connections{outbound="odd \"tag\"\\\n"} 1
# HELP sing_box_outbound_upload_bytes_total Bytes sent per outbound.
# TYPE sing_box_outbound_upload_bytes_total counter
sing_box_outbound_upload_bytes_total{outbound="hy2-1"} 1000
sing_box_outbound_upload_bytes_total{outbound="odd \"tag\"\\\n"} 24
# HELP sing_box_outbound_download_bytes_total Bytes received per outbound.
# TYPE sing_box_outbound_download_bytes_total counter
sing_box_outbound_download_bytes_total{outbound="hy2-1"} 4000
sing_box_outbound_download_bytes_total{outbound="odd \"tag\"\\\n"} 96
# HELP sing_box_outbound_delay_milliseconds Delay of the last successful URL test per outbound.
# TYPE sing_box_outbound_delay_milliseconds gauge
sing_box_outbound_delay_milliseconds{outbound="hy2-1"} 85
# HELP sing_box_outbound_delay_timestamp_seconds Unix time of the last successful URL test per outbound.
# TYPE sing_box_outbound_delay_timestamp_seconds gauge
sing_box_outbound_delay_timestamp_seconds{outbound="hy2-1"} 1764240000.5
# HELP sing_box_outbound_transport_connections Open transport connections (QUIC) of the outbound to its server.
# TYPE sing_box_outbound_transport_connections gauge
sing_box_outbound_transport_connections{outbound="hy2-1"} 2
# HELP sing_box_outbound_transport_rtt_milliseconds Smoothed round trip time of the outbound's transport connections, the highest of them; 0 without a connection.
# TYPE sing_box_outbound_transport_rtt_milliseconds gauge
sing_box_outbound_transport_rtt_milliseconds{outbound="hy2-1"} 204.5
# HELP sing_box_outbound_transport_packets_sent_total Packets sent on the outbound's open transport connections. Starts again at zero with a new connection.
# TYPE sing_box_outbound_transport_packets_sent_total counter
sing_box_outbound_transport_packets_sent_total{outbound="hy2-1"} 120
# HELP sing_box_outbound_transport_packets_received_total Packets received on the outbound's open transport connections. Starts again at zero with a new connection.
# TYPE sing_box_outbound_transport_packets_received_total counter
sing_box_outbound_transport_packets_received_total{outbound="hy2-1"} 100
# HELP sing_box_outbound_transport_packets_lost_total Packets declared lost on the outbound's open transport connections. Starts again at zero with a new connection.
# TYPE sing_box_outbound_transport_packets_lost_total counter
sing_box_outbound_transport_packets_lost_total{outbound="hy2-1"} 4
# HELP sing_box_inbound_transport_connections Open transport connections (QUIC) that the inbound accepted from its clients.
# TYPE sing_box_inbound_transport_connections gauge
sing_box_inbound_transport_connections{inbound="hy2-in"} 2
sing_box_inbound_transport_connections{inbound="tuic-in"} 0
# HELP sing_box_inbound_transport_rtt_milliseconds Smoothed round trip time of the inbound's transport connections, the highest of them; 0 without a connection.
# TYPE sing_box_inbound_transport_rtt_milliseconds gauge
sing_box_inbound_transport_rtt_milliseconds{inbound="hy2-in"} 120.25
sing_box_inbound_transport_rtt_milliseconds{inbound="tuic-in"} 0
# HELP sing_box_inbound_transport_packets_sent_total Packets sent on the inbound's open transport connections. Starts again at zero with a new connection, and falls when one of them closes.
# TYPE sing_box_inbound_transport_packets_sent_total counter
sing_box_inbound_transport_packets_sent_total{inbound="hy2-in"} 1000
sing_box_inbound_transport_packets_sent_total{inbound="tuic-in"} 0
# HELP sing_box_inbound_transport_packets_received_total Packets received on the inbound's open transport connections. Starts again at zero with a new connection, and falls when one of them closes.
# TYPE sing_box_inbound_transport_packets_received_total counter
sing_box_inbound_transport_packets_received_total{inbound="hy2-in"} 350
sing_box_inbound_transport_packets_received_total{inbound="tuic-in"} 0
# HELP sing_box_inbound_transport_packets_lost_total Packets declared lost on the inbound's open transport connections. Starts again at zero with a new connection, and falls when one of them closes.
# TYPE sing_box_inbound_transport_packets_lost_total counter
sing_box_inbound_transport_packets_lost_total{inbound="hy2-in"} 50
sing_box_inbound_transport_packets_lost_total{inbound="tuic-in"} 0
# HELP sing_box_group_selected Whether the member is the selected outbound of the group (1) or not (0).
# TYPE sing_box_group_selected gauge
sing_box_group_selected{group="proxy",outbound="hy2-1"} 1
sing_box_group_selected{group="proxy",outbound="odd \"tag\"\\\n"} 0
# HELP sing_box_inbound_connections_total Connections accepted per inbound.
# TYPE sing_box_inbound_connections_total counter
sing_box_inbound_connections_total{inbound="in-8080",network="tcp"} 120
sing_box_inbound_connections_total{inbound="in-8080",network="udp"} 4
# HELP sing_box_inbound_errors_total Inbound connections that failed to route or to dial their outbound.
# TYPE sing_box_inbound_errors_total counter
sing_box_inbound_errors_total{inbound="in-8080"} 7
# HELP sing_box_outbound_dials_total Dials through each outbound.
# TYPE sing_box_outbound_dials_total counter
sing_box_outbound_dials_total{outbound="hy2-1"} 10
# HELP sing_box_outbound_dial_errors_total Failed dials through each outbound; kind is destination when the server answered and could not reach the destination, else path.
# TYPE sing_box_outbound_dial_errors_total counter
sing_box_outbound_dial_errors_total{outbound="hy2-1",kind="path"} 1
sing_box_outbound_dial_errors_total{outbound="hy2-1",kind="destination"} 1
# HELP sing_box_outbound_dial_duration_seconds Duration of dials through each outbound, failed ones included.
# TYPE sing_box_outbound_dial_duration_seconds histogram
sing_box_outbound_dial_duration_seconds_bucket{outbound="hy2-1",le="0.05"} 1
sing_box_outbound_dial_duration_seconds_bucket{outbound="hy2-1",le="0.1"} 3
sing_box_outbound_dial_duration_seconds_bucket{outbound="hy2-1",le="0.25"} 6
sing_box_outbound_dial_duration_seconds_bucket{outbound="hy2-1",le="0.5"} 8
sing_box_outbound_dial_duration_seconds_bucket{outbound="hy2-1",le="1"} 8
sing_box_outbound_dial_duration_seconds_bucket{outbound="hy2-1",le="2.5"} 9
sing_box_outbound_dial_duration_seconds_bucket{outbound="hy2-1",le="5"} 9
sing_box_outbound_dial_duration_seconds_bucket{outbound="hy2-1",le="10"} 9
sing_box_outbound_dial_duration_seconds_bucket{outbound="hy2-1",le="30"} 10
sing_box_outbound_dial_duration_seconds_bucket{outbound="hy2-1",le="+Inf"} 10
sing_box_outbound_dial_duration_seconds_sum{outbound="hy2-1"} 12.5
sing_box_outbound_dial_duration_seconds_count{outbound="hy2-1"} 10
# HELP process_start_time_seconds Start time of the process since unix epoch in seconds.
# TYPE process_start_time_seconds gauge
process_start_time_seconds 1764230000.25
`, buffer.String())
}

func TestWriteSourceMetrics(t *testing.T) {
	t.Parallel()
	var buffer bytes.Buffer
	writeMetrics(&buffer, &metricsSnapshot{
		StartTime: time.UnixMilli(1764230000250),
		Sources: []trafficcontrol.SourceStatistics{
			{
				SourceKey:   trafficcontrol.SourceKey{Source: netip.MustParseAddr("192.168.80.199"), InboundType: "tun", Inbound: "tun-in"},
				Upload:      2048,
				Download:    8192,
				Connections: 5,
			},
			{
				SourceKey: trafficcontrol.SourceKey{Source: netip.MustParseAddr("fdfe:dcba:9876::2"), InboundType: "mixed", Inbound: "mixed-in"},
				Upload:    10,
				Download:  20,
			},
		},
	})
	output := buffer.String()
	require.Contains(t, output, "# TYPE sing_box_source_connections gauge\n"+
		`sing_box_source_connections{source="192.168.80.199",inbound="tun-in"} 5`+"\n"+
		`sing_box_source_connections{source="fdfe:dcba:9876::2",inbound="mixed-in"} 0`+"\n")
	require.Contains(t, output, "# TYPE sing_box_source_upload_bytes_total counter\n"+
		`sing_box_source_upload_bytes_total{source="192.168.80.199",inbound="tun-in"} 2048`+"\n")
	require.Contains(t, output, "# TYPE sing_box_source_download_bytes_total counter\n"+
		`sing_box_source_download_bytes_total{source="192.168.80.199",inbound="tun-in"} 8192`+"\n")
}

func TestWriteMetricsWithoutSources(t *testing.T) {
	t.Parallel()
	var buffer bytes.Buffer
	writeMetrics(&buffer, &metricsSnapshot{StartTime: time.UnixMilli(1764230000250)})
	require.NotContains(t, buffer.String(), "sing_box_source_")
}

func TestWriteBudgetMetrics(t *testing.T) {
	t.Parallel()
	var buffer bytes.Buffer
	writeMetrics(&buffer, &metricsSnapshot{
		StartTime: time.UnixMilli(1764230000250),
		Budgets: []budgetMetrics{
			{Name: "house", Rate: 23750000, Senders: 10, Demand: 47500000, Share: 23749990, Sent: 123456789},
			// every sender left
			{Name: `odd "name"`, Sent: 42},
		},
	})
	require.Contains(t, buffer.String(), `# HELP sing_box_brutal_budget_rate_bytes_per_second Rate of the shared Brutal budget, the highest that its senders name; 0 without a sender.
# TYPE sing_box_brutal_budget_rate_bytes_per_second gauge
sing_box_brutal_budget_rate_bytes_per_second{budget="house"} 23750000
sing_box_brutal_budget_rate_bytes_per_second{budget="odd \"name\""} 0
# HELP sing_box_brutal_budget_senders Brutal senders in the budget, one per QUIC connection or path that names it.
# TYPE sing_box_brutal_budget_senders gauge
sing_box_brutal_budget_senders{budget="house"} 10
sing_box_brutal_budget_senders{budget="odd \"name\""} 0
# HELP sing_box_brutal_budget_demand_bytes_per_second What the senders of the budget would send without it, with headroom, as its last split estimated from what they sent.
# TYPE sing_box_brutal_budget_demand_bytes_per_second gauge
sing_box_brutal_budget_demand_bytes_per_second{budget="house"} 47500000
sing_box_brutal_budget_demand_bytes_per_second{budget="odd \"name\""} 0
# HELP sing_box_brutal_budget_share_bytes_per_second Sum of the shares that the budget gave its senders; never above its rate.
# TYPE sing_box_brutal_budget_share_bytes_per_second gauge
sing_box_brutal_budget_share_bytes_per_second{budget="house"} 23749990
sing_box_brutal_budget_share_bytes_per_second{budget="odd \"name\""} 0
# HELP sing_box_brutal_budget_sent_bytes_total Bytes of the QUIC packets that the senders of the budget sent, retransmissions included.
# TYPE sing_box_brutal_budget_sent_bytes_total counter
sing_box_brutal_budget_sent_bytes_total{budget="house"} 123456789
sing_box_brutal_budget_sent_bytes_total{budget="odd \"name\""} 42
`)
}

func TestWriteMetricsWithoutBudgets(t *testing.T) {
	t.Parallel()
	var buffer bytes.Buffer
	writeMetrics(&buffer, &metricsSnapshot{StartTime: time.UnixMilli(1764230000250)})
	require.NotContains(t, buffer.String(), "sing_box_brutal_budget_")
}

func TestWriteEgressGuardMetrics(t *testing.T) {
	t.Parallel()
	var buffer bytes.Buffer
	writeMetrics(&buffer, &metricsSnapshot{
		StartTime: time.UnixMilli(1764230000250),
		Counters: boxMetrics.Snapshot{
			Egress: []boxMetrics.EgressSnapshot{{Outbound: "direct", Network: "tcp", Port: 443, Blocked: 3}},
			EgressRecent: []boxMetrics.EgressRecentSnapshot{{
				Outbound: "direct", Network: "tcp", Address: netip.MustParseAddr("142.250.0.1"), Port: 443,
				Domain: "www.google.com", URL: "https://www.google.com/", Blocked: 2,
			}},
			EgressRecentDropped: 5,
		},
	})
	require.Contains(t, buffer.String(), `# HELP sing_box_egress_guard_blocked_total Direct connections that route.egress_guard refused, per outbound, network and port.
# TYPE sing_box_egress_guard_blocked_total counter
sing_box_egress_guard_blocked_total{outbound="direct",network="tcp",port="443"} 3
# HELP sing_box_egress_guard_recent Refusals of route.egress_guard per destination, while the last one is less than 10 minutes old.
# TYPE sing_box_egress_guard_recent gauge
sing_box_egress_guard_recent{outbound="direct",network="tcp",address="142.250.0.1",port="443",domain="www.google.com",url="https://www.google.com/"} 2
# HELP sing_box_egress_guard_recent_dropped_total Refusals of route.egress_guard to a new destination that sing_box_egress_guard_recent left out because it was full.
# TYPE sing_box_egress_guard_recent_dropped_total counter
sing_box_egress_guard_recent_dropped_total 5
`)
}

func TestWriteMetricsWithoutEgressGuard(t *testing.T) {
	t.Parallel()
	var buffer bytes.Buffer
	writeMetrics(&buffer, &metricsSnapshot{StartTime: time.UnixMilli(1764230000250)})
	require.NotContains(t, buffer.String(), "sing_box_egress_guard_")
}
