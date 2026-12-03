//go:build with_quic

package metrics_test

import (
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/pasadizo-net/pasadizo/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

var budgetTestRuns atomic.Int64

// TestBrutalBudgetMetrics runs a Hysteria2 server and a client on loopback,
// each with a Brutal budget, sends traffic through them, and reads the metrics
// of both budgets: the budgets are process-wide, so one listener has them all.
func TestBrutalBudgetMetrics(t *testing.T) {
	// The budgets of the process outlive the boxes: every run has its own.
	run := strconv.FormatInt(budgetTestRuns.Add(1), 10)
	upload, download := "TestBrutalBudgetMetrics-upload-"+run, "TestBrutalBudgetMetrics-download-"+run
	certificate, key := selfSignedPEM(t)
	serverPort := freePort(t, "udp")
	metricsAddress := "127.0.0.1:" + strconv.Itoa(int(freePort(t, "tcp")))
	startBox(t, option.Options{
		Log: &option.LogOptions{Level: "error"},
		Inbounds: []option.Inbound{{
			Type: C.TypeHysteria2,
			Tag:  "hy2-in",
			Options: &option.Hysteria2InboundOptions{
				ListenOptions: option.ListenOptions{
					Listen:     new(badoption.Addr(netip.AddrFrom4([4]byte{127, 0, 0, 1}))),
					ListenPort: serverPort,
				},
				Users: []option.Hysteria2User{{Password: "password"}},
				InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
					TLS: &option.InboundTLSOptions{
						Enabled:     true,
						Certificate: badoption.Listable[string]{certificate},
						Key:         badoption.Listable[string]{key},
					},
				},
				BrutalBudget: &option.Hysteria2BrutalBudget{Name: download, Mbps: 300},
			},
		}},
		Experimental: &option.ExperimentalOptions{
			Metrics: &option.MetricsOptions{Listen: metricsAddress},
		},
	})
	scrape := func(budget string) map[string]float64 {
		return scrapeLabel(t, "http://"+metricsAddress+"/metrics", "budget", budget)
	}
	// A budget is made by its first sender.
	require.Empty(t, scrape(upload))
	require.Empty(t, scrape(download))

	client := startBox(t, option.Options{
		Log: &option.LogOptions{Level: "error"},
		Outbounds: []option.Outbound{{
			Type: C.TypeHysteria2,
			Tag:  "hy2-out",
			Options: &option.Hysteria2OutboundOptions{
				ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: serverPort},
				Password:      "password",
				UpMbps:        100,
				DownMbps:      100,
				OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
					TLS: &option.OutboundTLSOptions{Enabled: true, Insecure: true},
				},
				BrutalBudget: &option.Hysteria2BrutalBudget{Name: upload, Mbps: 200},
			},
		}},
	})
	echo := echoServer(t)
	requireEcho(t, client, echo)
	first := map[string]map[string]float64{upload: scrape(upload), download: scrape(download)}
	for budget, rate := range map[string]float64{upload: 200 * 125000, download: 300 * 125000} {
		samples := first[budget]
		require.Equal(t, rate, samples["sing_box_brutal_budget_rate_bytes_per_second"], budget)
		require.Equal(t, 1.0, samples["sing_box_brutal_budget_senders"], budget)
		require.Positive(t, samples["sing_box_brutal_budget_share_bytes_per_second"], budget)
		require.LessOrEqual(t, samples["sing_box_brutal_budget_share_bytes_per_second"], rate, budget)
		require.Contains(t, samples, "sing_box_brutal_budget_demand_bytes_per_second", budget)
		// The echo sent 256 KiB each way.
		require.Greater(t, samples["sing_box_brutal_budget_sent_bytes_total"], 256*1024.0, budget)
	}

	requireEcho(t, client, echo)
	second := map[string]map[string]float64{upload: scrape(upload), download: scrape(download)}
	for _, budget := range []string{upload, download} {
		require.Greater(t, second[budget]["sing_box_brutal_budget_sent_bytes_total"], first[budget]["sing_box_brutal_budget_sent_bytes_total"]+256*1024, budget)
	}

	// The budgets stay when their senders leave, and keep what they counted.
	require.NoError(t, client.Close())
	require.Eventually(t, func() bool {
		for _, budget := range []string{upload, download} {
			after := scrape(budget)
			if after["sing_box_brutal_budget_senders"] != 0 ||
				after["sing_box_brutal_budget_rate_bytes_per_second"] != 0 ||
				after["sing_box_brutal_budget_share_bytes_per_second"] != 0 ||
				after["sing_box_brutal_budget_sent_bytes_total"] < second[budget]["sing_box_brutal_budget_sent_bytes_total"] {
				return false
			}
		}
		return true
	}, 10*time.Second, 50*time.Millisecond)
}
