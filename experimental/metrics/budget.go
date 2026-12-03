package metrics

import "strconv"

// budgetMetrics is a shared Brutal send-rate budget of Hysteria2 (the
// brutal_budget option). The budgets are process-wide, so every collector of
// the process writes all of them.
type budgetMetrics struct {
	Name    string
	Rate    uint64 // bytes per second
	Senders int
	Demand  uint64 // bytes per second
	Share   uint64 // bytes per second
	Sent    uint64
}

func writeBudgetMetrics(w *metricsWriter, budgets []budgetMetrics) {
	if len(budgets) == 0 {
		return
	}
	write := func(name string, kind string, help string, value func(budget budgetMetrics) uint64) {
		w.header(name, kind, help)
		for _, budget := range budgets {
			w.sample(name, []string{"budget", budget.Name}, strconv.FormatUint(value(budget), 10))
		}
	}
	write("sing_box_brutal_budget_rate_bytes_per_second", "gauge", "Rate of the shared Brutal budget, the highest that its senders name; 0 without a sender.",
		func(budget budgetMetrics) uint64 { return budget.Rate })
	write("sing_box_brutal_budget_senders", "gauge", "Brutal senders in the budget, one per QUIC connection or path that names it.",
		func(budget budgetMetrics) uint64 { return uint64(budget.Senders) })
	write("sing_box_brutal_budget_demand_bytes_per_second", "gauge", "What the senders of the budget would send without it, with headroom, as its last split estimated from what they sent.",
		func(budget budgetMetrics) uint64 { return budget.Demand })
	write("sing_box_brutal_budget_share_bytes_per_second", "gauge", "Sum of the shares that the budget gave its senders; never above its rate.",
		func(budget budgetMetrics) uint64 { return budget.Share })
	write("sing_box_brutal_budget_sent_bytes_total", "counter", "Bytes of the QUIC packets that the senders of the budget sent, retransmissions included.",
		func(budget budgetMetrics) uint64 { return budget.Sent })
}
