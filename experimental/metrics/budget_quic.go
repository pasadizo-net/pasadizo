//go:build with_quic

package metrics

import "github.com/sagernet/sing-quic/hysteria/congestion"

func sharedBudgets() []budgetMetrics {
	var budgets []budgetMetrics
	for _, stats := range congestion.SharedBudgets() {
		budgets = append(budgets, budgetMetrics{
			Name:    stats.Name,
			Rate:    stats.Rate,
			Senders: stats.Senders,
			Demand:  stats.Demand,
			Share:   stats.Allocated,
			Sent:    stats.Sent,
		})
	}
	return budgets
}
