//go:build !with_quic

package metrics

// Without QUIC there is no Hysteria2, so there are no Brutal budgets.
func sharedBudgets() []budgetMetrics {
	return nil
}
