package hysteria2

import (
	"path/filepath"

	"github.com/pasadizo-net/pasadizo/adapter"
	"github.com/pasadizo-net/pasadizo/option"
	hyCC "github.com/sagernet/sing-quic/hysteria/congestion"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

// brutalBudgetSocket is the socket that makes a budget of this process one
// budget with the budgets of other processes.
type brutalBudgetSocket struct {
	name   string
	bps    uint64
	path   string
	logger logger.Logger
}

// newBrutalBudgetSocket gives the socket of the budget of the options, and nil
// without one.
func newBrutalBudgetSocket(budget *option.Hysteria2BrutalBudget, logger logger.Logger) (*brutalBudgetSocket, error) {
	if budget == nil || budget.Socket == "" {
		return nil, nil
	}
	if !filepath.IsAbs(budget.Socket) {
		return nil, E.New("brutal_budget: socket must be an absolute path")
	}
	name, bps, err := brutalBudgetOptions(budget)
	if err != nil {
		return nil, err
	}
	return &brutalBudgetSocket{name: name, bps: bps, path: budget.Socket, logger: logger}, nil
}

// start opens the socket, which the scope closes.
func (s *brutalBudgetSocket) start(scope *adapter.Scope) error {
	if s == nil {
		return nil
	}
	socket, err := hyCC.OpenSharedBudgetSocket(s.name, s.bps, s.path, s.logger)
	if err != nil {
		return E.Cause(err, "brutal_budget")
	}
	scope.Add(socket.Close)
	return nil
}
