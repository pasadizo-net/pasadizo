package dns

import (
	"context"
	"sync"
	"testing"

	"github.com/pasadizo-net/pasadizo/adapter"
	"github.com/pasadizo-net/pasadizo/option"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type reloadTestNetworkManager struct {
	adapter.NetworkManager
}

func (m *reloadTestNetworkManager) FlushSystemDNSCache() {
}

func reloadTestRouter(t *testing.T, rawRules []option.DNSRule) *Router {
	router := raceTestRouter(t, &fakeDNSTransport{tag: "final"}, &fakeDNSTransport{tag: "other"})
	router.ctx = service.ContextWith[adapter.NetworkManager](context.Background(), &reloadTestNetworkManager{})
	require.NoError(t, router.Initialize(rawRules))
	router.rules = raceTestRules(t, rawRules)
	router.started = true
	return router
}

func committedRawRules(router *Router) []option.DNSRule {
	router.rulesAccess.RLock()
	defer router.rulesAccess.RUnlock()
	return router.rawRules
}

func TestPrepareRulesKeepsCommittedRawRules(t *testing.T) {
	t.Parallel()
	oldRules := []option.DNSRule{routeRule("final", false)}
	newRules := []option.DNSRule{routeRule("other", false)}
	router := reloadTestRouter(t, oldRules)

	_, abort, err := router.PrepareRules(newRules)
	require.NoError(t, err)
	require.Equal(t, oldRules, committedRawRules(router), "prepared rules must not be visible before commit")
	abort()
	require.Equal(t, oldRules, committedRawRules(router))

	commit, _, err := router.PrepareRules(newRules)
	require.NoError(t, err)
	commit()
	require.Equal(t, newRules, committedRawRules(router))
}

func TestPrepareRulesConcurrentWithRuleSetValidation(t *testing.T) {
	t.Parallel()
	router := reloadTestRouter(t, []option.DNSRule{routeRule("final", false)})
	newRules := []option.DNSRule{routeRule("other", false), routeRule("final", false)}

	var wg sync.WaitGroup
	done := make(chan struct{})
	wg.Go(func() {
		for {
			select {
			case <-done:
				return
			default:
				_ = router.ValidateRuleSetMetadataUpdate("remote", adapter.RuleSetMetadata{})
			}
		}
	})
	for range 100 {
		_, abort, err := router.PrepareRules(newRules)
		require.NoError(t, err)
		abort()
		commit, _, err := router.PrepareRules(newRules)
		require.NoError(t, err)
		commit()
	}
	close(done)
	wg.Wait()
}
