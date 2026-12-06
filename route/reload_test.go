package route

import (
	"io"
	"testing"

	"github.com/pasadizo-net/pasadizo/adapter"
	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/pasadizo-net/pasadizo/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func defaultRule(edit func(rule *option.DefaultRule)) option.Rule {
	rule := option.Rule{Type: C.RuleTypeDefault}
	edit(&rule.DefaultOptions)
	return rule
}

func defaultDNSRule(edit func(rule *option.DefaultDNSRule)) option.DNSRule {
	rule := option.DNSRule{Type: C.RuleTypeDefault}
	edit(&rule.DefaultOptions)
	return rule
}

func TestRulesReloadable(t *testing.T) {
	t.Parallel()
	domain := defaultRule(func(rule *option.DefaultRule) { rule.DomainSuffix = []string{"example.org"} })
	otherDomain := defaultRule(func(rule *option.DefaultRule) { rule.DomainSuffix = []string{"example.com"} })
	withSet := defaultRule(func(rule *option.DefaultRule) { rule.RuleSet = []string{"geoip-ir"} })
	withOtherSet := defaultRule(func(rule *option.DefaultRule) { rule.RuleSet = []string{"geosite-ads"} })
	process := defaultRule(func(rule *option.DefaultRule) { rule.ProcessName = []string{"curl"} })
	logical := option.Rule{Type: C.RuleTypeLogical}
	logical.LogicalOptions.Rules = []option.Rule{withOtherSet}
	dnsDomain := defaultDNSRule(func(rule *option.DefaultDNSRule) { rule.DomainSuffix = []string{"example.org"} })
	dnsWithSet := defaultDNSRule(func(rule *option.DefaultDNSRule) { rule.RuleSet = []string{"geoip-ir"} })
	dnsWIFI := defaultDNSRule(func(rule *option.DefaultDNSRule) { rule.WIFISSID = []string{"home"} })

	// other matchers, another order, fewer rules
	require.NoError(t, RulesReloadable([]option.Rule{domain, withSet}, []option.Rule{withSet, otherDomain}, nil, nil))
	require.NoError(t, RulesReloadable([]option.Rule{domain, withSet}, []option.Rule{domain}, []option.DNSRule{dnsDomain}, nil))
	// a rule-set that a route rule holds may be used by a DNS rule
	require.NoError(t, RulesReloadable([]option.Rule{withSet}, []option.Rule{withSet}, nil, []option.DNSRule{dnsWithSet}))

	// a rule-set that no rule held has no content any more
	require.ErrorContains(t, RulesReloadable([]option.Rule{withSet}, []option.Rule{withSet, withOtherSet}, nil, nil), "geosite-ads")
	require.ErrorContains(t, RulesReloadable([]option.Rule{withSet}, []option.Rule{withSet, logical}, nil, nil), "geosite-ads")
	require.ErrorContains(t, RulesReloadable(nil, nil, nil, []option.DNSRule{dnsWithSet}), "geoip-ir")
	// what the instance decided at start from the rules
	require.ErrorContains(t, RulesReloadable([]option.Rule{domain}, []option.Rule{domain, process}, nil, nil), "process")
	require.ErrorContains(t, RulesReloadable([]option.Rule{process}, []option.Rule{domain}, nil, nil), "process")
	require.ErrorContains(t, RulesReloadable(nil, nil, []option.DNSRule{dnsDomain}, []option.DNSRule{dnsWIFI}), "Wi-Fi")

	// a Clash mode can be dropped, or used by more rules, but not added
	global := defaultRule(func(rule *option.DefaultRule) { rule.ClashMode = "Global" })
	dnsGlobal := defaultDNSRule(func(rule *option.DefaultDNSRule) { rule.ClashMode = "Global" })
	dnsDirect := defaultDNSRule(func(rule *option.DefaultDNSRule) { rule.ClashMode = "Direct" })
	require.NoError(t, RulesReloadable([]option.Rule{global}, []option.Rule{domain}, nil, nil))
	require.NoError(t, RulesReloadable([]option.Rule{global}, []option.Rule{global}, nil, []option.DNSRule{dnsGlobal}))
	require.ErrorContains(t, RulesReloadable([]option.Rule{domain}, []option.Rule{global}, nil, nil), "Global")
	require.ErrorContains(t, RulesReloadable([]option.Rule{global}, []option.Rule{global}, nil, []option.DNSRule{dnsDirect}), "Direct")

	// a rule with fair_share owns its limiter
	shared := defaultRule(func(rule *option.DefaultRule) {
		rule.DomainSuffix = []string{"example.org"}
		rule.RuleAction.RouteOptions.FairShare = &option.FairShareOptions{DownMbps: 100}
	})
	require.ErrorContains(t, RulesReloadable([]option.Rule{shared}, []option.Rule{shared, domain}, nil, nil), "fair_share")
	require.ErrorContains(t, RulesReloadable([]option.Rule{domain}, []option.Rule{shared}, nil, nil), "fair_share")
}

// countTestManager has replaced the outbound tagged "a" by the time a
// connection that resolved the old instance is counted.
type countTestManager struct {
	adapter.OutboundManager
	current  adapter.Outbound
	released int
}

type countTestConnection struct {
	manager *countTestManager
}

func (c countTestConnection) Add(chain ...adapter.Outbound) bool { return true }

func (c countTestConnection) Remove(chain ...adapter.Outbound) {}

func (c countTestConnection) Release() {
	c.manager.released++
}

func (m *countTestManager) Outbound(tag string) (adapter.Outbound, bool) {
	return m.current, tag == m.current.Tag()
}

func (m *countTestManager) Default() adapter.Outbound {
	return m.current
}

func (m *countTestManager) TrackConnection(closer io.Closer, chain ...adapter.Outbound) (adapter.CountedConnection, bool) {
	if chain[0] != m.current {
		return nil, false
	}
	return countTestConnection{m}, true
}

func TestCountConnectionResolvesReplacedOutbound(t *testing.T) {
	t.Parallel()
	for _, byDefault := range []bool{false, true} {
		old, replacement := newReportTestOutbound("a"), newReportTestOutbound("a")
		manager := &countTestManager{current: &replacement}
		router := &Router{outbound: manager}
		ctx, selected, chain, onClose, err := router.countConnection(t.Context(), &old, byDefault, []adapter.Outbound{&old}, N.NetworkTCP, M.Socksaddr{}, io.NopCloser(nil), nil)
		require.NoError(t, err)
		require.Same(t, &replacement, selected)
		require.Equal(t, []adapter.Outbound{&replacement}, chain)
		require.NotNil(t, adapter.CountedConnectionFromContext(ctx))
		onClose(nil)
		require.Equal(t, 1, manager.released)
	}
}
