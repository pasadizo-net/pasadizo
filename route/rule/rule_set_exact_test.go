package rule

import (
	"context"
	"net/netip"
	"testing"

	"github.com/pasadizo-net/pasadizo/adapter"
	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/pasadizo-net/pasadizo/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

func headlessRule(t *testing.T, options option.HeadlessRule) adapter.HeadlessRule {
	t.Helper()
	rule, err := NewHeadlessRule(context.Background(), options)
	require.NoError(t, err)
	return rule
}

func prefixes(values ...string) badoption.Listable[*badoption.Prefixable] {
	var list badoption.Listable[*badoption.Prefixable]
	for _, value := range values {
		prefix := badoption.Prefixable(netip.MustParsePrefix(value))
		list = append(list, &prefix)
	}
	return list
}

func ipCIDRRule(values ...string) option.HeadlessRule {
	return option.HeadlessRule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultHeadlessRule{
		IPCIDR: prefixes(values...),
	}}
}

// The egress guard reads the addresses of its rule sets with
// extractExactIPSet, which refuses a rule whose ip_cidr items are not the
// addresses it matches.
func TestExtractExactIPSet(t *testing.T) {
	t.Parallel()
	plain := ipCIDRRule("2.144.0.0/14")
	withDomain := ipCIDRRule("5.0.0.0/8")
	withDomain.DefaultOptions.Domain = badoption.Listable[string]{"example.ir"}
	domainOnly := option.HeadlessRule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultHeadlessRule{Domain: badoption.Listable[string]{"example.ir"}}}
	or := option.HeadlessRule{Type: C.RuleTypeLogical, LogicalOptions: option.LogicalHeadlessRule{Mode: C.LogicalTypeOr, Rules: []option.HeadlessRule{plain, withDomain}}}

	sets, err := extractExactIPSet([]adapter.HeadlessRule{headlessRule(t, plain), headlessRule(t, withDomain), headlessRule(t, domainOnly), headlessRule(t, or)})
	require.NoError(t, err)
	require.Len(t, sets, 4)
	require.True(t, sets[0].Contains(netip.MustParseAddr("2.144.0.1")))
	require.True(t, sets[1].Contains(netip.MustParseAddr("5.1.1.1")))

	inverted := ipCIDRRule("2.144.0.0/14")
	inverted.DefaultOptions.Invert = true
	withPort := ipCIDRRule("2.144.0.0/14")
	withPort.DefaultOptions.Port = badoption.Listable[uint16]{53}
	withNetwork := ipCIDRRule("2.144.0.0/14")
	withNetwork.DefaultOptions.Network = badoption.Listable[string]{"udp"}
	withSource := ipCIDRRule("2.144.0.0/14")
	withSource.DefaultOptions.SourceIPCIDR = prefixes("192.168.0.0/16")
	and := option.HeadlessRule{Type: C.RuleTypeLogical, LogicalOptions: option.LogicalHeadlessRule{Mode: C.LogicalTypeAnd, Rules: []option.HeadlessRule{plain, domainOnly}}}
	invertedOr := or
	invertedOr.LogicalOptions.Invert = true
	nested := option.HeadlessRule{Type: C.RuleTypeLogical, LogicalOptions: option.LogicalHeadlessRule{Mode: C.LogicalTypeOr, Rules: []option.HeadlessRule{plain, inverted}}}
	for name, options := range map[string]option.HeadlessRule{
		"inverted": inverted, "port": withPort, "network": withNetwork, "source": withSource,
		"and": and, "inverted or": invertedOr, "nested inverted": nested,
	} {
		_, err := extractExactIPSet([]adapter.HeadlessRule{headlessRule(t, plain), headlessRule(t, options)})
		require.Error(t, err, name)
	}
}
