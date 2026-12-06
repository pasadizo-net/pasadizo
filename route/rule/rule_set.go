package rule

import (
	"context"
	"reflect"

	"github.com/pasadizo-net/pasadizo/adapter"
	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/pasadizo-net/pasadizo/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"

	"go4.org/netipx"
)

func NewRuleSet(ctx context.Context, logger logger.ContextLogger, tag string, options option.RuleSet) (adapter.RuleSet, error) {
	switch options.Type {
	case C.RuleSetTypeInline, C.RuleSetTypeLocal, "":
		return NewLocalRuleSet(ctx, logger, tag, options)
	case C.RuleSetTypeRemote:
		return NewRemoteRuleSet(ctx, logger, tag, options)
	default:
		return nil, E.New("unknown rule-set type: ", options.Type)
	}
}

func extractIPSetFromRule(rawRule adapter.HeadlessRule) []*netipx.IPSet {
	switch rule := rawRule.(type) {
	case *DefaultHeadlessRule:
		return common.FlatMap(rule.destinationIPCIDRItems, func(rawItem RuleItem) []*netipx.IPSet {
			switch item := rawItem.(type) {
			case *IPCIDRItem:
				return []*netipx.IPSet{item.ipSet.IPSet()}
			default:
				return nil
			}
		})
	case *LogicalHeadlessRule:
		return common.FlatMap(rule.rules, extractIPSetFromRule)
	default:
		panic("unexpected rule type")
	}
}

// extractExactIPSetFromRule returns the IP sets of the destination ip_cidr
// items of a rule, and an error when those sets are not the addresses the rule
// matches: an inverted rule, a logical rule other than a plain or, or ip_cidr
// limited by another condition, such as a port, a network or a source. Domain
// items are left out: they match apart from ip_cidr.
func extractExactIPSetFromRule(rawRule adapter.HeadlessRule) ([]*netipx.IPSet, error) {
	switch rule := rawRule.(type) {
	case *DefaultHeadlessRule:
		if rule.invert {
			return nil, E.New("inverted rule: ", rule)
		}
		if len(rule.destinationIPCIDRItems) == 0 {
			return nil, nil
		}
		if len(rule.items) > 0 || len(rule.sourceAddressItems) > 0 || len(rule.sourcePortItems) > 0 || len(rule.destinationPortItems) > 0 || rule.ruleSetItem != nil {
			return nil, E.New("ip_cidr with another condition: ", rule)
		}
		return extractIPSetFromRule(rule), nil
	case *LogicalHeadlessRule:
		if rule.invert || rule.mode != C.LogicalTypeOr {
			return nil, E.New("logical rule other than a plain or: ", rule)
		}
		return extractExactIPSet(rule.rules)
	default:
		return nil, E.New("unexpected rule type: ", rawRule)
	}
}

func extractExactIPSet(rules []adapter.HeadlessRule) ([]*netipx.IPSet, error) {
	var sets []*netipx.IPSet
	for _, rule := range rules {
		ruleSets, err := extractExactIPSetFromRule(rule)
		if err != nil {
			return nil, err
		}
		sets = append(sets, ruleSets...)
	}
	return sets, nil
}

func HasHeadlessRule(rules []option.HeadlessRule, cond func(rule option.DefaultHeadlessRule) bool) bool {
	for _, rule := range rules {
		switch rule.Type {
		case C.RuleTypeDefault:
			if cond(rule.DefaultOptions) {
				return true
			}
		case C.RuleTypeLogical:
			if HasHeadlessRule(rule.LogicalOptions.Rules, cond) {
				return true
			}
		}
	}
	return false
}

func isProcessHeadlessRule(rule option.DefaultHeadlessRule) bool {
	return len(rule.ProcessName) > 0 || len(rule.ProcessPath) > 0 || len(rule.ProcessPathRegex) > 0 || len(rule.PackageName) > 0 || len(rule.PackageNameRegex) > 0
}

func isWIFIHeadlessRule(rule option.DefaultHeadlessRule) bool {
	return len(rule.WIFISSID) > 0 || len(rule.WIFIBSSID) > 0
}

func isIPCIDRHeadlessRule(rule option.DefaultHeadlessRule) bool {
	return len(rule.IPCIDR) > 0 || rule.IPSet != nil
}

func isDNSQueryTypeHeadlessRule(rule option.DefaultHeadlessRule) bool {
	return len(rule.QueryType) > 0
}

func isNonIPCIDRHeadlessRule(rule option.DefaultHeadlessRule) bool {
	ipOnly := option.DefaultHeadlessRule{
		IPCIDR: rule.IPCIDR,
		IPSet:  rule.IPSet,
		Invert: rule.Invert,
	}
	return !reflect.DeepEqual(rule, ipOnly)
}

func buildRuleSetMetadata(headlessRules []option.HeadlessRule) adapter.RuleSetMetadata {
	return adapter.RuleSetMetadata{
		ContainsProcessRule:      HasHeadlessRule(headlessRules, isProcessHeadlessRule),
		ContainsWIFIRule:         HasHeadlessRule(headlessRules, isWIFIHeadlessRule),
		ContainsIPCIDRRule:       HasHeadlessRule(headlessRules, isIPCIDRHeadlessRule),
		ContainsDNSQueryTypeRule: HasHeadlessRule(headlessRules, isDNSQueryTypeHeadlessRule),
		ContainsNonIPCIDRRule:    HasHeadlessRule(headlessRules, isNonIPCIDRHeadlessRule),
	}
}

func validateRuleSetMetadataUpdate(ctx context.Context, tag string, metadata adapter.RuleSetMetadata) error {
	validator := service.FromContext[adapter.DNSRuleSetUpdateValidator](ctx)
	if validator == nil {
		return nil
	}
	return validator.ValidateRuleSetMetadataUpdate(tag, metadata)
}
