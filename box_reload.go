package box

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/pasadizo-net/pasadizo/adapter"
	"github.com/pasadizo-net/pasadizo/adapter/outbound"
	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/pasadizo-net/pasadizo/option"
	"github.com/pasadizo-net/pasadizo/route"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
)

// RulesOnlyChange reports whether two configurations differ in nothing but
// their route rules and DNS rules, and whether they differ at all.
func RulesOnlyChange(ctx context.Context, current option.Options, next option.Options) (rulesOnly bool, changed bool, err error) {
	currentRest, currentRules, err := splitRules(ctx, current)
	if err != nil {
		return false, false, err
	}
	nextRest, nextRules, err := splitRules(ctx, next)
	if err != nil {
		return false, false, err
	}
	if !bytes.Equal(currentRest, nextRest) {
		return false, true, nil
	}
	return true, !bytes.Equal(currentRules, nextRules), nil
}

// splitRules encodes a configuration without its route and DNS rules, and
// those rules on their own.
func splitRules(ctx context.Context, options option.Options) (rest []byte, rules []byte, err error) {
	routeRules, dnsRules := optionRules(options)
	rules, err = json.MarshalContext(ctx, struct {
		Route []option.Rule    `json:"route"`
		DNS   []option.DNSRule `json:"dns"`
	}{routeRules, dnsRules})
	if err != nil {
		return nil, nil, err
	}
	options.RawMessage = nil
	if options.Route != nil {
		routeOptions := *options.Route
		routeOptions.Rules = nil
		options.Route = &routeOptions
	}
	if options.DNS != nil {
		dnsOptions := *options.DNS
		dnsOptions.Rules = nil
		options.DNS = &dnsOptions
	}
	rest, err = json.MarshalContext(ctx, options)
	return rest, rules, err
}

func optionRules(options option.Options) (routeRules []option.Rule, dnsRules []option.DNSRule) {
	if options.Route != nil {
		routeRules = options.Route.Rules
	}
	if options.DNS != nil {
		dnsRules = options.DNS.Rules
	}
	return
}

// ReloadRules replaces the route rules and the DNS rules of a running
// instance with those of next, without closing its connections. The caller
// has checked with RulesOnlyChange that nothing else differs. It returns an
// error, and changes nothing, when these rules need a restart or are not
// valid; current is the configuration the instance runs.
func (s *Box) ReloadRules(current option.Options, next option.Options) error {
	currentRules, currentDNSRules := optionRules(current)
	nextRules, nextDNSRules := optionRules(next)
	err := route.RulesReloadable(currentRules, nextRules, currentDNSRules, nextDNSRules)
	if err != nil {
		return err
	}
	commitRules, abortRules, err := s.router.PrepareRules(nextRules)
	if err != nil {
		return E.Cause(err, "prepare route rules")
	}
	commitDNSRules, _, err := s.dnsRouter.PrepareRules(nextDNSRules)
	if err != nil {
		abortRules()
		return E.Cause(err, "prepare DNS rules")
	}
	commitRules()
	commitDNSRules()
	s.referenceManager.UpdateRules(nextRules, nextDNSRules)
	return nil
}

// ErrRestartRequired is the cause of an error of ReloadOutbounds for a change
// that the running instance cannot take in place.
var ErrRestartRequired = E.New("restart required")

// ChangedSections returns the top-level sections, by their names in the
// configuration, in which two configurations differ.
func ChangedSections(ctx context.Context, current option.Options, next option.Options) ([]string, error) {
	currentSections, err := sections(ctx, current)
	if err != nil {
		return nil, err
	}
	nextSections, err := sections(ctx, next)
	if err != nil {
		return nil, err
	}
	var changed []string
	for name, content := range currentSections {
		if !bytes.Equal(content, nextSections[name]) {
			changed = append(changed, name)
		}
	}
	for name := range nextSections {
		if _, loaded := currentSections[name]; !loaded {
			changed = append(changed, name)
		}
	}
	slices.Sort(changed)
	return changed, nil
}

func sections(ctx context.Context, options option.Options) (map[string]json.RawMessage, error) {
	options.RawMessage = nil
	options.CommentsSet = nil
	content, err := json.MarshalContext(ctx, options)
	if err != nil {
		return nil, err
	}
	var result map[string]json.RawMessage
	err = json.Unmarshal(content, &result)
	return result, err
}

// OutboundChanges are the tags of the outbounds that a reload adds, replaces
// and removes. Replaced are the outbounds whose options changed, and those
// that depend on an outbound that is replaced or removed, such as a group
// with a replaced member or an outbound with a replaced detour: they hold
// that instance, so they are replaced too.
type OutboundChanges struct {
	Added    []string
	Replaced []string
	Removed  []string
}

// DiffOutbounds compares the outbounds of the configuration the instance runs,
// current, with those of next, by tag. An outbound without a tag has its index
// as tag, as when the instance starts. The error wraps ErrRestartRequired when
// the change cannot be made in place.
func (s *Box) DiffOutbounds(current option.Options, next option.Options) (OutboundChanges, error) {
	if len(current.Outbounds) == 0 || len(next.Outbounds) == 0 {
		return OutboundChanges{}, E.Extend(ErrRestartRequired, "a configuration without outbounds uses the implicit direct outbound")
	}
	var changes OutboundChanges
	currentByTag := make(map[string][]byte, len(current.Outbounds))
	for i := range current.Outbounds {
		content, err := json.MarshalContext(s.ctx, &current.Outbounds[i])
		if err != nil {
			return OutboundChanges{}, err
		}
		currentByTag[outboundTag(i, current.Outbounds[i])] = content
	}
	nextTags := outboundTags(next)
	for i, tag := range nextTags {
		content, err := json.MarshalContext(s.ctx, &next.Outbounds[i])
		if err != nil {
			return OutboundChanges{}, err
		}
		currentContent, loaded := currentByTag[tag]
		if !loaded {
			changes.Added = append(changes.Added, tag)
		} else if !bytes.Equal(currentContent, content) {
			changes.Replaced = append(changes.Replaced, tag)
		}
	}
	for _, tag := range outboundTags(current) {
		if !slices.Contains(nextTags, tag) {
			changes.Removed = append(changes.Removed, tag)
		}
	}
	gone := func(tag string) bool {
		return slices.Contains(changes.Replaced, tag) || slices.Contains(changes.Removed, tag)
	}
	for added := true; added; {
		added = false
		for _, outbound := range s.outbound.Outbounds() {
			tag := outbound.Tag()
			if gone(tag) || !slices.Contains(nextTags, tag) {
				continue
			}
			if slices.ContainsFunc(outbound.Dependencies(), gone) {
				changes.Replaced = append(changes.Replaced, tag)
				added = true
			}
		}
	}
	for _, endpoint := range s.endpoint.Endpoints() {
		if dependency := common.Find(endpoint.Dependencies(), gone); dependency != "" {
			return OutboundChanges{}, E.Extend(ErrRestartRequired, "endpoint/", endpoint.Type(), "[", endpoint.Tag(), "] dials through outbound ", dependency)
		}
	}
	if tag := common.Find(preferredBy(current), gone); tag != "" {
		return OutboundChanges{}, E.Extend(ErrRestartRequired, "a rule names outbound ", tag, " in preferred_by")
	}
	return changes, nil
}

func outboundTags(options option.Options) []string {
	tags := make([]string, len(options.Outbounds))
	for i, outboundOptions := range options.Outbounds {
		tags[i] = outboundTag(i, outboundOptions)
	}
	return tags
}

func outboundTag(index int, options option.Outbound) string {
	if options.Tag != "" {
		return options.Tag
	}
	return F.ToString(index)
}

// ReloadOutbounds replaces the outbounds of a running instance with those of
// next, as DiffOutbounds finds them, without closing the connections they
// carry. The caller has checked with ChangedSections that nothing else
// differs and that next is valid; current is the configuration the instance
// runs. A replaced or removed outbound is closed when its connections have
// ended, or after drainTimeout. ReloadOutbounds returns an error, and changes
// nothing, when a new outbound fails to start, or when the change needs a
// restart: then the error wraps ErrRestartRequired.
func (s *Box) ReloadOutbounds(current option.Options, next option.Options, drainTimeout time.Duration) error {
	changes, err := s.DiffOutbounds(current, next)
	if err != nil {
		return err
	}
	nextTags := outboundTags(next)
	registry := service.FromContext[adapter.OutboundRegistry](s.ctx)
	var created []adapter.Outbound
	for i, outboundOptions := range next.Outbounds {
		tag := nextTags[i]
		if !slices.Contains(changes.Added, tag) && !slices.Contains(changes.Replaced, tag) {
			continue
		}
		newOutbound, err := registry.CreateOutbound(
			adapter.WithContext(s.ctx, &adapter.InboundContext{Outbound: tag}),
			s.router,
			s.logFactory.NewLogger(F.ToString("outbound/", outboundOptions.Type, "[", tag, "]")),
			tag,
			outboundOptions.Type,
			outboundOptions.Options,
		)
		if err != nil {
			outbound.CloseUnstarted(created)
			return E.Cause(err, "initialize outbound[", i, "]")
		}
		created = append(created, newOutbound)
	}
	err = s.outbound.Replace(s.logger, nextTags, created, drainTimeout)
	if err != nil {
		return err
	}
	s.referenceManager.UpdateOutbounds(next)
	var summary []string
	for _, it := range []struct {
		name string
		tags []string
	}{{"added", changes.Added}, {"replaced", changes.Replaced}, {"removed", changes.Removed}} {
		if len(it.tags) > 0 {
			summary = append(summary, it.name+" "+strings.Join(it.tags, ", "))
		}
	}
	if len(summary) > 0 {
		s.logger.Info("reload: outbounds ", strings.Join(summary, "; "))
	}
	return nil
}

// preferredBy returns the outbounds that route and DNS rules name in
// preferred_by. Such a rule holds the instance it found when it started.
func preferredBy(options option.Options) []string {
	var tags []string
	routeRules, dnsRules := optionRules(options)
	var collectRules func(rules []option.Rule)
	collectRules = func(rules []option.Rule) {
		for _, rule := range rules {
			switch rule.Type {
			case C.RuleTypeDefault:
				tags = append(tags, rule.DefaultOptions.PreferredBy...)
			case C.RuleTypeLogical:
				collectRules(rule.LogicalOptions.Rules)
			}
		}
	}
	var collectDNSRules func(rules []option.DNSRule)
	collectDNSRules = func(rules []option.DNSRule) {
		for _, rule := range rules {
			switch rule.Type {
			case C.RuleTypeDefault:
				tags = append(tags, rule.DefaultOptions.PreferredBy...)
			case C.RuleTypeLogical:
				collectDNSRules(rule.LogicalOptions.Rules)
			}
		}
	}
	collectRules(routeRules)
	collectDNSRules(dnsRules)
	return tags
}
