package route

import (
	"context"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/pasadizo-net/pasadizo/adapter"
	"github.com/pasadizo-net/pasadizo/common/metrics"
	"github.com/pasadizo-net/pasadizo/log"
	"github.com/pasadizo-net/pasadizo/option"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"

	"go4.org/netipx"
)

var (
	_ adapter.EgressGuard      = (*EgressGuard)(nil)
	_ adapter.LifecycleService = (*EgressGuard)(nil)
)

// EgressGuard refuses direct connections to addresses outside the allowed
// rule sets and prefixes (route.egress_guard), and logs and counts each one:
// those of direct outbounds, and of DNS servers, NTP and HTTP clients without
// a detour.
type EgressGuard struct {
	router   adapter.Router
	logger   log.ContextLogger
	registry *metrics.Registry
	ruleSets []string
	prefixes *netipx.IPSet
	excluded map[string]bool
	// excludedDNS are the DNS servers in exclude_dns_server.
	excludedDNS map[string]bool

	// sets holds the IP sets of the rule sets, built on the first check and
	// again whenever one of the rule sets is updated.
	setsOnce sync.Once
	setsErr  error
	sets     atomic.Pointer[[]*netipx.IPSet]
}

// NewEgressGuard returns nil when options is nil: no guard, every direct
// connection is allowed. Call it after the router is initialized, so that
// its rule sets exist.
func NewEgressGuard(ctx context.Context, router adapter.Router, logger log.ContextLogger, options *option.EgressGuardOptions) (*EgressGuard, error) {
	if options == nil {
		return nil, nil
	}
	for _, tag := range options.RuleSet {
		ruleSet, loaded := router.RuleSet(tag)
		if !loaded {
			return nil, E.New("rule-set not found: ", tag)
		}
		// Hold the rule set for the life of the box: the router drops the
		// content of a rule set that nothing references once it started.
		ruleSet.IncRef()
	}
	var builder netipx.IPSetBuilder
	for _, prefix := range options.IPCIDR {
		builder.AddPrefix(prefix)
	}
	prefixes, err := builder.IPSet()
	if err != nil {
		return nil, E.Cause(err, "ip_cidr")
	}
	excluded := make(map[string]bool, len(options.ExcludeOutbound))
	for _, tag := range options.ExcludeOutbound {
		excluded[tag] = true
	}
	excludedDNS := make(map[string]bool, len(options.ExcludeDNSServer))
	for _, tag := range options.ExcludeDNSServer {
		excludedDNS[tag] = true
	}
	return &EgressGuard{
		excluded:    excluded,
		excludedDNS: excludedDNS,
		router:      router,
		logger:      logger,
		registry:    metrics.FromContext(ctx),
		ruleSets:    options.RuleSet,
		prefixes:    prefixes,
	}, nil
}

func (g *EgressGuard) Guards(outbound string) bool {
	return !g.excluded[outbound]
}

func (g *EgressGuard) GuardsDNSServer(tag string) bool {
	return !g.excludedDNS[tag]
}

// sharedAddressSpace is the carrier-grade NAT range (RFC 6598).
var sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")

// alwaysAllowed are the addresses that never leave the local networks.
func alwaysAllowed(address netip.Addr) bool {
	return address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() ||
		address.IsLinkLocalMulticast() || address.IsMulticast() || address.IsUnspecified() ||
		address == netip.IPv4Unspecified() || address == netip.AddrFrom4([4]byte{255, 255, 255, 255}) ||
		sharedAddressSpace.Contains(address)
}

// exactIPSetSource is a rule set that can tell whether its IP CIDR rules are
// exactly the addresses it matches.
type exactIPSetSource interface {
	ExtractExactIPSet() ([]*netipx.IPSet, error)
}

// loadSets builds the IP sets of the rule sets. A rule set whose addresses
// cannot be read exactly, such as one with an inverted rule, adds none: the
// guard fails closed for it, and loadSets returns the error.
func (g *EgressGuard) loadSets() error {
	var (
		sets   []*netipx.IPSet
		errors []error
	)
	for _, tag := range g.ruleSets {
		ruleSet, loaded := g.router.RuleSet(tag)
		if !loaded {
			continue
		}
		source, isSource := ruleSet.(exactIPSetSource)
		if !isSource {
			errors = append(errors, E.New("rule-set ", tag, ": its addresses cannot be read exactly"))
			continue
		}
		ruleSetSets, err := source.ExtractExactIPSet()
		if err != nil {
			errors = append(errors, E.Cause(err, "rule-set ", tag))
			continue
		}
		sets = append(sets, ruleSetSets...)
	}
	g.sets.Store(&sets)
	return E.Errors(errors...)
}

// watchSets loads the IP sets, and loads them again on each update of a rule
// set. Only the first call loads; each returns the error of that first load.
func (g *EgressGuard) watchSets() error {
	g.setsOnce.Do(func() {
		g.setsErr = g.loadSets()
		for _, tag := range g.ruleSets {
			if ruleSet, loaded := g.router.RuleSet(tag); loaded {
				ruleSet.RegisterCallback(func(adapter.RuleSet) {
					if err := g.loadSets(); err != nil {
						g.logger.Error("allow none of the addresses of an updated rule-set: ", err)
					}
				})
			}
		}
	})
	return g.setsErr
}

func (g *EgressGuard) Name() string {
	return "egress-guard"
}

// Start refuses a rule set that the guard cannot read exactly. It runs after
// the router started the rule sets, so their content is loaded.
func (g *EgressGuard) Start(stage adapter.StartStage, _ *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	return g.watchSets()
}

// ruleSetSets returns the IP sets of the rule sets. An error of the first
// load fails Start, so it is not logged here.
func (g *EgressGuard) ruleSetSets() []*netipx.IPSet {
	_ = g.watchSets()
	return *g.sets.Load()
}

// Allowed reports whether a direct connection may reach the address.
func (g *EgressGuard) Allowed(address netip.Addr) bool {
	address = address.Unmap()
	if alwaysAllowed(address) || g.prefixes.Contains(address) {
		return true
	}
	for _, set := range g.ruleSetSets() {
		if set.Contains(address) {
			return true
		}
	}
	return false
}

func (g *EgressGuard) Check(ctx context.Context, network string, destination netip.AddrPort) error {
	destination = netip.AddrPortFrom(destination.Addr().Unmap(), destination.Port())
	if g.Allowed(destination.Addr()) {
		return nil
	}
	network = N.NetworkName(network)
	outbound, domain := egressNames(ctx)
	url := EgressURL(network, destination, domain)
	g.registry.EgressBlocked(outbound, network, destination, domain, url)
	// A dial after a DNS lookup lowers its log lines to debug; a refusal
	// stays a warning.
	g.logger.WarnContext(log.ContextWithOverrideLevel(ctx, log.LevelWarn), "refused ", network, " connection to ", url, " (", destination, ") through ", outbound)
	return E.New("egress guard: ", destination, " is not an allowed address for a direct connection")
}

func (g *EgressGuard) Suppressed(ctx context.Context, network string, count int) {
	outbound, _ := egressNames(ctx)
	g.logger.WarnContext(log.ContextWithOverrideLevel(ctx, log.LevelWarn), "refused ", count, " more ", N.NetworkName(network), " packets through ", outbound, " to destinations not logged one by one")
}

// egressNames returns the outbound and the domain of the connection in ctx.
func egressNames(ctx context.Context) (outbound string, domain string) {
	if metadata := adapter.ContextFrom(ctx); metadata != nil {
		outbound = metadata.Outbound
		domain = metadata.Domain
		if domain == "" && metadata.Destination.IsDomain() {
			domain = metadata.Destination.Fqdn
		}
	}
	return outbound, domain
}

// EgressURL names a refused destination the way a person would: the scheme
// from the port, then the domain when the connection had one, else the
// address. Only the host is known; a path is never seen before the refusal.
func EgressURL(network string, destination netip.AddrPort, domain string) string {
	host := domain
	if host == "" {
		host = destination.Addr().String()
		if destination.Addr().Is6() {
			host = "[" + host + "]"
		}
	}
	switch {
	case network == N.NetworkTCP && destination.Port() == 443:
		return "https://" + host + "/"
	case network == N.NetworkTCP && destination.Port() == 80:
		return "http://" + host + "/"
	case network == N.NetworkUDP && destination.Port() == 443:
		return "quic://" + host + "/"
	case network == N.NetworkICMP:
		return "icmp://" + host
	case destination.Port() == 53:
		return "dns://" + host + "/"
	default:
		return network + "://" + host + ":" + strconv.Itoa(int(destination.Port()))
	}
}
