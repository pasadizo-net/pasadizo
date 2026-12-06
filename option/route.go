package option

import (
	"net/netip"

	"github.com/sagernet/sing/common/json/badoption"
)

type RouteOptions struct {
	GeoIP                      *GeoIPOptions                     `json:"geoip,omitempty" schema:"omit"`
	Geosite                    *GeositeOptions                   `json:"geosite,omitempty" schema:"omit"`
	Rules                      []Rule                            `json:"rules,omitempty"`
	RuleSet                    []RuleSet                         `json:"rule_set,omitempty"`
	Final                      string                            `json:"final,omitempty" reference:"outbound"`
	FindProcess                bool                              `json:"find_process,omitempty"`
	FindNeighbor               bool                              `json:"find_neighbor,omitempty"`
	DHCPLeaseFiles             LegacyListable[string]            `json:"dhcp_lease_files,omitempty"`
	AutoDetectInterface        bool                              `json:"auto_detect_interface,omitempty"`
	OverrideAndroidVPN         bool                              `json:"override_android_vpn,omitempty"`
	DefaultInterface           string                            `json:"default_interface,omitempty"`
	DefaultMark                FwMark                            `json:"default_mark,omitempty"`
	DefaultDomainResolver      *DomainResolveOptions             `json:"default_domain_resolver,omitempty"`
	DefaultNetworkStrategy     *NetworkStrategy                  `json:"default_network_strategy,omitempty"`
	DefaultNetworkType         badoption.Listable[InterfaceType] `json:"default_network_type,omitempty"`
	DefaultFallbackNetworkType badoption.Listable[InterfaceType] `json:"default_fallback_network_type,omitempty"`
	DefaultFallbackDelay       badoption.Duration                `json:"default_fallback_delay,omitempty"`
	DefaultHTTPClient          string                            `json:"default_http_client,omitempty"`
	EgressGuard                *EgressGuardOptions               `json:"egress_guard,omitempty"`
}

// EgressGuardOptions lists the destinations that direct outbounds, and DNS
// servers, NTP and HTTP clients without a detour, may reach. Private,
// loopback, link-local and multicast addresses are always allowed.
type EgressGuardOptions struct {
	RuleSet badoption.Listable[string]       `json:"rule_set,omitempty" reference:"rule_set"`
	IPCIDR  badoption.Listable[netip.Prefix] `json:"ip_cidr,omitempty"`
	// ExcludeOutbound names direct outbounds that are not checked, such as
	// one bound to a tunnel interface.
	ExcludeOutbound badoption.Listable[string] `json:"exclude_outbound,omitempty"`
	// ExcludeDNSServer names DNS servers without a detour that are not
	// checked, such as one asked in the clear on purpose.
	ExcludeDNSServer badoption.Listable[string] `json:"exclude_dns_server,omitempty" reference:"dns_server"`
}

type GeoIPOptions struct {
	Path           string `json:"path,omitempty"`
	DownloadURL    string `json:"download_url,omitempty"`
	DownloadDetour string `json:"download_detour,omitempty" reference:"outbound"`
}

type GeositeOptions struct {
	Path           string `json:"path,omitempty"`
	DownloadURL    string `json:"download_url,omitempty"`
	DownloadDetour string `json:"download_detour,omitempty" reference:"outbound"`
}
