package option

import (
	"net/url"
	"reflect"
	"slices"

	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/pasadizo-net/pasadizo/schema"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badjson"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
)

type Hysteria2InboundOptions struct {
	ListenOptions
	UpMbps                int             `json:"up_mbps,omitempty"`
	DownMbps              int             `json:"down_mbps,omitempty"`
	Obfs                  *Hysteria2Obfs  `json:"obfs,omitempty"`
	Users                 []Hysteria2User `json:"users,omitempty"`
	IgnoreClientBandwidth bool            `json:"ignore_client_bandwidth,omitempty"`
	InboundTLSOptionsContainer
	QUICOptions
	Masquerade  *Hysteria2Masquerade       `json:"masquerade,omitempty"`
	BBRProfile  string                     `json:"bbr_profile,omitempty" enum:"standard,conservative,aggressive"`
	BrutalDebug bool                       `json:"brutal_debug,omitempty"`
	Realm       *Hysteria2InboundRealm     `json:"realm,omitempty"`
	Multipath   *Hysteria2InboundMultipath `json:"multipath,omitempty"`
	FakeTCP     *Hysteria2FakeTCPOptions   `json:"fake_tcp,omitempty"`

	CarefulResume *Hysteria2CarefulResumeOptions `json:"careful_resume,omitempty"`

	// BrutalPolicingAware makes Brutal lower its rate when the path cannot carry
	// it, and never send above the configured rate.
	BrutalPolicingAware bool `json:"brutal_policing_aware,omitempty"`

	// BBRPolicerDetection makes BBR look for a token-bucket policer on the path
	// and hold its pacing rate at the rate of the policer.
	BBRPolicerDetection bool `json:"bbr_policer_detection,omitempty"`

	// BrutalBudget is a send rate that the Brutal senders of every Hysteria2
	// inbound and outbound that names it share.
	BrutalBudget *Hysteria2BrutalBudget `json:"brutal_budget,omitempty"`
}

// Hysteria2BrutalBudget names a send rate that Brutal senders share: each sends
// at its own rate at most, and all that name the budget together send at most
// Mbps. The name is known in the whole process. Weight is the weight of each
// connection in the budget, one if zero: senders that the budget holds have
// parts of it in proportion to their weights. Socket, an absolute path, makes
// the budgets of the processes that name the same socket one budget.
type Hysteria2BrutalBudget struct {
	Name   string `json:"name,omitempty"`
	Mbps   int    `json:"mbps,omitempty"`
	Weight uint32 `json:"weight,omitempty"`
	Socket string `json:"socket,omitempty"`
}

// Hysteria2CarefulResumeOptions turns on Careful Resume (RFC 9959) for the
// BBR sender: a new connection to a peer that an earlier connection measured
// starts from half of the saved bottleneck bandwidth instead of slow start.
type Hysteria2CarefulResumeOptions struct {
	Enabled   bool               `json:"enabled,omitempty"`
	Lifetime  badoption.Duration `json:"lifetime,omitempty"`
	StateFile string             `json:"state_file,omitempty"`
}

// Hysteria2FakeTCPOptions carries the QUIC datagrams of Hysteria2 as TCP
// segments instead of UDP: the kernel makes a real TCP handshake, then each
// datagram goes out through a raw socket as one segment of that connection.
type Hysteria2FakeTCPOptions struct {
	Enabled bool `json:"enabled,omitempty"`
}

// Hysteria2InboundMultipath accepts the paths a client adds to its QUIC connection
// with the multipath extension of RFC 10069.
type Hysteria2InboundMultipath struct {
	Enabled bool `json:"enabled,omitempty"`
}

// Hysteria2OutboundMultipath adds paths to the outbound's QUIC connection with the
// multipath extension of RFC 10069.
type Hysteria2OutboundMultipath struct {
	Paths []Hysteria2MultipathPath `json:"paths,omitempty"`
}

// Hysteria2MultipathPath is one path besides the one the outbound's own dial
// fields open: the dial fields of its socket, such as another bind_interface.
type Hysteria2MultipathPath struct {
	DialerOptions
	Backup bool `json:"backup,omitempty"`
	UpMbps int  `json:"up_mbps,omitempty"`
}

type Hysteria2Realm struct {
	ServerURL   string                     `json:"server_url"`
	Token       string                     `json:"token,omitempty"`
	RealmID     string                     `json:"realm_id"`
	STUNServers LegacyListable[string]     `json:"stun_servers"`
	IPVersion   int                        `json:"ip_version,omitempty" enum:"0,4,6"`
	PortMapping *Hysteria2RealmPortMapping `json:"port_mapping,omitempty"`
	HTTPClient  *HTTPClientOptions         `json:"http_client,omitempty"`
}

func (r Hysteria2Realm) STUNServersIsDomain() bool {
	return slices.ContainsFunc(r.STUNServers, func(server string) bool {
		return M.ParseSocksaddr(server).IsDomain()
	})
}

type Hysteria2RealmPortMapping struct {
	Enabled  bool               `json:"enabled,omitempty"`
	Timeout  badoption.Duration `json:"timeout,omitempty"`
	Lifetime badoption.Duration `json:"lifetime,omitempty"`
}

type Hysteria2InboundRealm struct {
	Hysteria2Realm
	STUNDomainResolver *DomainResolveOptions `json:"stun_domain_resolver,omitempty"`
}

type Hysteria2ObfsGecko struct {
	MinPacketSize int `json:"min_packet_size,omitempty"`
	MaxPacketSize int `json:"max_packet_size,omitempty"`
}

type _Hysteria2Obfs struct {
	Type         string             `json:"type,omitempty" enum:"salamander,gecko"`
	Password     string             `json:"password,omitempty"`
	GeckoOptions Hysteria2ObfsGecko `json:"-"`
}

type Hysteria2Obfs _Hysteria2Obfs

func (o Hysteria2Obfs) MarshalJSON() ([]byte, error) {
	var v any
	switch o.Type {
	case C.Hysteria2ObfsTypeSalamander:
	case C.Hysteria2ObfsTypeGecko:
		v = o.GeckoOptions
	default:
		return nil, E.New("unknown obfs type: ", o.Type)
	}
	return badjson.MarshallObjects(_Hysteria2Obfs(o), v)
}

func (o *Hysteria2Obfs) UnmarshalJSON(bytes []byte) error {
	err := json.Unmarshal(bytes, (*_Hysteria2Obfs)(o))
	if err != nil {
		return err
	}
	var v any
	switch o.Type {
	case C.Hysteria2ObfsTypeSalamander:
	case C.Hysteria2ObfsTypeGecko:
		v = &o.GeckoOptions
	default:
		return E.New("unknown obfs type: ", o.Type)
	}
	if v == nil {
		return nil
	}
	return badjson.UnmarshallExcluded(bytes, (*_Hysteria2Obfs)(o), v)
}

func (o Hysteria2Obfs) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	return schema.DiscriminatedUnion(builder, "type", true, []schema.UnionVariant{
		{Value: C.Hysteria2ObfsTypeSalamander},
		{Value: C.Hysteria2ObfsTypeGecko, StructType: reflect.TypeFor[Hysteria2ObfsGecko]()},
	}, func(variant *schema.Node) error {
		variant.Properties.Put("password", schema.StringNode())
		return nil
	})
}

type Hysteria2User struct {
	Name     string `json:"name,omitempty"`
	Password string `json:"password,omitempty"`
}

type _Hysteria2Masquerade struct {
	Type          string                    `json:"type,omitempty" enum:"file,proxy,string"`
	FileOptions   Hysteria2MasqueradeFile   `json:"-"`
	ProxyOptions  Hysteria2MasqueradeProxy  `json:"-"`
	StringOptions Hysteria2MasqueradeString `json:"-"`
}

type Hysteria2Masquerade _Hysteria2Masquerade

func (m Hysteria2Masquerade) MarshalJSON() ([]byte, error) {
	var v any
	switch m.Type {
	case C.Hysterai2MasqueradeTypeFile:
		v = m.FileOptions
	case C.Hysterai2MasqueradeTypeProxy:
		v = m.ProxyOptions
	case C.Hysterai2MasqueradeTypeString:
		v = m.StringOptions
	default:
		return nil, E.New("unknown masquerade type: ", m.Type)
	}
	return badjson.MarshallObjects(_Hysteria2Masquerade(m), v)
}

func (m *Hysteria2Masquerade) UnmarshalJSON(bytes []byte) error {
	var urlString string
	err := json.Unmarshal(bytes, &urlString)
	if err == nil {
		masqueradeURL, err := url.Parse(urlString)
		if err != nil {
			return E.Cause(err, "invalid masquerade URL")
		}
		switch masqueradeURL.Scheme {
		case "file":
			m.Type = C.Hysterai2MasqueradeTypeFile
			m.FileOptions.Directory = masqueradeURL.Path
		case "http", "https":
			m.Type = C.Hysterai2MasqueradeTypeProxy
			m.ProxyOptions.URL = urlString
		default:
			return E.New("unknown masquerade URL scheme: ", masqueradeURL.Scheme)
		}
		return nil
	}
	err = json.Unmarshal(bytes, (*_Hysteria2Masquerade)(m))
	if err != nil {
		return err
	}
	var v any
	switch m.Type {
	case C.Hysterai2MasqueradeTypeFile:
		v = &m.FileOptions
	case C.Hysterai2MasqueradeTypeProxy:
		v = &m.ProxyOptions
	case C.Hysterai2MasqueradeTypeString:
		v = &m.StringOptions
	default:
		return E.New("unknown masquerade type: ", m.Type)
	}
	return badjson.UnmarshallExcluded(bytes, (*_Hysteria2Masquerade)(m), v)
}

func (m Hysteria2Masquerade) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	union, err := schema.DiscriminatedUnion(builder, "type", true, []schema.UnionVariant{
		{Value: C.Hysterai2MasqueradeTypeFile, StructType: reflect.TypeFor[Hysteria2MasqueradeFile]()},
		{Value: C.Hysterai2MasqueradeTypeProxy, StructType: reflect.TypeFor[Hysteria2MasqueradeProxy]()},
		{Value: C.Hysterai2MasqueradeTypeString, StructType: reflect.TypeFor[Hysteria2MasqueradeString]()},
	}, nil)
	if err != nil {
		return nil, err
	}
	return schema.AnyOf(schema.StringNode(), union), nil
}

type Hysteria2MasqueradeFile struct {
	Directory string `json:"directory"`
}

type Hysteria2MasqueradeProxy struct {
	URL         string `json:"url"`
	RewriteHost bool   `json:"rewrite_host,omitempty"`
}

type Hysteria2MasqueradeString struct {
	StatusCode int                  `json:"status_code,omitempty"`
	Headers    badoption.HTTPHeader `json:"headers,omitempty"`
	Content    string               `json:"content"`
}

type Hysteria2OutboundOptions struct {
	DialerOptions
	ServerOptions
	ServerPorts    LegacyListable[string] `json:"server_ports,omitempty"`
	HopInterval    badoption.Duration     `json:"hop_interval,omitempty"`
	HopIntervalMax badoption.Duration     `json:"hop_interval_max,omitempty"`
	UpMbps         int                    `json:"up_mbps,omitempty"`
	DownMbps       int                    `json:"down_mbps,omitempty"`
	Obfs           *Hysteria2Obfs         `json:"obfs,omitempty"`
	Password       string                 `json:"password,omitempty"`
	Network        NetworkList            `json:"network,omitempty"`
	Connections    int                    `json:"connections,omitempty"`
	OutboundTLSOptionsContainer
	QUICOptions
	BBRProfile          string                      `json:"bbr_profile,omitempty" enum:"standard,conservative,aggressive"`
	BrutalDebug         bool                        `json:"brutal_debug,omitempty"`
	DisableChromeParrot bool                        `json:"disable_chrome_parrot,omitempty"`
	Realm               *Hysteria2Realm             `json:"realm,omitempty"`
	Multipath           *Hysteria2OutboundMultipath `json:"multipath,omitempty"`
	FakeTCP             *Hysteria2FakeTCPOptions    `json:"fake_tcp,omitempty"`

	// EagerConnect sends the request of a TCP connection when it is dialed and
	// waits for the server's answer, instead of sending it with the first
	// payload and reading the answer with the first read.
	EagerConnect bool `json:"eager_connect,omitempty"`

	CarefulResume *Hysteria2CarefulResumeOptions `json:"careful_resume,omitempty"`

	// BrutalPolicingAware makes Brutal lower its rate when the path cannot carry
	// it, and never send above the configured rate.
	BrutalPolicingAware bool `json:"brutal_policing_aware,omitempty"`

	// BBRPolicerDetection makes BBR look for a token-bucket policer on the path
	// and hold its pacing rate at the rate of the policer.
	BBRPolicerDetection bool `json:"bbr_policer_detection,omitempty"`

	// BrutalBudget is a send rate that the Brutal senders of every Hysteria2
	// inbound and outbound that names it share.
	BrutalBudget *Hysteria2BrutalBudget `json:"brutal_budget,omitempty"`
}

type HysteriaRealmUser struct {
	Name      string `json:"name"`
	Token     string `json:"token"`
	MaxRealms int    `json:"max_realms,omitempty"`
}

type HysteriaRealmServiceOptions struct {
	ListenOptions
	InboundTLSOptionsContainer
	HTTP2Options
	Users []HysteriaRealmUser `json:"users"`
}
