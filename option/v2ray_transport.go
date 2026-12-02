package option

import (
	"reflect"
	"strconv"
	"strings"

	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/pasadizo-net/pasadizo/schema"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badjson"
	"github.com/sagernet/sing/common/json/badoption"
)

type _V2RayTransportOptions struct {
	Type               string                  `json:"type" enum:"http,ws,quic,grpc,httpupgrade,xhttp"`
	HTTPOptions        V2RayHTTPOptions        `json:"-"`
	WebsocketOptions   V2RayWebsocketOptions   `json:"-"`
	QUICOptions        V2RayQUICOptions        `json:"-"`
	GRPCOptions        V2RayGRPCOptions        `json:"-"`
	HTTPUpgradeOptions V2RayHTTPUpgradeOptions `json:"-"`
	XHTTPOptions       V2RayXHTTPOptions       `json:"-"`
}

type V2RayTransportOptions _V2RayTransportOptions

func (o V2RayTransportOptions) MarshalJSON() ([]byte, error) {
	var v any
	switch o.Type {
	case C.V2RayTransportTypeHTTP:
		v = o.HTTPOptions
	case C.V2RayTransportTypeWebsocket:
		v = o.WebsocketOptions
	case C.V2RayTransportTypeQUIC:
		v = o.QUICOptions
	case C.V2RayTransportTypeGRPC:
		v = o.GRPCOptions
	case C.V2RayTransportTypeHTTPUpgrade:
		v = o.HTTPUpgradeOptions
	case C.V2RayTransportTypeXHTTP:
		v = o.XHTTPOptions
	case "":
		return nil, E.New("missing transport type")
	default:
		return nil, E.New("unknown transport type: " + o.Type)
	}
	return badjson.MarshallObjects(_V2RayTransportOptions(o), v)
}

func (o *V2RayTransportOptions) UnmarshalJSON(bytes []byte) error {
	err := json.Unmarshal(bytes, (*_V2RayTransportOptions)(o))
	if err != nil {
		return err
	}
	var v any
	switch o.Type {
	case C.V2RayTransportTypeHTTP:
		v = &o.HTTPOptions
	case C.V2RayTransportTypeWebsocket:
		v = &o.WebsocketOptions
	case C.V2RayTransportTypeQUIC:
		v = &o.QUICOptions
	case C.V2RayTransportTypeGRPC:
		v = &o.GRPCOptions
	case C.V2RayTransportTypeHTTPUpgrade:
		v = &o.HTTPUpgradeOptions
	case C.V2RayTransportTypeXHTTP:
		v = &o.XHTTPOptions
	default:
		return E.New("unknown transport type: " + o.Type)
	}
	err = badjson.UnmarshallExcluded(bytes, (*_V2RayTransportOptions)(o), v)
	if err != nil {
		return err
	}
	return nil
}

func (o V2RayTransportOptions) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	return builder.Define("V2RayTransport", func() (*schema.Node, error) {
		return schema.DiscriminatedUnion(builder, "type", true, []schema.UnionVariant{
			{Value: C.V2RayTransportTypeHTTP, StructType: reflect.TypeFor[V2RayHTTPOptions]()},
			{Value: C.V2RayTransportTypeWebsocket, StructType: reflect.TypeFor[V2RayWebsocketOptions]()},
			{Value: C.V2RayTransportTypeQUIC, StructType: reflect.TypeFor[V2RayQUICOptions]()},
			{Value: C.V2RayTransportTypeGRPC, StructType: reflect.TypeFor[V2RayGRPCOptions]()},
			{Value: C.V2RayTransportTypeHTTPUpgrade, StructType: reflect.TypeFor[V2RayHTTPUpgradeOptions]()},
			{Value: C.V2RayTransportTypeXHTTP, StructType: reflect.TypeFor[V2RayXHTTPOptions]()},
		}, nil)
	})
}

type V2RayHTTPOptions struct {
	Host        badoption.Listable[string] `json:"host,omitempty"`
	Path        string                     `json:"path,omitempty"`
	Method      string                     `json:"method,omitempty"`
	Headers     badoption.HTTPHeader       `json:"headers,omitempty"`
	IdleTimeout badoption.Duration         `json:"idle_timeout,omitempty"`
	PingTimeout badoption.Duration         `json:"ping_timeout,omitempty"`
}

type V2RayWebsocketOptions struct {
	Path                string               `json:"path,omitempty"`
	Headers             badoption.HTTPHeader `json:"headers,omitempty"`
	MaxEarlyData        uint32               `json:"max_early_data,omitempty"`
	EarlyDataHeaderName string               `json:"early_data_header_name,omitempty"`
}

type V2RayQUICOptions struct{}

type V2RayGRPCOptions struct {
	ServiceName         string             `json:"service_name,omitempty"`
	IdleTimeout         badoption.Duration `json:"idle_timeout,omitempty"`
	PingTimeout         badoption.Duration `json:"ping_timeout,omitempty"`
	PermitWithoutStream bool               `json:"permit_without_stream,omitempty"`
	ForceLite           bool               `json:"-"` // for test
}

type V2RayHTTPUpgradeOptions struct {
	Host    string               `json:"host,omitempty"`
	Path    string               `json:"path,omitempty"`
	Headers badoption.HTTPHeader `json:"headers,omitempty"`
}

type V2RayXHTTPOptions struct {
	Host                 string               `json:"host,omitempty"`
	Path                 string               `json:"path,omitempty"`
	Mode                 string               `json:"mode,omitempty" enum:"packet-up"`
	Headers              badoption.HTTPHeader `json:"headers,omitempty"`
	XPaddingBytes        *V2RayXHTTPRange     `json:"x_padding_bytes,omitempty"`
	NoSSEHeader          bool                 `json:"no_sse_header,omitempty"`
	ScMaxEachPostBytes   *V2RayXHTTPRange     `json:"sc_max_each_post_bytes,omitempty"`
	ScMinPostsIntervalMs *V2RayXHTTPRange     `json:"sc_min_posts_interval_ms,omitempty"`
	ScMaxBufferedPosts   uint32               `json:"sc_max_buffered_posts,omitempty"`
}

// V2RayXHTTPRange is a range of non-negative integers. In JSON it is a number
// (both ends are that number) or a string "from-to", as in Xray-core.
type V2RayXHTTPRange struct {
	From int32
	To   int32
}

func (r V2RayXHTTPRange) MarshalJSON() ([]byte, error) {
	if r.From == r.To {
		return json.Marshal(r.From)
	}
	return json.Marshal(strconv.Itoa(int(r.From)) + "-" + strconv.Itoa(int(r.To)))
}

func (r *V2RayXHTTPRange) UnmarshalJSON(content []byte) error {
	var intValue int32
	err := json.Unmarshal(content, &intValue)
	if err == nil {
		if intValue < 0 {
			return E.New("invalid range: ", intValue)
		}
		r.From, r.To = intValue, intValue
		return nil
	}
	var stringValue string
	err = json.Unmarshal(content, &stringValue)
	if err != nil {
		return E.New("invalid range: ", string(content))
	}
	fromValue, toValue, isRange := strings.Cut(stringValue, "-")
	if !isRange {
		toValue = fromValue
	}
	from, err := strconv.ParseInt(strings.TrimSpace(fromValue), 10, 32)
	if err != nil {
		return E.New("invalid range: ", stringValue)
	}
	to, err := strconv.ParseInt(strings.TrimSpace(toValue), 10, 32)
	if err != nil {
		return E.New("invalid range: ", stringValue)
	}
	if from < 0 || to < from {
		return E.New("invalid range: ", stringValue)
	}
	r.From, r.To = int32(from), int32(to)
	return nil
}

func (r V2RayXHTTPRange) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	return schema.AnyOf(schema.UnsignedNode(31), &schema.Node{Type: "string", Pattern: `^\d+(-\d+)?$`}), nil
}
