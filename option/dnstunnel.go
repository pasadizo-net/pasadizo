package option

import "github.com/sagernet/sing/common/json/badoption"

// DNSTunnelCodecOptions are the encoding settings of a DNS tunnel. Both ends
// must use the same alphabet; the other settings may differ.
type DNSTunnelCodecOptions struct {
	Alphabet       string                     `json:"alphabet,omitempty"`
	RecordTypes    badoption.Listable[string] `json:"record_types,omitempty"`
	MaxNameLength  int                        `json:"max_name_length,omitempty"`
	MaxLabelLength int                        `json:"max_label_length,omitempty"`
}

type DNSTunnelInboundOptions struct {
	ListenOptions
	Domain     string `json:"domain,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	DNSTunnelCodecOptions
	UDPSize     uint16             `json:"udp_size,omitempty"`
	IdleTimeout badoption.Duration `json:"idle_timeout,omitempty"`
}

type DNSTunnelOutboundOptions struct {
	DialerOptions
	Domain    string                     `json:"domain,omitempty"`
	PublicKey string                     `json:"public_key,omitempty"`
	Resolvers badoption.Listable[string] `json:"resolvers,omitempty"`
	OutboundTLSOptionsContainer
	DNSTunnelCodecOptions
	UDPSize      uint16             `json:"udp_size,omitempty"`
	Duplicate    string             `json:"duplicate,omitempty" enum:"auto,always,never"`
	QueryTimeout badoption.Duration `json:"query_timeout,omitempty"`
	MaxQueryRate int                `json:"max_query_rate,omitempty"`
	IdleTimeout  badoption.Duration `json:"idle_timeout,omitempty"`
}
