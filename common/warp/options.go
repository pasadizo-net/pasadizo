package warp

import (
	"net/netip"
	"strings"

	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/pasadizo-net/pasadizo/option"
	"github.com/sagernet/sing/common/json/badoption"
)

const (
	masquePort    = 443
	wireGuardPort = 2408
	wireGuardMTU  = 1280
)

// EndpointOptions returns the endpoint that connects through the device: a
// masque-client for TunnelMASQUE, a wireguard endpoint for TunnelWireGuard.
func (d *Device) EndpointOptions(tag string) option.Endpoint {
	if d.Tunnel == TunnelWireGuard {
		return option.Endpoint{
			Type: C.TypeWireGuard,
			Tag:  tag,
			Options: &option.WireGuardEndpointOptions{
				MTU:        wireGuardMTU,
				Address:    d.Addresses,
				PrivateKey: d.WireGuardPrivateKey,
				Peers: []option.WireGuardPeer{{
					Address:    d.Endpoint,
					Port:       wireGuardPort,
					PublicKey:  d.PeerPublicKey,
					AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
					Reserved:   d.ClientID[:],
				}},
			},
		}
	}
	tlsOptions := &option.OutboundTLSOptions{
		Enabled:           true,
		ServerName:        MASQUEServerName,
		ClientCertificate: pemLines(d.CertificatePEM),
		ClientKey:         pemLines(d.PrivateKeyPEM),
	}
	if len(d.EndpointPublicKeySHA256) > 0 {
		tlsOptions.CertificatePublicKeySHA256 = badoption.Listable[[]byte]{d.EndpointPublicKeySHA256}
	}
	return option.Endpoint{
		Type: C.TypeMASQUEClient,
		Tag:  tag,
		Options: &option.MASQUEClientEndpointOptions{
			ServerOptions: option.ServerOptions{
				Server:     d.Endpoint,
				ServerPort: masquePort,
			},
			OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: tlsOptions},
			Path:                        "/",
			Headers:                     badoption.HTTPHeader{"Host": {MASQUEAuthority}},
			Address:                     d.Addresses,
			WARP:                        true,
		},
	}
}

func pemLines(content string) badoption.Listable[string] {
	return strings.Split(strings.TrimSpace(content), "\n")
}
