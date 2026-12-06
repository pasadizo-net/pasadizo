package warp

import (
	"encoding/base64"
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// NewTestDevice is a registered device as Register returns it, for the tests of the
// warp_test package.
func NewTestDevice(t *testing.T) *Device {
	privateKey, certificate, publicKeyDER, err := newMASQUEKey()
	if err != nil {
		t.Fatal(err)
	}
	wireGuardKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return &Device{
		ID:                      "device-1",
		Token:                   "token-1",
		Addresses:               []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32"), netip.MustParsePrefix("2606:4700:110:8a36::1/128")},
		Endpoint:                "162.159.198.1",
		ClientID:                [3]byte{1, 2, 3},
		WireGuardPrivateKey:     wireGuardKey.String(),
		PeerPublicKey:           wireGuardKey.PublicKey().String(),
		PrivateKeyPEM:           privateKey,
		CertificatePEM:          certificate,
		EndpointPublicKeySHA256: endpointPublicKeySHA256FromDER(publicKeyDER),
	}
}

func endpointPublicKeySHA256FromDER(der []byte) []byte {
	return endpointPublicKeySHA256(base64.StdEncoding.EncodeToString(der))
}
