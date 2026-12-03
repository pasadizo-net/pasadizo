//go:build with_utls

package tls

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"strings"

	utls "github.com/metacubex/utls"
)

// uTLSFingerprint is the ClientHello a uTLS client sends: a preset of uTLS, or
// a spec that Pasadizo builds itself for a browser that uTLS has no preset for
// yet.
type uTLSFingerprint struct {
	id utls.ClientHelloID
	// spec, when set, builds the ClientHelloSpec of one connection. It is
	// called for every connection, because the GREASE values and the order of
	// the extensions it chooses must differ between connections.
	spec func() *utls.ClientHelloSpec
	// userAgent is the User-Agent of the request that the REALITY client
	// sends when it falls back to the real server.
	userAgent string
}

// chromeUserAgent is the User-Agent of a Chrome of the given major version on
// Windows, the most common platform. Chrome reduces the version in it to the
// major one, and its ClientHello does not depend on the platform.
func chromeUserAgent(major string) string {
	return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + major + ".0.0.0 Safari/537.36"
}

// presetFingerprint is a uTLS preset. Its User-Agent is the preset's client
// name, as upstream sends it, but for Chrome.
func presetFingerprint(id utls.ClientHelloID) uTLSFingerprint {
	userAgent := id.Client
	if id.Client == utls.HelloChrome_133.Client && id.Version != "" && strings.Trim(id.Version, "0123456789") == "" {
		userAgent = chromeUserAgent(id.Version)
	}
	return uTLSFingerprint{id: id, userAgent: userAgent}
}

// newUConn returns a uTLS client that sends the fingerprint's ClientHello.
func (f uTLSFingerprint) newUConn(conn net.Conn, config *utls.Config) (*utls.UConn, error) {
	if f.spec == nil {
		return utls.UClient(conn, config, f.id), nil
	}
	uConn := utls.UClient(conn, config, f.id)
	err := uConn.ApplyPreset(f.spec())
	if err != nil {
		return nil, err
	}
	return uConn, nil
}

var (
	fingerprintChrome133 = presetFingerprint(utls.HelloChrome_133)
	fingerprintChrome158 = uTLSFingerprint{
		id:        utls.ClientHelloID{Client: utls.HelloCustom.Client, Version: "158"},
		spec:      chrome158Spec,
		userAgent: chromeUserAgent("158"),
	}
	// fingerprintChrome is what "chrome" and an empty fingerprint mean.
	fingerprintChrome = fingerprintChrome158
)

// chrome158TrustAnchors is the body of the trust_anchors extension
// (draft-ietf-tls-trust-anchor-ids) that Chrome 158 sends: the IDs of the
// roots of the Chrome Root Store it ships with. It changes when the root store
// changes.
var chrome158TrustAnchors = mustDecodeHex("00b8" +
	"0582df130201" + "0582df130206" + "0582df13020d" + "0582df13020e" + "0582df13020f" + "0582df130212" + "0582df130213" + "0582df130214" +
	"08839a648c9b2d0107" + "08839a648c9b2d0108" + "08839a648c9b2d0109" + "08839a648c9b2d010a" + "08839a648c9b2d010b" + "08839a648c9b2d010c" +
	"08839a648c9b2d010d" + "08839a648c9b2d0112" + "08839a648c9b2d0113" +
	"04d6790901" + "04d6790904" + "04d6790905" + "04d6790906" + "04d6790907" + "04d6790908" + "04d679090a" + "04d679090b" + "04d679090c" +
	"04d679090d" + "04d679090f")

const (
	// extensionTrustAnchors is the code point Chrome uses for trust_anchors.
	extensionTrustAnchors = 0xca34
	// The ML-DSA signature schemes of draft-ietf-tls-mldsa.
	signatureMLDSA44 utls.SignatureScheme = 0x0904
	signatureMLDSA65 utls.SignatureScheme = 0x0905
	signatureMLDSA87 utls.SignatureScheme = 0x0906
)

func mustDecodeHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// randomGREASE returns a random GREASE value (RFC 8701), as BoringSSL picks one.
func randomGREASE() utls.SignatureScheme {
	var b [1]byte
	_, _ = rand.Read(b[:])
	value := uint16(b[0]&0xf0 | 0x0a)
	return utls.SignatureScheme(value<<8 | value)
}

// chrome158Spec is the ClientHello of Chrome 158 (158.0.8127.107 on Linux,
// captured in testdata/chrome_158.json). It differs from uTLS's HelloChrome_133
// in two places: signature_algorithms starts with a GREASE value and then the
// three ML-DSA schemes, and the trust_anchors extension is new. uTLS replaces a
// GREASE placeholder in every list but signature_algorithms, so the GREASE
// value there is chosen here, for each connection.
func chrome158Spec() *utls.ClientHelloSpec {
	return &utls.ClientHelloSpec{
		CipherSuites: []uint16{
			utls.GREASE_PLACEHOLDER,
			utls.TLS_AES_128_GCM_SHA256,
			utls.TLS_AES_256_GCM_SHA384,
			utls.TLS_CHACHA20_POLY1305_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			utls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			utls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			utls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_RSA_WITH_AES_256_CBC_SHA,
		},
		CompressionMethods: []byte{0},
		Extensions: utls.ShuffleChromeTLSExtensions([]utls.TLSExtension{
			&utls.UtlsGREASEExtension{},
			&utls.SNIExtension{},
			&utls.ExtendedMasterSecretExtension{},
			&utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateOnceAsClient},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{
				utls.GREASE_PLACEHOLDER,
				utls.X25519MLKEM768,
				utls.X25519,
				utls.CurveP256,
				utls.CurveP384,
			}},
			&utls.SupportedPointsExtension{SupportedPoints: []byte{0}},
			&utls.SessionTicketExtension{},
			&utls.ALPNExtension{AlpnProtocols: []string{"h2", "http/1.1"}},
			&utls.StatusRequestExtension{},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				randomGREASE(),
				signatureMLDSA44,
				signatureMLDSA65,
				signatureMLDSA87,
				utls.ECDSAWithP256AndSHA256,
				utls.PSSWithSHA256,
				utls.PKCS1WithSHA256,
				utls.ECDSAWithP384AndSHA384,
				utls.PSSWithSHA384,
				utls.PKCS1WithSHA384,
				utls.PSSWithSHA512,
				utls.PKCS1WithSHA512,
			}},
			&utls.SCTExtension{},
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{
				{Group: utls.CurveID(utls.GREASE_PLACEHOLDER), Data: []byte{0}},
				{Group: utls.X25519MLKEM768},
				{Group: utls.X25519},
			}},
			&utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}},
			&utls.SupportedVersionsExtension{Versions: []uint16{
				utls.GREASE_PLACEHOLDER,
				utls.VersionTLS13,
				utls.VersionTLS12,
			}},
			&utls.UtlsCompressCertExtension{Algorithms: []utls.CertCompressionAlgo{utls.CertCompressionBrotli}},
			&utls.ApplicationSettingsExtensionNew{SupportedProtocols: []string{"h2"}},
			&utls.GenericExtension{Id: extensionTrustAnchors, Data: chrome158TrustAnchors},
			utls.BoringGREASEECH(),
			&utls.UtlsGREASEExtension{},
		}),
	}
}
