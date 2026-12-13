//go:build with_utls

package tls

import (
	"bytes"
	"testing"

	"github.com/pasadizo-net/pasadizo/common/tlshello"

	"github.com/stretchr/testify/require"
)

// helloALPNAndALPS returns the ALPN list of the ClientHello the config sends,
// and the protocols of its application_settings (ALPS) extension, old or new
// code point, or "none" when it has no such extension.
func helloALPNAndALPS(t *testing.T, config *UTLSClientConfig) (string, string) {
	t.Helper()
	_, message, err := tlshello.ReadRecords(bytes.NewReader(sendHello(t, config)))
	require.NoError(t, err)
	hello, err := tlshello.Parse(message)
	require.NoError(t, err)
	alpn, alps := "", "none"
	for _, extension := range hello.Extensions {
		switch extension.Name {
		case "alpn":
			alpn = extension.Value
		case "application_settings", "application_settings_old":
			require.Equal(t, "none", alps, "two ALPS extensions")
			alps = extension.Value
		}
	}
	return alpn, alps
}

// Chrome sends ALPS only for h2, so a ClientHello whose ALPN is only
// http/1.1, as the WebSocket and HTTPUpgrade transports set it, has no ALPS
// extension. Xray-core fixed the same mismatch in XTLS/Xray-core#7539.
func TestUTLSChromeALPSFollowsALPN(t *testing.T) {
	t.Parallel()
	for _, fingerprint := range []uTLSFingerprint{fingerprintChrome158, fingerprintChrome133} {
		for _, test := range []struct {
			nextProtos []string
			alpn, alps string
		}{
			{[]string{"http/1.1"}, "http/1.1", "none"},
			{[]string{"h2", "http/1.1"}, "h2,http/1.1", "h2"},
			{nil, "h2,http/1.1", "h2"},
		} {
			config := newChromeTestConfig(fingerprint)
			config.config.NextProtos = test.nextProtos
			alpn, alps := helloALPNAndALPS(t, config)
			require.Equal(t, test.alpn, alpn, "%s %v", fingerprint.id.Version, test.nextProtos)
			require.Equal(t, test.alps, alps, "%s %v", fingerprint.id.Version, test.nextProtos)
		}
	}
}
