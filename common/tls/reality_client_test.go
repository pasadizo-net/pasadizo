//go:build with_utls

package tls

import (
	"net"
	"slices"
	"testing"

	utls "github.com/metacubex/utls"
	"github.com/stretchr/testify/require"
)

// helloGroups returns the supported groups and the key share groups of the
// ClientHello that the fingerprint builds, without GREASE values.
func helloGroups(t *testing.T, fingerprint uTLSFingerprint) ([]utls.CurveID, []utls.CurveID) {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	uConn, err := fingerprint.newUConn(client, &utls.Config{ServerName: chromeCaptureServerName, InsecureSkipVerify: true})
	require.NoError(t, err, fingerprint.id.Str())
	require.NoError(t, uConn.BuildHandshakeState(), fingerprint.id.Str())
	hello := uConn.HandshakeState.Hello
	var shares []utls.CurveID
	for _, share := range hello.KeyShares {
		shares = append(shares, share.Group)
	}
	return slices.DeleteFunc(slices.Clone(hello.SupportedCurves), isGREASEGroup),
		slices.DeleteFunc(shares, isGREASEGroup)
}

func TestRealityX25519MLKEM768(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"chrome", "chrome_133", "firefox", "safari", "ios", "edge", "qq", "randomized"} {
		fingerprint, err := uTLSClientFingerprint(name)
		require.NoError(t, err)

		enabled, err := withX25519MLKEM768(fingerprint, true)
		require.NoError(t, err, name)
		curves, shares := helloGroups(t, enabled)
		require.Equal(t, utls.X25519MLKEM768, curves[0], name)
		require.Equal(t, 1, countGroup(curves, utls.X25519MLKEM768), name)
		require.Equal(t, utls.X25519MLKEM768, shares[0], name)
		require.Equal(t, 1, countGroup(shares, utls.X25519MLKEM768), name)

		disabled, err := withX25519MLKEM768(fingerprint, false)
		require.NoError(t, err, name)
		curves, shares = helloGroups(t, disabled)
		require.NotContains(t, curves, utls.X25519MLKEM768, name)
		require.NotContains(t, shares, utls.X25519MLKEM768, name)
	}
}

func TestRealityX25519MLKEM768KeepsFingerprint(t *testing.T) {
	t.Parallel()
	// Chrome already sends X25519MLKEM768 first: the option must not change it.
	wantCurves, wantShares := helloGroups(t, fingerprintChrome)
	enabled, err := withX25519MLKEM768(fingerprintChrome, true)
	require.NoError(t, err)
	curves, shares := helloGroups(t, enabled)
	require.Equal(t, wantCurves, curves)
	require.Equal(t, wantShares, shares)
	require.Equal(t, fingerprintChrome.userAgent, enabled.userAgent)
}

func TestRealityX25519MLKEM768NeedsTLS13(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"android", "360"} {
		fingerprint, err := uTLSClientFingerprint(name)
		require.NoError(t, err)
		_, err = withX25519MLKEM768(fingerprint, true)
		require.ErrorContains(t, err, "no TLS 1.3 key share", name)
	}
}

// A hello with only the hybrid share authenticates with its X25519 half.
func TestRealityHybridOnlyKeyShare(t *testing.T) {
	t.Parallel()
	fingerprint := fingerprintChrome
	base := fingerprint.spec
	fingerprint.spec = func() *utls.ClientHelloSpec {
		spec := base()
		for _, extension := range spec.Extensions {
			if keyShare, ok := extension.(*utls.KeyShareExtension); ok {
				keyShare.KeyShares = slices.DeleteFunc(keyShare.KeyShares, func(share utls.KeyShare) bool { return share.Group == utls.X25519 })
			}
		}
		return spec
	}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	uConn, err := fingerprint.newUConn(client, &utls.Config{ServerName: chromeCaptureServerName, InsecureSkipVerify: true})
	require.NoError(t, err)
	require.NoError(t, uConn.BuildHandshakeState())
	keys := uConn.HandshakeState.State13.KeyShareKeys
	require.Nil(t, keys.Ecdhe)
	require.NotNil(t, keys.MlkemEcdhe)
	require.Same(t, keys.MlkemEcdhe, realityAuthKey(keys))

	_, shares := helloGroups(t, fingerprintChrome)
	require.Contains(t, shares, utls.X25519)
}

func countGroup(groups []utls.CurveID, group utls.CurveID) int {
	count := 0
	for _, g := range groups {
		if g == group {
			count++
		}
	}
	return count
}
