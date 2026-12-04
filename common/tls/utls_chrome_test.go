//go:build with_utls

package tls

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"os"
	"testing"
	"time"

	"github.com/pasadizo-net/pasadizo/common/ja3"
	"github.com/pasadizo-net/pasadizo/common/tlshello"

	utls "github.com/metacubex/utls"
	"github.com/stretchr/testify/require"
)

// The server name of the capture in testdata; the length of server_name
// depends on it.
const chromeCaptureServerName = "clienthello.test"

func loadChromeCapture(t *testing.T, path string) (tlshello.Invariant, map[string]bool) {
	t.Helper()
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	var capture tlshello.Capture
	require.NoError(t, json.Unmarshal(content, &capture))
	require.GreaterOrEqual(t, len(capture.Hellos), 5)
	invariant := capture.Hellos[0].Invariant()
	echValues := make(map[string]bool)
	for _, hello := range capture.Hellos {
		require.Equal(t, invariant, hello.Invariant(), "the hellos of the capture differ beyond GREASE, order and ECH size")
		echValues[hello.ECHValue()] = true
	}
	return invariant, echValues
}

// sendHello returns the raw ClientHello records that the config sends.
func sendHello(t *testing.T, config *UTLSClientConfig) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	result := make(chan []byte, 1)
	go func() {
		records, _, err := tlshello.ReadRecords(server)
		if err != nil {
			records = nil
		}
		result <- records
		server.Close()
	}()
	conn, err := config.Client(client)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = conn.HandshakeContext(ctx)
	records := <-result
	require.NotNil(t, records)
	return records
}

func newTestServerConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: chromeCaptureServerName}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"h2", "http/1.1"}}
}

func newChromeTestConfig(fingerprint uTLSFingerprint) *UTLSClientConfig {
	return &UTLSClientConfig{
		ctx:         context.Background(),
		config:      &utls.Config{ServerName: chromeCaptureServerName, InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}},
		fingerprint: fingerprint,
	}
}

func TestUTLSChromeIsChrome158(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"chrome", "", "chrome_158", "chrome_pq"} {
		fingerprint, err := uTLSClientFingerprint(name)
		require.NoError(t, err)
		require.Equal(t, "158", fingerprint.id.Version, name)
		require.Equal(t, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36", fingerprint.userAgent, name)
	}
	fingerprint, err := uTLSClientFingerprint("chrome_133")
	require.NoError(t, err)
	require.Equal(t, utls.HelloChrome_133, fingerprint.id)
	require.Nil(t, fingerprint.spec)
	require.Contains(t, fingerprint.userAgent, " Chrome/133.0.0.0 ")
}

func TestUTLSChrome158MatchesCapture(t *testing.T) {
	t.Parallel()
	want, echValues := loadChromeCapture(t, "testdata/chrome_158.json")
	config := newChromeTestConfig(fingerprintChrome158)
	orders := make(map[string]bool)
	signatureGREASE := make(map[uint16]bool)
	for range 16 {
		records := sendHello(t, config)
		_, message, err := tlshello.ReadRecords(bytes.NewReader(records))
		require.NoError(t, err)
		hello, err := tlshello.Parse(message)
		require.NoError(t, err)
		require.Equal(t, want, hello.Invariant())
		require.True(t, echValues[hello.ECHValue()], "ECH GREASE %q is not a size Chrome sends", hello.ECHValue())
		orders[hello.Order()] = true

		fingerprint, err := ja3.Compute(records)
		require.NoError(t, err)
		require.True(t, tlshello.IsGREASE(fingerprint.SignatureAlgorithms[0]))
		signatureGREASE[fingerprint.SignatureAlgorithms[0]] = true
	}
	require.Greater(t, len(orders), 1, "the extension order must change between connections")
	require.Greater(t, len(signatureGREASE), 1, "the GREASE value of signature_algorithms must change between connections")
}

// TestUTLSChrome133Unchanged keeps the old profile selectable and as uTLS
// builds it: without the trust_anchors extension and the ML-DSA schemes.
func TestUTLSChrome133Unchanged(t *testing.T) {
	t.Parallel()
	records := sendHello(t, newChromeTestConfig(fingerprintChrome133))
	_, message, err := tlshello.ReadRecords(bytes.NewReader(records))
	require.NoError(t, err)
	hello, err := tlshello.Parse(message)
	require.NoError(t, err)
	require.Equal(t, "t13d1516h2_8daaf6152771_d8a2da3f94cd", hello.JA4)
}

func TestUTLSChrome158Handshake(t *testing.T) {
	t.Parallel()
	serverConfig := newTestServerConfig(t)
	serverConfig.MinVersion = tls.VersionTLS13
	// Only the hybrid group, so the handshake fails unless the
	// X25519MLKEM768 key share works.
	serverConfig.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	state, serverState := handshakeChrome158(t, newChromeTestConfig(fingerprintChrome158), serverConfig)
	require.Equal(t, uint16(tls.VersionTLS13), state.Version)
	require.Equal(t, "h2", state.NegotiatedProtocol)
	require.Equal(t, tls.X25519MLKEM768, serverState.CurveID)
}

func TestUTLSChrome158HandshakeX25519(t *testing.T) {
	t.Parallel()
	serverConfig := newTestServerConfig(t)
	serverConfig.CurvePreferences = []tls.CurveID{tls.X25519}
	_, serverState := handshakeChrome158(t, newChromeTestConfig(fingerprintChrome158), serverConfig)
	require.Equal(t, tls.X25519, serverState.CurveID)
}

func TestUTLSChrome158HandshakeECH(t *testing.T) {
	t.Parallel()
	configPEM, keyPEM, err := ECHKeygenDefault("public.example")
	require.NoError(t, err)
	configList, err := ParseECHConfigListPEM([]byte(configPEM))
	require.NoError(t, err)
	keys, err := ParseECHKeysPEM([]byte(keyPEM))
	require.NoError(t, err)
	serverConfig := newTestServerConfig(t)
	serverConfig.EncryptedClientHelloKeys = keys
	clientConfig := newChromeTestConfig(fingerprintChrome158)
	clientConfig.config.EncryptedClientHelloConfigList = configList
	_, serverState := handshakeChrome158(t, clientConfig, serverConfig)
	require.True(t, serverState.ECHAccepted)
	require.Equal(t, chromeCaptureServerName, serverState.ServerName)
}

func handshakeChrome158(t *testing.T, config *UTLSClientConfig, serverConfig *tls.Config) (tls.ConnectionState, tls.ConnectionState) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	serverResult := make(chan tls.ConnectionState, 1)
	serverErr := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErr <- acceptErr
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		server := tls.Server(conn, serverConfig)
		handshakeErr := server.Handshake()
		if handshakeErr != nil {
			serverErr <- handshakeErr
			return
		}
		serverResult <- server.ConnectionState()
		buffer := make([]byte, 1)
		_, _ = server.Read(buffer)
	}()
	rawConn, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(10 * time.Second))
	conn, err := config.Client(rawConn)
	require.NoError(t, err)
	require.NoError(t, conn.HandshakeContext(context.Background()))
	state := conn.ConnectionState()
	select {
	case serverState := <-serverResult:
		return state, serverState
	case err = <-serverErr:
		require.NoError(t, err)
		return state, tls.ConnectionState{}
	}
}

// newMLDSATestServerConfig serves an ML-DSA-44 certificate and an ECDSA one
// for chromeCaptureServerName, and returns a pool that trusts both.
func newMLDSATestServerConfig(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	pool := x509.NewCertPool()
	newCertificate := func(key crypto.Signer) tls.Certificate {
		template := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: chromeCaptureServerName},
			DNSNames:     []string{chromeCaptureServerName},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		require.NoError(t, err)
		certificate, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		pool.AddCert(certificate)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: certificate}
	}
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return &tls.Config{
		Certificates: []tls.Certificate{newCertificate(mldsaKey), newCertificate(ecdsaKey)},
		NextProtos:   []string{"h2", "http/1.1"},
	}, pool
}

// A server with an ML-DSA and an ECDSA certificate picks ML-DSA for a client
// that offers it, as Chrome 158 does; the client must verify it.
func TestUTLSChrome158MLDSACertificate(t *testing.T) {
	t.Parallel()
	serverConfig, pool := newMLDSATestServerConfig(t)
	for _, fingerprint := range []uTLSFingerprint{fingerprintChrome158, fingerprintChrome133} {
		config := newChromeTestConfig(fingerprint)
		config.config.InsecureSkipVerify = false
		config.config.RootCAs = pool
		state, _ := handshakeChrome158(t, config, serverConfig)
		require.Len(t, state.PeerCertificates, 1)
		require.Len(t, state.VerifiedChains, 1, fingerprint.id.Version)
		t.Logf("%s: %T", fingerprint.id.Version, state.PeerCertificates[0].PublicKey)
	}
}
