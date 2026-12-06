package warp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type fakeAPI struct {
	t                *testing.T
	access           sync.Mutex
	calls            []string
	registeredKey    string
	enrolledKey      []byte
	endpointKeyPEM   string
	endpointKeyHash  [32]byte
	peerWireGuardKey string
}

func newFakeAPI(t *testing.T) (*fakeAPI, *httptest.Server) {
	endpointKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	endpointKeyDER, err := x509.MarshalPKIXPublicKey(&endpointKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	peerKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	api := &fakeAPI{
		t:                t,
		endpointKeyPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: endpointKeyDER})),
		endpointKeyHash:  sha256.Sum256(endpointKeyDER),
		peerWireGuardKey: peerKey.PublicKey().String(),
	}
	server := httptest.NewTLSServer(api)
	t.Cleanup(server.Close)
	return api, server
}

func (a *fakeAPI) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	a.access.Lock()
	defer a.access.Unlock()
	a.calls = append(a.calls, request.Method+" "+request.URL.Path)
	if request.Header.Get("CF-Client-Version") == "" {
		a.t.Error("no CF-Client-Version header")
	}
	var body map[string]any
	_ = json.NewDecoder(request.Body).Decode(&body)
	peerKey := a.peerWireGuardKey
	switch {
	case request.Method == http.MethodPost && request.URL.Path == "/v0a4471/reg":
		if request.Header.Get("Authorization") != "" {
			a.t.Error("registration sent a token")
		}
		if body["key_type"] != "curve25519" || body["tunnel_type"] != "wireguard" || body["tos"] == "" {
			a.t.Errorf("unexpected registration %v", body)
		}
		a.registeredKey, _ = body["key"].(string)
	case request.Method == http.MethodPatch && request.URL.Path == "/v0a4471/reg/device-1":
		if request.Header.Get("Authorization") != "Bearer token-1" {
			a.t.Errorf("unexpected Authorization %q", request.Header.Get("Authorization"))
		}
		if body["warp_enabled"] == true {
			writer.Write([]byte(`{}`))
			return
		}
		if body["key_type"] != "secp256r1" || body["tunnel_type"] != "masque" {
			a.t.Errorf("unexpected key update %v", body)
		}
		key, _ := body["key"].(string)
		a.enrolledKey, _ = base64.StdEncoding.DecodeString(key)
		peerKey = a.endpointKeyPEM
	default:
		http.NotFound(writer, request)
		return
	}
	response := map[string]any{
		"id":    "device-1",
		"token": "token-1",
		"config": map[string]any{
			"client_id": base64.StdEncoding.EncodeToString([]byte{1, 2, 3}),
			"interface": map[string]any{"addresses": map[string]any{"v4": "172.16.0.2", "v6": "2606:4700:110:8a36::1"}},
			"peers": []any{map[string]any{
				"public_key": peerKey,
				"endpoint":   map[string]any{"v4": "162.159.198.1:0", "v6": "[2606:4700:103::1]:0", "host": "engage.cloudflareclient.com:2408"},
			}},
		},
	}
	json.NewEncoder(writer).Encode(response)
}

func fakeOptions(server *httptest.Server, tunnel Tunnel) Options {
	client := server.Client()
	client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	return Options{HTTPClient: client, APIHost: server.URL, Tunnel: tunnel}
}

func TestRegisterMASQUE(t *testing.T) {
	t.Parallel()
	api, server := newFakeAPI(t)
	device, err := Register(context.Background(), fakeOptions(server, TunnelMASQUE))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(api.calls, []string{"POST /v0a4471/reg", "PATCH /v0a4471/reg/device-1", "PATCH /v0a4471/reg/device-1"}) {
		t.Fatalf("unexpected calls %v", api.calls)
	}
	if device.ID != "device-1" || device.Token != "token-1" || device.Endpoint != "162.159.198.1" {
		t.Fatalf("unexpected device %+v", device)
	}
	if !slices.Equal(device.Addresses, []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32"), netip.MustParsePrefix("2606:4700:110:8a36::1/128")}) {
		t.Fatalf("unexpected addresses %v", device.Addresses)
	}
	if !bytes.Equal(device.EndpointPublicKeySHA256, api.endpointKeyHash[:]) {
		t.Fatal("endpoint key is not pinned")
	}
	if device.WireGuardPrivateKey != "" {
		t.Fatal("MASQUE device has a WireGuard key")
	}
	pair, err := tls.X509KeyPair([]byte(device.CertificatePEM), []byte(device.PrivateKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(certificate.RawSubjectPublicKeyInfo, api.enrolledKey) {
		t.Fatal("the certificate does not carry the enrolled key")
	}
}

func TestRegisterWireGuard(t *testing.T) {
	t.Parallel()
	api, server := newFakeAPI(t)
	device, err := Register(context.Background(), fakeOptions(server, TunnelWireGuard))
	if err != nil {
		t.Fatal(err)
	}
	if len(api.calls) != 2 {
		t.Fatalf("unexpected calls %v", api.calls)
	}
	privateKey, err := wgtypes.ParseKey(device.WireGuardPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if privateKey.PublicKey().String() != api.registeredKey {
		t.Fatal("the private key does not match the registered key")
	}
	if device.PeerPublicKey != api.peerWireGuardKey || device.ClientID != [3]byte{1, 2, 3} {
		t.Fatalf("unexpected device %+v", device)
	}
	if device.CertificatePEM != "" {
		t.Fatal("WireGuard device has a MASQUE certificate")
	}
}

func TestRegisterRateLimited(t *testing.T) {
	t.Parallel()
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Error(writer, `{"success":false}`, http.StatusTooManyRequests)
	}))
	t.Cleanup(server.Close)
	_, err := Register(context.Background(), fakeOptions(server, TunnelMASQUE))
	if err == nil || !bytes.Contains([]byte(err.Error()), []byte("too many registrations")) {
		t.Fatalf("unexpected error %v", err)
	}
}
