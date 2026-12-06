// Package warp registers devices with the Cloudflare WARP consumer API and turns a
// registration into endpoint options.
package warp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/netip"
	"strings"
	"time"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	DefaultAPIHost = "api.cloudflareclient.com"
	apiVersion     = "v0a4471"
	clientVersion  = "a-6.35-4471"
	userAgent      = "WARP for Android"

	// MASQUEAuthority is the authority WARP expects in a CONNECT-IP request.
	MASQUEAuthority = "cloudflareaccess.com"
	// MASQUEServerName is the server name the WARP client sends to the MASQUE endpoint.
	MASQUEServerName = "consumer-masque.cloudflareclient.com"

	certificateLifetime = 365 * 24 * time.Hour
)

type Tunnel string

const (
	TunnelMASQUE    Tunnel = "masque"
	TunnelWireGuard Tunnel = "wireguard"
)

type Options struct {
	// HTTPClient carries the API calls; http.DefaultClient when nil.
	HTTPClient *http.Client
	// APIHost is DefaultAPIHost when empty.
	APIHost string
	Tunnel  Tunnel
	Model   string
	Locale  string
}

// Device is a registered WARP device, with the key of its tunnel.
type Device struct {
	ID        string
	Token     string
	Tunnel    Tunnel
	Addresses []netip.Prefix
	// Endpoint is the address of the edge assigned to the device, without a port.
	Endpoint string
	// ClientID is the WireGuard reserved field of the device.
	ClientID [3]byte

	// WireGuardPrivateKey and PeerPublicKey are set for TunnelWireGuard.
	WireGuardPrivateKey string
	PeerPublicKey       string

	// PrivateKeyPEM and CertificatePEM are the MASQUE client key and its
	// self-signed certificate, set for TunnelMASQUE.
	PrivateKeyPEM  string
	CertificatePEM string
	// EndpointPublicKeySHA256 is the SHA-256 of the MASQUE endpoint's public key,
	// to pin it; empty when the API did not give the key.
	EndpointPublicKeySHA256 []byte
}

type registration struct {
	Key          string `json:"key"`
	InstallID    string `json:"install_id"`
	FCMToken     string `json:"fcm_token"`
	TOS          string `json:"tos"`
	Model        string `json:"model"`
	SerialNumber string `json:"serial_number"`
	OSVersion    string `json:"os_version"`
	KeyType      string `json:"key_type"`
	TunnelType   string `json:"tunnel_type"`
	Locale       string `json:"locale"`
}

type keyUpdate struct {
	Key        string `json:"key"`
	KeyType    string `json:"key_type"`
	TunnelType string `json:"tunnel_type"`
}

type accountData struct {
	ID     string `json:"id"`
	Token  string `json:"token"`
	Config struct {
		ClientID  string `json:"client_id"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
		Peers []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct {
				V4   string `json:"v4"`
				V6   string `json:"v6"`
				Host string `json:"host"`
			} `json:"endpoint"`
		} `json:"peers"`
	} `json:"config"`
}

// Register registers a device, enables WARP on it and, for TunnelMASQUE, enrolls a
// MASQUE key in place of the WireGuard one. A device carries one tunnel type.
func Register(ctx context.Context, options Options) (*Device, error) {
	if options.Tunnel == "" {
		options.Tunnel = TunnelMASQUE
	}
	if options.Tunnel != TunnelMASQUE && options.Tunnel != TunnelWireGuard {
		return nil, E.New("unknown tunnel type: ", options.Tunnel)
	}
	if options.Model == "" {
		options.Model = "PC"
	}
	if options.Locale == "" {
		options.Locale = "en_US"
	}
	client := newAPIClient(options)
	wireGuardKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	var serial [8]byte
	_, err = rand.Read(serial[:])
	if err != nil {
		return nil, err
	}
	var account accountData
	err = client.call(ctx, http.MethodPost, "/reg", "", registration{
		Key:          wireGuardKey.PublicKey().String(),
		TOS:          time.Now().Format("2006-01-02T15:04:05.000Z07:00"),
		Model:        options.Model,
		SerialNumber: hex.EncodeToString(serial[:]),
		KeyType:      "curve25519",
		TunnelType:   string(TunnelWireGuard),
		Locale:       options.Locale,
	}, &account)
	if err != nil {
		return nil, E.Cause(err, "register device")
	}
	if account.ID == "" || account.Token == "" {
		return nil, E.New("register device: no device ID or token in the response")
	}
	err = client.call(ctx, http.MethodPatch, "/reg/"+account.ID, account.Token, map[string]bool{"warp_enabled": true}, nil)
	if err != nil {
		return nil, E.Cause(err, "enable WARP")
	}
	device := &Device{
		ID:     account.ID,
		Token:  account.Token,
		Tunnel: options.Tunnel,
	}
	if options.Tunnel == TunnelWireGuard {
		device.WireGuardPrivateKey = wireGuardKey.String()
	} else {
		privateKey, certificate, publicKeyDER, keyErr := newMASQUEKey()
		if keyErr != nil {
			return nil, keyErr
		}
		account = accountData{}
		err = client.call(ctx, http.MethodPatch, "/reg/"+device.ID, device.Token, keyUpdate{
			Key:        base64.StdEncoding.EncodeToString(publicKeyDER),
			KeyType:    "secp256r1",
			TunnelType: string(TunnelMASQUE),
		}, &account)
		if err != nil {
			return nil, E.Cause(err, "enroll MASQUE key")
		}
		device.PrivateKeyPEM = privateKey
		device.CertificatePEM = certificate
	}
	err = device.fill(&account)
	if err != nil {
		return nil, err
	}
	return device, nil
}

func (d *Device) fill(account *accountData) error {
	for _, address := range []string{account.Config.Interface.Addresses.V4, account.Config.Interface.Addresses.V6} {
		if address == "" {
			continue
		}
		parsed, err := netip.ParseAddr(address)
		if err != nil {
			return E.Cause(err, "parse interface address")
		}
		d.Addresses = append(d.Addresses, netip.PrefixFrom(parsed, parsed.BitLen()))
	}
	if len(d.Addresses) == 0 {
		return E.New("no interface address in the registration")
	}
	if len(account.Config.Peers) == 0 {
		return E.New("no peer in the registration")
	}
	peer := account.Config.Peers[0]
	d.Endpoint = peer.Endpoint.V4
	if host, _, found := strings.Cut(d.Endpoint, ":"); found {
		d.Endpoint = host
	}
	if d.Endpoint == "" {
		d.Endpoint = strings.TrimPrefix(strings.TrimSuffix(peer.Endpoint.V6, "]:0"), "[")
	}
	if account.Config.ClientID != "" {
		clientID, err := base64.StdEncoding.DecodeString(account.Config.ClientID)
		if err == nil && len(clientID) == 3 {
			copy(d.ClientID[:], clientID)
		}
	}
	if d.Tunnel == TunnelWireGuard {
		d.PeerPublicKey = peer.PublicKey
		if d.PeerPublicKey == "" {
			return E.New("no peer public key in the registration")
		}
		return nil
	}
	d.EndpointPublicKeySHA256 = endpointPublicKeySHA256(peer.PublicKey)
	return nil
}

// endpointPublicKeySHA256 hashes the endpoint key the API gives for a MASQUE device,
// a PEM public key or bare base64 DER.
func endpointPublicKeySHA256(publicKey string) []byte {
	der := []byte(nil)
	if block, _ := pem.Decode([]byte(publicKey)); block != nil {
		der = block.Bytes
	} else if decoded, err := base64.StdEncoding.DecodeString(publicKey); err == nil {
		der = decoded
	}
	if _, err := x509.ParsePKIXPublicKey(der); err != nil {
		return nil
	}
	hash := sha256.Sum256(der)
	return hash[:]
}

func newMASQUEKey() (privateKeyPEM string, certificatePEM string, publicKeyDER []byte, err error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return
	}
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return
	}
	publicKeyDER, err = x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		return
	}
	now := time.Now()
	certificateDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(0),
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(certificateLifetime),
	}, &x509.Certificate{SerialNumber: big.NewInt(0)}, &privateKey.PublicKey, privateKey)
	if err != nil {
		return
	}
	privateKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyDER}))
	certificatePEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER}))
	return
}

type apiClient struct {
	httpClient *http.Client
	baseURL    string
}

func newAPIClient(options Options) *apiClient {
	httpClient := options.HTTPClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	host := options.APIHost
	if host == "" {
		host = DefaultAPIHost
	}
	baseURL := host
	if !strings.Contains(baseURL, "://") {
		baseURL = "https://" + baseURL
	}
	return &apiClient{httpClient: httpClient, baseURL: strings.TrimSuffix(baseURL, "/") + "/" + apiVersion}
}

func (c *apiClient) call(ctx context.Context, method string, path string, token string, body any, response any) error {
	content, err := json.Marshal(body)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bytes.NewReader(content))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json; charset=UTF-8")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", userAgent)
	request.Header.Set("CF-Client-Version", clientVersion)
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	httpResponse, err := c.httpClient.Do(request)
	if err != nil {
		return err
	}
	defer httpResponse.Body.Close()
	responseContent, err := io.ReadAll(io.LimitReader(httpResponse.Body, 1<<20))
	if err != nil {
		return err
	}
	if httpResponse.StatusCode/100 != 2 {
		message := strings.TrimSpace(string(responseContent))
		if len(message) > 256 {
			message = message[:256]
		}
		if httpResponse.StatusCode == http.StatusTooManyRequests {
			return E.New("too many registrations from this address, try again later: ", message)
		}
		return E.New("unexpected status ", httpResponse.Status, ": ", message)
	}
	if response == nil {
		return nil
	}
	err = json.Unmarshal(responseContent, response)
	if err != nil {
		return E.Cause(err, "decode response")
	}
	return nil
}
