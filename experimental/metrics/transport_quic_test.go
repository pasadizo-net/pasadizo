//go:build with_quic

package metrics_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	box "github.com/pasadizo-net/pasadizo"
	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/pasadizo-net/pasadizo/include"
	"github.com/pasadizo-net/pasadizo/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// TestInboundTransportMetrics runs a Hysteria2 server and a client on
// loopback, sends traffic through them, and reads the inbound's transport
// metrics from the server's metrics listener.
func TestInboundTransportMetrics(t *testing.T) {
	certificate, key := selfSignedPEM(t)
	serverPort := freePort(t, "udp")
	metricsAddress := "127.0.0.1:" + strconv.Itoa(int(freePort(t, "tcp")))
	startBox(t, option.Options{
		Log: &option.LogOptions{Level: "error"},
		Inbounds: []option.Inbound{{
			Type: C.TypeHysteria2,
			Tag:  "hy2-in",
			Options: &option.Hysteria2InboundOptions{
				ListenOptions: option.ListenOptions{
					Listen:     common.Ptr(badoption.Addr(netip.AddrFrom4([4]byte{127, 0, 0, 1}))),
					ListenPort: serverPort,
				},
				Users: []option.Hysteria2User{{Password: "password"}},
				InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
					TLS: &option.InboundTLSOptions{
						Enabled:     true,
						Certificate: badoption.Listable[string]{certificate},
						Key:         badoption.Listable[string]{key},
					},
				},
			},
		}},
		Experimental: &option.ExperimentalOptions{
			Metrics: &option.MetricsOptions{Listen: metricsAddress},
		},
	})
	scrape := func() map[string]float64 {
		return scrapeLabel(t, "http://"+metricsAddress+"/metrics", "inbound", "hy2-in")
	}
	before := scrape()
	require.Equal(t, 0.0, before["sing_box_inbound_transport_connections"])
	require.Equal(t, 0.0, before["sing_box_inbound_transport_packets_sent_total"])

	client := startBox(t, option.Options{
		Log: &option.LogOptions{Level: "error"},
		Outbounds: []option.Outbound{{
			Type: C.TypeHysteria2,
			Tag:  "hy2-out",
			Options: &option.Hysteria2OutboundOptions{
				ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: serverPort},
				Password:      "password",
				OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
					TLS: &option.OutboundTLSOptions{Enabled: true, Insecure: true},
				},
			},
		}},
	})
	echo := echoServer(t)
	requireEcho(t, client, echo)
	first := scrape()
	require.Equal(t, 1.0, first["sing_box_inbound_transport_connections"])
	require.Positive(t, first["sing_box_inbound_transport_rtt_milliseconds"])
	require.Positive(t, first["sing_box_inbound_transport_packets_sent_total"])
	require.Positive(t, first["sing_box_inbound_transport_packets_received_total"])
	require.Contains(t, first, "sing_box_inbound_transport_packets_lost_total")

	requireEcho(t, client, echo)
	second := scrape()
	require.Equal(t, 1.0, second["sing_box_inbound_transport_connections"])
	require.Greater(t, second["sing_box_inbound_transport_packets_sent_total"], first["sing_box_inbound_transport_packets_sent_total"])
	require.Greater(t, second["sing_box_inbound_transport_packets_received_total"], first["sing_box_inbound_transport_packets_received_total"])
	require.GreaterOrEqual(t, second["sing_box_inbound_transport_packets_lost_total"], first["sing_box_inbound_transport_packets_lost_total"])

	require.NoError(t, client.Close())
	require.Eventually(t, func() bool {
		after := scrape()
		return after["sing_box_inbound_transport_connections"] == 0 &&
			after["sing_box_inbound_transport_packets_sent_total"] == 0 &&
			after["sing_box_inbound_transport_rtt_milliseconds"] == 0
	}, 10*time.Second, 50*time.Millisecond)
}

// scrapeLabel returns the samples of the metrics endpoint that carry the label
// with the value and no other, by metric name.
func scrapeLabel(t *testing.T, url string, label string, value string) map[string]float64 {
	t.Helper()
	response, err := http.Get(url)
	require.NoError(t, err)
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	suffix := "{" + label + `="` + value + `"} `
	samples := make(map[string]float64)
	for _, line := range strings.Split(string(body), "\n") {
		name, sample, found := strings.Cut(line, suffix)
		if !found || strings.HasPrefix(line, "#") {
			continue
		}
		samples[name], err = strconv.ParseFloat(sample, 64)
		require.NoError(t, err, line)
	}
	return samples
}

func startBox(t *testing.T, options option.Options) *box.Box {
	t.Helper()
	ctx, cancel := context.WithCancel(include.Context(context.Background()))
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	t.Cleanup(func() {
		instance.Close()
		cancel()
	})
	return instance
}

func freePort(t *testing.T, network string) uint16 {
	t.Helper()
	if network == "udp" {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		defer conn.Close()
		return uint16(conn.LocalAddr().(*net.UDPAddr).Port)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	return uint16(listener.Addr().(*net.TCPAddr).Port)
}

func selfSignedPEM(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.org"},
		DNSNames:     []string{"example.org"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}

func echoServer(t *testing.T) M.Socksaddr {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	return M.SocksaddrFromNet(listener.Addr())
}

// requireEcho sends 256 KiB through the client's outbound to the echo server
// and reads them back, so the inbound both receives and sends.
func requireEcho(t *testing.T, client *box.Box, destination M.Socksaddr) {
	t.Helper()
	outbound, loaded := client.Outbound().Outbound("hy2-out")
	require.True(t, loaded)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := outbound.DialContext(ctx, N.NetworkTCP, destination)
	require.NoError(t, err)
	defer conn.Close()
	message := strings.Repeat("pasadizo", 32768)
	go io.WriteString(conn, message)
	buffer := make([]byte, len(message))
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, err = io.ReadFull(conn, buffer)
	require.NoError(t, err)
	require.Equal(t, message, string(buffer))
}
