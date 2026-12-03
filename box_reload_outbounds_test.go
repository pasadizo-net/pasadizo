//go:build with_quic

package box_test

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
	"net/netip"
	"strconv"
	"testing"
	"time"

	box "github.com/pasadizo-net/pasadizo"
	"github.com/pasadizo-net/pasadizo/adapter"
	"github.com/pasadizo-net/pasadizo/include"
	"github.com/pasadizo-net/pasadizo/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	"github.com/stretchr/testify/require"
)

func selfSignedCertificate(t *testing.T) (certificate string, key string) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}

func freePort(t *testing.T, network string) uint16 {
	t.Helper()
	if network == N.NetworkUDP {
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

func startTestBox(t *testing.T, ctx context.Context, config string) *box.Box {
	t.Helper()
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(config))
	require.NoError(t, err)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	t.Cleanup(func() {
		instance.Close()
	})
	return instance
}

func startHysteria2Server(t *testing.T, ctx context.Context, certificate string, key string) uint16 {
	t.Helper()
	port := freePort(t, N.NetworkUDP)
	startTestBox(t, ctx, `{
		"log": {"level": "error"},
		"inbounds": [{
			"type": "hysteria2", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(int(port))+`,
			"users": [{"password": "password"}],
			"tls": {"enabled": true, "certificate": `+strconv.Quote(certificate)+`, "key": `+strconv.Quote(key)+`}
		}],
		"outbounds": [{"type": "direct"}]
	}`)
	return port
}

func startEchoServer(t *testing.T) M.Socksaddr {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() {
		listener.Close()
	})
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
	return M.SocksaddrFromNetIP(listener.Addr().(*net.TCPAddr).AddrPort())
}

// exchange reports whether the connection still carries data both ways.
func exchange(conn net.Conn) bool {
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, err := conn.Write([]byte("ping"))
	if err != nil {
		return false
	}
	response := make([]byte, 4)
	_, err = io.ReadFull(conn, response)
	return err == nil && string(response) == "ping"
}

func transportCount(outbound adapter.Outbound) int {
	return len(outbound.(adapter.OutboundWithTransportStats).TransportStats())
}

// A reload that changes only outbounds keeps the connections that are open,
// both on the outbounds it does not change and on those it replaces.
func TestReloadOutbounds(t *testing.T) {
	ctx, cancel := context.WithCancel(include.Context(context.Background()))
	defer cancel()
	certificate, key := selfSignedCertificate(t)
	server1 := startHysteria2Server(t, ctx, certificate, key)
	server2 := startHysteria2Server(t, ctx, certificate, key)
	echo := startEchoServer(t)
	clientPort := freePort(t, N.NetworkTCP)

	hysteria2 := func(tag string, port uint16, extra string) string {
		return `{"type": "hysteria2", "tag": "` + tag + `", "server": "127.0.0.1", "server_port": ` + strconv.Itoa(int(port)) +
			`, "password": "password", "tls": {"enabled": true, "server_name": "localhost", "insecure": true}` + extra + `}`
	}
	config := func(a string, b string, c string, members string) option.Options {
		options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(`{
			"log": {"level": "error"},
			"inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(int(clientPort))+`}],
			"outbounds": [`+a+`, `+b+`, `+c+`, {"type": "selector", "tag": "g", "outbounds": [`+members+`]}],
			"route": {"final": "g"}
		}`))
		require.NoError(t, err)
		return options
	}
	a, b, c := hysteria2("a", server1, ""), hysteria2("b", server2, ""), hysteria2("c", server2, "")
	current := config(a, b, c, `"a", "b"`)
	instance, err := box.New(box.Options{Context: ctx, Options: current})
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	defer instance.Close()

	outbound := func(tag string) adapter.Outbound {
		it, loaded := instance.Outbound().Outbound(tag)
		require.True(t, loaded)
		return it
	}
	reload := func(next option.Options, drainTimeout time.Duration) {
		t.Helper()
		require.NoError(t, instance.ReloadOutbounds(current, next, drainTimeout))
		current = next
	}
	client := socks.NewClient(N.SystemDialer, M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), clientPort), socks.Version5, "", "")
	dial := func() net.Conn {
		t.Helper()
		conn, err := client.DialContext(ctx, N.NetworkTCP, echo)
		require.NoError(t, err)
		require.True(t, exchange(conn))
		return conn
	}

	// The connection goes through g to a.
	conn1 := dial()
	defer conn1.Close()
	oldA, oldG := outbound("a"), outbound("g")
	require.Equal(t, 1, transportCount(oldA))

	// (a) an outbound the connection does not use changed
	oldC := outbound("c")
	c = hysteria2("c", server2, `, "up_mbps": 100`)
	reload(config(a, b, c, `"a", "b"`), time.Hour)
	require.NotSame(t, oldC, outbound("c"))
	require.Same(t, oldA, outbound("a"))
	require.Same(t, oldG, outbound("g"))
	require.True(t, exchange(conn1))

	// (b) the outbound that carries the connection changed
	a = hysteria2("a", server1, `, "up_mbps": 100`)
	reload(config(a, b, c, `"a", "b"`), time.Hour)
	newA := outbound("a")
	require.NotSame(t, oldA, newA)
	require.NotSame(t, oldG, outbound("g"), "the group holds the instances of its members")
	require.Same(t, newA, outbound("g").(adapter.OutboundGroup).Selected(N.NetworkTCP))
	require.True(t, exchange(conn1))
	conn2 := dial()
	defer conn2.Close()
	require.Equal(t, 1, transportCount(newA), "a new connection uses the new instance")
	require.Equal(t, 1, transportCount(oldA))
	require.True(t, exchange(conn1))
	conn1.Close()
	require.Eventually(t, func() bool {
		return transportCount(oldA) == 0
	}, 5*time.Second, 10*time.Millisecond, "the old instance is closed after its last connection")

	// (c) the members of the group changed: it keeps its selection
	require.True(t, outbound("g").(interface{ SelectOutbound(tag string) bool }).SelectOutbound("b"))
	conn3 := dial()
	defer conn3.Close()
	reload(config(a, b, c, `"c", "b"`), time.Hour)
	require.Equal(t, "b", outbound("g").(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag())
	require.True(t, exchange(conn3))
	require.True(t, exchange(conn2))

	// A new configuration that cannot start changes nothing.
	broken := config(hysteria2("a", server1, `, "up_mbps": 200, "tls": {"enabled": false}`), b, c, `"c", "b"`)
	err = instance.ReloadOutbounds(current, broken, time.Hour)
	require.Error(t, err)
	require.NotErrorIs(t, err, box.ErrRestartRequired)
	require.Same(t, newA, outbound("a"))
	require.True(t, exchange(conn2))
	require.True(t, exchange(conn3))

	// The old instance is closed after the drain timeout, with the
	// connection it still carries.
	oldB := outbound("b")
	b = hysteria2("b", server2, `, "up_mbps": 100`)
	reload(config(a, b, c, `"c", "b"`), 500*time.Millisecond)
	require.True(t, exchange(conn3))
	require.Eventually(t, func() bool {
		return !exchange(conn3)
	}, 5*time.Second, 50*time.Millisecond)
	require.Eventually(t, func() bool {
		return transportCount(oldB) == 0
	}, 5*time.Second, 10*time.Millisecond, "the old instance is closed after its connections")
	require.True(t, exchange(conn2))
	require.True(t, exchange(dial()))
}
