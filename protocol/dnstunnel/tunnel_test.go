package dnstunnel_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	mrand "math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/pasadizo-net/pasadizo"
	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/pasadizo-net/pasadizo/include"
	"github.com/pasadizo-net/pasadizo/option"
	"github.com/pasadizo-net/pasadizo/protocol/dnstunnel"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	testDomain   = "t.example.com"
	testAlphabet = "v9u8t0s1rqponmlkjihgfedcba765432"
)

func echoServer(t *testing.T) M.Socksaddr {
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
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return M.SocksaddrFromNet(listener.Addr())
}

func freeUDPPort(t *testing.T) uint16 {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer conn.Close()
	return uint16(conn.LocalAddr().(*net.UDPAddr).Port)
}

// resolver stands for a recursive resolver between the client and the
// server: it asks the server with a new ID, a new port and the case of the
// name randomized, shuffles the records of the answer, and drops a share of
// the queries and of the answers.
type resolver struct {
	conn    net.PacketConn
	server  string
	loss    float64
	queries atomic.Int64
	// cutAfter, when set, drops every query of a client socket after that
	// many, as Iran's filter cuts a flow of base32 names.
	cutAfter int
	flows    sync.Map
}

func newResolver(t *testing.T, server uint16, loss float64, cutAfter int) *resolver {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	r := &resolver{conn: conn, server: "127.0.0.1:" + strconv.Itoa(int(server)), loss: loss, cutAfter: cutAfter}
	t.Cleanup(func() { conn.Close() })
	go r.serve()
	return r
}

func (r *resolver) address() string {
	return "udp://" + r.conn.LocalAddr().String()
}

func (r *resolver) serve() {
	buffer := make([]byte, 65535)
	for {
		n, addr, err := r.conn.ReadFrom(buffer)
		if err != nil {
			return
		}
		r.queries.Add(1)
		if mrand.Float64() < r.loss {
			continue
		}
		if r.cutAfter > 0 {
			count, _ := r.flows.LoadOrStore(addr.String(), new(atomic.Int64))
			if count.(*atomic.Int64).Add(1) > int64(r.cutAfter) {
				continue
			}
		}
		go r.forward(append([]byte(nil), buffer[:n]...), addr)
	}
}

func (r *resolver) forward(query []byte, client net.Addr) {
	var message dnsmessage.Message
	if message.Unpack(query) != nil || len(message.Questions) != 1 {
		return
	}
	original := message.Questions[0].Name
	clientID := message.Header.ID
	message.Header.ID = uint16(mrand.Uint32())
	text := []byte(original.String())
	for i, c := range text {
		if c >= 'a' && c <= 'z' && mrand.IntN(2) == 0 {
			text[i] = c - 'a' + 'A'
		}
	}
	message.Questions[0].Name = dnsmessage.MustNewName(string(text))
	upstream, err := message.Pack()
	if err != nil {
		return
	}
	conn, err := net.Dial("udp", r.server)
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err = conn.Write(upstream); err != nil {
		return
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buffer := make([]byte, 65535)
	n, err := conn.Read(buffer)
	if err != nil {
		return
	}
	var answer dnsmessage.Message
	if answer.Unpack(buffer[:n]) != nil || mrand.Float64() < r.loss {
		return
	}
	answer.Header.ID = clientID
	answer.Questions[0].Name = original
	mrand.Shuffle(len(answer.Answers), func(i, j int) {
		answer.Answers[i], answer.Answers[j] = answer.Answers[j], answer.Answers[i]
	})
	response, err := answer.Pack()
	if err != nil {
		return
	}
	_, _ = r.conn.WriteTo(response, client)
}

type tunnel struct {
	inbound  option.DNSTunnelInboundOptions
	outbound option.DNSTunnelOutboundOptions
}

func newTunnel(t *testing.T) (tunnel, uint16) {
	privateKey, publicKey, err := dnstunnel.GenerateKeyPair()
	require.NoError(t, err)
	port := freeUDPPort(t)
	listen := badoption.Addr(M.ParseAddr("127.0.0.1"))
	return tunnel{
		inbound: option.DNSTunnelInboundOptions{
			ListenOptions: option.ListenOptions{Listen: &listen, ListenPort: port},
			Domain:        testDomain,
			PrivateKey:    hex.EncodeToString(privateKey),
		},
		outbound: option.DNSTunnelOutboundOptions{
			Domain:       testDomain,
			PublicKey:    hex.EncodeToString(publicKey),
			QueryTimeout: badoption.Duration(time.Second),
		},
	}, port
}

func startBox(t *testing.T, tunnel tunnel) *box.Box {
	ctx, cancel := context.WithCancel(include.Context(context.Background()))
	instance, err := box.New(box.Options{
		Context: ctx,
		Options: option.Options{
			Log: &option.LogOptions{Level: "warning"},
			Inbounds: []option.Inbound{
				{Type: C.TypeDNSTunnel, Tag: "dns-in", Options: &tunnel.inbound},
			},
			Outbounds: []option.Outbound{
				{Type: C.TypeDirect, Tag: "direct"},
				{Type: C.TypeDNSTunnel, Tag: "dns", Options: &tunnel.outbound},
			},
			Route: &option.RouteOptions{Final: "direct"},
		},
	})
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	t.Cleanup(func() {
		instance.Close()
		cancel()
	})
	return instance
}

func requireEcho(t *testing.T, instance *box.Box, destination M.Socksaddr, size int) {
	t.Helper()
	outbound, loaded := instance.Outbound().Outbound("dns")
	require.True(t, loaded)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := outbound.DialContext(ctx, N.NetworkTCP, destination)
	require.NoError(t, err)
	defer conn.Close()
	message := make([]byte, size)
	_, _ = rand.Read(message)
	go func() { _, _ = conn.Write(message) }()
	buffer := make([]byte, size)
	conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	_, err = io.ReadFull(conn, buffer)
	require.NoError(t, err)
	require.Equal(t, message, buffer)
}

func TestTunnel(t *testing.T) {
	echo := echoServer(t)
	for _, test := range []struct {
		name  string
		setup func(*tunnel)
		size  int
	}{
		{"txt", func(*tunnel) {}, 64 << 10},
		{"alphabet-all-types", func(tunnel *tunnel) {
			tunnel.inbound.Alphabet = testAlphabet
			tunnel.outbound.Alphabet = testAlphabet
			tunnel.outbound.RecordTypes = []string{"TXT", "A", "AAAA", "CNAME"}
		}, 32 << 10},
		{"a-short-names-512", func(tunnel *tunnel) {
			// Small answers and short names: packets go in fragments
			// both ways.
			tunnel.outbound.RecordTypes = []string{"A"}
			tunnel.outbound.UDPSize = 512
			tunnel.outbound.MaxNameLength = 90
			tunnel.outbound.MaxLabelLength = 30
		}, 8 << 10},
		{"cname-aaaa", func(tunnel *tunnel) {
			tunnel.outbound.RecordTypes = []string{"CNAME", "AAAA"}
			tunnel.inbound.MaxNameLength = 120
		}, 16 << 10},
	} {
		t.Run(test.name, func(t *testing.T) {
			tunnel, port := newTunnel(t)
			resolver := newResolver(t, port, 0, 0)
			tunnel.outbound.Resolvers = []string{resolver.address()}
			test.setup(&tunnel)
			instance := startBox(t, tunnel)
			for range 2 {
				requireEcho(t, instance, echo, test.size)
			}
		})
	}
}

func TestTunnelLossAndDeadResolver(t *testing.T) {
	echo := echoServer(t)
	tunnel, port := newTunnel(t)
	lossy := newResolver(t, port, 0.2, 0)
	// A resolver that answers nothing.
	dead, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer dead.Close()
	tunnel.outbound.Resolvers = []string{lossy.address(), "udp://" + dead.LocalAddr().String()}
	tunnel.outbound.Duplicate = dnstunnel.DuplicateAlways
	instance := startBox(t, tunnel)
	requireEcho(t, instance, echo, 16<<10)
	outbound, _ := instance.Outbound().Outbound("dns")
	stats := outbound.(*dnstunnel.Outbound).ResolverStats()
	require.Len(t, stats, 2)
	require.Greater(t, stats[0].Score, stats[1].Score, "%+v", stats)
	require.Zero(t, stats[1].Answered)
	require.Greater(t, stats[0].Sent, stats[1].Sent, "%+v", stats)
}

func TestTunnelFlowCut(t *testing.T) {
	echo := echoServer(t)
	tunnel, port := newTunnel(t)
	cutting := newResolver(t, port, 0, 1000)
	tunnel.outbound.Resolvers = []string{cutting.address()}
	instance := startBox(t, tunnel)
	// The transfer outlives one socket: the resolver's socket is replaced
	// once its queries go unanswered.
	for range 4 {
		requireEcho(t, instance, echo, 32<<10)
	}
	flows := 0
	cutting.flows.Range(func(any, any) bool {
		flows++
		return true
	})
	require.Greater(t, flows, 1)
}

func TestTunnelWrongKey(t *testing.T) {
	echo := echoServer(t)
	tunnel, port := newTunnel(t)
	_, otherPublicKey, err := dnstunnel.GenerateKeyPair()
	require.NoError(t, err)
	tunnel.outbound.PublicKey = hex.EncodeToString(otherPublicKey)
	tunnel.outbound.Resolvers = []string{"udp://127.0.0.1:" + strconv.Itoa(int(port))}
	instance := startBox(t, tunnel)
	outbound, _ := instance.Outbound().Outbound("dns")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = outbound.DialContext(ctx, N.NetworkTCP, echo)
	require.Error(t, err)
}

func TestTunnelConcurrentStreams(t *testing.T) {
	echo := echoServer(t)
	tunnel, port := newTunnel(t)
	tunnel.outbound.Resolvers = []string{newResolver(t, port, 0, 0).address(), newResolver(t, port, 0, 0).address()}
	instance := startBox(t, tunnel)
	var wait sync.WaitGroup
	for range 4 {
		wait.Go(func() {
			requireEcho(t, instance, echo, 8<<10)
		})
	}
	wait.Wait()
}

func TestOutboundOptions(t *testing.T) {
	tunnel, _ := newTunnel(t)
	for _, test := range []struct {
		setup func(*option.DNSTunnelOutboundOptions)
		err   string
	}{
		{func(o *option.DNSTunnelOutboundOptions) { o.Resolvers = nil }, "resolvers"},
		{func(o *option.DNSTunnelOutboundOptions) { o.Resolvers = []string{"quic://1.1.1.1"} }, "unknown scheme"},
		{func(o *option.DNSTunnelOutboundOptions) { o.PublicKey = "00" }, "public_key"},
		{func(o *option.DNSTunnelOutboundOptions) { o.Alphabet = "abc" }, "alphabet"},
		{func(o *option.DNSTunnelOutboundOptions) { o.RecordTypes = []string{"MX"} }, "record type"},
		{func(o *option.DNSTunnelOutboundOptions) { o.Duplicate = "twice" }, "duplicate"},
		{func(o *option.DNSTunnelOutboundOptions) { o.MaxNameLength = 300 }, "max_name_length"},
	} {
		options := tunnel.outbound
		options.Resolvers = []string{"udp://127.0.0.1:53", "https://dns.example/dns-query", "tls://127.0.0.1", "tcp://[::1]:5353"}
		test.setup(&options)
		ctx := include.Context(context.Background())
		_, err := box.New(box.Options{
			Context: ctx,
			Options: option.Options{
				Log:       &option.LogOptions{Level: "warning"},
				Outbounds: []option.Outbound{{Type: C.TypeDNSTunnel, Tag: "dns", Options: &options}},
			},
		})
		require.Error(t, err)
		require.True(t, strings.Contains(err.Error(), test.err), err.Error())
	}
}
