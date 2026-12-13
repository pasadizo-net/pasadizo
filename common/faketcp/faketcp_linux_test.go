package faketcp

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	ptls "github.com/pasadizo-net/pasadizo/common/tls"
	"github.com/pasadizo-net/pasadizo/log"
	"github.com/sagernet/netlink"
	"github.com/sagernet/nftables"
	"github.com/sagernet/quic-go"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// requirePrivilege skips a test that needs CAP_NET_RAW and CAP_NET_ADMIN,
// and brings the loopback up, for a run in a new user and network namespace:
//
//	go test -c -o faketcp.test ./common/faketcp && unshare -Urn ./faketcp.test -test.v
func requirePrivilege(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs CAP_NET_RAW and CAP_NET_ADMIN: run in unshare -Urn")
	}
	link, err := netlink.LinkByName("lo")
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetUp(link))
}

func listen(t *testing.T, address string) net.PacketConn {
	t.Helper()
	listener, err := net.Listen("tcp", address)
	require.NoError(t, err)
	server, err := Listen(context.Background(), listener, log.StdLogger())
	require.NoError(t, err)
	t.Cleanup(func() { server.Close() })
	return server
}

func dial(t *testing.T, server net.PacketConn) net.Conn {
	t.Helper()
	destination := M.SocksaddrFromNet(server.LocalAddr())
	client, err := Dial(context.Background(), N.SystemDialer, destination, log.StdLogger())
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })
	return client
}

// echo sends back what server receives until it is closed.
func echo(server net.PacketConn) {
	buffer := make([]byte, 65536)
	for {
		n, addr, err := server.ReadFrom(buffer)
		if err != nil {
			return
		}
		_, _ = server.WriteTo(buffer[:n], addr)
	}
}

func testEcho(t *testing.T, address string) {
	requirePrivilege(t)
	server := listen(t, address)
	go echo(server)
	client := dial(t, server)
	timestamps := client.(*Conn).flow.timestamps
	if timestamps {
		// The first segment echoes the timestamp of the SYN-ACK.
		require.NotZero(t, client.(*Conn).flow.tsRecent.Load())
	}
	largest := maxDatagram(netip.MustParseAddr(client.RemoteAddr().(*net.UDPAddr).IP.String()), timestamps)
	buffer := make([]byte, 65536)
	for _, size := range []int{1, 100, 1200, largest} {
		datagram := make([]byte, size)
		_, err := rand.Read(datagram)
		require.NoError(t, err)
		_, err = client.Write(datagram)
		require.NoError(t, err)
		require.NoError(t, client.SetReadDeadline(time.Now().Add(2*time.Second)))
		n, err := client.Read(buffer)
		require.NoError(t, err, "size ", size)
		require.Equal(t, datagram, buffer[:n], "size ", size)
	}
	// A datagram that does not fit one packet of outerMTU is dropped.
	_, err := client.Write(make([]byte, largest+1))
	require.NoError(t, err)
	require.NoError(t, client.SetReadDeadline(time.Now().Add(300*time.Millisecond)))
	_, err = client.Read(buffer)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)

	nft, err := nftables.New()
	require.NoError(t, err)
	table, err := nft.ListTableOfFamily(tableName(), nftables.TableFamilyINet)
	require.NoError(t, err)
	require.NotNil(t, table)
	if output, nftErr := exec.Command("nft", "list", "table", "inet", tableName()).CombinedOutput(); nftErr == nil {
		t.Log(string(output))
	}
}

func TestEchoIPv4(t *testing.T) {
	testEcho(t, "127.0.0.1:0")
}

func TestEchoIPv6(t *testing.T) {
	testEcho(t, "[::1]:0")
}

// TestEchoDualStack serves IPv4 clients from a listener on the unspecified
// IPv6 address, which needs the source address in each segment.
func TestEchoDualStack(t *testing.T) {
	requirePrivilege(t)
	listener, err := net.Listen("tcp", "[::]:0")
	require.NoError(t, err)
	server, err := Listen(context.Background(), listener, log.StdLogger())
	require.NoError(t, err)
	defer server.Close()
	go echo(server)
	port := server.LocalAddr().(*net.UDPAddr).Port
	client, err := Dial(context.Background(), N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", uint16(port)), log.StdLogger())
	require.NoError(t, err)
	defer client.Close()
	_, err = client.Write([]byte("hello"))
	require.NoError(t, err)
	require.NoError(t, client.SetReadDeadline(time.Now().Add(2*time.Second)))
	buffer := make([]byte, 1500)
	n, err := client.Read(buffer)
	require.NoError(t, err)
	require.Equal(t, "hello", string(buffer[:n]))
}

// TestTableRemovedAtClose checks that the nftables table goes with the last
// carrier.
func TestTableRemovedAtClose(t *testing.T) {
	requirePrivilege(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server, err := Listen(context.Background(), listener, log.StdLogger())
	require.NoError(t, err)
	client, err := Dial(context.Background(), N.SystemDialer, M.SocksaddrFromNet(server.LocalAddr()), log.StdLogger())
	require.NoError(t, err)
	require.NoError(t, client.Close())
	require.NoError(t, server.Close())
	nft, err := nftables.New()
	require.NoError(t, err)
	table, _ := nft.ListTableOfFamily(tableName(), nftables.TableFamilyINet)
	require.Nil(t, table)
}

// TestQUIC runs quic-go over the carrier, which quic-go must use without
// segmentation offload (it panics on a GSO write to a basic connection), and
// moves 32 MiB through one stream.
func TestQUIC(t *testing.T) {
	requirePrivilege(t)
	server := listen(t, "127.0.0.1:0")
	certificate, err := ptls.GenerateKeyPair(nil, nil, time.Now, "localhost")
	require.NoError(t, err)
	quicListener, err := quic.Listen(server, &tls.Config{Certificates: []tls.Certificate{*certificate}, NextProtos: []string{"test"}}, &quic.Config{})
	require.NoError(t, err)
	defer quicListener.Close()
	const size = 32 << 20
	go func() {
		conn, acceptErr := quicListener.Accept(context.Background())
		if acceptErr != nil {
			return
		}
		stream, streamErr := conn.AcceptStream(context.Background())
		if streamErr != nil {
			return
		}
		_, _ = io.CopyN(stream, rand.Reader, size)
		stream.Close()
	}()
	client := dial(t, server)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := quic.Dial(ctx, quic.WrapConnected(client), client.RemoteAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"test"}}, &quic.Config{})
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")
	stream, err := conn.OpenStreamSync(ctx)
	require.NoError(t, err)
	_, err = stream.Write([]byte{0})
	require.NoError(t, err)
	start := time.Now()
	n, err := io.Copy(io.Discard, stream)
	require.NoError(t, err)
	require.EqualValues(t, size, n)
	elapsed := time.Since(start)
	t.Logf("32 MiB over QUIC over fake TCP on loopback in %v: %.0f Mbit/s", elapsed, float64(size)*8/elapsed.Seconds()/1e6)
}

// TestProbeGetsReset checks that a plain TCP client, such as an active
// probe, that sends something other than the carrier's records gets a reset
// from the kernel rather than no answer at all.
func TestProbeGetsReset(t *testing.T) {
	requirePrivilege(t)
	server := listen(t, "127.0.0.1:0")
	go echo(server)
	probe, err := net.Dial("tcp", server.LocalAddr().String())
	require.NoError(t, err)
	defer probe.Close()
	_, err = probe.Write([]byte("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"))
	require.NoError(t, err)
	require.NoError(t, probe.SetReadDeadline(time.Now().Add(3*time.Second)))
	_, err = probe.Read(make([]byte, 1024))
	require.ErrorIs(t, err, syscall.ECONNRESET)
	// The server still serves the carrier.
	client := dial(t, server)
	_, err = client.Write([]byte("hello"))
	require.NoError(t, err)
	require.NoError(t, client.SetReadDeadline(time.Now().Add(2*time.Second)))
	buffer := make([]byte, 1500)
	n, err := client.Read(buffer)
	require.NoError(t, err)
	require.Equal(t, "hello", string(buffer[:n]))
}
