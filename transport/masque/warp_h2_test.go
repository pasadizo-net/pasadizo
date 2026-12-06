package masque

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/pasadizo-net/pasadizo/option"
	transportHTTP "github.com/pasadizo-net/pasadizo/transport/http"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

type warpHTTP2TestRequest struct {
	method          string
	proto           string
	host            string
	connectProto    string
	capsuleProtocol string
	userAgent       []string
}

type warpHTTP2TestHandler struct {
	configurations chan Configuration
	packets        chan []byte
}

func (h *warpHTTP2TestHandler) UpdateConfiguration(configuration Configuration) error {
	h.configurations <- configuration
	return nil
}

func (h *warpHTTP2TestHandler) WriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	buf.ReleaseMulti(packetBuffers)
	return nil
}

func (h *warpHTTP2TestHandler) FrontHeadroom() int {
	return 0
}

func (h *warpHTTP2TestHandler) WaitWriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	for _, packetBuffer := range packetBuffers {
		h.packets <- slices.Clone(packetBuffer.Bytes())
	}
	buf.ReleaseMulti(packetBuffers)
	return nil
}

// warpHTTP2TestPacket is an IPv4 UDP packet to destination, enough for the session to
// route it.
func warpHTTP2TestPacket(destination netip.Addr) []byte {
	packet := make([]byte, 28)
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
	packet[8] = 64
	packet[9] = 17
	copy(packet[12:16], netip.MustParseAddr("1.1.1.1").AsSlice())
	copy(packet[16:20], destination.AsSlice())
	binary.BigEndian.PutUint16(packet[24:], 8)
	return packet
}

func startWARPHTTP2TestServer(t *testing.T, packet []byte) (uint16, <-chan warpHTTP2TestRequest) {
	t.Helper()
	requests := make(chan warpHTTP2TestRequest, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests <- warpHTTP2TestRequest{
			method:          request.Method,
			proto:           request.Proto,
			host:            request.Host,
			connectProto:    request.Header.Get(WARPHTTP2ProtocolHeader),
			capsuleProtocol: request.Header.Get("Capsule-Protocol"),
			userAgent:       request.Header.Values("User-Agent"),
		}
		writer.WriteHeader(http.StatusOK)
		capsule := binary.AppendUvarint(nil, 0)
		capsule = append(capsule, byte(1+len(packet)), 0)
		capsule = append(capsule, packet...)
		_, _ = writer.Write(capsule)
		writer.(http.Flusher).Flush()
		<-request.Context().Done()
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	return uint16(portNumber), requests
}

func TestClientWARPHTTP2Request(t *testing.T) {
	t.Parallel()
	address := []netip.Prefix{
		netip.MustParsePrefix("172.16.0.2/32"),
		netip.MustParsePrefix("2606:4700:110:8a36::1/128"),
	}
	packet := warpHTTP2TestPacket(address[0].Addr())
	serverPort, requests := startWARPHTTP2TestServer(t, packet)
	ctx := context.Background()
	httpClient, err := transportHTTP.NewClientWithTLS(ctx, logger.NOP(), N.SystemDialer, option.ServerOptions{
		Server:     "127.0.0.1",
		ServerPort: serverPort,
	}, option.OutboundTLSOptions{
		Enabled:  true,
		Insecure: true,
	}, nil, transportHTTP.ClientOptions{
		Authority:              "cloudflareaccess.com",
		Version:                2,
		DisableVersionFallback: true,
		HTTP2ProtocolHeader:    WARPHTTP2ProtocolHeader,
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := &warpHTTP2TestHandler{
		configurations: make(chan Configuration, 1),
		packets:        make(chan []byte, 1),
	}
	client, err := NewClient(ClientOptions{
		Context:    ctx,
		Logger:     logger.NOP(),
		HTTPClient: httpClient,
		Path:       "/",
		Address:    address,
		WARP:       true,
		Handler:    handler,
	})
	if err != nil {
		httpClient.Close()
		t.Fatal(err)
	}
	client.Start()
	t.Cleanup(func() {
		client.Close()
	})
	var request warpHTTP2TestRequest
	select {
	case request = <-requests:
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for CONNECT request")
	}
	if request.method != http.MethodConnect || request.proto != "HTTP/2.0" {
		t.Fatalf("unexpected request %s %s, want a plain HTTP/2 CONNECT", request.method, request.proto)
	}
	if request.host != "cloudflareaccess.com" {
		t.Fatalf("unexpected authority %q", request.host)
	}
	if request.connectProto != "cf-connect-ip" {
		t.Fatalf("unexpected %s %q", WARPHTTP2ProtocolHeader, request.connectProto)
	}
	if request.capsuleProtocol != "" {
		t.Fatalf("unexpected Capsule-Protocol %q", request.capsuleProtocol)
	}
	if len(request.userAgent) != 0 {
		t.Fatalf("unexpected User-Agent %q", request.userAgent)
	}
	select {
	case configuration := <-handler.configurations:
		if !slices.Equal(configuration.Address, address) {
			t.Fatalf("unexpected address %v", configuration.Address)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for configuration")
	}
	select {
	case received := <-handler.packets:
		if !slices.Equal(received, packet) {
			t.Fatalf("unexpected packet %x", received)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for the packet in a DATAGRAM capsule")
	}
}
