package wireguard

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/pasadizo-net/pasadizo/option"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestNewNoiseValidation(t *testing.T) {
	t.Parallel()
	for _, testCase := range []struct {
		name    string
		options option.WireGuardNoiseOptions
		valid   bool
	}{
		{"count with default sizes", option.WireGuardNoiseOptions{Count: 4}, true},
		{"packets only", option.WireGuardNoiseOptions{Packets: []string{"0xc0ff ee"}}, true},
		{"nothing to send", option.WireGuardNoiseOptions{}, false},
		{"negative count", option.WireGuardNoiseOptions{Count: -1}, false},
		{"too many", option.WireGuardNoiseOptions{Count: maxNoiseCount + 1}, false},
		{"min above max", option.WireGuardNoiseOptions{Count: 1, MinSize: 80, MaxSize: 40}, false},
		{"too large", option.WireGuardNoiseOptions{Count: 1, MinSize: 1, MaxSize: maxNoiseSize + 1}, false},
		{"bad hex", option.WireGuardNoiseOptions{Packets: []string{"zz"}}, false},
		{"long delay", option.WireGuardNoiseOptions{Count: 1, Delay: badoption.Duration(2 * time.Second)}, false},
	} {
		_, err := NewNoise(&testCase.options)
		if (err == nil) != testCase.valid {
			t.Errorf("%s: unexpected error %v", testCase.name, err)
		}
	}
	noise, err := NewNoise(nil)
	if noise != nil || err != nil {
		t.Fatal("nil options gave noise")
	}
}

func readTestPackets(t *testing.T, conn net.PacketConn) [][]byte {
	t.Helper()
	var packets [][]byte
	buffer := make([]byte, 2048)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, _, err := conn.ReadFrom(buffer)
		if err != nil {
			return packets
		}
		packets = append(packets, bytes.Clone(buffer[:n]))
	}
}

func TestClientBindNoise(t *testing.T) {
	t.Parallel()
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	destination := server.LocalAddr().(*net.UDPAddr).AddrPort()
	noise, err := NewNoise(&option.WireGuardNoiseOptions{
		Count:   3,
		MinSize: 20,
		MaxSize: 30,
		Packets: []string{"c0ffee"},
	})
	if err != nil {
		t.Fatal(err)
	}
	bind := NewClientBind(context.Background(), logger.NOP(), N.SystemDialer, M.SocksaddrFromNetIP(destination), [3]uint8{})
	bind.noise = noise
	_, _, err = bind.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer bind.Close()
	endpoint := remoteEndpoint(netip.AddrPortFrom(destination.Addr(), destination.Port()))

	initiation := make([]byte, messageInitiationSize)
	initiation[0] = messageInitiationType
	err = bind.Send([][]byte{initiation}, endpoint, 0)
	if err != nil {
		t.Fatal(err)
	}
	packets := readTestPackets(t, server)
	if len(packets) != 5 {
		t.Fatalf("got %d packets, want the fixed one, 3 random ones and the initiation", len(packets))
	}
	if !bytes.Equal(packets[0], []byte{0xc0, 0xff, 0xee}) {
		t.Fatalf("unexpected first packet %x", packets[0])
	}
	for _, packet := range packets[1:4] {
		if len(packet) < 20 || len(packet) > 30 {
			t.Fatalf("random packet of %d bytes", len(packet))
		}
		if packet[0] >= 1 && packet[0] <= 4 {
			t.Fatalf("random packet starts with a WireGuard message type %d", packet[0])
		}
	}
	if !bytes.Equal(packets[4], initiation) {
		t.Fatal("the initiation is not sent last")
	}

	transport := make([]byte, 64)
	transport[0] = 4
	err = bind.Send([][]byte{transport}, endpoint, 0)
	if err != nil {
		t.Fatal(err)
	}
	packets = readTestPackets(t, server)
	if len(packets) != 1 || !bytes.Equal(packets[0], transport) {
		t.Fatalf("a transport packet brought noise: %d packets", len(packets))
	}
}
