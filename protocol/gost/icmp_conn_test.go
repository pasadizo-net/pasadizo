package gost

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// echoNode answers each echo request the way a gost icmp node and the node's
// kernel both do: the kernel echoes the data back unchanged, and gost answers
// with the ack flag set. A reply for another session is also delivered.
type echoNode struct {
	net.PacketConn
	replies [][]byte
}

func (n *echoNode) WriteTo(packet []byte, addr net.Addr) (int, error) {
	message, err := icmp.ParseMessage(1, packet)
	if err != nil {
		return 0, err
	}
	echo := message.Body.(*icmp.Echo)
	reply := func(id int, data []byte) []byte {
		b, _ := (&icmp.Message{Type: ipv4.ICMPTypeEchoReply, Body: &icmp.Echo{ID: id, Seq: echo.Seq, Data: data}}).Marshal(nil)
		return b
	}
	acked := append([]byte(nil), echo.Data...)
	binary.BigEndian.PutUint16(acked[4:], icmpFlagAck)
	n.replies = append(n.replies, reply(echo.ID, echo.Data), reply(echo.ID+1, acked), reply(echo.ID, acked))
	return len(packet), nil
}

func (n *echoNode) ReadFrom(p []byte) (int, net.Addr, error) {
	reply := n.replies[0]
	n.replies = n.replies[1:]
	return copy(p, reply), &net.IPAddr{IP: net.IPv4(192, 0, 2, 1)}, nil
}

func TestICMPClientConn(t *testing.T) {
	node := &echoNode{}
	conn := newICMPClientConn(node, 4242)
	payload := []byte("quic datagram")
	n, err := conn.WriteTo(payload, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4242})
	require.NoError(t, err)
	require.Equal(t, len(payload), n)

	buffer := make([]byte, 1500)
	n, addr, err := conn.ReadFrom(buffer)
	require.NoError(t, err)
	// The kernel's echo and the reply for another session are skipped.
	require.Empty(t, node.replies)
	require.Equal(t, payload, buffer[:n])
	require.Equal(t, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4242}, addr)
}

// capturingConn keeps the last packet written to it.
type capturingConn struct {
	net.PacketConn
	packet []byte
}

func (c *capturingConn) WriteTo(packet []byte, _ net.Addr) (int, error) {
	c.packet = append(c.packet[:0], packet...)
	return len(packet), nil
}

// The echo request built by hand is the one x/net/icmp marshals, checksum
// included.
func TestICMPClientConnWritesEcho(t *testing.T) {
	capture := &capturingConn{}
	conn := newICMPClientConn(capture, 4242)
	for _, payload := range [][]byte{[]byte("odd quic datagram"), []byte("even datagram!"), nil} {
		_, err := conn.WriteTo(payload, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4242})
		require.NoError(t, err)
		data := make([]byte, icmpHeaderLen+len(payload))
		binary.BigEndian.PutUint32(data, icmpMagic)
		binary.BigEndian.PutUint16(data[8:], uint16(len(payload)))
		copy(data[icmpHeaderLen:], payload)
		expected, err := (&icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{
			ID: 4242, Seq: int(conn.sequence.Load()), Data: data,
		}}).Marshal(nil)
		require.NoError(t, err)
		require.Equal(t, expected, capture.packet)
	}
}

// replayConn returns the same packets over and over, as a busy raw socket
// that sees other ICMP traffic of the host besides the session's replies.
type replayConn struct {
	net.PacketConn
	packets [][]byte
	next    int
	addr    net.Addr
}

func (c *replayConn) ReadFrom(p []byte) (int, net.Addr, error) {
	packet := c.packets[c.next%len(c.packets)]
	c.next++
	return copy(p, packet), c.addr, nil
}

func ackedReply(t testing.TB, id int, payload []byte) []byte {
	t.Helper()
	data := make([]byte, icmpHeaderLen+len(payload))
	binary.BigEndian.PutUint32(data, icmpMagic)
	binary.BigEndian.PutUint16(data[4:], icmpFlagAck)
	binary.BigEndian.PutUint16(data[8:], uint16(len(payload)))
	copy(data[icmpHeaderLen:], payload)
	packet, err := (&icmp.Message{Type: ipv4.ICMPTypeEchoReply, Body: &icmp.Echo{ID: id, Seq: 1, Data: data}}).Marshal(nil)
	require.NoError(t, err)
	return packet
}

func TestICMPClientConnSkipsOtherICMP(t *testing.T) {
	unreachable, err := (&icmp.Message{Type: ipv4.ICMPTypeDestinationUnreachable, Body: &icmp.DstUnreach{Data: make([]byte, 28)}}).Marshal(nil)
	require.NoError(t, err)
	payload := []byte("quic datagram")
	conn := newICMPClientConn(&replayConn{
		packets: [][]byte{unreachable, {0, 0}, ackedReply(t, 4242, payload)},
		addr:    &net.IPAddr{IP: net.IPv4(192, 0, 2, 1)},
	}, 4242)
	buffer := make([]byte, 1500)
	for range 2 {
		n, addr, err := conn.ReadFrom(buffer)
		require.NoError(t, err)
		require.Equal(t, payload, buffer[:n])
		require.Equal(t, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4242}, addr)
	}
}

func BenchmarkICMPClientConnReadFrom(b *testing.B) {
	conn := newICMPClientConn(&replayConn{
		packets: [][]byte{ackedReply(b, 4242, make([]byte, 1200))},
		addr:    &net.IPAddr{IP: net.IPv4(192, 0, 2, 1)},
	}, 4242)
	buffer := make([]byte, 1500)
	b.ReportAllocs()
	for b.Loop() {
		_, _, _ = conn.ReadFrom(buffer)
	}
}
