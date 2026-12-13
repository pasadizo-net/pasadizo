package dnstunnel

import (
	"bytes"
	"crypto/rand"
	mrand "math/rand/v2"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestUpstreamRecords(t *testing.T) {
	id := newClientID()
	packet := []byte("supercalifragilisticexpialidocious")
	payload := appendPadding(id[:], numPadding)
	payload = appendUpPacket(payload, packet)
	payload = appendUpFragment(payload, fragment{id: 7, offset: 10, total: 300, data: []byte("fragment")})
	var packets [][]byte
	var fragments []fragment
	parsed, err := parseUpstream(payload, func(p []byte) {
		packets = append(packets, bytes.Clone(p))
	}, func(f fragment) {
		fragments = append(fragments, f)
	})
	require.NoError(t, err)
	require.Equal(t, id, parsed)
	require.Equal(t, [][]byte{packet}, packets)
	require.Equal(t, []fragment{{id: 7, offset: 10, total: 300, data: []byte("fragment")}}, fragments)

	// A dnstt query: client ID, padding, one packet.
	dnstt := append(append(id[:], 0xe3, 1, 2, 3, byte(len(packet))), packet...)
	packets = nil
	_, err = parseUpstream(dnstt, func(p []byte) { packets = append(packets, p) }, nil)
	require.NoError(t, err)
	require.Equal(t, [][]byte{packet}, packets)

	for _, bad := range [][]byte{id[:4], append(id[:], 10, 1), append(id[:], 0xef), append(id[:], 0xf0, 0, 1), append(id[:], 0xff)} {
		_, err = parseUpstream(bad, func([]byte) {}, func(fragment) {})
		require.Error(t, err, "%x", bad)
	}
}

func TestDownstreamRecords(t *testing.T) {
	first := bytes.Repeat([]byte{1}, 900)
	payload := appendDownPacket(nil, first)
	payload = appendDownPacket(payload, nil)
	payload = appendDownFragment(payload, fragment{id: 1, offset: 0, total: 1000, data: []byte("abc")})
	var packets [][]byte
	var fragments []fragment
	err := parseDownstream(payload, func(p []byte) {
		packets = append(packets, bytes.Clone(p))
	}, func(f fragment) {
		fragments = append(fragments, f)
	})
	require.NoError(t, err)
	require.Equal(t, [][]byte{first, {}}, packets)
	require.Equal(t, []fragment{{id: 1, offset: 0, total: 1000, data: []byte("abc")}}, fragments)
	require.Error(t, parseDownstream([]byte{0, 5, 1}, func([]byte) {}, func(fragment) {}))
	require.Error(t, parseDownstream([]byte{0x80, 5, 0, 1}, func([]byte) {}, func(fragment) {}))
}

func TestFragmentsReassemble(t *testing.T) {
	packet := make([]byte, 1000)
	_, _ = rand.Read(packet)
	var s splitter
	s.start(packet, 42)
	var fragments []fragment
	for s.active() {
		// Each message has a different room, as answers of mixed types do.
		fragments = append(fragments, s.next(20+mrand.IntN(200)))
	}
	require.Greater(t, len(fragments), 4)
	mrand.Shuffle(len(fragments), func(i, j int) { fragments[i], fragments[j] = fragments[j], fragments[i] })
	r := newReassembler()
	id := newClientID()
	now := time.Now()
	for i, f := range fragments {
		complete := r.add(id, f, now)
		if i == 1 {
			// A duplicate changes nothing.
			require.Nil(t, r.add(id, fragments[0], now))
		}
		if i < len(fragments)-1 {
			require.Nil(t, complete)
		} else {
			require.Equal(t, packet, complete)
		}
	}
	require.Empty(t, r.partial)

	// A packet with a lost fragment expires.
	s.start(packet, 43)
	r.add(id, s.next(100), now)
	require.Len(t, r.partial, 1)
	r.expire(now.Add(reassemblyTimeout + time.Second))
	require.Empty(t, r.partial)

	// The same fragment ID from another client is another packet.
	s.start(packet, 44)
	f := s.next(600)
	r.add(id, f, now)
	require.Nil(t, r.add(newClientID(), s.next(600), now))
	require.Len(t, r.partial, 2)
}

func TestClientIDAddr(t *testing.T) {
	id := newClientID()
	parsed, ok := clientIDFromAddr(id.addr())
	require.True(t, ok)
	require.Equal(t, id, parsed)
	_, ok = clientIDFromAddr(tunnelAddr)
	require.False(t, ok)
}
