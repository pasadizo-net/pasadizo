package icmptunnel

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// startPair runs a server that echoes every stream, and a client, over net.
func startPair(t *testing.T, n *memNet, fec bool, maxRate float64) *Client {
	t.Helper()
	config := Config{Password: "secret", FEC: fec, MaxRate: maxRate}
	server, err := NewServer(config, func(st *Stream) {
		defer st.Close()
		_, _ = io.Copy(st, st)
		st.CloseWrite()
	})
	require.NoError(t, err)
	server.Start(&memCarrier{net: n}, nil)
	handler := Handler(server.Input)
	n.serverHandler.Store(&handler)
	client, err := NewClient(config, n.serverAddr, n.dialer())
	require.NoError(t, err)
	t.Cleanup(func() {
		client.Close()
		server.Close()
		n.closed.Store(true)
	})
	return client
}

// echo sends size random bytes through an echoing stream and checks them.
func echo(t *testing.T, client *Client, size int) time.Duration {
	t.Helper()
	st, err := client.OpenStream(context.Background())
	require.NoError(t, err)
	defer st.Close()
	data := make([]byte, size)
	rand.Read(data)
	start := time.Now()
	errCh := make(chan error, 1)
	go func() {
		_, err := st.Write(data)
		if err == nil {
			err = st.CloseWrite()
		}
		errCh <- err
	}()
	st.SetReadDeadline(time.Now().Add(60 * time.Second))
	got, err := io.ReadAll(st)
	require.NoError(t, err)
	require.NoError(t, <-errCh)
	require.True(t, bytes.Equal(data, got), "echoed data differs: %d of %d bytes", len(got), len(data))
	return time.Since(start)
}

func TestEchoClean(t *testing.T) {
	n := newMemNet(&memLink{delay: 10 * time.Millisecond}, &memLink{delay: 10 * time.Millisecond})
	client := startPair(t, n, false, 0)
	echo(t, client, 1)
	echo(t, client, 2<<20)
}

func TestEchoRandomLoss(t *testing.T) {
	for _, fec := range []bool{false, true} {
		t.Run(map[bool]string{false: "fec-off", true: "fec-on"}[fec], func(t *testing.T) {
			n := newMemNet(
				&memLink{delay: 20 * time.Millisecond, loss: 0.05},
				&memLink{delay: 20 * time.Millisecond, loss: 0.05},
			)
			client := startPair(t, n, fec, 0)
			d := echo(t, client, 2<<20)
			t.Logf("2 MiB echo with 5 %% loss each way: %v, %d of %d packets dropped", d, n.up.dropped.Load()+n.down.dropped.Load(), n.up.sent.Load()+n.down.sent.Load())
		})
	}
}

func TestEchoBurstLoss(t *testing.T) {
	for _, fec := range []bool{false, true} {
		t.Run(map[bool]string{false: "fec-off", true: "fec-on"}[fec], func(t *testing.T) {
			burst := func() *memLink {
				return &memLink{delay: 40 * time.Millisecond, loss: 0.01, burstP: 0.01, burstR: 0.3, badLoss: 0.6}
			}
			n := newMemNet(burst(), burst())
			client := startPair(t, n, fec, 0)
			d := echo(t, client, 2<<20)
			t.Logf("2 MiB echo with burst loss: %v", d)
		})
	}
}

func TestPacerFollowsBottleneck(t *testing.T) {
	// A 4 MB/s bottleneck with a 200 ms queue: a pacer that ignored delay
	// would fill the queue and lose packets at its tail.
	link := func() *memLink {
		return &memLink{rate: 4e6, delay: 20 * time.Millisecond, maxQueue: 200 * time.Millisecond}
	}
	n := newMemNet(link(), link())
	client := startPair(t, n, false, 0)
	d := echo(t, client, 8<<20)
	rate := float64(8<<20) / d.Seconds()
	t.Logf("8 MiB echo through 4 MB/s: %v, %.2f MB/s, %d dropped of %d", d, rate/1e6, n.up.dropped.Load()+n.down.dropped.Load(), n.up.sent.Load()+n.down.sent.Load())
	require.Greater(t, rate, 2e6)
	require.Less(t, float64(n.up.dropped.Load()+n.down.dropped.Load()), 0.05*float64(n.up.sent.Load()+n.down.sent.Load()))
}

func TestRateCap(t *testing.T) {
	n := newMemNet(&memLink{delay: 5 * time.Millisecond}, &memLink{delay: 5 * time.Millisecond})
	client := startPair(t, n, false, 2e6)
	d := echo(t, client, 4<<20)
	rate := float64(4<<20) / d.Seconds()
	t.Logf("4 MiB echo capped at 2 MB/s: %v, %.2f MB/s", d, rate/1e6)
	require.Less(t, rate, 2.2e6)
}

func TestManyStreams(t *testing.T) {
	n := newMemNet(&memLink{delay: 10 * time.Millisecond, loss: 0.02}, &memLink{delay: 10 * time.Millisecond, loss: 0.02})
	client := startPair(t, n, true, 0)
	done := make(chan struct{})
	for range 32 {
		go func() {
			defer func() { done <- struct{}{} }()
			echo(t, client, 64<<10)
		}()
	}
	for range 32 {
		<-done
	}
	require.Eventually(t, func() bool {
		client.access.Lock()
		session := client.session
		client.access.Unlock()
		return session.NumStreams() == 0
	}, 5*time.Second, 50*time.Millisecond)
}

func TestServerRestartClosesClient(t *testing.T) {
	n := newMemNet(&memLink{delay: 5 * time.Millisecond}, &memLink{delay: 5 * time.Millisecond})
	client := startPair(t, n, false, 0)
	echo(t, client, 1000)
	client.access.Lock()
	first := client.session
	client.access.Unlock()

	// A new server with the same password, as after a restart.
	server, err := NewServer(Config{Password: "secret"}, func(st *Stream) {
		defer st.Close()
		_, _ = io.Copy(st, st)
	})
	require.NoError(t, err)
	server.Start(&memCarrier{net: n}, nil)
	defer server.Close()
	handler := Handler(server.Input)
	n.serverHandler.Store(&handler)

	first.access.Lock()
	first.pingPending = true
	first.access.Unlock()
	signal(first.wake)
	select {
	case <-first.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the client kept a session the server does not know")
	}
	echo(t, client, 1000)
}

func TestWrongPassword(t *testing.T) {
	n := newMemNet(&memLink{delay: time.Millisecond}, &memLink{delay: time.Millisecond})
	_ = startPair(t, n, false, 0)
	other, err := NewClient(Config{Password: "other", HandshakeTimeout: 300 * time.Millisecond}, n.serverAddr, n.dialer())
	require.NoError(t, err)
	defer other.Close()
	_, err = other.OpenStream(context.Background())
	require.ErrorContains(t, err, "no answer from the server")
}
