package hysteria2

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/pasadizo-net/pasadizo/adapter"

	"github.com/stretchr/testify/require"
)

// lazyConn behaves as the stream of the Hysteria2 client: the first write
// sends the request, the first read waits for the answer.
type lazyConn struct {
	net.Conn
	answer   chan error
	access   sync.Mutex
	writes   int
	deadline time.Time
	reset    chan struct{}
}

func newLazyConn() *lazyConn {
	return &lazyConn{answer: make(chan error, 1), reset: make(chan struct{}, 4)}
}

func (c *lazyConn) Write(p []byte) (int, error) {
	c.access.Lock()
	c.writes++
	c.access.Unlock()
	return len(p), nil
}

func (c *lazyConn) Read(p []byte) (int, error) {
	for {
		c.access.Lock()
		deadline := c.deadline
		c.access.Unlock()
		var expired <-chan time.Time
		if !deadline.IsZero() {
			timer := time.NewTimer(time.Until(deadline))
			defer timer.Stop()
			expired = timer.C
		}
		select {
		case err := <-c.answer:
			return 0, err
		case <-expired:
			return 0, os.ErrDeadlineExceeded
		case <-c.reset:
		}
	}
}

func (c *lazyConn) SetDeadline(t time.Time) error {
	c.access.Lock()
	c.deadline = t
	c.access.Unlock()
	c.reset <- struct{}{}
	return nil
}

func TestConnectEagerly(t *testing.T) {
	t.Parallel()
	t.Run("success", func(t *testing.T) {
		t.Parallel()
		conn := newLazyConn()
		conn.answer <- nil
		require.NoError(t, connectEagerly(context.Background(), conn))
		require.Equal(t, 1, conn.writes)
		require.True(t, conn.deadline.IsZero(), "no deadline is left on an answered stream")
	})
	t.Run("server refused", func(t *testing.T) {
		t.Parallel()
		conn := newLazyConn()
		conn.answer <- errors.New("remote error: lookup a.invalid: no such host")
		err := connectEagerly(context.Background(), conn)
		require.Error(t, err)
		require.True(t, adapter.IsDestinationError(err))
		require.Contains(t, err.Error(), "no such host")
	})
	t.Run("stream error", func(t *testing.T) {
		t.Parallel()
		conn := newLazyConn()
		conn.answer <- errors.New("timeout: no recent network activity")
		err := connectEagerly(context.Background(), conn)
		require.Error(t, err)
		require.False(t, adapter.IsDestinationError(err))
	})
	t.Run("no answer before the deadline", func(t *testing.T) {
		t.Parallel()
		conn := newLazyConn()
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		start := time.Now()
		err := connectEagerly(ctx, conn)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Less(t, time.Since(start), time.Second)
		require.False(t, adapter.IsDestinationError(err))
	})
	t.Run("canceled", func(t *testing.T) {
		t.Parallel()
		conn := newLazyConn()
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(20*time.Millisecond, cancel)
		require.ErrorIs(t, connectEagerly(ctx, conn), context.Canceled)
	})
}
