package v2rayxhttp

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

// clientConn is the client side of a session. Read reads the response of the
// GET request. Write appends to a buffer of at most one post, and the upload
// loop sends the buffer as numbered POST requests.
type clientConn struct {
	client    *Client
	ctx       context.Context
	cancel    context.CancelFunc
	sessionID string
	maxPost   int

	downloadReady chan struct{}
	downloadBody  io.ReadCloser
	downloadErr   error

	access sync.Mutex
	// buffer holds the bytes written and not yet taken by the upload loop.
	buffer      []byte
	writeClosed bool
	// acked is the number of the first post without a response, and sent is
	// the number of the next post.
	acked    uint64
	sent     uint64
	finished map[uint64]struct{}
	err      error
	// changed is closed and replaced each time the state above changes.
	changed chan struct{}

	closeOnce    sync.Once
	shutdownOnce sync.Once
	done         chan struct{}
}

func newClientConn(client *Client, ctx context.Context, cancel context.CancelFunc, sessionID string) *clientConn {
	return &clientConn{
		client:        client,
		ctx:           ctx,
		cancel:        cancel,
		sessionID:     sessionID,
		maxPost:       randomIn(client.config.maxEachPostBytes),
		downloadReady: make(chan struct{}),
		finished:      make(map[uint64]struct{}),
		changed:       make(chan struct{}),
		done:          make(chan struct{}),
	}
}

func (c *clientConn) notifyLocked() {
	close(c.changed)
	c.changed = make(chan struct{})
}

func (c *clientConn) download(request *http.Request) {
	response, err := c.client.transport.Load().RoundTrip(request)
	if err == nil && response.StatusCode != http.StatusOK {
		response.Body.Close()
		err = E.New("unexpected status: ", response.Status)
	}
	if err != nil {
		c.downloadErr = err
		close(c.downloadReady)
		c.shutdown(err)
		return
	}
	c.downloadBody = response.Body
	close(c.downloadReady)
	select {
	case <-c.done:
		response.Body.Close()
	default:
	}
}

func (c *clientConn) Read(b []byte) (n int, err error) {
	select {
	case <-c.downloadReady:
	case <-c.done:
		return 0, c.closeError()
	}
	if c.downloadErr != nil {
		return 0, c.downloadErr
	}
	n, err = c.downloadBody.Read(b)
	if err != nil {
		select {
		case <-c.done:
			err = c.closeError()
		default:
			// The server ended the session, so later posts have no reader.
			c.shutdown(err)
		}
	}
	return
}

// Write returns when the upload loop has room for b, not when the server has
// it: a full buffer blocks the writer, which is the back-pressure of the
// uplink.
func (c *clientConn) Write(b []byte) (n int, err error) {
	for len(b) > 0 {
		c.access.Lock()
		if c.err != nil || c.writeClosed {
			err = c.err
			c.access.Unlock()
			if err == nil {
				err = net.ErrClosed
			} else if err == io.EOF {
				// The server ended the session.
				err = io.ErrClosedPipe
			}
			return n, err
		}
		if room := c.maxPost - len(c.buffer); room > 0 {
			size := min(room, len(b))
			c.buffer = append(c.buffer, b[:size]...)
			b = b[size:]
			n += size
			c.notifyLocked()
			c.access.Unlock()
			continue
		}
		changed := c.changed
		c.access.Unlock()
		select {
		case <-changed:
		case <-c.done:
		}
	}
	return n, nil
}

// upload sends the buffer as posts until the connection is closed and the
// buffer is empty.
func (c *clientConn) upload() {
	interval := c.client.config.minPostsIntervalMs
	var lastPost time.Time
	for {
		// Wait for the window first, so that the writes made in the meantime
		// go into one post.
		c.access.Lock()
		for c.err == nil && c.sent-c.acked >= uploadWindow {
			c.waitLocked()
		}
		failed := c.err != nil
		c.access.Unlock()
		if failed {
			return
		}
		if interval.From > 0 {
			wait := time.Duration(randomIn(interval))*time.Millisecond - time.Since(lastPost)
			if wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-timer.C:
				case <-c.done:
					timer.Stop()
					return
				}
			}
		}
		c.access.Lock()
		for c.err == nil && len(c.buffer) == 0 && !c.writeClosed {
			c.waitLocked()
		}
		if c.err != nil {
			c.access.Unlock()
			return
		}
		if len(c.buffer) == 0 {
			// Closed, and every byte is in a post. Wait for the responses.
			for c.err == nil && c.acked < c.sent {
				c.waitLocked()
			}
			c.access.Unlock()
			c.shutdown(net.ErrClosed)
			return
		}
		payload := c.buffer
		c.buffer = nil
		seq := c.sent
		c.sent++
		c.notifyLocked()
		c.access.Unlock()
		lastPost = time.Now()
		go c.post(seq, payload)
	}
}

// waitLocked waits for a change of the state. The caller holds c.access.
func (c *clientConn) waitLocked() {
	changed := c.changed
	c.access.Unlock()
	select {
	case <-changed:
	case <-c.done:
	}
	c.access.Lock()
}

func (c *clientConn) post(seq uint64, payload []byte) {
	err := c.client.post(c.ctx, c.sessionID, seq, payload)
	if err != nil {
		// A post that did not arrive leaves a hole in the stream that nothing
		// can fill, so the connection fails.
		c.shutdown(E.Cause(err, "post ", seq))
		return
	}
	c.access.Lock()
	c.finished[seq] = struct{}{}
	for {
		if _, loaded := c.finished[c.acked]; !loaded {
			break
		}
		delete(c.finished, c.acked)
		c.acked++
	}
	c.notifyLocked()
	c.access.Unlock()
}

// Close stops the writes. When bytes are written and not yet sent, the session
// stays open until their posts have a response, for at most closeLinger: Write
// returns before the bytes leave, and the server drops a session as soon as
// its GET request ends. A Read that waits for the server returns when the
// session ends.
func (c *clientConn) Close() error {
	c.closeOnce.Do(func() {
		c.access.Lock()
		c.writeClosed = true
		pending := c.err == nil && (len(c.buffer) > 0 || c.acked < c.sent)
		c.notifyLocked()
		c.access.Unlock()
		if !pending {
			c.shutdown(net.ErrClosed)
			return
		}
		timer := time.AfterFunc(closeLinger, func() {
			c.shutdown(net.ErrClosed)
		})
		context.AfterFunc(c.ctx, func() {
			timer.Stop()
		})
	})
	return nil
}

// shutdown ends the session: it cancels the GET request and every post.
func (c *clientConn) shutdown(err error) {
	c.shutdownOnce.Do(func() {
		if err == nil {
			err = net.ErrClosed
		}
		c.access.Lock()
		c.err = err
		c.buffer = nil
		c.access.Unlock()
		close(c.done)
		c.cancel()
		select {
		case <-c.downloadReady:
			if c.downloadBody != nil {
				c.downloadBody.Close()
			}
		default:
		}
		c.client.removeConn(c)
	})
}

func (c *clientConn) closeError() error {
	c.access.Lock()
	defer c.access.Unlock()
	if c.err != nil {
		return c.err
	}
	return net.ErrClosed
}

func (c *clientConn) LocalAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *clientConn) RemoteAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *clientConn) SetDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *clientConn) SetReadDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *clientConn) SetWriteDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *clientConn) NeedAdditionalReadDeadline() bool {
	return true
}
