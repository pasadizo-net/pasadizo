package icmptunnel

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"sync"
	"time"
)

// DialCarrier opens a carrier towards the server whose received tunnel
// packets go to handler, and returns the ICMP identifiers to send on.
type DialCarrier func(ctx context.Context, handler Handler) (Carrier, []uint16, error)

// Client keeps one session to a server and opens streams in it.
type Client struct {
	config Config
	keys   *keyring
	server netip.Addr
	dial   DialCarrier

	access  sync.Mutex
	session *Session
	closed  bool
}

func NewClient(config Config, server netip.Addr, dial DialCarrier) (*Client, error) {
	err := config.normalize()
	if err != nil {
		return nil, err
	}
	keys, err := newKeyring(config.Password)
	if err != nil {
		return nil, err
	}
	return &Client{config: config, keys: keys, server: server, dial: dial}, nil
}

// OpenStream opens a stream, in a new session when the last one ended. It
// waits until the server answered the session, so that an unreachable
// server fails the dial.
func (c *Client) OpenStream(ctx context.Context) (*Stream, error) {
	session, err := c.getSession(ctx)
	if err != nil {
		return nil, err
	}
	err = session.WaitReady(ctx)
	if err != nil {
		return nil, err
	}
	return session.OpenStream()
}

func (c *Client) getSession(ctx context.Context) (*Session, error) {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		return nil, ErrSessionDone
	}
	if c.session != nil && !c.session.IsClosed() {
		return c.session, nil
	}
	var random [8]byte
	rand.Read(random[:])
	sid := binary.BigEndian.Uint64(random[:])
	c2s, s2c, err := c.keys.sessionKeys(sid)
	if err != nil {
		return nil, err
	}
	session := newSession(&c.config, c.keys, true, sid, c2s, s2c, time.Now())
	session.peer = c.server
	carrier, idents, err := c.dial(ctx, func(packet []byte, ident uint16, from netip.Addr) {
		packetSID, pn, ok := c.keys.unmask(packet)
		if ok && packetSID == sid {
			session.input(pn, packet, ident, from)
		}
	})
	if err != nil {
		return nil, err
	}
	session.carrier = carrier
	session.idents = idents
	session.helloPending = true
	session.start()
	c.session = session
	return session, nil
}

// Reset ends the current session; the next stream opens a new one.
func (c *Client) Reset() {
	c.access.Lock()
	session := c.session
	c.session = nil
	c.access.Unlock()
	if session != nil {
		session.Close()
	}
}

func (c *Client) Close() error {
	c.access.Lock()
	c.closed = true
	c.access.Unlock()
	c.Reset()
	return nil
}
