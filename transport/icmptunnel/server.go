package icmptunnel

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"sync"
	"time"
)

const (
	// recentLife is how long a closed session's id is refused, longer than
	// a hello's allowed clock skew, so a replayed hello cannot reopen it.
	recentLife = 10 * time.Minute
	// newSessionRate bounds the key derivations an unknown session id costs.
	newSessionRate  = 64
	newSessionBurst = 256
)

// Server accepts the sessions of clients and hands each stream to a handler.
type Server struct {
	config  Config
	keys    *keyring
	carrier Carrier
	handler func(*Stream)
	// onSession is called with the address of each new session.
	onSession func(netip.Addr)

	access      sync.Mutex
	sessions    map[uint64]*Session
	recent      map[uint64]time.Time
	prunedAt    time.Time
	newTokens   float64
	newRefilled time.Time
	closed      bool
}

// NewServer returns a server; Start gives it the carrier it answers on.
func NewServer(config Config, handler func(*Stream)) (*Server, error) {
	err := config.normalize()
	if err != nil {
		return nil, err
	}
	keys, err := newKeyring(config.Password)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	return &Server{
		config:      config,
		keys:        keys,
		handler:     handler,
		sessions:    make(map[uint64]*Session),
		recent:      make(map[uint64]time.Time),
		prunedAt:    now,
		newTokens:   newSessionBurst,
		newRefilled: now,
	}, nil
}

// Start sets the carrier, and a function to call with the address of each
// new session. Input must not be called before.
func (srv *Server) Start(carrier Carrier, onSession func(netip.Addr)) {
	srv.carrier = carrier
	srv.onSession = onSession
}

// Close ends every session.
func (srv *Server) Close() error {
	srv.access.Lock()
	srv.closed = true
	sessions := make([]*Session, 0, len(srv.sessions))
	for _, s := range srv.sessions {
		sessions = append(sessions, s)
	}
	srv.access.Unlock()
	for _, s := range sessions {
		s.Close()
	}
	return nil
}

// PeerLanes returns the address of each live session with the identifiers
// it was heard on.
func (srv *Server) PeerLanes() map[netip.Addr][]uint16 {
	srv.access.Lock()
	sessions := make([]*Session, 0, len(srv.sessions))
	for _, s := range srv.sessions {
		sessions = append(sessions, s)
	}
	srv.access.Unlock()
	peers := make(map[netip.Addr][]uint16, len(sessions))
	for _, s := range sessions {
		s.access.Lock()
		if s.peer.IsValid() {
			peers[s.peer] = append(peers[s.peer], s.idents...)
		}
		s.access.Unlock()
	}
	return peers
}

// Input is the carrier's Handler.
func (srv *Server) Input(packet []byte, ident uint16, from netip.Addr) {
	sid, pn, ok := srv.keys.unmask(packet)
	if !ok {
		return
	}
	srv.access.Lock()
	s := srv.sessions[sid]
	srv.access.Unlock()
	if s != nil {
		s.input(pn, packet, ident, from)
		return
	}
	srv.open(sid, pn, packet, ident, from)
}

func (srv *Server) open(sid, pn uint64, packet []byte, ident uint16, from netip.Addr) {
	now := time.Now()
	srv.access.Lock()
	if srv.closed {
		srv.access.Unlock()
		return
	}
	srv.newTokens = min(srv.newTokens+now.Sub(srv.newRefilled).Seconds()*newSessionRate, newSessionBurst)
	srv.newRefilled = now
	if srv.newTokens < 1 {
		srv.access.Unlock()
		return
	}
	srv.newTokens--
	closedAt, recent := srv.recent[sid]
	srv.access.Unlock()

	c2s, s2c, err := srv.keys.sessionKeys(sid)
	if err != nil {
		return
	}
	var buf [MaxPayloadSize]byte
	plaintext, err := open(buf[:0], c2s, sid, pn, packet)
	if err != nil {
		return
	}
	r := reader{b: plaintext}
	if r.byte() != frameHello || r.byte() != protocolVersion {
		// A packet of a session this server does not know: it restarted,
		// or the session timed out. Tell the client at most once a second.
		if !recent || now.Sub(closedAt) > time.Second {
			srv.access.Lock()
			srv.recent[sid] = now
			srv.access.Unlock()
			srv.sendClose(sid, s2c, ident, from)
		}
		return
	}
	sent := time.Unix(int64(binary.BigEndian.Uint64(r.bytes(8))), 0)
	if r.err != nil || recent || now.Sub(sent).Abs() > helloMaxSkew {
		return
	}
	srv.access.Lock()
	if srv.closed {
		srv.access.Unlock()
		return
	}
	s := srv.sessions[sid]
	created := s == nil
	if created {
		s = newSession(&srv.config, srv.keys, false, sid, s2c, c2s, now)
		s.carrier = srv.carrier
		s.peer = from
		s.accept = srv.handler
		s.onClose = srv.remove
		srv.sessions[sid] = s
		s.start()
		srv.config.Logger.Debug("icmp-tunnel: new session from ", from)
	}
	srv.access.Unlock()
	if created && srv.onSession != nil {
		srv.onSession(from)
	}
	s.input(pn, packet, ident, from)
}

// sendClose answers a packet of an unknown session with CLOSE. Its packet
// number comes from the top of the space, where no session counts to, so the
// nonce is never one the session used.
func (srv *Server) sendClose(sid uint64, s2c cipher.AEAD, ident uint16, to netip.Addr) {
	var random [8]byte
	rand.Read(random[:])
	pn := binary.BigEndian.Uint64(random[:]) | 1<<63
	buf := make([]byte, Headroom+overhead+1)
	packet := srv.keys.seal(buf[Headroom:], s2c, sid, pn, []byte{frameClose})
	_ = srv.carrier.WritePackets([]OutPacket{{Data: buf[:Headroom+len(packet)], Addr: to, Ident: ident}})
}

func (srv *Server) remove(s *Session) {
	now := time.Now()
	srv.access.Lock()
	defer srv.access.Unlock()
	if srv.sessions[s.sid] == s {
		delete(srv.sessions, s.sid)
	}
	srv.recent[s.sid] = now
	if now.Sub(srv.prunedAt) > time.Minute {
		srv.prunedAt = now
		for sid, at := range srv.recent {
			if now.Sub(at) > recentLife {
				delete(srv.recent, sid)
			}
		}
	}
}
