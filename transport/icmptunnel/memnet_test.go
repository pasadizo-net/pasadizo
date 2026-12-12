package icmptunnel

import (
	"context"
	"math/rand/v2"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// memLink is one direction of an emulated line: a bottleneck queue at rate,
// then a fixed delay, with random or bursty (Gilbert-Elliott) loss.
type memLink struct {
	access   sync.Mutex
	rate     float64 // bytes per second; 0 is unlimited
	delay    time.Duration
	maxQueue time.Duration
	loss     float64 // in the good state
	burstP   float64 // good to bad
	burstR   float64 // bad to good
	badLoss  float64
	bad      bool
	free     time.Time
	random   *rand.Rand
	sent     atomic.Int64
	dropped  atomic.Int64
}

func (l *memLink) admit(size int, now time.Time) (time.Time, bool) {
	l.access.Lock()
	defer l.access.Unlock()
	l.sent.Add(1)
	if l.burstP > 0 {
		if l.bad {
			if l.random.Float64() < l.burstR {
				l.bad = false
			}
		} else if l.random.Float64() < l.burstP {
			l.bad = true
		}
	}
	loss := l.loss
	if l.bad {
		loss = l.badLoss
	}
	if loss > 0 && l.random.Float64() < loss {
		l.dropped.Add(1)
		return time.Time{}, false
	}
	at := now
	if l.rate > 0 {
		start := l.free
		if start.Before(now) {
			start = now
		}
		if l.maxQueue > 0 && start.Sub(now) > l.maxQueue {
			l.dropped.Add(1)
			return time.Time{}, false
		}
		l.free = start.Add(time.Duration(float64(size) / l.rate * float64(time.Second)))
		at = l.free
	}
	return at.Add(l.delay), true
}

// memNet joins one client and one server carrier.
type memNet struct {
	up, down      *memLink
	clientAddr    netip.Addr
	serverAddr    netip.Addr
	clientHandler atomic.Pointer[Handler]
	serverHandler atomic.Pointer[Handler]
	closed        atomic.Bool
}

func newMemNet(up, down *memLink) *memNet {
	if up.random == nil {
		up.random = rand.New(rand.NewPCG(1, 2))
	}
	if down.random == nil {
		down.random = rand.New(rand.NewPCG(3, 4))
	}
	return &memNet{
		up:         up,
		down:       down,
		clientAddr: netip.MustParseAddr("10.0.0.2"),
		serverAddr: netip.MustParseAddr("10.0.0.1"),
	}
}

type memCarrier struct {
	net    *memNet
	client bool
}

func (c *memCarrier) WritePackets(packets []OutPacket) error {
	now := time.Now()
	link, handler, from := c.net.down, &c.net.clientHandler, c.net.serverAddr
	if c.client {
		link, handler, from = c.net.up, &c.net.serverHandler, c.net.clientAddr
	}
	for _, p := range packets {
		at, ok := link.admit(len(p.Data)-Headroom+wireOverhead, now)
		if !ok {
			continue
		}
		data := append([]byte(nil), p.Data[Headroom:]...)
		ident := p.Ident
		time.AfterFunc(time.Until(at), func() {
			if h := handler.Load(); h != nil && !c.net.closed.Load() {
				(*h)(data, ident, from)
			}
		})
	}
	return nil
}

func (c *memCarrier) Close() error {
	return nil
}

func (n *memNet) dialer() DialCarrier {
	return func(ctx context.Context, handler Handler) (Carrier, []uint16, error) {
		n.clientHandler.Store(&handler)
		return &memCarrier{net: n, client: true}, []uint16{100, 101, 102, 103}, nil
	}
}
