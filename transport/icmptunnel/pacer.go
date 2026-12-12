package icmptunnel

import (
	"sync"
	"time"
)

// pacer is a delay-based rate controller after WatTunnel's (cc.go). On the
// ICMP routes out of Iran random loss of 0.2 to 2 % says nothing about
// congestion, so loss never lowers the rate: every 50 ms the pacer compares
// the round trips of the interval with the lowest one seen, cuts the rate by
// 7 % when a queue builds and raises it by 10 % when the sender used what it
// had. A token bucket spreads the packets over time.
type pacer struct {
	rate, minRate, maxRate float64 // bytes per second
	tokens                 float64
	refilled               time.Time

	minRTT   time.Duration
	minRTTAt time.Time
	srtt     time.Duration
	rttvar   time.Duration
	latest   time.Duration

	tickAt  time.Time
	rttSum  time.Duration
	rttN    int
	limited bool // the sender had more to send than tokens or window allowed
	slack   time.Duration
}

const (
	pacerTick       = 50 * time.Millisecond
	pacerGrow       = 1.10
	pacerCut        = 0.93
	pacerMinRTTLife = 10 * time.Second
	defaultSlack    = 8 * time.Millisecond
	defaultInitRate = 1.5e6
	defaultMinRate  = 2e5
	// wireOverhead is what each tunnel packet adds on the wire: the IPv4 and
	// ICMP headers.
	wireOverhead = 20 + 8
)

func newPacer(maxRate float64, now time.Time) pacer {
	initRate := min(defaultInitRate, maxRate)
	return pacer{
		rate:     initRate,
		minRate:  min(defaultMinRate, maxRate),
		maxRate:  maxRate,
		refilled: now,
		tickAt:   now,
		slack:    defaultSlack,
	}
}

func (p *pacer) refill(now time.Time) {
	dt := now.Sub(p.refilled)
	if dt <= 0 {
		return
	}
	p.refilled = now
	p.tokens += p.rate * dt.Seconds()
	// A late wakeup may release 5 ms of the rate at once, and never less
	// than a burst of 64 KiB.
	if burst := p.rate*0.005 + 64<<10; p.tokens > burst {
		p.tokens = burst
	}
}

// sample adds one round trip, measured from a newly acknowledged packet.
func (p *pacer) sample(rtt time.Duration, now time.Time) {
	if rtt <= 0 {
		return
	}
	p.latest = rtt
	if p.srtt == 0 {
		p.srtt, p.rttvar = rtt, rtt/2
	} else {
		d := p.srtt - rtt
		if d < 0 {
			d = -d
		}
		p.rttvar = (3*p.rttvar + d) / 4
		p.srtt = (7*p.srtt + rtt) / 8
	}
	if p.minRTT == 0 || rtt < p.minRTT || now.Sub(p.minRTTAt) > pacerMinRTTLife {
		p.minRTT, p.minRTTAt = rtt, now
	}
	p.rttSum += rtt
	p.rttN++
}

// tick adjusts the rate once per pacerTick.
func (p *pacer) tick(now time.Time) {
	if now.Sub(p.tickAt) < pacerTick {
		return
	}
	p.tickAt = now
	if p.rttN > 0 && p.minRTT > 0 {
		avg := p.rttSum / time.Duration(p.rttN)
		slack := max(p.slack, p.minRTT/8)
		if avg > p.minRTT+slack {
			p.rate = max(p.rate*pacerCut, p.minRate)
		} else if p.limited {
			p.rate = min(p.rate*pacerGrow, p.maxRate)
		}
	}
	p.rttSum, p.rttN, p.limited = 0, 0, false
}

// window is the most bytes in flight: two round trips at the current rate,
// plus 40 packets so that a slow start is never window-bound.
func (p *pacer) window(packetSize int) int {
	rtt := p.srtt
	if rtt == 0 {
		rtt = 100 * time.Millisecond
	}
	return int(p.rate*rtt.Seconds()*2) + 40*packetSize
}

// pto is how long a packet may stay unacknowledged when no later packet was
// acknowledged before it.
func (p *pacer) pto() time.Duration {
	if p.srtt == 0 {
		return time.Second
	}
	return max(3*p.srtt+4*p.rttvar, 120*time.Millisecond)
}

// lossTime is how long a packet may stay unacknowledged after a later one was.
func (p *pacer) lossTime() time.Duration {
	rtt := max(p.srtt, p.latest)
	if rtt == 0 {
		return time.Second
	}
	return rtt + rtt/4 + 3*time.Millisecond
}

// Limiter is a token bucket shared by every session of an inbound: the total
// rate cap that keeps an ICMP route under its reroute threshold.
type Limiter struct {
	access   sync.Mutex
	rate     float64
	tokens   float64
	refilled time.Time
}

// NewLimiter returns a limiter of rate bytes per second, or nil for none.
func NewLimiter(rate float64) *Limiter {
	if rate <= 0 {
		return nil
	}
	return &Limiter{rate: rate, refilled: time.Now()}
}

// take spends n bytes if the bucket holds them, and otherwise returns how long
// until it does.
func (l *Limiter) take(n int, now time.Time) (time.Duration, bool) {
	if l == nil {
		return 0, true
	}
	l.access.Lock()
	defer l.access.Unlock()
	if dt := now.Sub(l.refilled); dt > 0 {
		l.tokens = min(l.tokens+l.rate*dt.Seconds(), l.rate*0.005+64<<10)
		l.refilled = now
	}
	if l.tokens < float64(n) {
		return time.Duration((float64(n) - l.tokens) / l.rate * float64(time.Second)), false
	}
	l.tokens -= float64(n)
	return 0, true
}
