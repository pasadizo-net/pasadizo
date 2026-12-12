package icmptunnel

import (
	"bytes"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRangeSet(t *testing.T) {
	var s rangeSet
	s.add(10, 20)
	s.add(30, 40)
	s.add(20, 25)
	require.Equal(t, rangeSet{{10, 25}, {30, 40}}, s)
	s.add(5, 31)
	require.Equal(t, rangeSet{{5, 40}}, s)
	s.add(50, 60)
	s.add(0, 1)
	require.Equal(t, rangeSet{{0, 1}, {5, 40}, {50, 60}}, s)
	require.True(t, s.contains(0))
	require.False(t, s.contains(1))
	require.True(t, s.contains(39))
	require.False(t, s.contains(40))
	require.True(t, s.covers(6, 40))
	require.False(t, s.covers(6, 41))

	s.remove(10, 20)
	require.Equal(t, rangeSet{{0, 1}, {5, 10}, {20, 40}, {50, 60}}, s)
	s.remove(0, 55)
	require.Equal(t, rangeSet{{55, 60}}, s)

	var gaps rangeSet
	rangeSet{{10, 20}, {30, 40}}.gaps(5, 45, func(lo, hi uint64) { gaps = append(gaps, rng{lo, hi}) })
	require.Equal(t, rangeSet{{5, 10}, {20, 30}, {40, 45}}, gaps)

	s = rangeSet{{0, 10}, {20, 30}}
	s.dropBelow(25)
	require.Equal(t, rangeSet{{25, 30}}, s)
	s = rangeSet{{0, 1}, {2, 3}, {4, 5}}
	s.keepLast(2)
	require.Equal(t, rangeSet{{2, 3}, {4, 5}}, s)
}

func TestAckFrame(t *testing.T) {
	ranges := rangeSet{{1, 3}, {5, 9}, {100, 101}}
	frame := appendAck(nil, ranges, 1234, maxAckRanges)
	r := reader{b: frame[1:]}
	delay, got := readAck(&r, nil)
	require.NoError(t, r.err)
	require.Empty(t, r.b)
	require.Equal(t, uint64(1234), delay)
	require.Equal(t, rangeSet{{100, 101}, {5, 9}, {1, 3}}, got)

	frame = appendAck(nil, ranges, 0, 2)
	r = reader{b: frame[1:]}
	_, got = readAck(&r, nil)
	require.Equal(t, rangeSet{{100, 101}, {5, 9}}, got)

	for _, bad := range [][]byte{
		{5, 0, 1, 7},       // first range longer than largest+1
		{5, 0, 2, 1, 6, 1}, // gap wraps below zero
		{5, 0, 2, 1, 0, 1}, // zero gap
		{5, 0, 0, 1},       // no range
		{5, 0, 99, 1},      // too many ranges
		{0x80, 0x80, 0x80}, // truncated varint
	} {
		r = reader{b: bad}
		readAck(&r, nil)
		require.Error(t, r.err, "%x", bad)
	}
}

func TestSealOpen(t *testing.T) {
	keys, err := newKeyring("password")
	require.NoError(t, err)
	c2s, s2c, err := keys.sessionKeys(42)
	require.NoError(t, err)
	plaintext := []byte("some frames")
	buf := make([]byte, 200)
	packet := keys.seal(buf, c2s, 42, 7, plaintext)
	require.Len(t, packet, len(plaintext)+overhead)

	sid, pn, ok := keys.unmask(packet)
	require.True(t, ok)
	require.Equal(t, uint64(42), sid)
	require.Equal(t, uint64(7), pn)
	got, err := open(nil, c2s, sid, pn, packet)
	require.NoError(t, err)
	require.Equal(t, plaintext, got)

	// The other direction's key, another password or one flipped bit fail.
	_, err = open(nil, s2c, sid, pn, packet)
	require.Error(t, err)
	other, err := newKeyring("other")
	require.NoError(t, err)
	otherSID, otherPN, _ := other.unmask(packet)
	require.False(t, otherSID == 42 && otherPN == 7)
	packet[len(packet)-1] ^= 1
	_, err = open(nil, c2s, sid, pn, packet)
	require.Error(t, err)

	// Two packets of a session share no header byte in clear.
	a := keys.seal(make([]byte, 200), c2s, 42, 8, plaintext)
	b := keys.seal(make([]byte, 200), c2s, 42, 9, plaintext)
	require.False(t, bytes.Equal(a[:8], b[:8]))
	_, _, ok = keys.unmask(make([]byte, overhead-1))
	require.False(t, ok)
}

func TestFECRebuild(t *testing.T) {
	now := time.Now()
	tx := newFECSender(true, 600)
	tx.loss = 0.05 // k = 4
	plaintexts := [][]byte{[]byte("first packet"), []byte("second, a bit longer"), {}, []byte("fourth")}
	full := false
	for i, p := range plaintexts {
		var added bool
		full, added = tx.add(uint64(10+i), p)
		require.True(t, added)
	}
	require.True(t, full)
	frame := tx.appendParity(nil)
	require.Equal(t, 0, tx.count)

	for missing := range plaintexts {
		var rx fecReceiver
		rx.keepUntil = now.Add(time.Minute)
		received := map[uint64]bool{}
		for i, p := range plaintexts {
			if i == missing {
				continue
			}
			received[uint64(10+i)] = true
			rx.keep(uint64(10+i), p, now)
		}
		r := reader{b: frame[1:]}
		pn, got, ok := rx.rebuild(&r, func(pn uint64) bool { return received[pn] }, now)
		require.True(t, ok)
		require.Equal(t, uint64(10+missing), pn)
		require.Equal(t, plaintexts[missing], got)
	}

	// Two losses in a group cannot be repaired.
	var rx fecReceiver
	rx.keepUntil = now.Add(time.Minute)
	rx.keep(10, plaintexts[0], now)
	rx.keep(11, plaintexts[1], now)
	r := reader{b: frame[1:]}
	_, _, ok := rx.rebuild(&r, func(pn uint64) bool { return pn < 12 }, now)
	require.False(t, ok)

	// A group spans at most fecMaxK packet numbers.
	tx.add(100, []byte("a"))
	full, added := tx.add(100+fecMaxK, []byte("b"))
	require.True(t, full)
	require.False(t, added)
}

func TestFECGate(t *testing.T) {
	now := time.Now()
	f := newFECSender(true, 600)
	require.False(t, f.step(now))
	for range 200 {
		f.onLost()
	}
	require.True(t, f.step(now))
	for range 3000 {
		f.onAcked()
	}
	// The decision holds for the dwell time.
	require.True(t, f.step(now.Add(time.Second)))
	require.False(t, f.step(now.Add(3*time.Second)))
	off := newFECSender(false, 600)
	require.False(t, off.step(now))
}

func TestPacer(t *testing.T) {
	now := time.Now()
	p := newPacer(25e6, now)
	start := p.rate
	// The sender is limited and the round trip stays flat: the rate grows.
	for range 20 {
		now = now.Add(pacerTick)
		p.sample(80*time.Millisecond, now)
		p.limited = true
		p.tick(now)
	}
	require.Greater(t, p.rate, start*5)
	grown := p.rate
	// A queue builds: the rate falls, and never below the floor. (After
	// pacerMinRTTLife the higher round trip becomes the new base.)
	for range 150 {
		now = now.Add(pacerTick)
		p.sample(200*time.Millisecond, now)
		p.limited = true
		p.tick(now)
	}
	require.Less(t, p.rate, grown)
	require.Equal(t, p.minRate, p.rate)
	// Never above the cap.
	q := newPacer(2e6, now)
	for range 100 {
		now = now.Add(pacerTick)
		q.sample(50*time.Millisecond, now)
		q.limited = true
		q.tick(now)
	}
	require.Equal(t, 2e6, q.rate)
}

func TestLimiter(t *testing.T) {
	now := time.Now()
	l := NewLimiter(1e6)
	_, ok := l.take(64<<10, now)
	require.False(t, ok)
	wait, ok := l.take(1000, now.Add(10*time.Millisecond))
	require.True(t, ok, "%v", wait)
	wait, ok = l.take(1e5, now.Add(10*time.Millisecond))
	require.False(t, ok)
	require.Greater(t, wait, 50*time.Millisecond)
	var none *Limiter
	_, ok = none.take(1<<30, now)
	require.True(t, ok)
}
