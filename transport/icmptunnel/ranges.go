package icmptunnel

import "slices"

// rng is the half-open interval [lo, hi).
type rng struct {
	lo, hi uint64
}

// rangeSet is a sorted list of disjoint, non-adjacent intervals. It holds the
// packet numbers a peer received, the stream bytes a peer acknowledged and the
// stream bytes waiting to be sent again.
type rangeSet []rng

// add inserts [lo, hi) and merges it with its neighbours.
func (s *rangeSet) add(lo, hi uint64) {
	if lo >= hi {
		return
	}
	r := *s
	// The common case: the new interval extends or follows the last one.
	if n := len(r); n == 0 || lo > r[n-1].hi {
		*s = append(r, rng{lo, hi})
		return
	} else if lo >= r[n-1].lo {
		r[n-1].hi = max(r[n-1].hi, hi)
		return
	}
	// The first interval whose end reaches lo.
	i := 0
	for i < len(r) && r[i].hi < lo {
		i++
	}
	j := i
	for j < len(r) && r[j].lo <= hi {
		lo = min(lo, r[j].lo)
		hi = max(hi, r[j].hi)
		j++
	}
	if i == j {
		r = append(r, rng{})
		copy(r[i+1:], r[i:])
		r[i] = rng{lo, hi}
		*s = r
		return
	}
	r[i] = rng{lo, hi}
	*s = append(r[:i+1], r[j:]...)
}

// remove deletes [lo, hi).
func (s *rangeSet) remove(lo, hi uint64) {
	if lo >= hi {
		return
	}
	r := *s
	out := r[:0]
	var tail [2]rng
	for idx := 0; idx < len(r); idx++ {
		it := r[idx]
		if it.hi <= lo || it.lo >= hi {
			out = append(out, it)
			continue
		}
		n := 0
		if it.lo < lo {
			tail[n] = rng{it.lo, lo}
			n++
		}
		if it.hi > hi {
			tail[n] = rng{hi, it.hi}
			n++
		}
		if n == 2 {
			// The removed interval sits inside one range: split it. out
			// shares r's array and has not passed idx, so the rest is
			// shifted right by one.
			r = append(r, rng{})
			copy(r[idx+2:], r[idx+1:])
			r[idx] = tail[0]
			r[idx+1] = tail[1]
			*s = r
			return
		}
		out = append(out, tail[:n]...)
	}
	*s = out
}

// contains reports whether x is in the set.
func (s rangeSet) contains(x uint64) bool {
	for _, r := range slices.Backward(s) {
		if x >= r.hi {
			return false
		}
		if x >= r.lo {
			return true
		}
	}
	return false
}

// covers reports whether [lo, hi) is wholly in the set.
func (s rangeSet) covers(lo, hi uint64) bool {
	for _, r := range slices.Backward(s) {
		if lo >= r.lo {
			return hi <= r.hi
		}
	}
	return false
}

// keepLast drops the oldest intervals so that at most n remain.
func (s *rangeSet) keepLast(n int) {
	if len(*s) > n {
		r := *s
		copy(r, r[len(r)-n:])
		*s = r[:n]
	}
}

// dropBelow removes everything under x.
func (s *rangeSet) dropBelow(x uint64) {
	r := *s
	i := 0
	for i < len(r) && r[i].hi <= x {
		i++
	}
	if i > 0 {
		r = append(r[:0], r[i:]...)
	}
	if len(r) > 0 && r[0].lo < x {
		r[0].lo = x
	}
	*s = r
}

// gaps calls fn for each part of [lo, hi) that is not in the set, lowest
// first.
func (s rangeSet) gaps(lo, hi uint64, fn func(lo, hi uint64)) {
	for _, r := range s {
		if lo >= hi {
			return
		}
		if r.hi <= lo {
			continue
		}
		if r.lo >= hi {
			break
		}
		if r.lo > lo {
			fn(lo, r.lo)
		}
		lo = r.hi
	}
	if lo < hi {
		fn(lo, hi)
	}
}
