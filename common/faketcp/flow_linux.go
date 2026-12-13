package faketcp

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// windowBytes is the receive window each side announces. The peer of a
	// connection tracker may send at most this far beyond the last
	// acknowledgment it saw, so it is larger than what a fast path has in
	// flight.
	windowBytes = 8 << 20

	// flowIdleTimeout is how long a server keeps a connection that has
	// received nothing. It is longer than the idle timeout of Hysteria 2.
	flowIdleTimeout = 2 * time.Minute

	// rawBufferSize is the size of the buffer that reads from a raw socket:
	// generic receive offload can join segments into one of up to 64 KiB.
	rawBufferSize = 65536 + 256

	// socketBufferSize is the size of the receive and send buffers of the
	// raw sockets.
	socketBufferSize = 8 << 20
)

// flow is the state of one fake TCP connection: the numbers of the next
// segment the carrier sends, and what it has seen of the peer's.
type flow struct {
	local, remote netip.AddrPort
	timestamps    bool
	window        uint16
	maxDatagram   int
	// tsBase is the kernel socket's timestamp clock at start, the time
	// the TSval of a segment counts from.
	tsBase uint32
	start  time.Time

	// rcvNxt is the end of the furthest segment received, the acknowledgment
	// number of the next segment sent; tsRecent is the last TSval received.
	rcvNxt      atomic.Uint32
	tsRecent    atomic.Uint32
	lastReceive atomic.Int64

	// writeAccess orders the segments a flow sends: sndNxt and buffer
	// belong to it.
	writeAccess sync.Mutex
	sndNxt      uint32
	buffer      []byte
}

func newFlow(local, remote netip.AddrPort, state kernelState) *flow {
	f := &flow{
		local:       local,
		remote:      remote,
		timestamps:  state.timestamps,
		window:      uint16(min(0xffff, windowBytes>>state.rcvWscale)),
		maxDatagram: maxDatagram(remote.Addr(), state.timestamps),
		tsBase:      state.tsVal,
		start:       time.Now(),
		sndNxt:      state.sndNxt,
	}
	f.rcvNxt.Store(state.rcvNxt)
	f.lastReceive.Store(time.Now().UnixNano())
	f.buffer = make([]byte, outerMTU)
	return f
}

// observe records a segment received from the peer: the next acknowledgment
// number moves to its end when that is ahead, within twice the window, so
// that a stray segment far ahead cannot push it.
func (f *flow) observe(s *segment) {
	end := s.seq + uint32(len(s.payload))
	if s.flags&(flagSYN|flagFIN) != 0 {
		end++
	}
	for {
		current := f.rcvNxt.Load()
		if !seqAfter(end, current) || end-current > 2*windowBytes {
			break
		}
		if f.rcvNxt.CompareAndSwap(current, end) {
			break
		}
	}
	if s.hasTimestamp {
		f.tsRecent.Store(s.tsVal)
	}
	f.lastReceive.Store(time.Now().UnixNano())
}

// write sends datagram in one segment through send. A datagram too large
// for one packet of outerMTU, or one the kernel finds too large for the
// path, is dropped as such a path would drop it.
func (f *flow) write(datagram []byte, send func(segment []byte) error) error {
	if len(datagram) > f.maxDatagram {
		return nil
	}
	f.writeAccess.Lock()
	defer f.writeAccess.Unlock()
	header := segmentHeader{
		srcPort:    f.local.Port(),
		dstPort:    f.remote.Port(),
		seq:        f.sndNxt,
		ack:        f.rcvNxt.Load(),
		window:     f.window,
		timestamps: f.timestamps,
	}
	if f.timestamps {
		header.tsVal = f.tsBase + uint32(time.Since(f.start).Milliseconds())
		header.tsEcr = f.tsRecent.Load()
	}
	n := header.putDataSegment(f.buffer, datagram)
	tcpChecksum(f.buffer[:n], f.local.Addr(), f.remote.Addr())
	err := send(f.buffer[:n])
	if err != nil {
		if isMessageTooLong(err) {
			return nil
		}
		return err
	}
	f.sndNxt += uint32(n - header.headerLen())
	return nil
}
