package v2rayxhttp

import (
	"context"
	"io"
	"sync"

	E "github.com/sagernet/sing/common/exceptions"
)

var errDuplicatePost = E.New("duplicate post")

// uploadQueue puts the POST bodies of one session back in order.
//
// The idea is Xray-core's upload queue (transport/internet/splithttp): posts
// carry a sequence number, the reader takes them in order, and a session with
// too many posts waiting behind a missing one fails. This queue differs in how
// it limits memory: a post is admitted before its body is read, only when its
// sequence number is within maxBuffered of the next one to read, so a session
// never holds more than maxBuffered bodies.
type uploadQueue struct {
	maxBuffered int

	access   sync.Mutex
	next     uint64
	pending  map[uint64][]byte
	current  []byte
	err      error
	readable chan struct{}
	// advanced is closed and replaced each time next moves forward.
	advanced chan struct{}
	done     chan struct{}
}

func newUploadQueue(maxBuffered int) *uploadQueue {
	return &uploadQueue{
		maxBuffered: maxBuffered,
		pending:     make(map[uint64][]byte),
		readable:    make(chan struct{}, 1),
		advanced:    make(chan struct{}),
		done:        make(chan struct{}),
	}
}

// admit decides if the post with this sequence number may be read. It returns
// errDuplicatePost for a post the reader already has. When the reader is
// behind, it waits, which holds the client back. When the post is too far
// ahead of a post that never arrived, the session fails.
func (q *uploadQueue) admit(ctx context.Context, seq uint64) error {
	for {
		q.access.Lock()
		if q.err != nil {
			err := q.err
			q.access.Unlock()
			return err
		}
		if seq < q.next {
			q.access.Unlock()
			return errDuplicatePost
		}
		if _, loaded := q.pending[seq]; loaded {
			q.access.Unlock()
			return errDuplicatePost
		}
		if seq-q.next < uint64(q.maxBuffered) {
			q.access.Unlock()
			return nil
		}
		if _, nextLoaded := q.pending[q.next]; !nextLoaded {
			q.closeLocked(E.New("post ", q.next, " is missing and too many later posts are waiting"))
			err := q.err
			q.access.Unlock()
			return err
		}
		advanced := q.advanced
		q.access.Unlock()
		select {
		case <-advanced:
		case <-q.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// push stores an admitted post. The queue owns payload after the call.
func (q *uploadQueue) push(seq uint64, payload []byte) error {
	q.access.Lock()
	defer q.access.Unlock()
	if q.err != nil {
		return q.err
	}
	if seq < q.next {
		return nil
	}
	if _, loaded := q.pending[seq]; loaded {
		return nil
	}
	if len(q.pending) >= q.maxBuffered && seq != q.next {
		// Not reachable through admit; kept as the hard limit.
		q.closeLocked(E.New("too many buffered posts"))
		return q.err
	}
	q.pending[seq] = payload
	if seq == q.next {
		select {
		case q.readable <- struct{}{}:
		default:
		}
	}
	return nil
}

// Read returns the posts in order. After close it returns what is left in
// order, then the error of close.
func (q *uploadQueue) Read(p []byte) (n int, err error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		q.access.Lock()
		if len(q.current) > 0 {
			n = copy(p, q.current)
			q.current = q.current[n:]
			q.access.Unlock()
			return n, nil
		}
		if payload, loaded := q.pending[q.next]; loaded {
			delete(q.pending, q.next)
			q.next++
			q.current = payload
			close(q.advanced)
			q.advanced = make(chan struct{})
			q.access.Unlock()
			continue
		}
		if q.err != nil {
			err = q.err
			q.access.Unlock()
			return 0, err
		}
		q.access.Unlock()
		select {
		case <-q.readable:
		case <-q.done:
		}
	}
}

// close fails the queue. A nil err means the end of the stream.
func (q *uploadQueue) close(err error) {
	q.access.Lock()
	defer q.access.Unlock()
	q.closeLocked(err)
}

func (q *uploadQueue) closeLocked(err error) {
	if q.err != nil {
		return
	}
	if err == nil {
		err = io.EOF
	}
	q.err = err
	close(q.done)
}
