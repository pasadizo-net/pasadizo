package faketcp

import (
	"sync"
	"time"
)

// deadline is a read deadline that a select can wait on, as the
// pipeDeadline of net.Pipe.
type deadline struct {
	access sync.Mutex
	timer  *time.Timer
	cancel chan struct{}
}

func makeDeadline() deadline {
	return deadline{cancel: make(chan struct{})}
}

// set sets the deadline; a zero time clears it.
func (d *deadline) set(t time.Time) {
	d.access.Lock()
	defer d.access.Unlock()
	if d.timer != nil && !d.timer.Stop() {
		<-d.cancel // Wait for the timer callback to close cancel.
	}
	d.timer = nil
	closed := isClosed(d.cancel)
	if t.IsZero() {
		if closed {
			d.cancel = make(chan struct{})
		}
		return
	}
	if duration := time.Until(t); duration > 0 {
		if closed {
			d.cancel = make(chan struct{})
		}
		cancel := d.cancel
		d.timer = time.AfterFunc(duration, func() {
			close(cancel)
		})
		return
	}
	if !closed {
		close(d.cancel)
	}
}

// wait returns a channel that is closed when the deadline passes.
func (d *deadline) wait() chan struct{} {
	d.access.Lock()
	defer d.access.Unlock()
	return d.cancel
}

func isClosed(c chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}
