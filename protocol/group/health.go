package group

import (
	"slices"
	"sync"
)

// healthSource is a group whose health, as a group that holds it as a member
// sees it, can change between that group's own test rounds.
type healthSource interface {
	addHealthListener(listener func()) (remove func())
}

// healthListeners holds the functions to call when a group's health changed.
// The zero value is ready to use.
type healthListeners struct {
	access    sync.Mutex
	listeners []*func()
}

// add adds a listener and returns the function that removes it, which a group
// that holds this one as a member calls when it closes.
func (l *healthListeners) add(listener func()) (remove func()) {
	entry := &listener
	l.access.Lock()
	l.listeners = append(l.listeners, entry)
	l.access.Unlock()
	return func() {
		l.access.Lock()
		l.listeners = slices.DeleteFunc(l.listeners, func(it *func()) bool { return it == entry })
		l.access.Unlock()
	}
}

func (l *healthListeners) notify() {
	l.access.Lock()
	listeners := slices.Clone(l.listeners)
	l.access.Unlock()
	for _, listener := range listeners {
		(*listener)()
	}
}
