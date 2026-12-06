package outbound

import (
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pasadizo-net/pasadizo/adapter"
	"github.com/pasadizo-net/pasadizo/log"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

// A reload replaces outbounds while the instance runs. A new instance takes
// the tag at once, so new connections use it. The instance it replaced, and
// an outbound the reload removed, is retired: it keeps the connections it
// carries and is closed when they have ended, or after the drain timeout,
// which closes the connections it still carries.

var _ adapter.OutboundConnectionTracker = (*Manager)(nil)

// outboundUse holds the routed connections an outbound instance carries, with
// the number of times each is counted on it, and the drain it is part of once
// a reload retired it. drain is set with the manager's lock held, so that
// TrackConnection and Add, which read it with the lock held, never count a
// connection on an instance that a drain may have closed.
type outboundUse struct {
	access      sync.Mutex
	connections map[*countedConnection]int
	drain       atomic.Pointer[drain]
}

func newOutboundUse() *outboundUse {
	return &outboundUse{connections: make(map[*countedConnection]int)}
}

func (u *outboundUse) add(connection *countedConnection) {
	u.access.Lock()
	u.connections[connection]++
	u.access.Unlock()
}

// remove takes one count of a connection off the instance, and lets the drain
// of a retired instance close it when that was its last connection.
func (u *outboundUse) remove(connection *countedConnection) {
	u.access.Lock()
	u.connections[connection]--
	if u.connections[connection] <= 0 {
		delete(u.connections, connection)
	}
	empty := len(u.connections) == 0
	u.access.Unlock()
	if !empty {
		return
	}
	if retired := u.drain.Load(); retired != nil {
		retired.check()
	}
}

func (u *outboundUse) count() int {
	u.access.Lock()
	defer u.access.Unlock()
	return len(u.connections)
}

func (u *outboundUse) closers() []io.Closer {
	u.access.Lock()
	defer u.access.Unlock()
	closers := make([]io.Closer, 0, len(u.connections))
	for connection := range u.connections {
		closers = append(closers, connection.closer)
	}
	return closers
}

type countedOutbound struct {
	outbound adapter.Outbound
	use      *outboundUse
}

type countedConnection struct {
	manager  *Manager
	closer   io.Closer
	access   sync.Mutex
	counted  []countedOutbound
	released bool
}

func (c *countedConnection) Add(chain ...adapter.Outbound) bool {
	c.manager.access.RLock()
	defer c.manager.access.RUnlock()
	added, current := c.manager.countedUses(chain)
	if !current {
		return false
	}
	c.access.Lock()
	defer c.access.Unlock()
	if c.released {
		return true
	}
	for _, it := range added {
		it.use.add(c)
	}
	c.counted = append(c.counted, added...)
	return true
}

func (c *countedConnection) Remove(chain ...adapter.Outbound) {
	var removed []*outboundUse
	c.access.Lock()
	for _, outbound := range chain {
		index := slices.IndexFunc(c.counted, func(it countedOutbound) bool { return it.outbound == outbound })
		if index < 0 {
			continue
		}
		removed = append(removed, c.counted[index].use)
		c.counted = slices.Delete(c.counted, index, index+1)
	}
	c.access.Unlock()
	for _, use := range removed {
		use.remove(c)
	}
}

func (c *countedConnection) Release() {
	c.access.Lock()
	if c.released {
		c.access.Unlock()
		return
	}
	c.released = true
	counted := c.counted
	c.counted = nil
	c.access.Unlock()
	for _, it := range counted {
		it.use.remove(c)
	}
}

// countedUses returns the instances of a chain to count a connection on,
// endpoints left out. It reports false when a reload replaced or removed one
// of them. The manager's lock must be held.
func (m *Manager) countedUses(chain []adapter.Outbound) ([]countedOutbound, bool) {
	var counted []countedOutbound
	for _, outbound := range chain {
		if _, isEndpoint := outbound.(adapter.Endpoint); isEndpoint {
			continue
		}
		use := m.uses[outbound]
		if use == nil || use.drain.Load() != nil {
			return nil, false
		}
		counted = append(counted, countedOutbound{outbound, use})
	}
	return counted, true
}

func (m *Manager) TrackConnection(closer io.Closer, chain ...adapter.Outbound) (adapter.CountedConnection, bool) {
	m.access.RLock()
	defer m.access.RUnlock()
	counted, current := m.countedUses(chain)
	if !current {
		return nil, false
	}
	if len(counted) == 0 {
		return nil, true
	}
	connection := &countedConnection{manager: m, closer: closer, counted: counted}
	for _, it := range counted {
		it.use.add(connection)
	}
	return connection, true
}

// Replace changes the outbounds of a running instance for a reload. tags are
// the tags of all outbounds after it, in order. created are new instances,
// not started yet: each replaces the outbound of its tag, or is added under a
// new tag. An outbound whose tag is not in tags is removed.
//
// The new instances are started in the order of their dependencies, and each
// takes its tag as soon as it has started, after it inherited the state of
// the instance it replaces. When one fails to start, the tags go back to the
// instances they had, the new instances that started are drained like old
// ones, and the error is returned. Otherwise the replaced and the removed
// instances are drained.
func (m *Manager) Replace(logger log.ContextLogger, tags []string, created []adapter.Outbound, drainTimeout time.Duration) error {
	createdByTag := make(map[string]adapter.Outbound, len(created))
	for _, outbound := range created {
		createdByTag[outbound.Tag()] = outbound
	}
	m.access.RLock()
	scope := m.scope
	previous := make(map[string]adapter.Outbound, len(created))
	next := make([]adapter.Outbound, 0, len(tags))
	var missing string
	for _, tag := range tags {
		if outbound, isCreated := createdByTag[tag]; isCreated {
			next = append(next, outbound)
			if current, loaded := m.outboundByTag[tag]; loaded {
				previous[tag] = current
			}
			continue
		}
		current, loaded := m.outboundByTag[tag]
		if !loaded {
			missing = tag
			break
		}
		next = append(next, current)
	}
	var retired []adapter.Outbound
	for _, outbound := range m.sortedOutbounds {
		if _, isEndpoint := outbound.(adapter.Endpoint); isEndpoint {
			continue
		}
		if _, isCreated := createdByTag[outbound.Tag()]; isCreated || !slices.Contains(tags, outbound.Tag()) {
			retired = append(retired, outbound)
		}
	}
	defaultOutbound := m.defaultOutbound
	m.access.RUnlock()
	var err error
	if scope == nil {
		err = E.New("outbound manager is not started")
	} else if missing != "" {
		err = E.New("outbound not found: ", missing)
	} else if len(next) == 0 {
		err = E.New("no outbound left")
	}
	if err != nil {
		CloseUnstarted(created)
		return err
	}
	sortedOutbounds, err := sortOutbounds(slices.Concat(next, common.Map(m.endpoint.Endpoints(), func(it adapter.Endpoint) adapter.Outbound { return it })))
	if err != nil {
		CloseUnstarted(created)
		return err
	}
	if m.defaultTag == "" {
		defaultOutbound = next[0]
	} else if outbound := common.Find(next, func(it adapter.Outbound) bool { return it.Tag() == m.defaultTag }); outbound != nil {
		defaultOutbound = outbound
	}
	var started []adapter.Outbound
	for _, outbound := range sortedOutbounds {
		if createdByTag[outbound.Tag()] != outbound {
			continue
		}
		err = startReplacement(scope, outbound, previous[outbound.Tag()])
		if err != nil {
			if lifecycle, isLifecycle := outbound.(adapter.Lifecycle); isLifecycle {
				_ = scope.CloseChild(lifecycle)
			}
			m.undoReplace(logger, scope, started, previous, drainTimeout)
			CloseUnstarted(common.Filter(created, func(it adapter.Outbound) bool {
				return it != outbound && !slices.Contains(started, it)
			}))
			return err
		}
		started = append(started, outbound)
		m.access.Lock()
		m.outboundByTag[outbound.Tag()] = outbound
		m.uses[outbound] = newOutboundUse()
		m.access.Unlock()
	}
	m.access.Lock()
	for _, outbound := range retired {
		if !slices.Contains(tags, outbound.Tag()) {
			delete(m.outboundByTag, outbound.Tag())
		}
	}
	m.outbounds = next
	m.sortedOutbounds = sortedOutbounds
	m.defaultOutbound = defaultOutbound
	m.access.Unlock()
	m.retire(logger, scope, retired, drainTimeout)
	return nil
}

// CloseUnstarted closes outbounds that were created and not started. Most
// open nothing before they start, and their Lifecycle cleanups are added only
// when they start, so only an outbound that is an io.Closer is closed.
func CloseUnstarted(outbounds []adapter.Outbound) {
	for _, outbound := range outbounds {
		_ = common.Close(outbound)
	}
}

func outboundName(outbound adapter.Outbound) string {
	return "outbound/" + outbound.Type() + "[" + outbound.Tag() + "]"
}

// startReplacement runs every start stage of a new instance, and gives it the
// state of the instance it replaces before it is used.
func startReplacement(scope *adapter.Scope, outbound adapter.Outbound, previous adapter.Outbound) error {
	lifecycle, isLifecycle := outbound.(adapter.Lifecycle)
	for _, stage := range adapter.ListStartStages {
		if stage == adapter.StartStatePostStart && previous != nil {
			if inheritor, isInheritor := outbound.(adapter.OutboundStateInheritor); isInheritor {
				inheritor.InheritState(previous)
			}
		}
		if !isLifecycle {
			continue
		}
		err := scope.Start(outboundName(outbound), lifecycle, stage)
		if err != nil {
			return err
		}
	}
	return nil
}

// undoReplace gives back their tags to the instances that new ones replaced,
// and drains the new ones that started: connections may have been routed to
// them since they took their tags.
func (m *Manager) undoReplace(logger log.ContextLogger, scope *adapter.Scope, started []adapter.Outbound, previous map[string]adapter.Outbound, drainTimeout time.Duration) {
	m.access.Lock()
	for _, outbound := range started {
		if current, replaced := previous[outbound.Tag()]; replaced {
			m.outboundByTag[outbound.Tag()] = current
		} else {
			delete(m.outboundByTag, outbound.Tag())
		}
	}
	m.access.Unlock()
	m.retire(logger, scope, started, drainTimeout)
}

// drain holds the instances one reload retired until they can be closed.
//
// An instance can be closed when it carries no routed connection and no
// retired outbound that dials through it is still open, such as one with it
// as detour: that one was retired too, since a reload replaces every outbound
// that depends on a replaced one. A group carries nothing of its own once its
// connections were dialed, since they are counted on its members too, so a
// group waits only for the retired outbounds that dial through it.
//
// The instances are chosen and closed with closeAccess held, so that an
// instance is closed only after the retired outbounds that dial through it
// have finished closing.
type drain struct {
	manager     *Manager
	logger      log.ContextLogger
	scope       *adapter.Scope
	closeAccess sync.Mutex
	access      sync.Mutex
	outbounds   []adapter.Outbound
	uses        map[adapter.Outbound]*outboundUse
	dependents  map[adapter.Outbound][]adapter.Outbound
	pending     map[adapter.Outbound]bool
	timer       *time.Timer
}

// retire drains the instances a reload replaced or removed. retired is in the
// order of their dependencies.
func (m *Manager) retire(logger log.ContextLogger, scope *adapter.Scope, retired []adapter.Outbound, timeout time.Duration) {
	if len(retired) == 0 {
		return
	}
	retiredDrain := &drain{
		manager:    m,
		logger:     logger,
		scope:      scope,
		outbounds:  retired,
		uses:       make(map[adapter.Outbound]*outboundUse, len(retired)),
		dependents: make(map[adapter.Outbound][]adapter.Outbound),
		pending:    make(map[adapter.Outbound]bool, len(retired)),
	}
	byTag := make(map[string]adapter.Outbound, len(retired))
	for _, outbound := range retired {
		byTag[outbound.Tag()] = outbound
		retiredDrain.pending[outbound] = true
	}
	for _, outbound := range retired {
		for _, dependency := range outbound.Dependencies() {
			if target, isRetired := byTag[dependency]; isRetired {
				retiredDrain.dependents[target] = append(retiredDrain.dependents[target], outbound)
			}
		}
	}
	retiredDrain.timer = time.AfterFunc(timeout, retiredDrain.expire)
	m.access.Lock()
	for _, outbound := range retired {
		if use := m.uses[outbound]; use != nil {
			retiredDrain.uses[outbound] = use
			use.drain.Store(retiredDrain)
		}
	}
	m.access.Unlock()
	retiredDrain.check()
}

func (d *drain) connections(outbound adapter.Outbound) int {
	if use := d.uses[outbound]; use != nil {
		return use.count()
	}
	return 0
}

// check closes the instances that can be closed now.
func (d *drain) check() {
	go d.closeIdle()
}

func (d *drain) closeIdle() {
	d.closeAccess.Lock()
	defer d.closeAccess.Unlock()
	d.access.Lock()
	var closing []adapter.Outbound
	for _, outbound := range slices.Backward(d.outbounds) {
		if !d.pending[outbound] {
			continue
		}
		if _, isGroup := outbound.(adapter.OutboundGroup); !isGroup && d.connections(outbound) > 0 {
			continue
		}
		if slices.ContainsFunc(d.dependents[outbound], func(it adapter.Outbound) bool { return d.pending[it] }) {
			continue
		}
		delete(d.pending, outbound)
		closing = append(closing, outbound)
	}
	if len(d.pending) == 0 {
		d.timer.Stop()
	}
	d.access.Unlock()
	d.close(closing, false)
}

// expire closes the instances left when the drain timeout is over, and the
// connections they still carry.
func (d *drain) expire() {
	d.closeAccess.Lock()
	defer d.closeAccess.Unlock()
	d.access.Lock()
	var closing []adapter.Outbound
	for _, outbound := range slices.Backward(d.outbounds) {
		if d.pending[outbound] {
			delete(d.pending, outbound)
			closing = append(closing, outbound)
		}
	}
	d.access.Unlock()
	d.close(closing, true)
}

// close closes old instances, the outbounds that dial through another one
// first, unless the instance closed them already as it closed itself.
func (d *drain) close(outbounds []adapter.Outbound, expired bool) {
	if d.scope.Context().Err() != nil {
		return
	}
	for _, outbound := range outbounds {
		if expired {
			if use := d.uses[outbound]; use != nil {
				closers := use.closers()
				if len(closers) > 0 {
					d.logger.Info("reload: drain timeout, closing ", outboundName(outbound), " and its ", len(closers), " connections")
				}
				for _, closer := range closers {
					_ = closer.Close()
				}
			}
		}
		if lifecycle, isLifecycle := outbound.(adapter.Lifecycle); isLifecycle {
			err := d.scope.CloseChild(lifecycle)
			if err != nil {
				d.logger.Error(E.Cause(err, "reload: close ", outboundName(outbound)))
			}
		}
		d.logger.Debug("reload: closed the old ", outboundName(outbound))
		d.manager.access.Lock()
		delete(d.manager.uses, outbound)
		d.manager.access.Unlock()
	}
}
