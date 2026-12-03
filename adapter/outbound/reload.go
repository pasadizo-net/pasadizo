package outbound

import (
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
// carries and is closed when they have ended, or after the drain timeout.

var _ adapter.OutboundConnectionTracker = (*Manager)(nil)

// outboundUse is the number of routed connections an outbound instance
// carries, and the drain it is part of once a reload retired it.
type outboundUse struct {
	connections atomic.Int64
	drain       atomic.Pointer[drain]
}

func (m *Manager) TrackConnection(chain ...adapter.Outbound) func() {
	var uses []*outboundUse
	m.access.RLock()
	for _, outbound := range chain {
		use := m.uses[outbound]
		if use == nil {
			continue
		}
		use.connections.Add(1)
		uses = append(uses, use)
	}
	m.access.RUnlock()
	if len(uses) == 0 {
		return nil
	}
	var released atomic.Bool
	return func() {
		if released.Swap(true) {
			return
		}
		for _, use := range uses {
			if use.connections.Add(-1) > 0 {
				continue
			}
			if retired := use.drain.Load(); retired != nil {
				retired.check()
			}
		}
	}
}

// Replace changes the outbounds of a running instance for a reload. tags are
// the tags of all outbounds after it, in order. created are new instances,
// not started yet: each replaces the outbound of its tag, or is added under a
// new tag. An outbound whose tag is not in tags is removed.
//
// The new instances are started in the order of their dependencies, and each
// takes its tag as soon as it has started, after it inherited the state of
// the instance it replaces. When one fails to start, every change is undone
// and the error is returned. The replaced and the removed instances are then
// drained.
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
	if scope == nil {
		return E.New("outbound manager is not started")
	}
	if missing != "" {
		return E.New("outbound not found: ", missing)
	}
	if len(next) == 0 {
		return E.New("no outbound left")
	}
	sortedOutbounds, err := sortOutbounds(slices.Concat(next, common.Map(m.endpoint.Endpoints(), func(it adapter.Endpoint) adapter.Outbound { return it })))
	if err != nil {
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
			m.undoReplace(scope, append(started, outbound), previous)
			return err
		}
		started = append(started, outbound)
		m.access.Lock()
		m.outboundByTag[outbound.Tag()] = outbound
		m.uses[outbound] = new(outboundUse)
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
// and closes the new ones.
func (m *Manager) undoReplace(scope *adapter.Scope, started []adapter.Outbound, previous map[string]adapter.Outbound) {
	m.access.Lock()
	for _, outbound := range started {
		if m.outboundByTag[outbound.Tag()] != outbound {
			continue
		}
		if current, replaced := previous[outbound.Tag()]; replaced {
			m.outboundByTag[outbound.Tag()] = current
		} else {
			delete(m.outboundByTag, outbound.Tag())
		}
		delete(m.uses, outbound)
	}
	m.access.Unlock()
	for _, outbound := range slices.Backward(started) {
		if lifecycle, isLifecycle := outbound.(adapter.Lifecycle); isLifecycle {
			_ = scope.CloseChild(lifecycle)
		}
	}
}

// drain holds the instances one reload retired until they can be closed.
//
// An instance can be closed when it carries no routed connection and no
// retired outbound that dials through it is still open, such as one with it
// as detour: that one was retired too, since a reload replaces every outbound
// that depends on a replaced one. A group carries nothing of its own once its
// connections were dialed, since they are counted on its members too, so a
// group waits only for the retired outbounds that dial through it.
type drain struct {
	manager    *Manager
	logger     log.ContextLogger
	scope      *adapter.Scope
	access     sync.Mutex
	outbounds  []adapter.Outbound
	uses       map[adapter.Outbound]*outboundUse
	dependents map[adapter.Outbound][]adapter.Outbound
	pending    map[adapter.Outbound]bool
	timer      *time.Timer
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
	m.access.RLock()
	for _, outbound := range retired {
		if use := m.uses[outbound]; use != nil {
			retiredDrain.uses[outbound] = use
		}
	}
	m.access.RUnlock()
	retiredDrain.access.Lock()
	retiredDrain.timer = time.AfterFunc(timeout, retiredDrain.expire)
	retiredDrain.access.Unlock()
	for _, use := range retiredDrain.uses {
		use.drain.Store(retiredDrain)
	}
	retiredDrain.check()
}

func (d *drain) connections(outbound adapter.Outbound) int64 {
	if use := d.uses[outbound]; use != nil {
		return use.connections.Load()
	}
	return 0
}

// check closes the instances that can be closed now, the outbounds that dial
// through another one first.
func (d *drain) check() {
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
	if len(closing) > 0 {
		go d.close(closing, false)
	}
}

// expire closes the instances left when the drain timeout is over, with the
// connections they still carry.
func (d *drain) expire() {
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

// close closes old instances, unless the instance closed them already as it
// closed itself.
func (d *drain) close(outbounds []adapter.Outbound, expired bool) {
	if d.scope.Context().Err() != nil {
		return
	}
	for _, outbound := range outbounds {
		if expired {
			if connections := d.connections(outbound); connections > 0 {
				d.logger.Info("reload: drain timeout, closing ", outboundName(outbound), " with ", connections, " connections")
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
