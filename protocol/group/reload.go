package group

import (
	"maps"

	"github.com/pasadizo-net/pasadizo/adapter"
)

// A reload replaces a group when its options changed or one of its members
// was replaced, since the group holds its members' instances. The new group
// takes over the state of the old one for the members that are still in it,
// so that the reload does not move traffic to another member.

var (
	_ adapter.OutboundStateInheritor = (*Selector)(nil)
	_ adapter.OutboundStateInheritor = (*URLTest)(nil)
	_ adapter.OutboundStateInheritor = (*LoadBalance)(nil)
)

// InheritState keeps the member the old selector had selected.
func (s *Selector) InheritState(previous adapter.Outbound) {
	group, isSelector := previous.(*Selector)
	if !isSelector {
		return
	}
	selected := group.selected.Load()
	if selected == nil {
		return
	}
	if detour, loaded := s.outbounds[selected.Tag()]; loaded {
		s.selected.Store(detour)
	}
}

// InheritState keeps the state of the old group of the same type: urltest
// does not inherit from fallback or the other way round.
func (s *URLTest) InheritState(previous adapter.Outbound) {
	group, isURLTest := previous.(*URLTest)
	if !isURLTest || group.Type() != s.Type() || group.group == nil || s.group == nil {
		return
	}
	s.group.inheritState(group.group)
}

// InheritState keeps the health the old group had seen, so that the new one
// does not interrupt connections for a change of healthy members that did not
// happen. The circuit breaker starts empty.
func (s *LoadBalance) InheritState(previous adapter.Outbound) {
	group, isLoadBalance := previous.(*LoadBalance)
	if !isLoadBalance || group.group == nil || s.group == nil {
		return
	}
	group.updateAccess.Lock()
	defer group.updateAccess.Unlock()
	s.group.inheritState(group.group)
	s.updateAccess.Lock()
	defer s.updateAccess.Unlock()
	s.availableTCP = group.availableTCP
	s.availableUDP = group.availableUDP
	s.healthyTCP = group.healthyTCP
	s.healthyUDP = group.healthyUDP
}

// inheritState takes over the selected members, whether a test round has
// finished, the health that was reported and, for a fallback group, the
// streaks of passed checks and which lazy members are dormant.
func (g *URLTestGroup) inheritState(previous *URLTestGroup) {
	member := func(outbound adapter.Outbound) adapter.Outbound {
		if outbound == nil {
			return nil
		}
		for _, detour := range g.outbounds {
			if detour.Tag() == outbound.Tag() {
				return detour
			}
		}
		return nil
	}
	previous.updateAccess.Lock()
	selectedTCP := member(previous.selectedOutboundTCP.Load())
	selectedUDP := member(previous.selectedOutboundUDP.Load())
	var memberAvailable map[string]bool
	if previous.memberAvailable != nil {
		memberAvailable = make(map[string]bool, len(g.outbounds))
		for _, detour := range g.outbounds {
			if available, loaded := previous.memberAvailable[detour.Tag()]; loaded {
				memberAvailable[detour.Tag()] = available
			}
		}
	}
	healthState := previous.healthState
	previous.updateAccess.Unlock()

	g.updateAccess.Lock()
	if selectedTCP != nil {
		g.selectedOutboundTCP.Store(selectedTCP)
	}
	if selectedUDP != nil {
		g.selectedOutboundUDP.Store(selectedUDP)
	}
	g.memberAvailable = memberAvailable
	g.healthState = healthState
	g.updateAccess.Unlock()
	g.tested.Store(previous.tested.Load())

	if g.fallback != nil && previous.fallback != nil {
		previous.fallback.access.Lock()
		streaks := maps.Clone(previous.fallback.streaks)
		previous.fallback.access.Unlock()
		g.fallback.access.Lock()
		g.fallback.streaks = streaks
		g.fallback.access.Unlock()
	}
	if g.lazy != nil && previous.lazy != nil {
		previous.dormantAccess.Lock()
		dormant := maps.Clone(previous.dormant)
		previous.dormantAccess.Unlock()
		g.dormantAccess.Lock()
		for tag := range g.lazy {
			if previous.lazy[tag] {
				g.dormant[tag] = dormant[tag]
			}
		}
		g.dormantAccess.Unlock()
	}
}
