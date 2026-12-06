package route

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pasadizo-net/pasadizo/adapter"
	"github.com/pasadizo-net/pasadizo/common/dialer"
	"github.com/pasadizo-net/pasadizo/common/metrics"
	"github.com/pasadizo-net/pasadizo/common/sniff"
	"github.com/pasadizo-net/pasadizo/common/tlsfragment"
	"github.com/pasadizo-net/pasadizo/common/tlsspoof"
	"github.com/pasadizo-net/pasadizo/common/urltest"
	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/canceler"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
)

var _ adapter.ConnectionManager = (*ConnectionManager)(nil)

type ConnectionManager struct {
	logger         logger.ContextLogger
	urlTestHistory *urltest.HistoryStorage
	metrics        *metrics.Registry
	access         sync.Mutex
	connections    list.List[io.Closer]
}

func NewConnectionManager(ctx context.Context, logger logger.ContextLogger) *ConnectionManager {
	return &ConnectionManager{
		logger:         logger,
		urlTestHistory: service.PtrFromContext[urltest.HistoryStorage](ctx),
		metrics:        metrics.FromContext(ctx),
	}
}

func (m *ConnectionManager) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	scope.Add(func() error {
		m.CloseAll()
		return nil
	})
	return nil
}

func (m *ConnectionManager) Count() int {
	m.access.Lock()
	defer m.access.Unlock()
	return m.connections.Len()
}

func (m *ConnectionManager) CloseAll() {
	m.access.Lock()
	var closers []io.Closer
	for element := m.connections.Front(); element != nil; {
		nextElement := element.Next()
		closers = append(closers, element.Value)
		m.connections.Remove(element)
		element = nextElement
	}
	m.access.Unlock()
	for _, closer := range closers {
		common.Close(closer)
	}
}

func (m *ConnectionManager) TrackConn(conn net.Conn) net.Conn {
	tracked := &trackedConn{
		Conn:        conn,
		socketOwner: socketOwner{original: conn},
		manager:     m,
	}
	m.access.Lock()
	tracked.element = m.connections.PushBack(tracked)
	m.access.Unlock()
	return tracked
}

func (m *ConnectionManager) TrackPacketConn(conn net.PacketConn) net.PacketConn {
	tracked := &trackedPacketConn{
		NetPacketConn: bufio.NewPacketConn(conn),
		socketOwner:   socketOwner{original: conn},
		manager:       m,
	}
	m.access.Lock()
	tracked.element = m.connections.PushBack(tracked)
	m.access.Unlock()
	return tracked
}

func (m *ConnectionManager) NewConnection(ctx context.Context, this N.Dialer, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	ctx = adapter.WithContext(ctx, &metadata)
	// usedChain is the outbound chain the connection went through, which a
	// race can change from the one that was resolved
	remoteConn, usedChain, err := m.dialConnection(ctx, this, &metadata)
	if err != nil {
		m.metrics.InboundError(metadata.Inbound, err)
		var remoteString string
		if len(metadata.DestinationAddresses) > 0 {
			remoteString = "[" + strings.Join(common.Map(metadata.DestinationAddresses, netip.Addr.String), ",") + "]"
		} else {
			remoteString = metadata.Destination.String()
		}
		var dialerString string
		if outbound, isOutbound := this.(adapter.Outbound); isOutbound {
			dialerString = " using outbound/" + outbound.Type() + "[" + outbound.Tag() + "]"
		}
		err = E.Cause(err, "open connection to ", remoteString, dialerString)
		m.reportConnectionFailure(metadata, N.NetworkTCP, err)
		N.CloseOnHandshakeFailure(conn, onClose, err)
		m.logger.ErrorContext(ctx, err)
		return
	}
	// the groups of a race winner that the router did not resolve interrupt
	// the connection like those of the resolved chain
	if winnerOutbounds := slices.DeleteFunc(slices.Clone(usedChain), func(it adapter.Outbound) bool {
		return slices.Contains(metadata.OutboundChain, it)
	}); len(winnerOutbounds) > 0 {
		onClose = registerInterrupt(winnerOutbounds, conn, onClose)
	}
	err = N.ReportConnHandshakeSuccess(conn, remoteConn)
	if err != nil {
		err = E.Cause(err, "report handshake success")
		remoteConn.Close()
		N.CloseOnHandshakeFailure(conn, onClose, err)
		m.logger.ErrorContext(ctx, err)
		return
	}
	// The TLS fragment and spoof wrappers below need the connection they are
	// given to unwrap to the TCP socket, which a watched connection does not,
	// so with them the first byte is watched around the wrapper. Without
	// them it is watched here, before a splice can take the connection.
	watchWrapped := metadata.TLSFragment || metadata.TLSRecordFragment || metadata.TLSSpoof != ""
	watchMetadata := metadata
	watchMetadata.OutboundChain = usedChain
	if !watchWrapped {
		remoteConn = m.watchFirstByte(watchMetadata, remoteConn)
	}
	if metadata.FairShare != nil {
		conn = metadata.FairShare.NewConn(conn, metadata.Source.Addr)
	} else if !metadata.TLSFragment && !metadata.TLSRecordFragment && metadata.TLSSpoof == "" {
		var spliced bool
		spliced, err = m.spliceConnection(ctx, conn, remoteConn, onClose)
		if err != nil {
			N.CloseOnHandshakeFailure(conn, onClose, err)
			remoteConn.Close()
			m.logger.ErrorContext(ctx, err)
			return
		}
		if spliced {
			return
		}
	}
	if metadata.TLSFragment || metadata.TLSRecordFragment {
		remoteConn = tf.NewConn(remoteConn, ctx, metadata.TLSFragment, metadata.TLSRecordFragment, metadata.TLSFragmentFallbackDelay)
	}
	if metadata.TLSSpoof != "" {
		spoofConn, spoofErr := tlsspoof.NewConn(remoteConn, metadata.TLSSpoofMethod, metadata.TLSSpoof)
		if spoofErr != nil {
			spoofErr = E.Cause(spoofErr, "tls_spoof setup")
			remoteConn.Close()
			N.CloseOnHandshakeFailure(conn, onClose, spoofErr)
			m.logger.ErrorContext(ctx, spoofErr)
			return
		}
		remoteConn = spoofConn
	}
	if watchWrapped {
		remoteConn = m.watchFirstByte(watchMetadata, remoteConn)
	}
	var done atomic.Bool
	if closed, _ := m.kickWriteHandshake(ctx, remoteConn, conn, false, true, &done, onClose); closed {
		return
	}
	waitPayload := !sniff.Skip(&metadata) && !E.IsTimeout(metadata.SniffError)
	closed, sourceEOF := m.kickWriteHandshake(ctx, conn, remoteConn, waitPayload, false, &done, onClose)
	if closed {
		return
	}
	if sourceEOF {
		go m.finishConnectionCopy(ctx, conn, remoteConn, nil, false, &done, onClose)
	} else {
		go m.connectionCopy(ctx, conn, remoteConn, false, &done, onClose)
	}
	go m.connectionCopy(ctx, remoteConn, conn, true, &done, onClose)
}

func (m *ConnectionManager) NewPacketConnection(ctx context.Context, this N.Dialer, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	ctx = adapter.WithContext(ctx, &metadata)
	var (
		remotePacketConn   net.PacketConn
		remoteConn         net.Conn
		destinationAddress netip.Addr
		err                error
	)
	if metadata.UDPConnect {
		dialStart := time.Now()
		if parallelDialer, isParallel := this.(dialer.ParallelNetworkDialer); isParallel {
			remoteConn, err = parallelDialer.DialParallelNetwork(ctx, N.NetworkUDP, metadata.Destination, metadata.DestinationAddresses, metadata.NetworkStrategy, metadata.FallbackDelay)
		} else if len(metadata.DestinationAddresses) > 0 {
			remoteConn, err = N.DialSerial(ctx, this, N.NetworkUDP, metadata.Destination, metadata.DestinationAddresses)
		} else {
			remoteConn, err = this.DialContext(ctx, N.NetworkUDP, metadata.Destination)
		}
		m.observeDial(this, dialStart, err)
		if err != nil {
			m.metrics.InboundError(metadata.Inbound, err)
			var remoteString string
			if len(metadata.DestinationAddresses) > 0 {
				remoteString = "[" + strings.Join(common.Map(metadata.DestinationAddresses, netip.Addr.String), ",") + "]"
			} else {
				remoteString = metadata.Destination.String()
			}
			var dialerString string
			if outbound, isOutbound := this.(adapter.Outbound); isOutbound {
				dialerString = " using outbound/" + outbound.Type() + "[" + outbound.Tag() + "]"
			}
			err = E.Cause(err, "open packet connection to ", remoteString, dialerString)
			m.reportConnectionFailure(metadata, N.NetworkUDP, err)
			N.CloseOnHandshakeFailure(conn, onClose, err)
			m.logger.ErrorContext(ctx, err)
			return
		}
		remotePacketConn = bufio.NewUnbindPacketConn(remoteConn)
		connRemoteAddr := M.AddrFromNet(remoteConn.RemoteAddr())
		if connRemoteAddr != metadata.Destination.Addr {
			destinationAddress = connRemoteAddr
		}
	} else {
		dialStart := time.Now()
		if parallelDialer, isParallel := this.(dialer.ParallelNetworkDialer); isParallel {
			remotePacketConn, destinationAddress, err = parallelDialer.ListenSerialNetworkPacket(ctx, metadata.Destination, metadata.DestinationAddresses, metadata.NetworkStrategy)
		} else if len(metadata.DestinationAddresses) > 0 {
			remotePacketConn, destinationAddress, err = N.ListenSerial(ctx, this, metadata.Destination, metadata.DestinationAddresses)
		} else if packetDialer, withDestination := this.(dialer.PacketDialerWithDestination); withDestination {
			remotePacketConn, destinationAddress, err = packetDialer.ListenPacketWithDestination(ctx, metadata.Destination)
		} else {
			remotePacketConn, err = this.ListenPacket(ctx, metadata.Destination)
		}
		m.observeDial(this, dialStart, err)
		if err != nil {
			m.metrics.InboundError(metadata.Inbound, err)
			var dialerString string
			if outbound, isOutbound := this.(adapter.Outbound); isOutbound {
				dialerString = " using outbound/" + outbound.Type() + "[" + outbound.Tag() + "]"
			}
			err = E.Cause(err, "listen packet connection", dialerString)
			m.reportConnectionFailure(metadata, N.NetworkUDP, err)
			N.CloseOnHandshakeFailure(conn, onClose, err)
			m.logger.ErrorContext(ctx, err)
			return
		}
		if destinationAddress == metadata.Destination.Addr {
			destinationAddress = netip.Addr{}
		}
	}
	err = N.ReportPacketConnHandshakeSuccess(conn, remotePacketConn)
	if err != nil {
		err = E.Cause(err, "report handshake success")
		remotePacketConn.Close()
		N.CloseOnHandshakeFailure(conn, onClose, err)
		m.logger.ErrorContext(ctx, err)
		return
	}
	udpTimeout := packetTimeout(&metadata)
	var (
		spliceRemote any = remotePacketConn
		spliced      bool
	)
	if remoteConn != nil {
		spliceRemote = remoteConn
	}
	if metadata.FairShare == nil {
		conn, spliced = m.splicePacketConnection(ctx, conn, spliceRemote, &metadata, destinationAddress, udpTimeout, onClose)
		if spliced {
			return
		}
	}
	if destinationAddress.IsValid() {
		var originDestination M.Socksaddr
		if metadata.RouteOriginalDestination.IsValid() {
			originDestination = metadata.RouteOriginalDestination
		} else {
			originDestination = metadata.Destination
		}
		if natConn, loaded := common.Cast[bufio.NATPacketConn](conn); loaded {
			natConn.UpdateDestination(destinationAddress)
		} else {
			destination := M.SocksaddrFrom(destinationAddress, metadata.Destination.Port)
			if metadata.Destination != destination {
				if metadata.UDPDisableDomainUnmapping {
					remotePacketConn = bufio.NewUnidirectionalNATPacketConn(bufio.NewPacketConn(remotePacketConn), destination, originDestination)
				} else {
					remotePacketConn = bufio.NewNATPacketConn(bufio.NewPacketConn(remotePacketConn), destination, originDestination)
				}
			} else if metadata.RouteOriginalDestination.IsValid() && metadata.RouteOriginalDestination != metadata.Destination {
				remotePacketConn = bufio.NewDestinationNATPacketConn(bufio.NewPacketConn(remotePacketConn), metadata.Destination, metadata.RouteOriginalDestination)
			}
		}
	} else if metadata.RouteOriginalDestination.IsValid() && metadata.RouteOriginalDestination != metadata.Destination {
		remotePacketConn = bufio.NewDestinationNATPacketConn(bufio.NewPacketConn(remotePacketConn), metadata.Destination, metadata.RouteOriginalDestination)
	}
	if metadata.FairShare != nil {
		conn = metadata.FairShare.NewPacketConn(conn, metadata.Source.Addr)
	}
	if udpTimeout > 0 {
		ctx, conn = canceler.NewPacketConn(ctx, conn, udpTimeout)
	}
	destination := bufio.NewPacketConn(remotePacketConn)
	var done atomic.Bool
	go m.packetConnectionCopy(ctx, conn, destination, false, &done, onClose)
	go m.packetConnectionCopy(ctx, destination, conn, true, &done, onClose)
}

// dialOutbound opens the remote TCP connection through one dialer.
func dialOutbound(ctx context.Context, this N.Dialer, metadata *adapter.InboundContext) (net.Conn, error) {
	if parallelDialer, isParallel := this.(dialer.ParallelNetworkDialer); isParallel {
		return parallelDialer.DialParallelNetwork(ctx, N.NetworkTCP, metadata.Destination, metadata.DestinationAddresses, metadata.NetworkStrategy, metadata.FallbackDelay)
	} else if len(metadata.DestinationAddresses) > 0 {
		return N.DialSerial(ctx, this, N.NetworkTCP, metadata.Destination, metadata.DestinationAddresses)
	}
	return this.DialContext(ctx, N.NetworkTCP, metadata.Destination)
}

// raceGroup returns the first group in an outbound chain that races its
// members for a new connection, with its index, or nil.
func raceGroup(chain []adapter.Outbound) (adapter.RaceOutboundGroup, int) {
	for index, it := range chain[:max(len(chain)-1, 0)] {
		if group, isRaceGroup := it.(adapter.RaceOutboundGroup); isRaceGroup && group.RaceDelay() > 0 {
			return group, index
		}
	}
	return nil, -1
}

// dialConnection opens the remote TCP connection of a routed connection and
// returns the outbound chain it went through.
//
// A routed connection is dialed through the last outbound of its chain, not
// through the groups before it, so a group that races its members is asked
// here to run the race. The member the chain was resolved with is dialed as
// before, through this. Another member is resolved as the router resolves an
// outbound and dialed through the last outbound of its own chain, with a
// chain that ends there in its own copy of the metadata, since the dials of a
// race run at the same time. The connection is counted on that chain before
// the dial starts, so that a reload does not close an outbound that a dial or
// the connection goes through, and the count ends on the chains of the
// members that lost. A dial that lost the race and was canceled for it is not
// recorded as a failed dial.
func (m *ConnectionManager) dialConnection(ctx context.Context, this N.Dialer, metadata *adapter.InboundContext) (net.Conn, []adapter.Outbound, error) {
	chain := metadata.OutboundChain
	group, groupIndex := raceGroup(chain)
	if group == nil {
		dialStart := time.Now()
		remoteConn, err := dialOutbound(ctx, this, metadata)
		m.observeDial(this, dialStart, err)
		return remoteConn, chain, err
	}
	selected := chain[groupIndex+1]
	count := newRaceCount(adapter.CountedConnectionFromContext(ctx), selected, chain[groupIndex+1:])
	remoteConn, winner, err := group.RaceDial(ctx, metadata.Destination, func(ctx context.Context, member adapter.Outbound) (net.Conn, error) {
		memberDialer := this
		memberMetadata := metadata
		var memberChain []adapter.Outbound
		if member != selected {
			var resolveErr error
			memberChain, resolveErr = resolveOutbound(member, N.NetworkTCP, metadata.Destination)
			if resolveErr != nil {
				return nil, resolveErr
			}
			if !count.add(member, memberChain) {
				return nil, E.Cause(net.ErrClosed, "outbound/", member.Type(), "[", member.Tag(), "] was replaced by a reload")
			}
			memberDialer = memberChain[len(memberChain)-1]
			memberCopy := *metadata
			memberCopy.OutboundChain = append(slices.Clone(chain[:groupIndex+1]), memberChain...)
			memberMetadata = &memberCopy
			ctx = adapter.WithContext(ctx, memberMetadata)
		}
		dialStart := time.Now()
		conn, dialErr := dialOutbound(ctx, memberDialer, memberMetadata)
		if dialErr == nil || ctx.Err() == nil {
			m.observeDial(memberDialer, dialStart, dialErr)
		}
		if dialErr != nil && ctx.Err() == nil && member != selected {
			// the groups below the member hear of the failure as when the
			// member dials through them itself
			memberFailure := *memberMetadata
			memberFailure.OutboundChain = memberChain
			m.reportConnectionFailure(memberFailure, N.NetworkTCP, dialErr)
		}
		count.done(member, dialErr)
		return conn, dialErr
	})
	if err != nil {
		count.finish(nil)
		return remoteConn, chain, err
	}
	usedChain := append(slices.Clone(chain[:groupIndex+1]), count.chain(winner)...)
	count.finish(winner)
	return remoteConn, usedChain, nil
}

// raceCount keeps the count of a routed connection on the chains of the
// members of a race, from the start of each dial until the member lost.
type raceCount struct {
	counted adapter.CountedConnection
	access  sync.Mutex
	decided bool
	winner  adapter.Outbound
	chains  map[adapter.Outbound][]adapter.Outbound
}

// newRaceCount starts the count of a race with the chain of the selected
// member, which the router counted already.
func newRaceCount(counted adapter.CountedConnection, selected adapter.Outbound, selectedChain []adapter.Outbound) *raceCount {
	return &raceCount{
		counted: counted,
		chains:  map[adapter.Outbound][]adapter.Outbound{selected: selectedChain},
	}
}

// add counts the connection on the chain of a member before it is dialed. It
// reports false when the race is decided already, or when a reload replaced an
// outbound of the chain.
func (c *raceCount) add(member adapter.Outbound, chain []adapter.Outbound) bool {
	c.access.Lock()
	defer c.access.Unlock()
	if c.decided || c.counted != nil && !c.counted.Add(chain...) {
		return false
	}
	c.chains[member] = chain
	return true
}

// done ends the count on the chain of a member whose dial returned, unless
// the member may still win the race or won it.
func (c *raceCount) done(member adapter.Outbound, err error) {
	c.access.Lock()
	defer c.access.Unlock()
	if err == nil && (!c.decided || member == c.winner) {
		return
	}
	c.remove(member)
}

// chain returns the chain of a member, from the member to the outbound it was
// dialed through.
func (c *raceCount) chain(member adapter.Outbound) []adapter.Outbound {
	c.access.Lock()
	defer c.access.Unlock()
	return c.chains[member]
}

// finish ends the count on the chains of the members other than the winner,
// nil when no member won. The count of a member whose dial has not returned
// ends when it returns.
func (c *raceCount) finish(winner adapter.Outbound) {
	c.access.Lock()
	defer c.access.Unlock()
	c.decided = true
	c.winner = winner
	for member := range c.chains {
		if member != winner {
			c.remove(member)
		}
	}
}

func (c *raceCount) remove(member adapter.Outbound) {
	chain, counted := c.chains[member]
	if !counted {
		return
	}
	delete(c.chains, member)
	if c.counted != nil {
		c.counted.Remove(chain...)
	}
}

// reportConnectionFailure tells the groups in the connection's outbound chain
// that the chosen outbound failed. URL test groups below the last destination
// group in the chain drop the history of the outbound and select again. A
// destination group spreads destinations over its members, so one failed
// destination says nothing about the member: the group above it is not told
// directly, and the destination group itself gets the failure with its
// member and the destination, to decide on the member's health.
// observeDial records the dial of a connection under the tag of the outbound
// that handles it.
func (m *ConnectionManager) observeDial(this N.Dialer, start time.Time, err error) {
	if m.metrics == nil {
		return
	}
	if tag, isOutbound := metrics.TagOf(this); isOutbound {
		m.metrics.ObserveDial(tag, start, err)
	}
}

func (m *ConnectionManager) reportConnectionFailure(metadata adapter.InboundContext, network string, err error) {
	// A destination error means the member reached its server: it says
	// nothing about the member's health.
	if E.IsClosedOrCanceled(err) || adapter.IsDestinationError(err) {
		return
	}
	chain := metadata.OutboundChain
	if len(chain) == 0 {
		return
	}
	destinationIndex := lastDestinationGroup(chain)
	urlTestGroups := common.FilterIsInstance(chain[destinationIndex+1:], func(it adapter.Outbound) (adapter.URLTestGroup, bool) {
		group, isURLTestGroup := it.(adapter.URLTestGroup)
		return group, isURLTestGroup
	})
	if len(urlTestGroups) > 0 {
		m.urlTestHistory.DeleteURLTestHistory(chain[len(chain)-1].Tag())
		for _, group := range slices.Backward(urlTestGroups) {
			group.PerformUpdateCheck()
		}
	}
	if destinationIndex >= 0 && destinationIndex+1 < len(chain) {
		if reporter, isReporter := chain[destinationIndex].(adapter.ConnectionFailureReporter); isReporter {
			reporter.ReportConnectionFailure(network, chain[destinationIndex+1], metadata.Destination, err)
		}
	}
}

func (m *ConnectionManager) connectionCopy(ctx context.Context, source net.Conn, destination net.Conn, direction bool, done *atomic.Bool, onClose N.CloseHandlerFunc) {
	_, err := bufio.CopyWithIncreateBuffer(destination, source, bufio.DefaultIncreaseBufferAfter, bufio.DefaultBatchSize)
	m.finishConnectionCopy(ctx, source, destination, err, direction, done, onClose)
}

func (m *ConnectionManager) finishConnectionCopy(ctx context.Context, source net.Conn, destination net.Conn, err error, direction bool, done *atomic.Bool, onClose N.CloseHandlerFunc) {
	if err != nil {
		common.Close(source, destination)
	} else {
		destinationWriter, _ := N.UnwrapCountWriter(destination, nil)
		duplexDst, isDuplex := N.UnwrapWriter(destinationWriter).(N.WriteCloser)
		if isDuplex {
			err = duplexDst.CloseWrite()
			if err != nil {
				common.Close(source, destination)
			}
		} else {
			destination.Close()
		}
	}
	if done.Swap(true) {
		if onClose != nil {
			onClose(err)
		}
		common.Close(source, destination)
	}
	if !direction {
		if err == nil {
			m.logger.DebugContext(ctx, "connection upload finished")
		} else if !isClosedOrCanceled(err) {
			m.logger.ErrorContext(ctx, "connection upload closed: ", err)
		} else {
			m.logger.TraceContext(ctx, "connection upload closed")
		}
	} else {
		if err == nil {
			m.logger.DebugContext(ctx, "connection download finished")
		} else if !isClosedOrCanceled(err) {
			m.logger.ErrorContext(ctx, "connection download closed: ", err)
		} else {
			m.logger.TraceContext(ctx, "connection download closed")
		}
	}
}

func (m *ConnectionManager) kickWriteHandshake(ctx context.Context, source net.Conn, destination net.Conn, waitPayload bool, direction bool, done *atomic.Bool, onClose N.CloseHandlerFunc) (bool, bool) {
	if !N.NeedHandshakeForWrite(destination) {
		return false, false
	}
	sourceReader, readCounters := N.UnwrapCountReader(source, nil)
	destinationWriter, writeCounters := N.UnwrapCountWriter(destination, nil)
	var (
		payload   *buf.Buffer
		sourceEOF bool
		err       error
	)
	if cachedReader, ok := sourceReader.(N.CachedReader); ok {
		payload = cachedReader.ReadCached()
	}
	if payload == nil && waitPayload && source.SetReadDeadline(time.Now().Add(C.ReadPayloadTimeout)) == nil {
		sourceReader, readCounters = N.UnwrapCountReader(source, nil)
		payload = buf.NewPacket()
		_, err = payload.ReadOnceFrom(sourceReader)
		_ = source.SetReadDeadline(time.Time{})
		if errors.Is(err, io.EOF) {
			sourceEOF = true
			err = nil
		} else if E.IsTimeout(err) {
			err = nil
		} else if err != nil {
			err = E.Cause(err, "read payload")
		}
		if err != nil || payload.IsEmpty() {
			payload.Release()
			payload = nil
		}
	}
	switch {
	case err != nil:
	case payload != nil:
		dataLen := payload.Len()
		_, err = destinationWriter.Write(payload.Bytes())
		payload.Release()
		if err == nil {
			for _, counter := range readCounters {
				counter(int64(dataLen))
			}
			for _, counter := range writeCounters {
				counter(int64(dataLen))
			}
			return false, sourceEOF
		}
	default:
		_ = destination.SetWriteDeadline(time.Now().Add(C.ReadPayloadTimeout))
		_, err = destinationWriter.Write(nil)
		_ = destination.SetWriteDeadline(time.Time{})
		if err == nil || E.IsMulti(err, os.ErrInvalid, context.DeadlineExceeded, io.EOF) || E.IsTimeout(err) {
			return false, sourceEOF
		}
	}
	if !done.Swap(true) {
		if onClose != nil {
			onClose(err)
		}
	}
	common.Close(source, destination)
	if !direction {
		m.logger.ErrorContext(ctx, "connection upload handshake: ", err)
	} else {
		m.logger.ErrorContext(ctx, "connection download handshake: ", err)
	}
	return true, false
}

func (m *ConnectionManager) packetConnectionCopy(ctx context.Context, source N.PacketReader, destination N.PacketWriter, direction bool, done *atomic.Bool, onClose N.CloseHandlerFunc) {
	_, err := bufio.CopyPacket(destination, source)
	if !direction {
		if err == nil {
			m.logger.DebugContext(ctx, "packet upload finished")
		} else if E.IsClosedOrCanceled(err) {
			m.logger.TraceContext(ctx, "packet upload closed")
		} else {
			m.logger.DebugContext(ctx, "packet upload closed: ", err)
		}
	} else {
		if err == nil {
			m.logger.DebugContext(ctx, "packet download finished")
		} else if E.IsClosedOrCanceled(err) {
			m.logger.TraceContext(ctx, "packet download closed")
		} else {
			m.logger.DebugContext(ctx, "packet download closed: ", err)
		}
	}
	if !done.Swap(true) {
		if onClose != nil {
			onClose(err)
		}
	}
	common.Close(source, destination)
}

type socketOwner struct {
	access   sync.Mutex
	original io.Closer
	owner    io.Closer
	closed   bool
}

func (o *socketOwner) Attach(closer io.Closer) (io.Closer, bool) {
	o.access.Lock()
	defer o.access.Unlock()
	if o.closed || o.owner != nil {
		return nil, false
	}
	o.owner = closer
	return o.original, true
}

func (o *socketOwner) detach() bool {
	o.access.Lock()
	defer o.access.Unlock()
	o.owner = nil
	return o.closed
}

func (o *socketOwner) close() bool {
	o.access.Lock()
	o.closed = true
	owner := o.owner
	o.access.Unlock()
	if owner == nil {
		return false
	}
	owner.Close()
	return true
}

type trackedConn struct {
	net.Conn
	socketOwner
	manager *ConnectionManager
	element *list.Element[io.Closer]
}

func (c *trackedConn) SyscallConn() (syscall.RawConn, error) {
	syscallConn, isSyscallConn := c.Conn.(syscall.Conn)
	if !isSyscallConn {
		return nil, os.ErrInvalid
	}
	return syscallConn.SyscallConn()
}

func (c *trackedConn) Detach() {
	if c.socketOwner.detach() {
		c.Conn.Close()
	}
}

func (c *trackedConn) Close() error {
	c.manager.access.Lock()
	c.manager.connections.Remove(c.element)
	c.manager.access.Unlock()
	if c.socketOwner.close() {
		return nil
	}
	return c.Conn.Close()
}

func (c *trackedConn) Upstream() any {
	return c.Conn
}

func (c *trackedConn) ReaderReplaceable() bool {
	return true
}

func (c *trackedConn) WriterReplaceable() bool {
	return true
}

type trackedPacketConn struct {
	N.NetPacketConn
	socketOwner
	manager *ConnectionManager
	element *list.Element[io.Closer]
}

func (c *trackedPacketConn) SyscallConn() (syscall.RawConn, error) {
	syscallConn, isSyscallConn := c.NetPacketConn.(syscall.Conn)
	if !isSyscallConn {
		return nil, os.ErrInvalid
	}
	return syscallConn.SyscallConn()
}

func (c *trackedPacketConn) Detach() {
	if c.socketOwner.detach() {
		c.NetPacketConn.Close()
	}
}

func (c *trackedPacketConn) Close() error {
	c.manager.access.Lock()
	c.manager.connections.Remove(c.element)
	c.manager.access.Unlock()
	if c.socketOwner.close() {
		return nil
	}
	return c.NetPacketConn.Close()
}

func (c *trackedPacketConn) Upstream() any {
	return c.NetPacketConn
}

func (c *trackedPacketConn) ReaderReplaceable() bool {
	return true
}

func (c *trackedPacketConn) WriterReplaceable() bool {
	return true
}

var (
	_ tun.SpliceSocket = (*trackedConn)(nil)
	_ tun.SpliceSocket = (*trackedPacketConn)(nil)
)
