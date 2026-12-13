//go:build linux

package icmptunnel

import (
	"net/netip"
	"time"

	"github.com/sagernet/nftables"
	"github.com/sagernet/nftables/binaryutil"
	"github.com/sagernet/nftables/expr"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

// ReplyFilter keeps the kernel from answering the tunnel's echo requests
// itself. Every echo request reaches both the raw socket and the kernel's
// ICMP handler, which answers it with a copy: the peer would get each packet
// back, doubling the traffic, and an observer would see two replies to every
// request. net.ipv4.icmp_echo_ignore_all stops that for the whole host.
// ReplyFilter is narrower: an nftables table of its own drops, on output, the
// echo replies to the tunnel's peers that do not carry the carrier's
// firewall mark. The host still answers everyone else's pings, and a peer
// address leaves the set a few minutes after its last session. It needs
// CAP_NET_ADMIN.
type ReplyFilter struct {
	conn  *nftables.Conn
	table *nftables.Table
	set   *nftables.Set
}

// NewReplyFilter creates the table name in the current network namespace;
// a table of that name left by an earlier run is replaced.
func NewReplyFilter(name string, mark uint32) (*ReplyFilter, error) {
	conn, err := nftables.New(nftables.AsLasting())
	if err != nil {
		return nil, E.Cause(err, "icmp-tunnel: open nftables")
	}
	table := &nftables.Table{Name: name, Family: nftables.TableFamilyIPv4}
	conn.AddTable(table)
	conn.DelTable(table)
	err = conn.Flush()
	if err != nil {
		conn.CloseLasting()
		return nil, E.Cause(err, "icmp-tunnel: nftables (needs CAP_NET_ADMIN)")
	}
	conn.AddTable(table)
	chain := conn.AddChain(&nftables.Chain{
		Name:     "output",
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityFilter,
	})
	set := &nftables.Set{
		Table:      table,
		Name:       "peers",
		KeyType:    nftables.TypeIPAddr,
		HasTimeout: true,
	}
	err = conn.AddSet(set, nil)
	if err != nil {
		conn.CloseLasting()
		return nil, err
	}
	conn.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_ICMP}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4},
			&expr.Lookup{SourceRegister: 1, SetName: set.Name, SetID: set.ID},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{icmpEchoReply}},
			&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(mark)},
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictDrop},
		},
	})
	err = conn.Flush()
	if err != nil {
		conn.CloseLasting()
		return nil, E.Cause(err, "icmp-tunnel: nftables (needs CAP_NET_ADMIN)")
	}
	return &ReplyFilter{conn: conn, table: table, set: set}, nil
}

// Add puts the addresses into the set, or refreshes them, for timeout.
func (f *ReplyFilter) Add(addrs []netip.Addr, timeout time.Duration) error {
	if len(addrs) == 0 {
		return nil
	}
	elements := make([]nftables.SetElement, 0, len(addrs))
	for _, addr := range addrs {
		if addr.Is4() {
			key := addr.As4()
			elements = append(elements, nftables.SetElement{Key: key[:], Timeout: timeout})
		}
	}
	err := f.conn.SetAddElements(f.set, elements)
	if err != nil {
		return err
	}
	return f.conn.Flush()
}

// Close removes the table.
func (f *ReplyFilter) Close() error {
	f.conn.DelTable(f.table)
	err := f.conn.Flush()
	return E.Errors(err, f.conn.CloseLasting())
}
