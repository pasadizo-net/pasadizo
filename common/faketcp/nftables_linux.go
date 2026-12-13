package faketcp

import (
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/sagernet/nftables"
	"github.com/sagernet/nftables/binaryutil"
	"github.com/sagernet/nftables/expr"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

// tablePrefix starts the name of the nftables table of each process; the
// process ID follows it.
const tablePrefix = "pasadizo_faketcp_"

// The table of this process, with the ports of its carriers and how many
// carriers use each, and the lock of both.
var (
	firewallAccess sync.Mutex
	firewallPorts  map[uint16]int
)

// The ruleset of the process's table:
//
//	table inet pasadizo_faketcp_<pid> {
//		set ports { type inet_service; }
//		chain output {
//			type filter hook output priority raw;
//			meta nfproto ipv4 meta l4proto tcp ip ttl 1 tcp sport @ports counter drop
//			meta nfproto ipv6 meta l4proto tcp ip6 hoplimit 1 tcp sport @ports counter drop
//		}
//	}
//
// The chain runs at the priority of the raw table, before connection
// tracking, so what the kernel's socket sends never changes the state that
// the host's own conntrack keeps for the flow. A drop in one table is final
// whatever other tables say, so no other ruleset can let the segments out.
// The TTL condition keeps the rule off the carrier's raw segments, which
// leave with the system's TTL, and off the resets that the kernel sends with
// that TTL to a segment that matches no socket.

// acquirePort adds port to the set of the process's table, and creates the
// table first if it does not exist.
func acquirePort(port uint16) error {
	firewallAccess.Lock()
	defer firewallAccess.Unlock()
	if firewallPorts == nil {
		err := createTable()
		if err != nil {
			return E.Cause(err, "create the nftables table (needs CAP_NET_ADMIN)")
		}
		firewallPorts = make(map[uint16]int)
	}
	firewallPorts[port]++
	if firewallPorts[port] > 1 {
		return nil
	}
	err := updatePort(port, true)
	if err != nil {
		firewallPorts[port]--
		if firewallPorts[port] == 0 {
			delete(firewallPorts, port)
		}
		if len(firewallPorts) == 0 {
			deleteTable(tableName())
			firewallPorts = nil
		}
		return E.Cause(err, "add port ", port, " to the nftables set")
	}
	return nil
}

// releasePort removes port from the set when its last carrier releases it,
// and the table with the last port.
func releasePort(port uint16) {
	firewallAccess.Lock()
	defer firewallAccess.Unlock()
	if firewallPorts[port] == 0 {
		return
	}
	firewallPorts[port]--
	if firewallPorts[port] > 0 {
		return
	}
	delete(firewallPorts, port)
	if len(firewallPorts) == 0 {
		deleteTable(tableName())
		firewallPorts = nil
		return
	}
	_ = updatePort(port, false)
}

func tableName() string {
	return tablePrefix + strconv.Itoa(os.Getpid())
}

func portsSet(table *nftables.Table) *nftables.Set {
	return &nftables.Set{Table: table, Name: "ports", KeyType: nftables.TypeInetService}
}

func createTable() error {
	deleteStaleTables()
	nft, err := nftables.New()
	if err != nil {
		return err
	}
	// A kernel without nf_tables answers a batch with one error and leaves
	// the client waiting for the rest: probe with a dump first.
	_, err = nft.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return err
	}
	table := nft.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: tableName()})
	set := portsSet(table)
	err = nft.AddSet(set, nil)
	if err != nil {
		return err
	}
	chain := nft.AddChain(&nftables.Chain{
		Name:     "output",
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityRaw,
	})
	families := []struct {
		protocol byte
		// hopOffset is the offset of the TTL or the hop limit in the IP header.
		hopOffset uint32
	}{
		{unix.NFPROTO_IPV4, 8},
		{unix.NFPROTO_IPV6, 7},
	}
	for _, family := range families {
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{family.protocol}},
				&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: family.hopOffset, Len: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{1}},
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 2},
				&expr.Lookup{SourceRegister: 1, SetName: set.Name, SetID: set.ID},
				&expr.Counter{},
				&expr.Verdict{Kind: expr.VerdictDrop},
			},
		})
	}
	return nft.Flush()
}

func updatePort(port uint16, add bool) error {
	nft, err := nftables.New()
	if err != nil {
		return err
	}
	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: tableName()}
	elements := []nftables.SetElement{{Key: binaryutil.BigEndian.PutUint16(port)}}
	if add {
		err = nft.SetAddElements(portsSet(table), elements)
	} else {
		err = nft.SetDeleteElements(portsSet(table), elements)
	}
	if err != nil {
		return err
	}
	return nft.Flush()
}

func deleteTable(name string) {
	nft, err := nftables.New()
	if err != nil {
		return
	}
	nft.DelTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: name})
	_ = nft.Flush()
}

// deleteStaleTables deletes the tables that processes which are gone left
// behind, after a crash or a kill.
func deleteStaleTables() {
	nft, err := nftables.New()
	if err != nil {
		return
	}
	tables, err := nft.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return
	}
	for _, table := range tables {
		pid, isOurs := strings.CutPrefix(table.Name, tablePrefix)
		if !isOurs || pid == strconv.Itoa(os.Getpid()) {
			continue
		}
		if _, err = os.Stat("/proc/" + pid); err == nil {
			continue
		}
		deleteTable(table.Name)
	}
}
