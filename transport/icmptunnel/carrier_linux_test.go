//go:build linux

package icmptunnel

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// These tests open real ICMP sockets on the loopback, add nftables tables and
// set the ping group range, so they run only in a network namespace of their
// own, which PASADIZO_ICMP_NETNS=1 asserts. They need CAP_NET_RAW and, for
// the reply filter, CAP_NET_ADMIN; run them as root of a new user and network
// namespace:
//
//	unshare -rn sh -c 'ip link set lo up && PASADIZO_ICMP_NETNS=1 go test -run Socket ./transport/icmptunnel/'
//
// They are skipped elsewhere.

var loopback = netip.MustParseAddr("127.0.0.1")

func skipWithoutRaw(t *testing.T) {
	t.Helper()
	if os.Getenv("PASADIZO_ICMP_NETNS") != "1" {
		t.Skip("not in a network namespace of the test's own: set PASADIZO_ICMP_NETNS=1 in one")
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP)
	if err != nil {
		t.Skip("no raw ICMP socket: ", err)
	}
	unix.Close(fd)
}

type socketPair struct {
	client *Client
	// echoes counts packets the client received that are its own, sealed
	// with its own key: the kernel's answers to its requests, or to the
	// server's in reverse mode.
	echoes atomic.Int64
}

func startSocketPair(t *testing.T, reverse, ping, filter bool) *socketPair {
	t.Helper()
	// Every server on the loopback sees every packet: each pair has a
	// password of its own.
	config := Config{Password: t.Name() + map[bool]string{false: "", true: " filtered"}[filter], FEC: true}
	server, err := NewServer(config, func(st *Stream) {
		defer st.Close()
		_, _ = io.Copy(st, st)
		st.CloseWrite()
	})
	require.NoError(t, err)
	serverOptions := CarrierOptions{Server: true, Reverse: reverse, Handler: server.Input, Logger: config.Logger}
	if filter {
		serverOptions.Mark = 0x1c3b
	}
	serverCarrier, err := ListenRaw(context.Background(), serverOptions)
	require.NoError(t, err)
	var replyFilter *ReplyFilter
	if filter && !reverse {
		replyFilter, err = NewReplyFilter("pasadizo_icmp_test", serverCarrier.Mark())
		require.NoError(t, err)
	}
	server.Start(serverCarrier, func(peer netip.Addr) {
		if replyFilter != nil {
			require.NoError(t, replyFilter.Add([]netip.Addr{peer}, 0))
		}
	})
	pair := &socketPair{}
	keys, err := newKeyring(config.Password)
	require.NoError(t, err)
	dial := func(ctx context.Context, handler Handler) (Carrier, []uint16, error) {
		counting := func(packet []byte, ident uint16, from netip.Addr) {
			if sid, pn, ok := keys.unmask(packet); ok {
				c2s, _, _ := keys.sessionKeys(sid)
				if _, err := open(nil, c2s, sid, pn, packet); err == nil {
					pair.echoes.Add(1)
				}
			}
			handler(packet, ident, from)
		}
		options := CarrierOptions{Reverse: reverse, Peer: loopback, Handler: counting, Idents: Lanes(IdentBase(config.Password), 4)}
		if ping {
			return ListenPing(ctx, options)
		}
		if filter && reverse {
			options.Mark = 0x1c3b
		}
		carrier, err := ListenRaw(ctx, options)
		if err != nil {
			return nil, nil, err
		}
		if filter && reverse {
			clientFilter, err := NewReplyFilter("pasadizo_icmp_test_client", carrier.Mark())
			require.NoError(t, err)
			require.NoError(t, clientFilter.Add([]netip.Addr{loopback}, 0))
			t.Cleanup(func() { clientFilter.Close() })
		}
		return carrier, options.Idents, nil
	}
	pair.client, err = NewClient(config, loopback, dial)
	require.NoError(t, err)
	t.Cleanup(func() {
		pair.client.Close()
		server.Close()
		serverCarrier.Close()
		if replyFilter != nil {
			replyFilter.Close()
		}
	})
	return pair
}

func TestSocketRaw(t *testing.T) {
	skipWithoutRaw(t)
	pair := startSocketPair(t, false, false, false)
	echo(t, pair.client, 1<<20)
}

func TestSocketReverse(t *testing.T) {
	skipWithoutRaw(t)
	pair := startSocketPair(t, true, false, false)
	echo(t, pair.client, 1<<20)
}

func TestSocketReplyFilter(t *testing.T) {
	skipWithoutRaw(t)
	for _, reverse := range []bool{false, true} {
		t.Run(map[bool]string{false: "normal", true: "reverse"}[reverse], func(t *testing.T) {
			without := startSocketPair(t, reverse, false, false)
			echo(t, without.client, 256<<10)
			with := startSocketPair(t, reverse, false, true)
			echo(t, with.client, 256<<10)
			t.Logf("kernel echoes seen by the client: %d without the filter, %d with it", without.echoes.Load(), with.echoes.Load())
			if !reverse {
				// The kernel answers the first packet before the session
				// exists and its client enters the filter.
				require.Positive(t, without.echoes.Load())
				require.LessOrEqual(t, with.echoes.Load(), int64(2))
			}
		})
	}
}

func TestSocketPing(t *testing.T) {
	skipWithoutRaw(t)
	err := os.WriteFile("/proc/sys/net/ipv4/ping_group_range", []byte("0 0"), 0o644)
	if err != nil && !errors.Is(err, os.ErrPermission) {
		t.Log("ping_group_range: ", err)
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, unix.IPPROTO_ICMP)
	if err != nil {
		t.Skip("no ICMP datagram socket: ", err)
	}
	unix.Close(fd)
	pair := startSocketPair(t, false, true, false)
	echo(t, pair.client, 1<<20)
}
