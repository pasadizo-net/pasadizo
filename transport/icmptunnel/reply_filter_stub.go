//go:build !linux

package icmptunnel

import (
	"net/netip"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

// ReplyFilter is Linux only.
type ReplyFilter struct{}

func NewReplyFilter(name string, mark uint32) (*ReplyFilter, error) {
	return nil, E.New("icmp-tunnel: the kernel reply filter needs Linux")
}

func (f *ReplyFilter) Add(addrs []netip.Addr, timeout time.Duration) error {
	return nil
}

func (f *ReplyFilter) Close() error {
	return nil
}
