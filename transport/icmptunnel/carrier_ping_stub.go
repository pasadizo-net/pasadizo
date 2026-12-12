//go:build !linux && !darwin

package icmptunnel

import (
	"context"
	"runtime"

	E "github.com/sagernet/sing/common/exceptions"
)

// ListenPing is Linux and macOS only.
func ListenPing(ctx context.Context, options CarrierOptions) (Carrier, []uint16, error) {
	return nil, nil, E.New("icmp-tunnel: ICMP datagram sockets are not supported on ", runtime.GOOS)
}
