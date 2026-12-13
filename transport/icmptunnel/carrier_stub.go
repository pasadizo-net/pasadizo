//go:build !linux

package icmptunnel

import (
	"context"
	"runtime"

	E "github.com/sagernet/sing/common/exceptions"
)

// ListenRaw is Linux only.
func ListenRaw(ctx context.Context, options CarrierOptions) (RawSocket, error) {
	return nil, E.New("icmp-tunnel: raw ICMP sockets are not supported on ", runtime.GOOS, "; a client may use \"socket\": \"ping\" on macOS")
}
