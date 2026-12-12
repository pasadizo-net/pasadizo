//go:build !linux

package faketcp

import (
	"context"
	"net"

	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Dial opens a fake TCP connection; only on Linux.
func Dial(ctx context.Context, dialer N.Dialer, destination M.Socksaddr, logger logger.ContextLogger) (net.Conn, error) {
	return nil, ErrUnsupported
}

// Listen serves fake TCP on a kernel TCP listener; only on Linux.
func Listen(ctx context.Context, listener net.Listener, logger logger.ContextLogger) (net.PacketConn, error) {
	listener.Close()
	return nil, ErrUnsupported
}
