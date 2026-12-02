//go:build with_quic

package route

import (
	"errors"

	"github.com/sagernet/quic-go"
)

// isQUICStreamClosedByRemote reports whether err is a QUIC stream that the peer
// cancelled with the application error code 0. Hysteria2 and TUIC close a
// proxied connection this way (CancelRead(0), which the peer sees as
// STOP_SENDING on its next write) when the far side of the connection closed.
// sing-quic takes only the local cancellation with code 0 as net.ErrClosed.
func isQUICStreamClosedByRemote(err error) bool {
	var streamErr *quic.StreamError
	return errors.As(err, &streamErr) && streamErr.Remote && streamErr.ErrorCode == 0
}
