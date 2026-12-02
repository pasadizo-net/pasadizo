//go:build !with_quic

package route

func isQUICStreamClosedByRemote(error) bool {
	return false
}
