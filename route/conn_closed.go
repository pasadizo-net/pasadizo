package route

import E "github.com/sagernet/sing/common/exceptions"

// isClosedOrCanceled reports whether a copy ended because one side closed the
// connection, which is the normal end of a proxied connection and not an error.
// It adds to E.IsClosedOrCanceled the closes that only a QUIC stream reports.
func isClosedOrCanceled(err error) bool {
	return E.IsClosedOrCanceled(err) || isQUICStreamClosedByRemote(err)
}
