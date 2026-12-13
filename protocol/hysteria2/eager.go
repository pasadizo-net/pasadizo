package hysteria2

import (
	"context"
	"net"
	"strings"
	"time"

	"github.com/pasadizo-net/pasadizo/adapter"
)

// remoteErrorPrefix starts the error that the stream of the Hysteria2 client
// returns when the server answered a TCP request with a failure, with the
// server's message after it: the server could not open the destination.
const remoteErrorPrefix = "remote error: "

// connectEagerly sends the TCP request of a stream that the Hysteria2 client
// opened and waits for the server's answer. The client sends the request with
// the first write and reads the answer with the first read, so a stream
// returned by DialConn says only that the QUIC connection is there: neither
// whether the server reached the destination, nor whether the server still
// answers at all. An empty write sends the request alone, and an empty read
// returns once the answer is read, without waiting for data.
//
// A failure that the server answered is a destination error: the path to the
// server works. The end of ctx ends the wait.
func connectEagerly(ctx context.Context, conn net.Conn) error {
	// the end of ctx, its deadline included, ends the wait through a past
	// deadline on the stream
	stop := context.AfterFunc(ctx, func() {
		conn.SetDeadline(time.Unix(1, 0))
	})
	_, err := conn.Write(nil)
	if err == nil {
		_, err = conn.Read(nil)
	}
	if !stop() {
		// the past deadline stays: the caller closes the stream
		return ctx.Err()
	}
	if err != nil {
		if strings.HasPrefix(err.Error(), remoteErrorPrefix) {
			return adapter.NewDestinationError(err)
		}
		return err
	}
	return nil
}
