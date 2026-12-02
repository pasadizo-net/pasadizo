//go:build with_quic

package route

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-quic"

	"github.com/stretchr/testify/require"
)

func TestIsClosedOrCanceledQUICStream(t *testing.T) {
	t.Parallel()
	testCases := []struct {
		name   string
		err    error
		closed bool
	}{
		{"remote cancel with code 0", &quic.StreamError{StreamID: 130180, ErrorCode: 0, Remote: true}, true},
		{"remote cancel with code 0, wrapped by sing-quic", qtls.WrapError(&quic.StreamError{StreamID: 130180, ErrorCode: 0, Remote: true}), true},
		{"remote cancel with code 0, wrapped twice", fmt.Errorf("upload: %w", qtls.WrapError(&quic.StreamError{ErrorCode: 0, Remote: true})), true},
		{"local cancel with code 0, wrapped by sing-quic", qtls.WrapError(&quic.StreamError{ErrorCode: 0}), true},
		{"remote cancel with another code", &quic.StreamError{ErrorCode: 1, Remote: true}, false},
		{"remote cancel with another code, wrapped by sing-quic", qtls.WrapError(&quic.StreamError{ErrorCode: 0x100, Remote: true}), false},
		{"local cancel with another code", &quic.StreamError{ErrorCode: 1}, false},
		{"EOF", io.EOF, true},
		{"closed", net.ErrClosed, true},
		{"canceled", context.Canceled, true},
		{"other", errors.New("other"), false},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, testCase.closed, isClosedOrCanceled(testCase.err))
		})
	}
}
