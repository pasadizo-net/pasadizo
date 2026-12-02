//go:build !linux

package libbox

import (
	"os"

	"github.com/pasadizo-net/pasadizo/adapter"
)

func (w *platformInterfaceWrapper) CreateAutoRedirect(options adapter.AutoRedirectOptions) (adapter.AutoRedirectSession, error) {
	return nil, os.ErrInvalid
}

func NewAutoRedirectService(options []byte, handler AutoRedirectHandler) (AutoRedirectSession, error) {
	return nil, os.ErrInvalid
}
