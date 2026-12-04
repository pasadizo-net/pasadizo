//go:build unix

package hysteria2

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/pasadizo-net/pasadizo/adapter"
	"github.com/pasadizo-net/pasadizo/log"
	"github.com/pasadizo-net/pasadizo/option"

	"github.com/stretchr/testify/require"
)

func TestBrutalBudgetSocketOptions(t *testing.T) {
	t.Parallel()
	logger := log.NewNOPFactory().NewLogger("test")
	socket, err := newBrutalBudgetSocket(nil, logger)
	require.NoError(t, err)
	require.Nil(t, socket)
	socket, err = newBrutalBudgetSocket(&option.Hysteria2BrutalBudget{Name: "house", Mbps: 190}, logger)
	require.NoError(t, err)
	require.Nil(t, socket)
	_, err = newBrutalBudgetSocket(&option.Hysteria2BrutalBudget{Name: "house", Mbps: 190, Socket: "house.sock"}, logger)
	require.ErrorContains(t, err, "absolute")
	_, err = newBrutalBudgetSocket(&option.Hysteria2BrutalBudget{Mbps: 190, Socket: "/run/pasadizo-budget/house.sock"}, logger)
	require.Error(t, err)
	// Without a socket, nothing to start.
	require.NoError(t, (*brutalBudgetSocket)(nil).start(nil))
}

// The socket is open from the start of the inbound or outbound until its scope
// closes.
func TestBrutalBudgetSocketStart(t *testing.T) {
	t.Parallel()
	directory, err := os.MkdirTemp("", "budget")
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(directory) })
	path := filepath.Join(directory, "house.sock")
	logger := log.NewNOPFactory().NewLogger("test")
	socket, err := newBrutalBudgetSocket(&option.Hysteria2BrutalBudget{Name: t.Name(), Mbps: 190, Socket: path}, logger)
	require.NoError(t, err)
	scope := adapter.NewScope(context.Background(), logger)
	require.NoError(t, socket.start(scope))
	info, err := os.Lstat(path)
	require.NoError(t, err)
	require.NotZero(t, info.Mode()&os.ModeSocket)
	require.Equal(t, os.FileMode(0o660), info.Mode().Perm())
	require.NoError(t, scope.Close())
	_, err = os.Lstat(path)
	require.True(t, os.IsNotExist(err))
}
