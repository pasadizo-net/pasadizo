package hysteria2

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRejectConnect(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(directory, "index.html"), []byte("hello"), 0o644))
	handlers := map[string]http.Handler{
		"string": rejectConnect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("hello"))
		})),
		"file": rejectConnect(http.FileServer(http.Dir(directory))),
	}
	for name, handler := range handlers {
		for _, test := range []struct {
			method, target string
			status         int
		}{
			{http.MethodGet, "/", http.StatusOK},
			{http.MethodPost, "/", http.StatusOK},
			{http.MethodConnect, "example.org:443", http.StatusMethodNotAllowed},
		} {
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequest(test.method, test.target, nil))
			require.Equal(t, test.status, recorder.Code, "%s %s", name, test.method)
			if test.status == http.StatusOK {
				require.Equal(t, "hello", recorder.Body.String(), "%s %s", name, test.method)
			}
		}
	}
}
