package hysteria2

import "net/http"

// rejectConnect answers CONNECT with 405 Method Not Allowed, as nginx and IIS
// do. The file and string masquerades ignore the method, so they would answer
// CONNECT with 200, which a client reads as an established tunnel: an active
// probe then sees an open proxy. The proxy masquerade forwards CONNECT to the
// real server and returns its answer, so it needs no check. The same fix is in
// Hysteria (apernet/hysteria#1744).
func rejectConnect(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		handler.ServeHTTP(w, r)
	})
}
