package v2rayxhttp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pasadizo-net/pasadizo/common/tls"
	"github.com/pasadizo-net/pasadizo/log"
	"github.com/pasadizo-net/pasadizo/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// testHandler gives the test each connection the server accepts.
type testHandler struct {
	conns chan net.Conn
}

func (h *testHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.conns <- conn
}

func (h *testHandler) accept(t *testing.T) net.Conn {
	t.Helper()
	select {
	case conn := <-h.conns:
		return conn
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the server accepted no connection")
		return nil
	}
}

type testEnv struct {
	server  *Server
	client  *Client
	handler *testHandler
	// front, when set, runs before the server's handler for each request.
	front atomic.Pointer[func(writer http.ResponseWriter, request *http.Request, next http.Handler)]
}

type testEnvOptions struct {
	options       option.V2RayXHTTPOptions
	clientOptions *option.V2RayXHTTPOptions
	tls           bool
	clientALPN    []string
	// reverseProxy puts an HTTP/1.1 reverse proxy between the client and the
	// server.
	reverseProxy bool
}

func newTestEnv(t *testing.T, envOptions testEnvOptions) *testEnv {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	logger := log.NewNOPFactory().Logger()
	env := &testEnv{handler: &testHandler{conns: make(chan net.Conn, 256)}}

	var serverTLS tls.ServerConfig
	var clientTLS tls.Config
	if envOptions.tls {
		certificate, key := newTestCertificate(t)
		var err error
		serverTLS, err = tls.NewServer(ctx, logger, option.InboundTLSOptions{
			Enabled:     true,
			Certificate: []string{certificate},
			Key:         []string{key},
		})
		require.NoError(t, err)
		require.NoError(t, serverTLS.Start())
		t.Cleanup(func() { serverTLS.Close() })
		clientTLS, err = tls.NewClient(ctx, logger, "127.0.0.1", option.OutboundTLSOptions{
			Enabled:    true,
			ServerName: "example.org",
			Insecure:   true,
			ALPN:       envOptions.clientALPN,
		})
		require.NoError(t, err)
	}

	server, err := NewServer(ctx, logger, envOptions.options, serverTLS, env.handler)
	require.NoError(t, err)
	env.server = server
	next := server.httpServer.Handler
	server.httpServer.Handler = http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if front := env.front.Load(); front != nil {
			(*front)(writer, request, next)
			return
		}
		next.ServeHTTP(writer, request)
	})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })
	serverAddr := M.SocksaddrFromNet(listener.Addr())

	if envOptions.reverseProxy {
		target := &url.URL{Scheme: "http", Host: listener.Addr().String()}
		proxy := httputil.NewSingleHostReverseProxy(target)
		proxy.FlushInterval = -1
		proxyTransport := &http.Transport{}
		proxy.Transport = proxyTransport
		proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		proxyServer := &http.Server{Handler: proxy}
		go proxyServer.Serve(proxyListener)
		t.Cleanup(func() {
			proxyServer.Close()
			proxyTransport.CloseIdleConnections()
		})
		serverAddr = M.SocksaddrFromNet(proxyListener.Addr())
	}

	clientOptions := envOptions.options
	if envOptions.clientOptions != nil {
		clientOptions = *envOptions.clientOptions
	}
	client, err := NewClient(ctx, N.SystemDialer, serverAddr, clientOptions, clientTLS)
	require.NoError(t, err)
	env.client = client
	t.Cleanup(func() { client.Close() })
	return env
}

func (e *testEnv) setFront(front func(writer http.ResponseWriter, request *http.Request, next http.Handler)) {
	e.front.Store(&front)
}

func (e *testEnv) dial(t *testing.T) (clientConn net.Conn, serverConn net.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	clientConn, err := e.client.DialContext(ctx)
	require.NoError(t, err)
	return clientConn, e.handler.accept(t)
}

func (e *testEnv) sessionCount() int {
	e.server.access.Lock()
	defer e.server.access.Unlock()
	return len(e.server.sessions)
}

func newTestCertificate(t *testing.T) (certificate string, key string) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.org"},
		DNSNames:     []string{"example.org"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}

func randomBytes(t *testing.T, size int) []byte {
	t.Helper()
	content := make([]byte, size)
	_, err := rand.Read(content)
	require.NoError(t, err)
	return content
}

// transfer writes content to one end in writes of writeSize bytes and reads it
// from the other end.
func transfer(t *testing.T, from net.Conn, to net.Conn, content []byte, writeSize int) {
	t.Helper()
	writeErr := make(chan error, 1)
	go func() {
		for offset := 0; offset < len(content); offset += writeSize {
			_, err := from.Write(content[offset:min(offset+writeSize, len(content))])
			if err != nil {
				writeErr <- err
				return
			}
		}
		writeErr <- nil
	}()
	received := make([]byte, len(content))
	_, err := io.ReadFull(to, received)
	require.NoError(t, err)
	require.NoError(t, <-writeErr)
	require.True(t, bytes.Equal(content, received), "the content changed on the way")
}

// checkGoroutines fails the test when goroutines stay after the cleanups of
// the test ran. Register it first, so that it runs last.
func checkGoroutines(t *testing.T) {
	t.Helper()
	before := runtime.NumGoroutine()
	t.Cleanup(func() {
		var after int
		for range 100 {
			after = runtime.NumGoroutine()
			if after <= before {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		stacks := make([]byte, 1<<20)
		stacks = stacks[:runtime.Stack(stacks, true)]
		t.Errorf("goroutines leaked: %d before, %d after\n%s", before, after, stacks)
	})
}

func TestTransfer(t *testing.T) {
	testCases := []struct {
		name          string
		env           testEnvOptions
		expectedProto int
	}{
		{name: "http1", expectedProto: 1},
		{name: "tls-http2", env: testEnvOptions{tls: true}, expectedProto: 2},
		{name: "tls-http1", env: testEnvOptions{tls: true, clientALPN: []string{"http/1.1"}}, expectedProto: 1},
		{name: "reverse-proxy-http1", env: testEnvOptions{reverseProxy: true}, expectedProto: 1},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			checkGoroutines(t)
			env := newTestEnv(t, testCase.env)
			var protoMismatch atomic.Int32
			env.setFront(func(writer http.ResponseWriter, request *http.Request, next http.Handler) {
				if request.ProtoMajor != testCase.expectedProto {
					protoMismatch.Add(1)
				}
				next.ServeHTTP(writer, request)
			})
			clientConn, serverConn := env.dial(t)
			defer clientConn.Close()
			defer serverConn.Close()
			// Small writes, then writes larger than one post, in both
			// directions.
			transfer(t, clientConn, serverConn, []byte("ping"), 1)
			transfer(t, serverConn, clientConn, []byte("pong"), 1)
			transfer(t, clientConn, serverConn, randomBytes(t, 64*1024), 100)
			transfer(t, serverConn, clientConn, randomBytes(t, 64*1024), 100)
			transfer(t, clientConn, serverConn, randomBytes(t, 5*1000*1000), 3*1000*1000)
			transfer(t, serverConn, clientConn, randomBytes(t, 5*1000*1000), 3*1000*1000)
			require.Zero(t, protoMismatch.Load(), "requests used another HTTP version")
		})
	}
}

// TestBothDirectionsAtOnce moves data both ways at the same time.
func TestBothDirectionsAtOnce(t *testing.T) {
	checkGoroutines(t)
	env := newTestEnv(t, testEnvOptions{tls: true})
	clientConn, serverConn := env.dial(t)
	defer clientConn.Close()
	defer serverConn.Close()
	var group sync.WaitGroup
	group.Add(2)
	go func() {
		defer group.Done()
		transfer(t, clientConn, serverConn, randomBytes(t, 3*1000*1000), 7000)
	}()
	go func() {
		defer group.Done()
		transfer(t, serverConn, clientConn, randomBytes(t, 3*1000*1000), 7000)
	}()
	group.Wait()
}

func postSeq(request *http.Request) (seq int, isPost bool) {
	if request.Method != http.MethodPost {
		return 0, false
	}
	seq, err := strconv.Atoi(request.URL.Path[strings.LastIndex(request.URL.Path, "/")+1:])
	return seq, err == nil
}

// TestReorderedPosts delivers the posts to the server out of order.
func TestReorderedPosts(t *testing.T) {
	checkGoroutines(t)
	env := newTestEnv(t, testEnvOptions{options: option.V2RayXHTTPOptions{
		ScMaxEachPostBytes:   &option.V2RayXHTTPRange{From: 1000, To: 1000},
		ScMinPostsIntervalMs: &option.V2RayXHTTPRange{From: 0, To: 1},
	}})
	var access sync.Mutex
	var arrival []int
	env.setFront(func(writer http.ResponseWriter, request *http.Request, next http.Handler) {
		if seq, isPost := postSeq(request); isPost {
			// The first post of each window arrives last.
			if seq%uploadWindow == 0 {
				time.Sleep(50 * time.Millisecond)
			}
			access.Lock()
			arrival = append(arrival, seq)
			access.Unlock()
		}
		next.ServeHTTP(writer, request)
	})
	clientConn, serverConn := env.dial(t)
	defer clientConn.Close()
	defer serverConn.Close()
	transfer(t, clientConn, serverConn, randomBytes(t, 40*1000), 40*1000)
	access.Lock()
	defer access.Unlock()
	require.GreaterOrEqual(t, len(arrival), 40)
	reordered := false
	for index := 1; index < len(arrival); index++ {
		if arrival[index] < arrival[index-1] {
			reordered = true
		}
	}
	require.True(t, reordered, "the test did not reorder the posts: ", arrival)
}

// TestLostPost drops one post on the way. The client connection must fail and
// the server must drop the session.
func TestLostPost(t *testing.T) {
	checkGoroutines(t)
	env := newTestEnv(t, testEnvOptions{options: option.V2RayXHTTPOptions{
		ScMaxEachPostBytes: &option.V2RayXHTTPRange{From: 1000, To: 1000},
	}})
	env.setFront(func(writer http.ResponseWriter, request *http.Request, next http.Handler) {
		if seq, isPost := postSeq(request); isPost && seq == 2 {
			writer.WriteHeader(http.StatusBadGateway)
			return
		}
		next.ServeHTTP(writer, request)
	})
	clientConn, serverConn := env.dial(t)
	defer clientConn.Close()
	defer serverConn.Close()
	content := randomBytes(t, 1000)
	writeFailed := make(chan error, 1)
	go func() {
		for {
			_, err := clientConn.Write(content)
			if err != nil {
				writeFailed <- err
				return
			}
		}
	}()
	// The server gets the posts before the lost one, and nothing after it.
	received, err := io.ReadAll(serverConn)
	require.NoError(t, err)
	require.Equal(t, 2000, len(received))
	select {
	case err = <-writeFailed:
		require.ErrorContains(t, err, "post 2")
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the write did not fail")
	}
	_, err = clientConn.Read(make([]byte, 1))
	require.ErrorContains(t, err, "post 2")
	require.Eventually(t, func() bool { return env.sessionCount() == 0 }, 10*time.Second, 10*time.Millisecond)
}

func TestServerClose(t *testing.T) {
	checkGoroutines(t)
	env := newTestEnv(t, testEnvOptions{tls: true})
	clientConn, serverConn := env.dial(t)
	defer clientConn.Close()
	transfer(t, clientConn, serverConn, []byte("hello"), 5)
	_, err := serverConn.Write([]byte("bye"))
	require.NoError(t, err)
	require.NoError(t, serverConn.Close())
	received, err := io.ReadAll(clientConn)
	require.NoError(t, err)
	require.Equal(t, "bye", string(received))
	_, err = clientConn.Write([]byte("late"))
	require.Error(t, err)
	_, err = serverConn.Write([]byte("late"))
	require.Error(t, err)
	_, err = serverConn.Read(make([]byte, 1))
	require.Error(t, err)
	require.Eventually(t, func() bool { return env.sessionCount() == 0 }, 10*time.Second, 10*time.Millisecond)
}

// TestClientClose closes the client directly after a write. The server must
// get all of the write, then the end of the stream.
func TestClientClose(t *testing.T) {
	for _, name := range []string{"http1", "tls-http2"} {
		t.Run(name, func(t *testing.T) {
			checkGoroutines(t)
			env := newTestEnv(t, testEnvOptions{tls: name == "tls-http2", options: option.V2RayXHTTPOptions{
				ScMaxEachPostBytes: &option.V2RayXHTTPRange{From: 10000, To: 10000},
			}})
			clientConn, serverConn := env.dial(t)
			defer serverConn.Close()
			content := randomBytes(t, 200*1000)
			_, err := clientConn.Write(content)
			require.NoError(t, err)
			require.NoError(t, clientConn.Close())
			received, err := io.ReadAll(serverConn)
			require.NoError(t, err)
			require.True(t, bytes.Equal(content, received), "the server got ", len(received), " bytes")
			_, err = clientConn.Write([]byte("late"))
			require.Error(t, err)
			_, err = clientConn.Read(make([]byte, 1))
			require.Error(t, err)
			require.Eventually(t, func() bool { return env.sessionCount() == 0 }, 10*time.Second, 10*time.Millisecond)
		})
	}
}

// TestCloseUnblocksRead closes a client that waits in Read.
func TestCloseUnblocksRead(t *testing.T) {
	checkGoroutines(t)
	env := newTestEnv(t, testEnvOptions{})
	clientConn, serverConn := env.dial(t)
	defer serverConn.Close()
	readErr := make(chan error, 1)
	go func() {
		_, err := clientConn.Read(make([]byte, 1))
		readErr <- err
	}()
	time.Sleep(50 * time.Millisecond)
	require.NoError(t, clientConn.Close())
	select {
	case err := <-readErr:
		require.Error(t, err)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "Close did not stop the read")
	}
}

// TestTransportClose closes the server and the client transports while a
// session is open.
func TestTransportClose(t *testing.T) {
	t.Run("server", func(t *testing.T) {
		checkGoroutines(t)
		env := newTestEnv(t, testEnvOptions{})
		clientConn, serverConn := env.dial(t)
		defer clientConn.Close()
		defer serverConn.Close()
		require.NoError(t, env.server.Close())
		_, err := io.ReadAll(clientConn)
		_ = err // The end of the stream or an error, by the HTTP version.
		_, err = serverConn.Read(make([]byte, 1))
		require.Error(t, err)
	})
	t.Run("client", func(t *testing.T) {
		checkGoroutines(t)
		env := newTestEnv(t, testEnvOptions{})
		clientConn, serverConn := env.dial(t)
		defer serverConn.Close()
		require.NoError(t, env.client.Close())
		_, err := clientConn.Read(make([]byte, 1))
		require.Error(t, err)
		_, err = io.ReadAll(serverConn)
		require.NoError(t, err)
		// The client dials again after Close.
		clientConn, serverConn2 := env.dial(t)
		defer clientConn.Close()
		defer serverConn2.Close()
		transfer(t, clientConn, serverConn2, []byte("again"), 5)
	})
}

func TestConcurrentSessions(t *testing.T) {
	for _, name := range []string{"http1", "tls-http2"} {
		t.Run(name, func(t *testing.T) {
			checkGoroutines(t)
			env := newTestEnv(t, testEnvOptions{tls: name == "tls-http2"})
			const sessions = 48
			// Each server connection sends back what it reads.
			go func() {
				for range sessions {
					conn := <-env.handler.conns
					go func() {
						defer conn.Close()
						io.Copy(conn, conn)
					}()
				}
			}()
			var group sync.WaitGroup
			for range sessions {
				group.Add(1)
				go func() {
					defer group.Done()
					ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
					defer cancel()
					conn, err := env.client.DialContext(ctx)
					if !assertNoError(t, err) {
						return
					}
					defer conn.Close()
					content := make([]byte, 100*1000)
					rand.Read(content)
					go conn.Write(content)
					received := make([]byte, len(content))
					_, err = io.ReadFull(conn, received)
					if assertNoError(t, err) && !bytes.Equal(content, received) {
						t.Error("the content changed on the way")
					}
				}()
			}
			group.Wait()
			require.Eventually(t, func() bool { return env.sessionCount() == 0 }, 10*time.Second, 10*time.Millisecond)
		})
	}
}

func assertNoError(t *testing.T, err error) bool {
	if err != nil {
		t.Error(err)
		return false
	}
	return true
}

// TestBackPressure checks that a client whose server does not read stops
// accepting writes, and continues when the server reads.
func TestBackPressure(t *testing.T) {
	checkGoroutines(t)
	const postBytes = 1000
	const bufferedPosts = 4
	env := newTestEnv(t, testEnvOptions{options: option.V2RayXHTTPOptions{
		ScMaxEachPostBytes:   &option.V2RayXHTTPRange{From: postBytes, To: postBytes},
		ScMinPostsIntervalMs: &option.V2RayXHTTPRange{From: 0, To: 1},
		ScMaxBufferedPosts:   bufferedPosts,
	}})
	clientConn, serverConn := env.dial(t)
	defer clientConn.Close()
	defer serverConn.Close()
	content := randomBytes(t, 100*postBytes)
	var written atomic.Int64
	writeErr := make(chan error, 1)
	go func() {
		for offset := 0; offset < len(content); offset += 100 {
			n, err := clientConn.Write(content[offset : offset+100])
			written.Add(int64(n))
			if err != nil {
				writeErr <- err
				return
			}
		}
		writeErr <- nil
	}()
	time.Sleep(500 * time.Millisecond)
	// The posts the server buffers, the posts in the window of the client,
	// and the buffer of the client.
	limit := int64((bufferedPosts + uploadWindow + 1) * postBytes)
	require.LessOrEqual(t, written.Load(), limit)
	require.Greater(t, written.Load(), int64(0))
	received := make([]byte, len(content))
	_, err := io.ReadFull(serverConn, received)
	require.NoError(t, err)
	require.NoError(t, <-writeErr)
	require.True(t, bytes.Equal(content, received))
}

// TestWireFormat checks what the client sends and what the server answers
// against the format of Xray-core.
func TestWireFormat(t *testing.T) {
	checkGoroutines(t)
	env := newTestEnv(t, testEnvOptions{options: option.V2RayXHTTPOptions{
		Host:          "cdn.example.org",
		Path:          "tunnel?ed=1",
		XPaddingBytes: &option.V2RayXHTTPRange{From: 20, To: 40},
	}})
	type record struct {
		method, path, query, host, referer string
		response                           http.Header
	}
	var access sync.Mutex
	var records []record
	env.setFront(func(writer http.ResponseWriter, request *http.Request, next http.Handler) {
		next.ServeHTTP(writer, request)
		access.Lock()
		records = append(records, record{
			method: request.Method, path: request.URL.Path, query: request.URL.RawQuery, host: request.Host,
			referer: request.Header.Get("Referer"), response: writer.Header().Clone(),
		})
		access.Unlock()
	})
	clientConn, serverConn := env.dial(t)
	transfer(t, clientConn, serverConn, []byte("one"), 3)
	transfer(t, clientConn, serverConn, []byte("two"), 3)
	clientConn.Close()
	serverConn.Close()
	require.Eventually(t, func() bool {
		access.Lock()
		defer access.Unlock()
		return len(records) == 3
	}, 10*time.Second, 10*time.Millisecond)
	access.Lock()
	defer access.Unlock()
	var sessionID string
	posts := make(map[string]bool)
	for _, record := range records {
		require.Equal(t, "cdn.example.org", record.host)
		require.Equal(t, "ed=1", record.query)
		require.True(t, strings.HasPrefix(record.path, "/tunnel/"), record.path)
		parts := strings.Split(strings.TrimPrefix(record.path, "/tunnel/"), "/")
		referer, err := url.Parse(record.referer)
		require.NoError(t, err)
		require.Equal(t, "http://cdn.example.org/tunnel/", referer.Scheme+"://"+referer.Host+referer.Path)
		padding := referer.Query().Get("x_padding")
		require.Equal(t, strings.Repeat("X", len(padding)), padding)
		require.GreaterOrEqual(t, len(padding), 20)
		require.LessOrEqual(t, len(padding), 40)
		responsePadding := record.response.Get("X-Padding")
		require.Equal(t, strings.Repeat("X", len(responsePadding)), responsePadding)
		require.GreaterOrEqual(t, len(responsePadding), 20)
		require.LessOrEqual(t, len(responsePadding), 40)
		require.Equal(t, "no-store", record.response.Get("Cache-Control"))
		switch record.method {
		case http.MethodGet:
			require.Len(t, parts, 1)
			sessionID = parts[0]
			require.Equal(t, "no", record.response.Get("X-Accel-Buffering"))
			require.Equal(t, "text/event-stream", record.response.Get("Content-Type"))
		case http.MethodPost:
			require.Len(t, parts, 2)
			posts[parts[0]+"/"+parts[1]] = true
		default:
			require.FailNow(t, "unexpected method", record.method)
		}
	}
	require.Len(t, sessionID, 36, "the session id is a UUID")
	require.Equal(t, map[string]bool{sessionID + "/0": true, sessionID + "/1": true}, posts)
}

// TestServerRequests sends raw requests to the server.
func TestServerRequests(t *testing.T) {
	checkGoroutines(t)
	env := newTestEnv(t, testEnvOptions{options: option.V2RayXHTTPOptions{
		Path:               "/x",
		XPaddingBytes:      &option.V2RayXHTTPRange{From: 10, To: 20},
		ScMaxEachPostBytes: &option.V2RayXHTTPRange{From: 100, To: 100},
		NoSSEHeader:        true,
	}})
	base := env.client.requestURL.Scheme + "://" + env.client.requestURL.Host
	httpClient := &http.Client{Transport: &http.Transport{}}
	defer httpClient.CloseIdleConnections()
	do := func(method string, path string, referer string, body string) *http.Response {
		request, err := http.NewRequest(method, base+path, strings.NewReader(body))
		require.NoError(t, err)
		if referer != "" {
			request.Header.Set("Referer", referer)
		}
		response, err := httpClient.Do(request)
		require.NoError(t, err)
		t.Cleanup(func() { response.Body.Close() })
		return response
	}
	padding := func(length int) string {
		return "http://example.org/x/?x_padding=" + strings.Repeat("X", length)
	}
	testCases := []struct {
		name, method, path, referer, body string
		status                            int
	}{
		{"post", http.MethodPost, "/x/a/0", padding(10), "data", http.StatusOK},
		{"post padding at the upper end", http.MethodPost, "/x/a/1", padding(20), "data", http.StatusOK},
		{"post padding in the query", http.MethodPost, "/x/a/2?x_padding=" + strings.Repeat("X", 15), "", "data", http.StatusOK},
		{"duplicate post", http.MethodPost, "/x/a/0", padding(10), "data", http.StatusOK},
		{"no padding", http.MethodPost, "/x/a/3", "", "data", http.StatusBadRequest},
		{"short padding", http.MethodPost, "/x/a/3", padding(9), "data", http.StatusBadRequest},
		{"long padding", http.MethodPost, "/x/a/3", padding(21), "data", http.StatusBadRequest},
		{"bad path", http.MethodPost, "/y/a/3", padding(10), "data", http.StatusNotFound},
		{"no session", http.MethodGet, "/x/", padding(10), "", http.StatusBadRequest},
		{"long session", http.MethodGet, "/x/" + strings.Repeat("a", maxSessionIDLength+1), padding(10), "", http.StatusBadRequest},
		{"extra path", http.MethodPost, "/x/a/3/4", padding(10), "data", http.StatusBadRequest},
		{"bad sequence number", http.MethodPost, "/x/a/b", padding(10), "data", http.StatusBadRequest},
		{"stream-up", http.MethodPost, "/x/a", padding(10), "data", http.StatusBadRequest},
		{"bad method", http.MethodPut, "/x/a/3", padding(10), "data", http.StatusMethodNotAllowed},
		{"large post", http.MethodPost, "/x/a/3", padding(10), strings.Repeat("d", 101), http.StatusRequestEntityTooLarge},
		{"post of the largest size", http.MethodPost, "/x/a/3", padding(10), strings.Repeat("d", 100), http.StatusOK},
	}
	for _, testCase := range testCases {
		response := do(testCase.method, testCase.path, testCase.referer, testCase.body)
		require.Equal(t, testCase.status, response.StatusCode, testCase.name)
		responsePadding := response.Header.Get("X-Padding")
		if testCase.status != http.StatusNotFound {
			require.GreaterOrEqual(t, len(responsePadding), 10, testCase.name)
			require.LessOrEqual(t, len(responsePadding), 20, testCase.name)
		}
	}
	// The GET request of the session reads the posts made before it.
	response := do(http.MethodGet, "/x/a", padding(10), "")
	require.Equal(t, http.StatusOK, response.StatusCode)
	require.Empty(t, response.Header.Get("Content-Type"), "no_sse_header is set")
	serverConn := env.handler.accept(t)
	received := make([]byte, 12+100)
	_, err := io.ReadFull(serverConn, received)
	require.NoError(t, err)
	require.Equal(t, "datadatadata"+strings.Repeat("d", 100), string(received))
	// A second GET request for the same session is refused.
	require.Equal(t, http.StatusConflict, do(http.MethodGet, "/x/a", padding(10), "").StatusCode)
	serverConn.Close()
	_, err = io.ReadAll(response.Body)
	require.NoError(t, err)
}

// TestSessionExpiry posts to a session that never gets its GET request.
func TestSessionExpiry(t *testing.T) {
	checkGoroutines(t)
	env := newTestEnv(t, testEnvOptions{})
	env.server.sessionTTL = 100 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, env.client.post(ctx, "orphan", 0, []byte("data")))
	require.Equal(t, 1, env.sessionCount())
	require.Eventually(t, func() bool { return env.sessionCount() == 0 }, 5*time.Second, 10*time.Millisecond)
}

// rawPost sends the headers of a POST that declares contentLength bytes, then
// body, over a new HTTP/1.1 connection, and returns the connection.
func rawPost(t *testing.T, env *testEnv, sessionID string, contentLength int, body string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", env.client.requestURL.Host)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	_, err = io.WriteString(conn, "POST /"+sessionID+"/0 HTTP/1.1\r\n"+
		"Host: "+env.client.host+"\r\n"+
		"Referer: "+env.client.referer+env.client.config.newPadding()+"\r\n"+
		"Content-Length: "+strconv.Itoa(contentLength)+"\r\n\r\n"+body)
	require.NoError(t, err)
	return conn
}

func readStatus(t *testing.T, conn net.Conn) int {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(10*time.Second)))
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	response.Body.Close()
	return response.StatusCode
}

// TestPostNotSizedFromContentLength declares a body of the largest size and
// sends a few bytes of it: the server must not allocate the declared size.
func TestPostNotSizedFromContentLength(t *testing.T) {
	checkGoroutines(t)
	env := newTestEnv(t, testEnvOptions{})
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	conn := rawPost(t, env, "declared", defaultMaxEachPostBytes, "data")
	require.NoError(t, conn.(*net.TCPConn).CloseWrite())
	require.Equal(t, http.StatusBadRequest, readStatus(t, conn))
	runtime.ReadMemStats(&after)
	require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(defaultMaxEachPostBytes/2))
}

// TestStalledPost sends a POST body slower than the server waits for it, then
// one that keeps sending.
func TestStalledPost(t *testing.T) {
	checkGoroutines(t)
	env := newTestEnv(t, testEnvOptions{})
	env.server.postTimeout = 200 * time.Millisecond
	conn := rawPost(t, env, "stalled", 100, "data")
	require.Equal(t, http.StatusBadRequest, readStatus(t, conn))

	// The timeout is between two reads, not for the whole body.
	conn = rawPost(t, env, "trickle", 6, "")
	for range 6 {
		time.Sleep(100 * time.Millisecond)
		_, err := io.WriteString(conn, "d")
		require.NoError(t, err)
	}
	require.Equal(t, http.StatusOK, readStatus(t, conn))
}

// TestUnconnectedSessionLimits fills the limits of the sessions that have
// posts but no GET request.
func TestUnconnectedSessionLimits(t *testing.T) {
	checkGoroutines(t)
	env := newTestEnv(t, testEnvOptions{})
	env.server.maxUnconnectedSessions = 2
	env.server.maxUnconnectedBytes = 10
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	data := []byte("data")
	require.NoError(t, env.client.post(ctx, "a", 0, data))
	require.NoError(t, env.client.post(ctx, "b", 0, data))
	require.ErrorContains(t, env.client.post(ctx, "c", 0, data), "503")
	require.ErrorContains(t, env.client.post(ctx, "a", 1, data), "503")

	// A GET request connects a session and frees its share of the limits.
	request, err := env.client.newRequest(ctx, http.MethodGet, "a", "", nil)
	require.NoError(t, err)
	response, err := env.client.transport.Load().RoundTrip(request)
	require.NoError(t, err)
	defer response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode)
	serverConn := env.handler.accept(t)
	defer serverConn.Close()
	require.NoError(t, env.client.post(ctx, "a", 1, data))
	require.NoError(t, env.client.post(ctx, "b", 1, data))
	require.NoError(t, env.client.post(ctx, "c", 0, []byte("da")))
	received := make([]byte, 8)
	_, err = io.ReadFull(serverConn, received)
	require.NoError(t, err)
	require.Equal(t, "datadata", string(received))

	env.server.access.Lock()
	require.Equal(t, 2, env.server.unconnected)
	require.Equal(t, 10, env.server.unconnectedBytes)
	env.server.access.Unlock()
}

// TestStalledPostResponse never answers a post over HTTP/1.1: the client
// connection must fail instead of waiting for the kernel.
func TestStalledPostResponse(t *testing.T) {
	checkGoroutines(t)
	env := newTestEnv(t, testEnvOptions{})
	env.client.postTimeout = 200 * time.Millisecond
	env.setFront(func(writer http.ResponseWriter, request *http.Request, next http.Handler) {
		if _, isPost := postSeq(request); isPost {
			<-request.Context().Done()
			return
		}
		next.ServeHTTP(writer, request)
	})
	clientConn, serverConn := env.dial(t)
	defer clientConn.Close()
	defer serverConn.Close()
	_, err := clientConn.Write([]byte("data"))
	require.NoError(t, err)
	readErr := make(chan error, 1)
	go func() {
		_, err := clientConn.Read(make([]byte, 1))
		readErr <- err
	}()
	select {
	case err = <-readErr:
		require.ErrorContains(t, err, "post 0")
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the read did not fail")
	}
}

func TestHostCheck(t *testing.T) {
	checkGoroutines(t)
	clientOptions := option.V2RayXHTTPOptions{Host: "other.example.org"}
	env := newTestEnv(t, testEnvOptions{
		options:       option.V2RayXHTTPOptions{Host: "cdn.example.org"},
		clientOptions: &clientOptions,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := env.client.DialContext(ctx)
	if err == nil {
		_, err = conn.Read(make([]byte, 1))
		conn.Close()
	}
	require.ErrorContains(t, err, "404")
	require.True(t, sameHost("CDN.example.org:8443", "cdn.example.org"))
	require.False(t, sameHost("cdn.example.org.evil", "cdn.example.org"))
}

func TestPaddingLength(t *testing.T) {
	c, err := newConfig(option.V2RayXHTTPOptions{})
	require.NoError(t, err)
	require.Equal(t, option.V2RayXHTTPRange{From: 100, To: 1000}, c.padding)
	seen := make(map[int]bool)
	for range 20000 {
		padding := c.newPadding()
		require.GreaterOrEqual(t, len(padding), 100)
		require.LessOrEqual(t, len(padding), 1000)
		require.True(t, c.validPadding(padding))
		seen[len(padding)] = true
	}
	require.True(t, seen[100] && seen[1000], "both ends of the range are used")
	require.False(t, c.validPadding(""))
	require.False(t, c.validPadding(strings.Repeat("X", 99)))
	require.False(t, c.validPadding(strings.Repeat("X", 1001)))
	c, err = newConfig(option.V2RayXHTTPOptions{XPaddingBytes: &option.V2RayXHTTPRange{From: 7, To: 7}})
	require.NoError(t, err)
	require.Len(t, c.newPadding(), 7)
}

func TestConfig(t *testing.T) {
	c, err := newConfig(option.V2RayXHTTPOptions{Path: "a/b?c=d"})
	require.NoError(t, err)
	require.Equal(t, "/a/b/", c.path)
	require.Equal(t, "c=d", c.query)
	require.Equal(t, int32(1000000), c.maxEachPostBytes.To)
	require.Equal(t, int32(30), c.minPostsIntervalMs.From)
	require.Equal(t, 30, c.maxBufferedPosts)
	c, err = newConfig(option.V2RayXHTTPOptions{Mode: ModePacketUp})
	require.NoError(t, err)
	require.Equal(t, "/", c.path)
	for _, mode := range []string{"auto", "stream-up", "stream-one"} {
		_, err = newConfig(option.V2RayXHTTPOptions{Mode: mode})
		require.Error(t, err, mode)
	}
	_, err = newConfig(option.V2RayXHTTPOptions{ScMaxEachPostBytes: &option.V2RayXHTTPRange{From: 0, To: 10}})
	require.Error(t, err)
}

func TestUploadQueue(t *testing.T) {
	ctx := context.Background()
	t.Run("order", func(t *testing.T) {
		queue := newUploadQueue(4)
		for _, seq := range []uint64{2, 0, 3, 1} {
			require.NoError(t, queue.admit(ctx, seq))
			require.NoError(t, queue.push(seq, []byte{byte('a' + seq)}))
		}
		require.ErrorIs(t, queue.admit(ctx, 2), errDuplicatePost)
		queue.close(nil)
		content, err := io.ReadAll(readerFunc(queue.Read))
		require.NoError(t, err)
		require.Equal(t, "abcd", string(content))
		require.ErrorIs(t, queue.admit(ctx, 9), io.EOF)
	})
	t.Run("missing post", func(t *testing.T) {
		queue := newUploadQueue(4)
		for seq := uint64(1); seq < 4; seq++ {
			require.NoError(t, queue.admit(ctx, seq))
			require.NoError(t, queue.push(seq, []byte("x")))
		}
		// Post 0 never arrived and post 4 is outside the window.
		require.ErrorContains(t, queue.admit(ctx, 4), "post 0 is missing")
		_, err := queue.Read(make([]byte, 1))
		require.ErrorContains(t, err, "post 0 is missing")
	})
	t.Run("slow reader", func(t *testing.T) {
		queue := newUploadQueue(2)
		for seq := uint64(0); seq < 2; seq++ {
			require.NoError(t, queue.admit(ctx, seq))
			require.NoError(t, queue.push(seq, []byte{byte('a' + seq)}))
		}
		// The window is full of posts in order, so the next post waits.
		shortCtx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		require.ErrorIs(t, queue.admit(shortCtx, 2), context.DeadlineExceeded)
		admitted := make(chan error, 1)
		go func() { admitted <- queue.admit(ctx, 2) }()
		buffer := make([]byte, 1)
		_, err := queue.Read(buffer)
		require.NoError(t, err)
		require.Equal(t, "a", string(buffer))
		require.NoError(t, <-admitted)
	})
	t.Run("partial read", func(t *testing.T) {
		queue := newUploadQueue(2)
		require.NoError(t, queue.push(0, []byte("hello")))
		buffer := make([]byte, 2)
		var content []byte
		for len(content) < 5 {
			n, err := queue.Read(buffer)
			require.NoError(t, err)
			content = append(content, buffer[:n]...)
		}
		require.Equal(t, "hello", string(content))
	})
}

type readerFunc func(p []byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }
