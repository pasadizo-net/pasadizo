// Command clienthello records and compares TLS ClientHellos. It is the tool
// for refreshing the uTLS "chrome" profile (common/tls/utls_chrome.go).
//
// serve records the hello of every connection and answers HTTPS with a
// self-signed certificate; dial sends Pasadizo's own hello; show prints
// recorded hellos; summary prints what a set of hellos have in common, in an
// order that extension shuffling does not change; export writes them as a
// testdata capture.
//
// To refresh the profile:
//
//  1. Capture the current stable Chrome (needs Docker; the image is removed
//     afterwards):
//
//     cmd/internal/clienthello/capture-chrome.sh capture/chrome
//
//  2. Capture Pasadizo with the same server:
//
//     go run ./cmd/internal/clienthello serve -listen 127.0.0.1:8443 -out capture/pasadizo &
//     go run -tags with_utls ./cmd/internal/clienthello dial -fingerprint chrome -count 12
//
//  3. Compare:
//
//     diff <(go run ./cmd/internal/clienthello summary capture/pasadizo/*.bin) \
//     <(go run ./cmd/internal/clienthello summary capture/chrome/hellos/*.bin)
//
//  4. When they differ, add a spec for the new version beside chrome158Spec,
//     point fingerprintChrome at it, store the capture with
//
//     go run ./cmd/internal/clienthello export -client "Google Chrome <version>" \
//     -o common/tls/testdata/chrome_<major>.json capture/chrome/hellos/*.bin
//
//     and test it like TestUTLSChrome158MatchesCapture. Then update the
//     version in docs/configuration/shared/tls.md and .github/README.md.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	ptls "github.com/pasadizo-net/pasadizo/common/tls"
	"github.com/pasadizo-net/pasadizo/common/tlshello"
	"github.com/pasadizo-net/pasadizo/log"
	"github.com/pasadizo-net/pasadizo/option"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "dial":
		err = dial(os.Args[2:])
	case "show":
		err = show(os.Args[2:])
	case "summary":
		err = summary(os.Args[2:])
	case "export":
		err = export(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		log.Fatal(err)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: clienthello serve|dial|show|summary|export [flags]")
	os.Exit(2)
}

// serve accepts TLS connections, records the raw ClientHello of each, prints
// its parsed view, and then completes the handshake and answers HTTP so that
// a browser sees a working server.
func serve(args []string) error {
	flags := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := flags.String("listen", "127.0.0.1:8443", "address to listen on")
	out := flags.String("out", "", "directory for <n>.bin (raw records), <n>.json (parsed) and cert.pem (the server certificate)")
	serverName := flags.String("server-name", "clienthello.test", "name in the self-signed certificate")
	_ = flags.Parse(args)
	if *out != "" {
		err := os.MkdirAll(*out, 0o755)
		if err != nil {
			return err
		}
	}
	certificate, err := ptls.GenerateKeyPair(nil, nil, time.Now, *serverName)
	if err != nil {
		return err
	}
	if *out != "" {
		certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})
		err = os.WriteFile(filepath.Join(*out, "cert.pem"), certificatePEM, 0o644)
		if err != nil {
			return err
		}
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	log.Info("listening on ", listener.Addr())
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "ok\n")
		}),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{*certificate}},
		ReadHeaderTimeout: 10 * time.Second,
	}
	return server.ServeTLS(newCaptureListener(listener, *out), "", "")
}

// captureListener reads the ClientHello of each accepted connection in a
// goroutine of its own, so a client that is slow to send one does not hold up
// the others, and hands the connection to Accept when its hello is recorded.
type captureListener struct {
	net.Listener
	out   string
	ready chan net.Conn
	done  chan struct{}
	err   error
	mu    sync.Mutex
	count int
}

func newCaptureListener(listener net.Listener, out string) *captureListener {
	l := &captureListener{Listener: listener, out: out, ready: make(chan net.Conn), done: make(chan struct{})}
	go l.loop()
	return l
}

func (l *captureListener) loop() {
	defer close(l.done)
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			l.err = err
			return
		}
		go l.capture(conn)
	}
}

func (l *captureListener) capture(conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	records, message, err := tlshello.ReadRecords(conn)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		log.Warn("read hello from ", conn.RemoteAddr(), ": ", err)
		conn.Close()
		return
	}
	l.record(conn.RemoteAddr(), records, message)
	select {
	case l.ready <- &replayConn{Conn: conn, prefix: records}:
	case <-l.done:
		conn.Close()
	}
}

func (l *captureListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.ready:
		return conn, nil
	case <-l.done:
		return nil, l.err
	}
}

func (l *captureListener) record(remote net.Addr, records []byte, message []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.count++
	n := l.count
	hello, err := tlshello.Parse(message)
	if err != nil {
		log.Warn("parse hello ", n, ": ", err)
		return
	}
	fmt.Printf("=== hello %d from %s\n%s\n", n, remote, hello)
	if l.out == "" {
		return
	}
	base := filepath.Join(l.out, fmt.Sprintf("%02d", n))
	err = os.WriteFile(base+".bin", records, 0o644)
	if err == nil {
		err = writeJSON(base+".json", hello)
	}
	if err != nil {
		log.Warn("write hello ", n, ": ", err)
	}
}

type replayConn struct {
	net.Conn
	prefix []byte
}

func (c *replayConn) Read(b []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(b, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(b)
}

// dial sends one ClientHello through Pasadizo's own TLS client with the given
// uTLS fingerprint, and completes the handshake.
func dial(args []string) error {
	flags := flag.NewFlagSet("dial", flag.ExitOnError)
	addr := flags.String("addr", "127.0.0.1:8443", "server address")
	serverName := flags.String("server-name", "clienthello.test", "SNI to send")
	fingerprint := flags.String("fingerprint", "chrome", "uTLS fingerprint name")
	count := flags.Int("count", 1, "number of connections")
	_ = flags.Parse(args)
	for range *count {
		err := dialOnce(*addr, *serverName, *fingerprint)
		if err != nil {
			return err
		}
	}
	return nil
}

func readHello(path string) (*tlshello.Hello, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	_, message, err := tlshello.ReadRecords(file)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	hello, err := tlshello.Parse(message)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return hello, nil
}

// show prints each recorded hello.
func show(args []string) error {
	for _, path := range args {
		hello, err := readHello(path)
		if err != nil {
			return err
		}
		fmt.Printf("=== %s\n%s\n", path, hello)
	}
	return nil
}

// summary prints what a set of recorded hellos have in common, in an order
// that does not depend on extension shuffling, so that two summaries can be
// compared with diff.
func summary(args []string) error {
	values := map[string]map[string]bool{}
	add := func(key string, value string) {
		if values[key] == nil {
			values[key] = map[string]bool{}
		}
		values[key][value] = true
	}
	for _, path := range args {
		hello, err := readHello(path)
		if err != nil {
			return err
		}
		if len(hello.Extensions) == 0 {
			return fmt.Errorf("%s: the hello has no extensions", path)
		}
		add("legacy_version", hello.LegacyVersion)
		add("session_id_length", fmt.Sprint(hello.SessionIDLength))
		add("cipher_suites", strings.Join(hello.CipherSuites, ","))
		add("compression_methods", fmt.Sprint(hello.CompressionMethods))
		add("extension_set", strings.Join(hello.ExtensionSet(), " "))
		add("extension_count", fmt.Sprint(len(hello.Extensions)))
		add("first_extension", hello.Extensions[0].Name)
		add("last_extension", hello.Extensions[len(hello.Extensions)-1].Name)
		add("ja4_a_b", hello.JA4[:strings.LastIndexByte(hello.JA4, '_')])
		add("ja4", hello.JA4)
		add("length", fmt.Sprint(hello.Length))
		add("ja4_r", hello.JA4R)
		for _, e := range hello.Extensions {
			add("ext "+e.Name+"("+e.Code+")", fmt.Sprintf("len=%d %s", e.Length, e.Value))
		}
	}
	for _, key := range slices.Sorted(maps.Keys(values)) {
		fmt.Println(key + ":")
		for _, value := range slices.Sorted(maps.Keys(values[key])) {
			fmt.Println("  " + value)
		}
	}
	return nil
}

// export writes recorded hellos as one capture file for testdata.
func export(args []string) error {
	flags := flag.NewFlagSet("export", flag.ExitOnError)
	client := flags.String("client", "", "the client and its exact version, for example \"Google Chrome 158.0.8127.107 (Linux)\"")
	how := flags.String("how", "", "how the hellos were captured")
	out := flags.String("o", "", "output file")
	_ = flags.Parse(args)
	if *client == "" || *out == "" {
		return errors.New("export needs -client and -o")
	}
	capture := tlshello.Capture{Client: *client, How: *how}
	for _, path := range flags.Args() {
		hello, err := readHello(path)
		if err != nil {
			return err
		}
		capture.Hellos = append(capture.Hellos, hello)
	}
	return writeJSON(*out, capture)
}

func writeJSON(path string, v any) error {
	content, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(content, '\n'), 0o644)
}

func dialOnce(addr string, serverName string, fingerprint string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	config, err := newUTLSClient(ctx, serverName, fingerprint)
	if err != nil {
		return err
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	tlsConn, err := ptls.ClientHandshake(ctx, conn, config)
	if err != nil {
		return err
	}
	state := tlsConn.ConnectionState()
	log.Info("handshake: version ", tls.VersionName(state.Version), ", ", tls.CipherSuiteName(state.CipherSuite), ", alpn ", state.NegotiatedProtocol)
	return tlsConn.Close()
}

// newUTLSClient builds the client the way an outbound does, so the hello is
// the one Pasadizo sends. It needs the with_utls build tag.
func newUTLSClient(ctx context.Context, serverName string, fingerprint string) (ptls.Config, error) {
	return ptls.NewClient(ctx, log.StdLogger(), serverName, option.OutboundTLSOptions{
		Enabled:    true,
		ServerName: serverName,
		Insecure:   true,
		ALPN:       []string{"h2", "http/1.1"},
		UTLS: &option.OutboundUTLSOptions{
			Enabled:     true,
			Fingerprint: fingerprint,
		},
	})
}
