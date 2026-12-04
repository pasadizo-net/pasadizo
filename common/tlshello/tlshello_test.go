package tlshello

import (
	"bytes"
	"net"
	"testing"

	utls "github.com/metacubex/utls"
	"github.com/stretchr/testify/require"
)

func chrome133Hello(t *testing.T) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	uConn := utls.UClient(client, &utls.Config{ServerName: "example.com"}, utls.HelloChrome_133)
	require.NoError(t, uConn.BuildHandshakeState())
	return uConn.HandshakeState.Hello.Raw
}

func TestIsGREASE(t *testing.T) {
	t.Parallel()
	for value := range 16 {
		grease := uint16(value<<12 | 0x0a00 | value<<4 | 0x0a)
		require.True(t, IsGREASE(grease), "%04x", grease)
	}
	for _, value := range []uint16{0x0a1a, 0x1a0a, 0x1301, 0x0000, 0xffff} {
		require.False(t, IsGREASE(value), "%04x", value)
	}
}

// The JA4 of uTLS's Chrome 133 is the published JA4 of Chrome of that time.
func TestParseChrome133(t *testing.T) {
	t.Parallel()
	hello, err := Parse(chrome133Hello(t))
	require.NoError(t, err)
	require.Equal(t, "t13d1516h2_8daaf6152771_d8a2da3f94cd", hello.JA4)
	require.Equal(t, GREASE, hello.CipherSuites[0])
	require.Equal(t, GREASE, hello.Extensions[0].Name)
	require.Equal(t, GREASE, hello.Extensions[len(hello.Extensions)-1].Name)
	invariant := hello.Invariant()
	require.Equal(t, "len=1263 GREASE:1,X25519MLKEM768:1216,X25519:32", invariant.Extensions["key_share(0033)"])
	require.Equal(t, "len=5 h2", invariant.Extensions["application_settings(44cd)"])
	require.Equal(t, "len=3 brotli", invariant.Extensions["compress_certificate(001b)"])
}

func TestReadRecordsAcrossRecords(t *testing.T) {
	t.Parallel()
	message := chrome133Hello(t)
	var records []byte
	for rest := message; len(rest) > 0; {
		n := min(len(rest), 500)
		records = append(records, 22, 3, 1, byte(n>>8), byte(n))
		records = append(records, rest[:n]...)
		rest = rest[n:]
	}
	gotRecords, gotMessage, err := ReadRecords(bytes.NewReader(records))
	require.NoError(t, err)
	require.Equal(t, records, gotRecords)
	require.Equal(t, message, gotMessage)
}

func TestParseTruncated(t *testing.T) {
	t.Parallel()
	message := chrome133Hello(t)
	_, err := Parse(message[:len(message)-10])
	require.Error(t, err)
}

// buildHello builds a minimal ClientHello with the given extensions, each a
// type and a body.
func buildHello(extensions ...[]byte) []byte {
	var exts []byte
	for i := 0; i < len(extensions); i += 2 {
		exts = append(exts, extensions[i]...)
		exts = append(exts, byte(len(extensions[i+1])>>8), byte(len(extensions[i+1])))
		exts = append(exts, extensions[i+1]...)
	}
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)                // session_id
	body = append(body, 0, 2, 0x13, 0x01) // cipher_suites
	body = append(body, 1, 0)             // compression_methods
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)
	return append([]byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
}

func TestParseKeyShare(t *testing.T) {
	t.Parallel()
	keyShare := []byte{0x00, 0x33}
	cases := []struct {
		name  string
		body  []byte
		value string
	}{
		{"valid", []byte{0, 6, 0x00, 0x1d, 0, 2, 0xaa, 0xbb}, "X25519:2"},
		{"key longer than the list", []byte{0, 6, 0x00, 0x1d, 0, 9, 0xaa, 0xbb}, ""},
		{"list longer than the extension", []byte{0, 9, 0x00, 0x1d, 0, 2, 0xaa, 0xbb}, ""},
		{"trailing byte in the list", []byte{0, 7, 0x00, 0x1d, 0, 2, 0xaa, 0xbb, 0xcc}, ""},
		{"trailing byte after the list", []byte{0, 6, 0x00, 0x1d, 0, 2, 0xaa, 0xbb, 0xcc}, ""},
	}
	for _, c := range cases {
		hello, err := Parse(buildHello(keyShare, c.body))
		if c.value == "" {
			require.Error(t, err, c.name)
			continue
		}
		require.NoError(t, err, c.name)
		require.Equal(t, c.value, hello.Extensions[0].Value, c.name)
	}
}

func TestParseTrailingBytes(t *testing.T) {
	t.Parallel()
	// supported_versions with one byte too many in its body.
	_, err := Parse(buildHello([]byte{0x00, 0x2b}, []byte{2, 0x03, 0x04, 0x00}))
	require.Error(t, err)
	// An odd byte in a list of 16-bit values.
	_, err = Parse(buildHello([]byte{0x00, 0x0a}, []byte{0, 3, 0x00, 0x1d, 0x00}))
	require.Error(t, err)
	// Bytes after the extensions.
	message := buildHello([]byte{0x00, 0x17}, nil)
	message = append(message, 0)
	message[3]++
	_, err = Parse(message)
	require.Error(t, err)
}
