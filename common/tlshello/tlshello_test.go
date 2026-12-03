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
