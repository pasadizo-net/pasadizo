package dnstunnel

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
)

const testAlphabet = "v9u8t0s1rqponmlkjihgfedcba765432"

func TestNameCodecRoundTrip(t *testing.T) {
	for _, alphabet := range []string{"", testAlphabet, strings.ToUpper(testAlphabet)} {
		for _, limits := range [][2]int{{0, 0}, {100, 63}, {253, 20}, {120, 8}} {
			codec, err := newNameCodec("t.example.com", alphabet, limits[0], limits[1])
			require.NoError(t, err)
			maxName := limits[0]
			if maxName == 0 {
				maxName = maxTextNameLength
			}
			maxLabel := limits[1]
			if maxLabel == 0 {
				maxLabel = maxLabelLength
			}
			for size := 0; size <= codec.capacity; size++ {
				data := make([]byte, size)
				_, _ = rand.Read(data)
				name, err := codec.encode(data)
				require.NoError(t, err)
				text := strings.TrimSuffix(name.String(), ".")
				require.LessOrEqual(t, len(text), maxName, "name %s", text)
				labels := strings.Split(text, ".")
				for _, label := range labels[:len(labels)-3] {
					require.LessOrEqual(t, len(label), maxLabel)
					require.NotEmpty(t, label)
				}
				decoded, ok := codec.decode(name)
				require.True(t, ok)
				require.True(t, bytes.Equal(data, decoded))
				// Resolvers may change the case of a name.
				upper, err := dnsmessage.NewName(strings.ToUpper(name.String()))
				require.NoError(t, err)
				decoded, ok = codec.decode(upper)
				require.True(t, ok)
				require.True(t, bytes.Equal(data, decoded))
			}
			_, err = codec.encode(make([]byte, codec.capacity+1))
			require.Error(t, err)
		}
	}
}

func TestNameCodecCapacity(t *testing.T) {
	codec, err := newNameCodec("t.example.com", "", 0, 0)
	require.NoError(t, err)
	// dnstt's capacity for the same domain: 253 - 13 characters, of which
	// 236 are data in four labels, 147 bytes.
	require.Equal(t, 147, codec.capacity)
	short, err := newNameCodec("t.example.com", "", 100, 63)
	require.NoError(t, err)
	require.Less(t, short.capacity, codec.capacity)
	_, err = newNameCodec("t.example.com", "", 40, 63)
	require.ErrorContains(t, err, "leaves")
}

func TestNameCodecAlphabet(t *testing.T) {
	codec, err := newNameCodec("t.example.com", testAlphabet, 0, 0)
	require.NoError(t, err)
	data := make([]byte, codec.capacity)
	_, _ = rand.Read(data)
	name, err := codec.encode(data)
	require.NoError(t, err)
	prefix, ok := codec.trim(name)
	require.True(t, ok)
	for _, c := range strings.ReplaceAll(prefix, ".", "") {
		require.Contains(t, testAlphabet, string(c))
	}
	// A name in one alphabet is not data in another.
	other, err := newNameCodec("t.example.com", "", 0, 0)
	require.NoError(t, err)
	decoded, ok := other.decode(name)
	require.False(t, ok && bytes.Equal(decoded, data))

	for _, bad := range []string{"abc", strings.Repeat("a", 32), "abcdefghijklmnopqrstuvwxyz23456-", "abcdefghijklmnopqrstuvwxyz23456A"[:31] + "!"} {
		_, err = newNameCodec("t.example.com", bad, 0, 0)
		require.Error(t, err, bad)
	}
}

func TestNameCodecZone(t *testing.T) {
	codec, err := newNameCodec("T.Example.com.", "", 0, 0)
	require.NoError(t, err)
	for name, want := range map[string]bool{
		"t.example.com.":         true,
		"abc.t.example.com.":     true,
		"ABC.T.EXAMPLE.COM.":     true,
		"abc.xt.example.com.":    false,
		"abc.t.example.org.":     false,
		"example.com.":           false,
		"t.example.com.evil.":    false,
		"abct.example.com.":      false,
		"a.b.c.t.example.com.":   true,
		"_.t.example.com.":       true,
		"www.google.com.":        false,
		"t.example.com.example.": false,
	} {
		require.Equal(t, want, codec.inZone(dnsmessage.MustNewName(name)), name)
	}
	_, ok := codec.decode(dnsmessage.MustNewName("t.example.com."))
	require.True(t, ok)
	_, ok = codec.decode(dnsmessage.MustNewName("not-base32!.t.example.com."))
	require.False(t, ok)
}
