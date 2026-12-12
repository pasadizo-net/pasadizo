package dnstunnel

import (
	"bytes"
	"crypto/rand"
	mrand "math/rand/v2"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
)

// packAnswer builds the response a server sends to a question for name with
// payload, packs it and parses it again, as a resolver passes it on.
func packAnswer(t *testing.T, codec *nameCodec, recordType dnsmessage.Type, name dnsmessage.Name, payload []byte, edns bool, size int) (dnsmessage.Message, int) {
	t.Helper()
	question := dnsmessage.Question{Name: name, Type: recordType, Class: dnsmessage.ClassINET}
	answers, err := answerRecords(question, payload, codec)
	require.NoError(t, err)
	message := dnsmessage.Message{
		Header:    dnsmessage.Header{Response: true, Authoritative: true},
		Questions: []dnsmessage.Question{question},
		Answers:   answers,
	}
	if edns {
		var opt dnsmessage.ResourceHeader
		require.NoError(t, opt.SetEDNS0(size, dnsmessage.RCodeSuccess, false))
		message.Additionals = []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}}
	}
	packed, err := message.Pack()
	require.NoError(t, err)
	var parsed dnsmessage.Message
	require.NoError(t, parsed.Unpack(packed))
	return parsed, len(packed)
}

func TestAnswerRoundTrip(t *testing.T) {
	for _, alphabet := range []string{"", testAlphabet} {
		codec, err := newNameCodec("t.example.com", alphabet, 0, 0)
		require.NoError(t, err)
		longest, err := codec.encode(make([]byte, codec.capacity))
		require.NoError(t, err)
		short, err := codec.encode(make([]byte, 20))
		require.NoError(t, err)
		for _, recordType := range allRecordTypes {
			for _, name := range []dnsmessage.Name{longest, short} {
				for _, size := range []int{512, 1232, 4096} {
					for _, edns := range []bool{true, false} {
						messageSize := size
						if !edns {
							messageSize = minUDPSize
						}
						capacity := answerCapacity(recordType, name, messageSize, edns, codec)
						require.Positive(t, capacity, "%s %d", recordType, size)
						for _, n := range []int{0, 1, capacity / 2, capacity} {
							payload := make([]byte, n)
							_, _ = rand.Read(payload)
							message, packedSize := packAnswer(t, codec, recordType, name, payload, edns, messageSize)
							require.LessOrEqual(t, packedSize, messageSize, "%s, %d bytes, name of %d", recordType, n, name.Length)
							decoded, ok := answerPayload(recordType, message.Answers, codec)
							require.True(t, ok, "%s %d", recordType, n)
							require.True(t, bytes.Equal(payload, decoded), "%s %d", recordType, n)
						}
					}
				}
			}
		}
	}
}

func TestAnswerCapacityValues(t *testing.T) {
	codec, err := newNameCodec("t.example.com", "", 0, 0)
	require.NoError(t, err)
	longest, err := codec.encode(make([]byte, codec.capacity))
	require.NoError(t, err)
	capacity := func(recordType dnsmessage.Type, size int) int {
		return answerCapacity(recordType, longest, size, true, codec)
	}
	// XDNS reports 215 and 932 bytes for TXT, 39 and 174 for A, and 117
	// and 492 for AAAA, at 512 and 1232 bytes; the numbers here are close,
	// with this package's framing.
	require.InDelta(t, 932, capacity(dnsmessage.TypeTXT, 1232), 10)
	require.InDelta(t, 215, capacity(dnsmessage.TypeTXT, 512), 10)
	require.InDelta(t, 174, capacity(dnsmessage.TypeA, 1232), 10)
	require.InDelta(t, 39, capacity(dnsmessage.TypeA, 512), 10)
	require.InDelta(t, 492, capacity(dnsmessage.TypeAAAA, 1232), 40)
	require.InDelta(t, 117, capacity(dnsmessage.TypeAAAA, 512), 15)
	require.Positive(t, capacity(dnsmessage.TypeCNAME, 512))
	require.LessOrEqual(t, capacity(dnsmessage.TypeCNAME, 1232), codec.capacity)
}

func TestAnswerShuffledRecords(t *testing.T) {
	codec, err := newNameCodec("t.example.com", "", 0, 0)
	require.NoError(t, err)
	name, err := codec.encode(make([]byte, 30))
	require.NoError(t, err)
	for _, recordType := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		payload := make([]byte, 100)
		_, _ = rand.Read(payload)
		message, _ := packAnswer(t, codec, recordType, name, payload, true, 1232)
		answers := message.Answers
		mrand.Shuffle(len(answers), func(i, j int) { answers[i], answers[j] = answers[j], answers[i] })
		decoded, ok := answerPayload(recordType, answers, codec)
		require.True(t, ok)
		require.Equal(t, payload, decoded)
		// A missing record loses the answer.
		_, ok = answerPayload(recordType, answers[1:], codec)
		require.False(t, ok)
		// A duplicate index too.
		_, ok = answerPayload(recordType, append(answers, answers[0]), codec)
		require.False(t, ok)
	}
}

func TestAnswerAddressesArePublic(t *testing.T) {
	codec, err := newNameCodec("t.example.com", "", 0, 0)
	require.NoError(t, err)
	name, err := codec.encode(make([]byte, 30))
	require.NoError(t, err)
	payload := make([]byte, 170)
	_, _ = rand.Read(payload)
	message, _ := packAnswer(t, codec, dnsmessage.TypeA, name, payload, true, 1232)
	for _, answer := range message.Answers {
		a := answer.Body.(*dnsmessage.AResource).A
		switch a[0] {
		case 0, 10, 100, 127, 169, 172, 192, 198:
			t.Fatalf("private or special first octet %d", a[0])
		}
		require.Less(t, a[0], byte(224))
	}
	message, _ = packAnswer(t, codec, dnsmessage.TypeAAAA, name, payload, true, 1232)
	for _, answer := range message.Answers {
		aaaa := answer.Body.(*dnsmessage.AAAAResource).AAAA
		require.Equal(t, byte(0x20), aaaa[0]&0xe0, "not in 2000::/3")
	}
}

func TestParseRecordTypes(t *testing.T) {
	types, err := parseRecordTypes([]string{"txt", "A", "aaaa", "CNAME", "A"}, nil)
	require.NoError(t, err)
	require.Equal(t, allRecordTypes, types)
	types, err = parseRecordTypes(nil, []dnsmessage.Type{dnsmessage.TypeTXT})
	require.NoError(t, err)
	require.Equal(t, []dnsmessage.Type{dnsmessage.TypeTXT}, types)
	_, err = parseRecordTypes([]string{"MX"}, nil)
	require.Error(t, err)
}
