package dnstunnel

import (
	"encoding/base32"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/net/dns/dnsmessage"
)

// DefaultAlphabet is lower-case RFC 4648 base32, the encoding of dnstt.
const DefaultAlphabet = "abcdefghijklmnopqrstuvwxyz234567"

const (
	// A name is at most 255 octets on the wire (RFC 1035 2.3.4), which is
	// 253 characters in text form without the final dot.
	maxTextNameLength = 253
	maxLabelLength    = 63
)

// nameCodec puts bytes into the labels of a name under the tunnel's domain and
// takes them out again. The bytes are base32 with the configured alphabet,
// without padding, in labels of at most maxLabel characters, and the whole
// name, in text form without the final dot, is at most maxName characters.
type nameCodec struct {
	domain   dnsmessage.Name
	suffix   string // the domain in lower case, with a leading and a final dot
	encoding *base32.Encoding
	maxLabel int
	maxName  int
	// capacity is the number of bytes one name carries.
	capacity int
}

func newNameCodec(domain string, alphabet string, maxName int, maxLabel int) (*nameCodec, error) {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	if domain == "" {
		return nil, E.New("missing domain")
	}
	for label := range strings.SplitSeq(domain, ".") {
		if label == "" || len(label) > maxLabelLength {
			return nil, E.New("invalid domain: ", domain)
		}
	}
	encoding, err := newEncoding(alphabet)
	if err != nil {
		return nil, err
	}
	if maxName == 0 {
		maxName = maxTextNameLength
	}
	if maxLabel == 0 {
		maxLabel = maxLabelLength
	}
	if maxName < 0 || maxName > maxTextNameLength {
		return nil, E.New("max_name_length must be between 1 and ", maxTextNameLength)
	}
	if maxLabel < 0 || maxLabel > maxLabelLength {
		return nil, E.New("max_label_length must be between 1 and ", maxLabelLength)
	}
	name, err := dnsmessage.NewName(domain + ".")
	if err != nil {
		return nil, E.Cause(err, "invalid domain")
	}
	codec := &nameCodec{
		domain:   name,
		suffix:   "." + domain + ".",
		encoding: encoding,
		maxLabel: maxLabel,
		maxName:  maxName,
	}
	codec.capacity = codec.capacityFor(maxName)
	if codec.capacity < minNameCapacity {
		return nil, E.New("domain ", domain, " leaves ", codec.capacity, " bytes in a name of ", maxName, " characters, less than ", minNameCapacity)
	}
	return codec, nil
}

// capacityFor is the number of bytes that a name of at most maxName
// characters, in text form without the final dot, carries: n characters of
// encoded data in ceil(n/maxLabel) labels, each followed by a dot, then the
// domain.
func (c *nameCodec) capacityFor(maxName int) int {
	room := min(maxName, c.maxName) - (len(c.suffix) - 2)
	for n := room; n > 0; n-- {
		if n+(n+c.maxLabel-1)/c.maxLabel <= room {
			return n * 5 / 8
		}
	}
	return 0
}

// newEncoding checks an alphabet of 32 distinct characters from a-z and 0-9 and
// returns its base32 encoding without padding. An empty alphabet is
// DefaultAlphabet.
func newEncoding(alphabet string) (*base32.Encoding, error) {
	if alphabet == "" {
		alphabet = DefaultAlphabet
	}
	alphabet = strings.ToLower(alphabet)
	if len(alphabet) != 32 {
		return nil, E.New("alphabet must have 32 characters, not ", len(alphabet))
	}
	for i := range len(alphabet) {
		c := alphabet[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return nil, E.New("alphabet may hold only a-z and 0-9, not ", string(c))
		}
		if strings.IndexByte(alphabet[:i], c) >= 0 {
			return nil, E.New("alphabet repeats ", string(c))
		}
	}
	return base32.NewEncoding(alphabet).WithPadding(base32.NoPadding), nil
}

// encode returns the name that carries data, which must not be longer than
// the codec's capacity.
func (c *nameCodec) encode(data []byte) (dnsmessage.Name, error) {
	if len(data) > c.capacity {
		return dnsmessage.Name{}, E.New("data of ", len(data), " bytes is longer than the capacity of ", c.capacity)
	}
	encoded := make([]byte, c.encoding.EncodedLen(len(data)))
	c.encoding.Encode(encoded, data)
	var builder strings.Builder
	builder.Grow(len(encoded) + len(encoded)/c.maxLabel + len(c.suffix))
	for len(encoded) > 0 {
		size := min(len(encoded), c.maxLabel)
		builder.Write(encoded[:size])
		encoded = encoded[size:]
		if len(encoded) > 0 {
			builder.WriteByte('.')
		}
	}
	builder.WriteString(c.suffix)
	text := builder.String()
	if len(data) == 0 {
		text = text[1:]
	}
	return dnsmessage.NewName(text)
}

// decode takes the data out of a name under the codec's domain. It reports
// false when the name is not under the domain or is not valid encoded data.
// The comparison and the decoding ignore case, since resolvers may randomize
// it (draft-vixie-dnsext-dns0x20).
func (c *nameCodec) decode(name dnsmessage.Name) ([]byte, bool) {
	prefix, ok := c.trim(name)
	if !ok {
		return nil, false
	}
	encoded := make([]byte, 0, len(prefix))
	for i := range len(prefix) {
		ch := prefix[i]
		switch {
		case ch == '.':
			continue
		case ch >= 'A' && ch <= 'Z':
			ch += 'a' - 'A'
		}
		encoded = append(encoded, ch)
	}
	data := make([]byte, c.encoding.DecodedLen(len(encoded)))
	n, err := c.encoding.Decode(data, encoded)
	if err != nil {
		return nil, false
	}
	return data[:n], true
}

// trim returns the labels before the domain, without the dot that ends them,
// or false when the name is not the domain or under it.
func (c *nameCodec) trim(name dnsmessage.Name) (string, bool) {
	text := name.Data[:name.Length]
	if len(text) == len(c.suffix)-1 {
		return "", strings.EqualFold(string(text), c.suffix[1:])
	}
	if len(text) < len(c.suffix) {
		return "", false
	}
	cut := len(text) - len(c.suffix)
	if !strings.EqualFold(string(text[cut:]), c.suffix) {
		return "", false
	}
	return string(text[:cut]), true
}

// inZone reports whether name is the domain or under it.
func (c *nameCodec) inZone(name dnsmessage.Name) bool {
	_, ok := c.trim(name)
	return ok
}
