// Package tlshello parses a TLS ClientHello into an ordered, readable view and
// computes its JA4 fingerprint. It is used to compare the hello of a real
// browser with the hello a uTLS profile builds.
package tlshello

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
)

// GREASE is how a GREASE value (RFC 8701) is written in a Hello.
const GREASE = "GREASE"

// Extension is one extension of a ClientHello, in the order it was sent.
type Extension struct {
	Type uint16 `json:"-"`
	// Name is the extension's name, or GREASE.
	Name string `json:"name"`
	// Code is the extension's code point in hex, or GREASE.
	Code   string `json:"code"`
	Length int    `json:"length"`
	// Value is the parsed contents, in a form that does not depend on
	// randomness (key bytes, GREASE values, the SNI and padding lengths
	// that follow the SNI are left out or reduced to their sizes).
	Value string `json:"value,omitempty"`
}

// Hello is a parsed ClientHello.
type Hello struct {
	LegacyVersion      string      `json:"legacy_version"`
	SessionIDLength    int         `json:"session_id_length"`
	CipherSuites       []string    `json:"cipher_suites"`
	CompressionMethods []int       `json:"compression_methods"`
	Extensions         []Extension `json:"extensions"`
	JA4                string      `json:"ja4"`
	// JA4R is the raw JA4 (the sorted lists before hashing).
	JA4R string `json:"ja4_r"`
	// Length is the size of the handshake message.
	Length int `json:"length"`

	ciphers    []uint16
	sigAlgs    []uint16
	alpn       []string
	sni        bool
	maxVersion uint16
}

// IsGREASE reports whether v is a GREASE value.
func IsGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a && v>>8 == v&0xff
}

// ReadRecords reads TLS handshake records from r until one complete
// ClientHello handshake message is read, and returns the raw records and the
// handshake message.
func ReadRecords(r io.Reader) (records []byte, message []byte, err error) {
	for {
		header := make([]byte, 5)
		_, err = io.ReadFull(r, header)
		if err != nil {
			return nil, nil, err
		}
		if header[0] != 22 {
			return nil, nil, E.New("not a handshake record: ", header[0])
		}
		length := int(binary.BigEndian.Uint16(header[3:]))
		body := make([]byte, length)
		_, err = io.ReadFull(r, body)
		if err != nil {
			return nil, nil, err
		}
		records = append(records, header...)
		records = append(records, body...)
		message = append(message, body...)
		if len(message) >= 4 {
			if message[0] != 1 {
				return nil, nil, E.New("not a ClientHello: ", message[0])
			}
			need := 4 + (int(message[1])<<16 | int(message[2])<<8 | int(message[3]))
			if len(message) >= need {
				return records, message[:need], nil
			}
		}
	}
}

type reader struct {
	b   []byte
	err error
	// parent is the reader this one is a vector of. An error in a vector is
	// an error of every reader it is nested in.
	parent *reader
}

func (r *reader) fail(err error) {
	for ; r != nil; r = r.parent {
		if r.err == nil {
			r.err = err
		}
	}
}

// end fails the reader when bytes are left in it.
func (r *reader) end() {
	if r.err == nil && len(r.b) > 0 {
		r.fail(E.New(len(r.b), " trailing byte(s)"))
	}
}

func (r *reader) n(n int) []byte {
	if r.err != nil {
		return nil
	}
	if len(r.b) < n {
		r.fail(io.ErrUnexpectedEOF)
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) u8() int {
	v := r.n(1)
	if v == nil {
		return 0
	}
	return int(v[0])
}

func (r *reader) u16() int {
	v := r.n(2)
	if v == nil {
		return 0
	}
	return int(binary.BigEndian.Uint16(v))
}

func (r *reader) u24() int {
	v := r.n(3)
	if v == nil {
		return 0
	}
	return int(v[0])<<16 | int(v[1])<<8 | int(v[2])
}

func (r *reader) vec8() *reader  { return &reader{b: r.n(r.u8()), err: r.err, parent: r} }
func (r *reader) vec16() *reader { return &reader{b: r.n(r.u16()), err: r.err, parent: r} }

// u16s reads the rest of the reader as a list of 16-bit values.
func (r *reader) u16s() []uint16 {
	var out []uint16
	for len(r.b) >= 2 && r.err == nil {
		out = append(out, uint16(r.u16()))
	}
	r.end()
	return out
}

// Parse parses a ClientHello handshake message (starting with the handshake
// type byte).
func Parse(message []byte) (*Hello, error) {
	r := &reader{b: message}
	if r.u8() != 1 {
		return nil, E.New("not a ClientHello")
	}
	body := &reader{b: r.n(r.u24()), err: r.err}
	h := &Hello{Length: len(message)}
	h.LegacyVersion = versionName(uint16(body.u16()))
	body.n(32)
	h.SessionIDLength = len(body.vec8().b)
	h.ciphers = body.vec16().u16s()
	for _, c := range h.ciphers {
		h.CipherSuites = append(h.CipherSuites, cipherName(c))
	}
	for _, method := range body.vec8().b {
		h.CompressionMethods = append(h.CompressionMethods, int(method))
	}
	exts := body.vec16()
	for len(exts.b) > 0 && exts.err == nil {
		typ := uint16(exts.u16())
		data := exts.vec16()
		ext := Extension{Type: typ, Length: len(data.b), Name: extensionName(typ), Code: fmt.Sprintf("%04x", typ)}
		if IsGREASE(typ) {
			ext.Name, ext.Code = GREASE, GREASE
		}
		ext.Value = h.extensionValue(typ, data)
		data.end()
		if data.err != nil {
			return nil, E.Cause(data.err, "extension ", ext.Code)
		}
		h.Extensions = append(h.Extensions, ext)
	}
	body.end()
	if body.err != nil || exts.err != nil {
		return nil, E.New("malformed ClientHello")
	}
	h.JA4, h.JA4R = h.ja4()
	return h, nil
}

func (h *Hello) extensionValue(typ uint16, d *reader) string {
	switch typ {
	case 0x0000:
		list := d.vec16()
		var names []string
		for len(list.b) > 0 && list.err == nil {
			list.u8()
			names = append(names, string(list.vec16().b))
		}
		h.sni = len(names) > 0
		return fmt.Sprintf("%d name(s)", len(names))
	case 0x000a:
		return groupList(d.vec16().u16s())
	case 0x000b:
		return byteList(d.vec8().b)
	case 0x000d:
		h.sigAlgs = d.vec16().u16s()
		names := make([]string, len(h.sigAlgs))
		for i, s := range h.sigAlgs {
			names[i] = sigName(s)
		}
		return strings.Join(names, ",")
	case 0x0010:
		h.alpn = protocols(d.vec16())
		return strings.Join(h.alpn, ",")
	case 0x4469, 0x44cd:
		return strings.Join(protocols(d.vec16()), ",")
	case 0x0005:
		statusType := d.u8()
		responders := d.vec16()
		exts := d.vec16()
		return fmt.Sprintf("type=%d responder_ids=%d extensions=%d", statusType, len(responders.b), len(exts.b))
	case 0x001b:
		algs := d.vec8().u16s()
		names := make([]string, len(algs))
		for i, a := range algs {
			names[i] = map[uint16]string{1: "zlib", 2: "brotli", 3: "zstd"}[a]
			if names[i] == "" {
				names[i] = fmt.Sprintf("0x%04x", a)
			}
		}
		return strings.Join(names, ",")
	case 0x002b:
		versions := d.vec8().u16s()
		names := make([]string, len(versions))
		for i, v := range versions {
			names[i] = versionName(v)
			if !IsGREASE(v) && v > h.maxVersion {
				h.maxVersion = v
			}
		}
		return strings.Join(names, ",")
	case 0x002d:
		return byteList(d.vec8().b)
	case 0x0033:
		shares := d.vec16()
		var parts []string
		for len(shares.b) > 0 && shares.err == nil {
			group := uint16(shares.u16())
			key := shares.vec16()
			parts = append(parts, fmt.Sprintf("%s:%d", groupName(group), len(key.b)))
		}
		return strings.Join(parts, ",")
	case 0xfe0d:
		outer := d.u8()
		if outer != 0 {
			d.n(len(d.b))
			return fmt.Sprintf("type=%d", outer)
		}
		kdf, aead := d.u16(), d.u16()
		d.u8()
		enc := d.vec16()
		payload := d.vec16()
		return fmt.Sprintf("outer kdf=0x%04x aead=0x%04x enc=%d payload=%d", kdf, aead, len(enc.b), len(payload.b))
	case 0x0015:
		zero := !slices.ContainsFunc(d.n(len(d.b)), func(b byte) bool { return b != 0 })
		return fmt.Sprintf("zeros=%t", zero)
	case 0xff01:
		return fmt.Sprintf("renegotiated_connection=%d", len(d.vec8().b))
	case 0x0029:
		identities := d.vec16()
		count := 0
		for len(identities.b) > 0 && identities.err == nil {
			identities.vec16()
			identities.n(4)
			count++
		}
		d.vec16()
		return fmt.Sprintf("identities=%d", count)
	}
	if IsGREASE(typ) {
		return fmt.Sprintf("%d byte(s)", len(d.n(len(d.b))))
	}
	return hex.EncodeToString(d.n(len(d.b)))
}

// byteList prints a list of one-byte values, such as point formats, as
// decimal numbers.
func byteList(b []byte) string {
	values := make([]int, len(b))
	for i, v := range b {
		values[i] = int(v)
	}
	return fmt.Sprint(values)
}

func protocols(list *reader) []string {
	var out []string
	for len(list.b) > 0 && list.err == nil {
		out = append(out, string(list.vec8().b))
	}
	return out
}

func groupList(groups []uint16) string {
	names := make([]string, len(groups))
	for i, g := range groups {
		names[i] = groupName(g)
	}
	return strings.Join(names, ",")
}

func hex4(values []uint16) string {
	parts := make([]string, len(values))
	for i, v := range values {
		parts[i] = fmt.Sprintf("%04x", v)
	}
	return strings.Join(parts, ",")
}

func hash12(s string) string {
	if s == "" {
		return "000000000000"
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

// ja4 computes JA4 for a hello received over TCP.
func (h *Hello) ja4() (string, string) {
	ciphers := slices.DeleteFunc(slices.Clone(h.ciphers), IsGREASE)
	var exts []uint16
	extCount := 0
	for _, e := range h.Extensions {
		if IsGREASE(e.Type) {
			continue
		}
		extCount++
		if e.Type != 0x0000 && e.Type != 0x0010 {
			exts = append(exts, e.Type)
		}
	}
	slices.Sort(ciphers)
	slices.Sort(exts)
	version := map[uint16]string{0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10"}[h.maxVersion]
	if version == "" {
		version = "00"
	}
	sni := "i"
	if h.sni {
		sni = "d"
	}
	alpn := "00"
	if len(h.alpn) > 0 && h.alpn[0] != "" {
		first := h.alpn[0]
		alpn = string(first[0]) + string(first[len(first)-1])
	}
	a := fmt.Sprintf("t%s%s%02d%02d%s", version, sni, min(len(ciphers), 99), min(extCount, 99), alpn)
	b := hex4(ciphers)
	c := hex4(exts)
	sigAlgs := slices.DeleteFunc(slices.Clone(h.sigAlgs), IsGREASE)
	if len(sigAlgs) > 0 {
		c += "_" + hex4(sigAlgs)
	}
	return a + "_" + hash12(b) + "_" + hash12(c), a + "_" + b + "_" + c
}

// Invariant is what stays the same between two hellos of a client that
// shuffles its extensions and picks new GREASE values, key shares and ECH
// GREASE sizes for each connection, as Chrome does.
type Invariant struct {
	LegacyVersion      string
	SessionIDLength    int
	CipherSuites       []string
	CompressionMethods []int
	// ExtensionSet is the sorted list of extensions, GREASE ones included.
	ExtensionSet   []string
	FirstExtension string
	LastExtension  string
	// Extensions holds the value of each extension but GREASE and
	// encrypted_client_hello, whose sizes vary.
	Extensions map[string]string
	JA4        string
}

// ECHValue returns the value of the encrypted_client_hello extension, or "".
func (h *Hello) ECHValue() string {
	for _, e := range h.Extensions {
		if e.Code == "fe0d" {
			return fmt.Sprintf("len=%d %s", e.Length, e.Value)
		}
	}
	return ""
}

// Order returns the extension names in the order they were sent.
func (h *Hello) Order() string {
	names := make([]string, len(h.Extensions))
	for i, e := range h.Extensions {
		names[i] = e.Name
	}
	return strings.Join(names, ",")
}

// Invariant returns the parts of the hello that do not change between
// connections. It reads only the exported fields, so it works on a hello read
// back from JSON.
func (h *Hello) Invariant() Invariant {
	invariant := Invariant{
		LegacyVersion:      h.LegacyVersion,
		SessionIDLength:    h.SessionIDLength,
		CipherSuites:       h.CipherSuites,
		CompressionMethods: h.CompressionMethods,
		ExtensionSet:       h.ExtensionSet(),
		Extensions:         map[string]string{},
		JA4:                h.JA4,
	}
	if len(h.Extensions) > 0 {
		invariant.FirstExtension = h.Extensions[0].Name
		invariant.LastExtension = h.Extensions[len(h.Extensions)-1].Name
	}
	for _, e := range h.Extensions {
		if e.Code == GREASE || e.Code == "fe0d" {
			continue
		}
		invariant.Extensions[e.Name+"("+e.Code+")"] = fmt.Sprintf("len=%d %s", e.Length, e.Value)
	}
	return invariant
}

// ExtensionSet returns the extension names of the hello sorted, with GREASE
// extensions counted.
func (h *Hello) ExtensionSet() []string {
	var names []string
	for _, e := range h.Extensions {
		names = append(names, e.Name+"("+e.Code+")")
	}
	slices.Sort(names)
	return names
}

// String prints the hello in an ordered, readable form.
func (h *Hello) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "ClientHello: %d bytes, legacy_version %s, session_id %d bytes\n", h.Length, h.LegacyVersion, h.SessionIDLength)
	fmt.Fprintf(&b, "JA4   %s\nJA4_r %s\n", h.JA4, h.JA4R)
	fmt.Fprintf(&b, "cipher_suites (%d): %s\n", len(h.CipherSuites), strings.Join(h.CipherSuites, ","))
	fmt.Fprintf(&b, "compression_methods: %v\n", h.CompressionMethods)
	fmt.Fprintf(&b, "extensions (%d):\n", len(h.Extensions))
	for i, e := range h.Extensions {
		fmt.Fprintf(&b, "  %2d %-6s %-28s len=%-4d %s\n", i, e.Code, e.Name, e.Length, e.Value)
	}
	return b.String()
}

func versionName(v uint16) string {
	if IsGREASE(v) {
		return GREASE
	}
	switch v {
	case 0x0304:
		return "TLS1.3"
	case 0x0303:
		return "TLS1.2"
	case 0x0302:
		return "TLS1.1"
	case 0x0301:
		return "TLS1.0"
	}
	return fmt.Sprintf("0x%04x", v)
}

func cipherName(c uint16) string {
	if IsGREASE(c) {
		return GREASE
	}
	return fmt.Sprintf("%04x", c)
}

func groupName(g uint16) string {
	if IsGREASE(g) {
		return GREASE
	}
	switch g {
	case 0x001d:
		return "X25519"
	case 0x0017:
		return "P256"
	case 0x0018:
		return "P384"
	case 0x0019:
		return "P521"
	case 0x11ec:
		return "X25519MLKEM768"
	case 0x6399:
		return "X25519Kyber768Draft00"
	case 0x0200:
		return "MLKEM768"
	case 0x0201:
		return "MLKEM1024"
	case 0x11eb:
		return "SecP256r1MLKEM768"
	case 0x11ed:
		return "SecP384r1MLKEM1024"
	}
	return fmt.Sprintf("0x%04x", g)
}

func sigName(s uint16) string {
	if IsGREASE(s) {
		return GREASE
	}
	return fmt.Sprintf("%04x", s)
}

func extensionName(t uint16) string {
	switch t {
	case 0x0000:
		return "server_name"
	case 0x0005:
		return "status_request"
	case 0x000a:
		return "supported_groups"
	case 0x000b:
		return "ec_point_formats"
	case 0x000d:
		return "signature_algorithms"
	case 0x0010:
		return "alpn"
	case 0x0012:
		return "signed_certificate_timestamp"
	case 0x0015:
		return "padding"
	case 0x0017:
		return "extended_master_secret"
	case 0x001b:
		return "compress_certificate"
	case 0x0023:
		return "session_ticket"
	case 0x0029:
		return "pre_shared_key"
	case 0x002a:
		return "early_data"
	case 0x002b:
		return "supported_versions"
	case 0x002d:
		return "psk_key_exchange_modes"
	case 0x0031:
		return "post_handshake_auth"
	case 0x0033:
		return "key_share"
	case 0x4469:
		return "application_settings_old"
	case 0x44cd:
		return "application_settings"
	case 0xca34:
		return "trust_anchors"
	case 0xfe0d:
		return "encrypted_client_hello"
	case 0xff01:
		return "renegotiation_info"
	}
	return "unknown"
}

// Capture is a set of hellos of one client, as testdata stores them.
type Capture struct {
	// Client names the client and its exact version.
	Client string `json:"client"`
	// How says how the hellos were captured.
	How    string   `json:"how"`
	Hellos []*Hello `json:"hellos"`
}
