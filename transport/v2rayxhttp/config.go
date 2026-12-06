// Package v2rayxhttp implements the packet-up mode of Xray-core's XHTTP
// (SplitHTTP) transport.
//
// The wire format follows transport/internet/splithttp of
// github.com/XTLS/Xray-core (MPL-2.0): the downlink is the streaming response
// of GET <path>/<session>, the uplink is a series of POST
// <path>/<session>/<seq> requests which the server puts back in order, and each
// request carries random padding. The code here is written for sing-box; the
// reordering of the uplink by sequence number and the defaults of the limits
// are taken from Xray-core.
package v2rayxhttp

import (
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/pasadizo-net/pasadizo/option"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	ModePacketUp = "packet-up"

	// Defaults of Xray-core.
	defaultPaddingFrom        = 100
	defaultPaddingTo          = 1000
	defaultMaxEachPostBytes   = 1000000
	defaultMinPostsIntervalMs = 30
	defaultMaxBufferedPosts   = 30

	// A session that has received POST requests but no GET request is removed
	// after this time, as in Xray-core.
	sessionTTL = 30 * time.Second

	// The server-wide limits of the sessions that have POST requests but no
	// GET request. Their bytes reach no inner protocol, which would check
	// them, so without a limit a peer that knows the path could fill the
	// memory with sessions of up to sc_max_buffered_posts posts each. A POST
	// over a limit gets 503 Service Unavailable.
	maxUnconnectedSessions = 1024
	maxUnconnectedBytes    = 64 << 20

	// An Xray-core session id is a UUID. This is the longest id the server
	// keeps.
	maxSessionIDLength = 128

	paddingQueryKey       = "x_padding"
	paddingRequestHeader  = "Referer"
	paddingResponseHeader = "X-Padding"
)

type config struct {
	// path starts and ends with a slash.
	path               string
	query              string
	padding            option.V2RayXHTTPRange
	maxEachPostBytes   option.V2RayXHTTPRange
	minPostsIntervalMs option.V2RayXHTTPRange
	maxBufferedPosts   int
}

func newConfig(options option.V2RayXHTTPOptions) (config, error) {
	switch options.Mode {
	case "", ModePacketUp:
	default:
		return config{}, E.New("unsupported mode: ", options.Mode, ", only ", ModePacketUp, " is implemented")
	}
	var c config
	c.path, c.query, _ = strings.Cut(options.Path, "?")
	if !strings.HasPrefix(c.path, "/") {
		c.path = "/" + c.path
	}
	if !strings.HasSuffix(c.path, "/") {
		c.path += "/"
	}
	// As in Xray-core, a range with a zero upper end means the default.
	c.padding = rangeOrDefault(options.XPaddingBytes, defaultPaddingFrom, defaultPaddingTo)
	c.maxEachPostBytes = rangeOrDefault(options.ScMaxEachPostBytes, defaultMaxEachPostBytes, defaultMaxEachPostBytes)
	if c.maxEachPostBytes.From <= 0 {
		return config{}, E.New("sc_max_each_post_bytes must be greater than zero")
	}
	c.minPostsIntervalMs = rangeOrDefault(options.ScMinPostsIntervalMs, defaultMinPostsIntervalMs, defaultMinPostsIntervalMs)
	c.maxBufferedPosts = int(options.ScMaxBufferedPosts)
	if c.maxBufferedPosts == 0 {
		c.maxBufferedPosts = defaultMaxBufferedPosts
	}
	return c, nil
}

func rangeOrDefault(value *option.V2RayXHTTPRange, from int32, to int32) option.V2RayXHTTPRange {
	if value == nil || value.To == 0 {
		return option.V2RayXHTTPRange{From: from, To: to}
	}
	return *value
}

func randomIn(value option.V2RayXHTTPRange) int {
	if value.To <= value.From {
		return int(value.From)
	}
	return int(value.From) + rand.IntN(int(value.To-value.From)+1)
}

// newPadding returns padding of a random length in the configured range. 'X'
// has an 8-bit code in the HPACK Huffman table, so header compression does not
// change the length on the wire (the reason Xray-core gives for the letter).
func (c *config) newPadding() string {
	return strings.Repeat("X", randomIn(c.padding))
}

// requestPadding returns the padding of a request. Xray-core sends it as the
// query of the Referer header; its older versions sent it as the query of the
// request, which Xray-core still reads when there is no Referer.
func requestPadding(request *http.Request) string {
	referer := request.Header.Get(paddingRequestHeader)
	if referer == "" {
		return request.URL.Query().Get(paddingQueryKey)
	}
	refererURL, err := url.Parse(referer)
	if err != nil {
		return ""
	}
	return refererURL.Query().Get(paddingQueryKey)
}

func (c *config) validPadding(padding string) bool {
	return padding != "" && len(padding) >= int(c.padding.From) && len(padding) <= int(c.padding.To)
}

// sameHost compares the Host header of a request with the configured host,
// without the port and the case.
func sameHost(requestHost string, host string) bool {
	if strings.EqualFold(requestHost, host) {
		return true
	}
	hostname, _, err := net.SplitHostPort(requestHost)
	if err != nil {
		return false
	}
	return strings.EqualFold(hostname, host)
}
