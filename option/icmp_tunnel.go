package option

import "github.com/sagernet/sing/common/json/badoption"

// ICMPTunnelInboundOptions are the server side of an icmp-tunnel. The raw
// socket listens on listen (all IPv4 addresses by default) and honours
// bind_interface, routing_mark and netns; listen_port has no meaning.
type ICMPTunnelInboundOptions struct {
	ListenOptions
	ICMPTunnelOptions
	// ReversePeers are client addresses that the server knocks on before
	// they spoke, in reverse mode.
	ReversePeers badoption.Listable[string] `json:"reverse_peers,omitempty"`
}

type ICMPTunnelOutboundOptions struct {
	DialerOptions
	// Server is the server's IPv4 address. ICMP has no port.
	Server string `json:"server"`
	ICMPTunnelOptions
	// Socket is "raw" (CAP_NET_RAW), "ping" (an unprivileged ICMP datagram
	// socket: Linux with net.ipv4.ping_group_range, or macOS) or empty for
	// raw on Linux and ping on macOS.
	Socket string `json:"socket,omitempty" enum:"raw,ping"`
	// Lanes is the number of ICMP identifiers to spread packets over.
	Lanes int `json:"lanes,omitempty"`
}

// ICMPTunnelOptions are shared by both sides.
type ICMPTunnelOptions struct {
	Password string `json:"password"`
	// PayloadSize is the ICMP data of each packet, 640 by default, at most
	// 1472. Each side chooses its own.
	PayloadSize int `json:"payload_size,omitempty"`
	// MaxMbps caps the rate of the inbound's every session together, or of
	// the outbound's session, in Mbit/s: 200 (25 MB/s) by default.
	MaxMbps int `json:"max_mbps,omitempty"`
	// DisableFEC turns off the parity packets this side sends.
	DisableFEC bool `json:"disable_fec,omitempty"`
	// Reverse swaps the ICMP types: the server sends echo requests and the
	// client answers with echo replies. Both sides must set it.
	Reverse bool `json:"reverse,omitempty"`
	// KernelReplies is what to do with the echo replies the kernel sends to
	// the tunnel's echo requests on the side that receives them: "drop"
	// (the default on Linux) or "keep".
	KernelReplies string `json:"kernel_replies,omitempty" enum:"drop,keep"`
}
