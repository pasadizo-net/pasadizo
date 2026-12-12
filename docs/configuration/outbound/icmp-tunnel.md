---
icon: material/new-box
---

!!! question "Pasadizo only"

### Structure

```json
{
  "type": "icmp-tunnel",
  "tag": "icmp-out",

  "server": "203.0.113.10",
  "password": "",
  "socket": "",
  "lanes": 4,
  "payload_size": 640,
  "max_mbps": 200,
  "disable_fec": false,
  "reverse": false,
  "kernel_replies": "",

  ... // Dial Fields
}
```

The client of an [icmp-tunnel](/configuration/inbound/icmp-tunnel/) inbound. It carries TCP connections in ICMP echo requests, and the server answers in echo replies, for a route that passes ICMP and cuts TCP and UDP. It is a fallback: an ICMP echo is small, a filter can rate-limit it, and the tunnel is slower than a protocol on TCP or UDP.

The outbound keeps one session to the server and opens one stream per connection; the session is made again on the next connection when it ends. The design follows [WatTunnel](https://github.com/JohnWatsoon/WatTunnel):

* Packets are spread over `lanes` ICMP identifiers, so a filter that limits one identifier limits a share of the tunnel only.
* The send rate follows the round trip time: it rises while the delay stays near its minimum and falls when a queue builds, so a bottleneck sets the rate, not the loss. `max_mbps` caps it.
* The receiver acknowledges ranges of packets; a lost packet's data is sent again in a new packet.
* When the loss is above about 2 %, the sender adds a parity packet (XOR) after every 4 to 16 packets, so the receiver rebuilds one lost packet of each group without waiting a round trip. It stops below about 0.5 %.
* Each packet is sealed with ChaCha20-Poly1305 under a session key derived from `password`, and its header (session and packet number) is masked, so the ICMP data looks random. A filter sees echo requests with random payloads, a sequence number that counts up and replies of the same size.

Only TCP is supported. Connections to a domain are resolved by the server.

### Fields

#### server

==Required==

The IPv4 address of the server. ICMP has no port.

#### password

==Required==

The password of the inbound.

#### socket

The ICMP socket:

| Socket | Needs |
|--------|-------|
| `raw`  | `CAP_NET_RAW` or root. Linux. The default on Linux. |
| `ping` | An ICMP datagram socket, which needs no privilege: on Linux, the group of the process must be in `net.ipv4.ping_group_range`; on macOS it works as is. The default on macOS. Not with `reverse`. |

On Linux, a `ping` socket gets its identifier from the kernel, one per lane. On other systems the outbound is not supported.

#### lanes

The number of ICMP identifiers, 1 to 16. `4` will be used if empty.

#### payload_size

The ICMP data of each packet in bytes, 256 to 1472. `640` will be used if empty, as in WatTunnel, which found that size passes where larger echoes are dropped. Each side sets its own; 32 bytes of each packet are the header and the tag. Raise it to about 1400 on a path that passes large echoes, for a lower packet rate at the same throughput.

#### max_mbps

The highest send rate of the session in Mbit/s. `200` (25 MB/s) will be used if empty, under the 27 MB/s at which WatTunnel saw its tunnels cut.

#### disable_fec

Do not send parity packets. The other side still sends them unless it disables them too.

#### reverse

Swap the ICMP types: the server sends echo requests, and the client answers with echo replies. Both sides must set it. Use it where a filter passes the echo requests that come from outside and not the ones that leave. The client must be reachable by echo requests from the server: a public address, or a NAT that forwards them. The server knocks on the client's lanes every 5 seconds; the identifiers come from `password`. It needs the `raw` socket.

#### kernel_replies

What to do, in `reverse` mode, with the echo replies the client's kernel sends to the server's echo requests: `drop` (the default) or `keep`.

With `drop`, the outbound adds an nftables table `pasadizo_icmp_<tag>` that drops the kernel's echo replies to the server, and only those, and removes it when it closes. The tunnel's own packets carry a firewall mark, `routing_mark` or the route's `default_mark`, else `0x1c3b`, so the rule leaves them alone. It needs `CAP_NET_ADMIN`. With `keep`, the server sees a copy of each of its requests and drops it after the authentication fails; set `net.ipv4.icmp_echo_ignore_all` on the client to stop the copies.

Without `reverse`, the kernel of the server answers, and the [inbound](/configuration/inbound/icmp-tunnel/#kernel_replies) handles it; this field has no effect.

### Dial Fields

The socket takes the dial fields that apply to a socket, as the `icmp` transport of [gost](/configuration/outbound/gost/#transport) does: `bind_interface`, `routing_mark`, `inet4_bind_address`, `netns`, and the `auto_detect_interface` and `default_mark` of the route, so its echo requests do not loop back into a TUN with `auto_route`. `detour` is refused, because an ICMP socket cannot go through another outbound.

See [Dial Fields](/configuration/shared/dial/) for details.
