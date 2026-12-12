---
icon: material/new-box
---

!!! question "Pasadizo only"

### Structure

```json
{
  "type": "icmp-tunnel",
  "tag": "icmp-in",

  "listen": "0.0.0.0",
  "password": "",
  "payload_size": 640,
  "max_mbps": 200,
  "disable_fec": false,
  "reverse": false,
  "reverse_peers": [],
  "kernel_replies": "",

  ... // Listen Fields
}
```

The server of the [icmp-tunnel](/configuration/outbound/icmp-tunnel/) outbound: TCP connections in ICMP echo messages, for a route that passes ICMP and cuts TCP and UDP. The outbound page describes the protocol.

The inbound opens a raw ICMP socket, which needs `CAP_NET_RAW` or root, and Linux. It reads the echo requests of its clients and answers in echo replies. A session starts only on an authenticated packet with a fresh time stamp; other echo requests are left to the kernel, so the host still answers `ping`.

### Listen Fields

`listen` must be an IPv4 address; empty means every address. `listen_port` has no meaning and is refused. `bind_interface`, `routing_mark` and `netns` apply to the socket. See [Listen Fields](/configuration/shared/listen/) for details.

### Fields

#### password

==Required==

The password of the outbounds.

#### payload_size

The ICMP data of each packet the server sends, 256 to 1472. `640` will be used if empty. See the [outbound](/configuration/outbound/icmp-tunnel/#payload_size).

#### max_mbps

The highest send rate of every session together, in Mbit/s. `200` (25 MB/s) will be used if empty.

#### disable_fec

Do not send parity packets.

#### reverse

Send echo requests to the clients and read their echo replies. The outbounds must set it too. See the [outbound](/configuration/outbound/icmp-tunnel/#reverse).

#### reverse_peers

The IPv4 addresses of clients to knock on before they spoke, in `reverse` mode. A client in reverse mode cannot send the first packet when the filter drops its requests; the server sends an empty echo request to each address on every lane every 5 seconds, and the client's answer starts the session.

#### kernel_replies

What to do with the echo replies the server's kernel sends to the tunnel's echo requests: `drop` (the default) or `keep`. Without it, each client would get every packet twice, once from the tunnel and once from the kernel, which echoes it back.

With `drop`, the inbound adds an nftables table `pasadizo_icmp_<tag>` with a set of the clients' addresses and one rule in the output hook: an echo reply to an address in the set that does not carry the tunnel's firewall mark is dropped. A client enters the set with its first session and leaves it 3 minutes after its last. The rest of the host still answers `ping`, and so does this host to a client that has no session. The mark is `routing_mark`, else `0x1c3b`. The table is removed when the inbound closes. It needs `CAP_NET_ADMIN`; the kernel answers the first packet of a session before the client enters the set, and the client drops that copy.

With `keep`, nothing is added; set `net.ipv4.icmp_echo_ignore_all` to `1` on the server, which stops every echo reply of the host, or the clients drop the copies after the authentication fails, at the cost of the bandwidth.

In `reverse` mode the server's kernel sees echo replies, not requests, and this field has no effect; the [outbound](/configuration/outbound/icmp-tunnel/#kernel_replies) handles the client's kernel.
