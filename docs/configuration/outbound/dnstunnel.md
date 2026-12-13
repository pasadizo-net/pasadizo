---
icon: material/new-box
---

!!! question "Pasadizo only"

### Structure

```json
{
  "type": "dnstunnel",
  "tag": "dns-out",

  "domain": "t.example.com",
  "public_key": "",
  "resolvers": [
    "udp://192.168.1.1:53",
    "https://dns.google/dns-query",
    "tls://1.1.1.1:853"
  ],
  "tls": {},
  "alphabet": "",
  "record_types": ["TXT"],
  "max_name_length": 0,
  "max_label_length": 0,
  "udp_size": 0,
  "duplicate": "",
  "query_timeout": "",
  "max_query_rate": 0,
  "idle_timeout": "",

  ... // Dial Fields
}
```

A tunnel in DNS queries and answers, for when nothing but DNS leaves the network, as in the Iranian shutdowns of 2026. The outbound sends its data in the names of queries for `domain`, through recursive resolvers, to a [`dnstunnel` inbound](/configuration/inbound/dnstunnel/) that is the authority for `domain`, and reads the inbound's data in the answers. It carries TCP only, at tens of kilobytes per second at best: make it the last member of a `fallback` group, for text messages and SSH, not for the web.

The design is [dnstt](https://www.bamsoftware.com/software/dnstt/)'s, by David Fifield: [KCP](https://github.com/xtaci/kcp-go) makes the queries and answers a reliable stream, a [Noise](https://noiseprotocol.org/) `NK` channel encrypts it and authenticates the server by its public key, and [smux](https://github.com/xtaci/smux) carries one stream per connection, which starts with the destination. With the default `alphabet` and `record_types`, the queries and answers are dnstt's; the Noise prologue and the streams are not, so a dnstt server does not serve this outbound. From Xray's XDNS come an `alphabet` for the names that need not look like base32, caps on the length of names and labels, and answers in `A`, `AAAA` and `CNAME` records besides `TXT`.

The outbound keeps one session and opens one stream per connection. A session that is closed is replaced on the next connection; concurrent connections share the dial of a new session.

The zone needs a delegation: an `NS` record for `domain` that points to the host of the inbound, and an address record for that host outside `domain`. For `t.example.com` on a server at `203.0.113.7`:

```
t.example.com.     IN NS  ns.example.com.
ns.example.com.    IN A   203.0.113.7
```

### Fields

#### domain

==Required==

The zone of the tunnel, delegated to the inbound. Use a name that looks plain and is not filtered: a filtered name gets forged answers.

#### public_key

==Required==

The public key of the inbound, 64 hexadecimal digits. Generate a pair with `pasadizo generate dnstunnel-keypair`. The key is also what lets a client in: keep it as private as a password.

#### resolvers

==Required==

The resolvers that carry the queries:

| Form | Transport |
|------|-----------|
| `udp://host:port`, `host:port`, `host` | DNS over UDP, one socket per resolver. Port 53 by default. |
| `tcp://host:port` | DNS over TCP, one connection per resolver, queries pipelined. Port 53 by default. |
| `tls://host:port` | DNS over TLS. Port 853 by default. |
| `https://host:port/path` | DNS over HTTPS, `POST`. Port 443 and `/dns-query` by default. |

Each query goes to a resolver drawn at random, weighted by the square of its health score: the share of its recent queries that got an answer, from 0.05 to 1. A resolver that stops answering gets few queries but is still tried, so it comes back when it recovers. After 8 lost queries in a row, a resolver gets a new socket or connection, at most once every 5 seconds, so a filter or a NAT that dropped one flow does not hold the next. Put the resolver of the line first, as it is the one that still reaches out in a shutdown; list as many as reach the zone, since their rate limits add up.

Use addresses, not names, where the resolver of the names may fail too. The resolvers are dialed with the dial fields of the outbound, so `detour` and `bind_interface` apply.

#### tls

TLS configuration for the `tls` and `https` resolvers, see [TLS](/configuration/shared/tls/#outbound). It is enabled for them whatever `enabled` says, and its `server_name` is the host of each resolver unless set here.

#### alphabet

The 32 characters, from `a`-`z` and `0`-`9`, that encode data in query names, and in the targets of `CNAME` answers. It must be the same as the inbound's. `abcdefghijklmnopqrstuvwxyz234567`, dnstt's base32, will be used if empty.

Iran's filter cut DNS tunnels by names that look like base32 in November 2026: one socket to `1.1.1.1` got 16 of 40 answers with base32 names, and 40 of 40 with another alphabet ([Xray-core #7457](https://github.com/XTLS/Xray-core/pull/7457)). Set an alphabet that holds `0`, `1`, `8` and `9`, which base32 does not, for example `v9u8t0s1rqponmlkjihgfedcba765432`.

#### record_types

The types of the questions, one drawn at random for each query: `TXT`, `A`, `AAAA` or `CNAME`. The inbound must answer them all, which it does by default. `["TXT"]` will be used if empty.

| Type    | Answer bytes at 512 / 1232 | Notes |
|---------|----------------------------|-------|
| `TXT`   | about 217 / 934            | dnstt's answer. A country's share of `TXT` queries is easy to watch: it went from 0 to 90 % in Iran on 2026-03-01. |
| `CNAME` | about 124 / 147            | One record whose target, a name in `domain`, carries the data. |
| `AAAA`  | about 110 / 460            | Records in `2000::/3`, ordered by their second byte. |
| `A`     | about 40 / 175             | Records whose first octet is a public one, so DNS rebinding protection keeps them. |

A packet that does not fit an answer goes in fragments, so any mix works; the small types are slower.

#### max_name_length

The longest query name, in characters without the final dot, from the length that leaves 28 bytes of data up to `253`. `253` will be used if empty. Some resolvers drop long queries; shorter names carry less, and a packet that does not fit one name goes in fragments.

#### max_label_length

The longest label of a query name, up to `63`. `63` will be used if empty.

#### udp_size

The EDNS(0) UDP payload size the queries advertise, from `512` to `4096`. `1232` will be used if empty. The answer size also depends on the resolver's own size toward the inbound.

#### duplicate

When to send each query that carries data twice, through two resolvers where there are several:

* `auto`: when more than 15 % of the recent queries got no answer. The default.
* `always`
* `never`

#### query_timeout

How long a query waits for its answer before it counts as lost, against the health of its resolver, and is replaced by another. `4s` will be used if empty.

#### max_query_rate

The most queries per second, over all resolvers. No limit if empty. A low rate is harder to see and keeps the tunnel under a resolver's rate limit.

#### idle_timeout

Close the session when nothing has arrived from the inbound for this long; the next connection dials a new one. `2m` will be used if empty, as in dnstt.

### Dial Fields

See [Dial Fields](/configuration/shared/dial/) for details. They apply to the connections to the resolvers.
