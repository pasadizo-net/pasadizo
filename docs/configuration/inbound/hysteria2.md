---
icon: material/alert-decagram
---

!!! quote "Changes in Pasadizo"

    :material-plus: [careful_resume](#careful_resume)  
    :material-plus: [brutal_policing_aware](#brutal_policing_aware)  
    :material-plus: [bbr_policer_detection](#bbr_policer_detection)  
    :material-plus: [multipath](#multipath)

!!! quote "Changes in sing-box 1.14.0"

    :material-plus: [bbr_profile](#bbr_profile)  
    :material-plus: [realm](#realm)  
    :material-alert: [obfs](#obfstype)

!!! quote "Changes in sing-box 1.11.0"

    :material-alert: [masquerade](#masquerade)  
    :material-alert: [ignore_client_bandwidth](#ignore_client_bandwidth)

### Structure

```json
{
  "type": "hysteria2",
  "tag": "hy2-in",
  
  ... // Listen Fields

  "up_mbps": 100,
  "down_mbps": 100,
  "obfs": {
    "type": "salamander",
    "password": "cry_me_a_r1ver"
  },
  "users": [
    {
      "name": "tobyxdd",
      "password": "goofy_ahh_password"
    }
  ],
  "ignore_client_bandwidth": false,
  "tls": {},

  ... // QUIC Fields

  "masquerade": "", // or {}
  "bbr_profile": "",
  "bbr_policer_detection": false,
  "brutal_debug": false,
  "brutal_policing_aware": false,
  "careful_resume": {
    "enabled": false,
    "lifetime": "",
    "state_file": ""
  },
  "realm": {
    "server_url": "https://realm.example.com",
    "token": "",
    "realm_id": "",
    "stun_servers": [],
    "stun_domain_resolver": "", // or {}
    "ip_version": 0,
    "port_mapping": {
      "enabled": false,
      "timeout": "",
      "lifetime": ""
    },
    "http_client": {}
  },
  "multipath": {
    "enabled": false
  }
}
```

!!! warning "Difference from official Hysteria2"

    The official program supports an authentication method called **userpass**,
    which essentially uses a combination of `<username>:<password>` as the actual password,
    while sing-box does not provide this alias.
    To use sing-box with the official program, you need to fill in that combination as the actual password.

### Listen Fields

See [Listen Fields](/configuration/shared/listen/) for details.

### Fields

#### up_mbps, down_mbps

Max bandwidth, in Mbps.

Not limited if empty.

Conflict with `ignore_client_bandwidth`.

#### obfs.type

QUIC traffic obfuscator type, one of `salamander` `gecko`.

Disabled if empty.

#### obfs.password

QUIC traffic obfuscator password.

#### obfs.min_packet_size

!!! question "Since sing-box 1.14.0"

Minimum on-wire packet size in bytes. Gecko only.

`512` is used by default.

#### obfs.max_packet_size

!!! question "Since sing-box 1.14.0"

Maximum on-wire packet size in bytes. Gecko only.

`1200` is used by default.

#### users

Hysteria2 users

#### users.password

Authentication password

#### ignore_client_bandwidth

*When `up_mbps` and `down_mbps` are not set*:

Commands clients to use the BBR CC instead of Hysteria CC.

*When `up_mbps` and `down_mbps` are set*:

Deny clients to use the BBR CC.

#### tls

==Required==

TLS configuration, see [TLS](/configuration/shared/tls/#inbound).

### QUIC Fields

See [QUIC Fields](/configuration/shared/quic/) for details.

#### masquerade

HTTP3 server behavior (URL string configuration) when authentication fails.

| Scheme       | Example                 | Description        |
|--------------|-------------------------|--------------------|
| `file`       | `file:///var/www`       | As a file server   |
| `http/https` | `http://127.0.0.1:8080` | As a reverse proxy |

Conflict with `masquerade.type`.

A 404 page will be returned if masquerade is not configured.

#### masquerade.type

HTTP3 server behavior (Object configuration) when authentication fails.

| Type     | Description                 | Fields                              |
|----------|-----------------------------|-------------------------------------|
| `file`   | As a file server            | `directory`                         |
| `proxy`  | As a reverse proxy          | `url`, `rewrite_host`               |
| `string` | Reply with a fixed response | `status_code`, `headers`, `content` |

Conflict with `masquerade`.

A 404 page will be returned if masquerade is not configured.

#### masquerade.directory

File server root directory.

#### masquerade.url

Reverse proxy target URL.

#### masquerade.rewrite_host

Rewrite the `Host` header to the target URL.

#### masquerade.status_code

Fixed response status code.

#### masquerade.headers

Fixed response headers.

#### masquerade.content

Fixed response content.

#### bbr_profile

!!! question "Since sing-box 1.14.0"

BBR congestion control algorithm profile, one of `conservative` `standard` `aggressive`.

`standard` is used by default.

#### bbr_policer_detection

!!! question "Pasadizo only"

Make BBR look for a token-bucket policer on the path to the client, and hold its pacing rate at the rate of the policer.

A token-bucket policer passes a burst, then a fixed rate, and drops the rest without delay. BBR does not see it: its bandwidth is the best delivery rate of ten rounds, so a burst that the bucket passed becomes the rate it sends at, and everything above the rate of the policer is lost. On a line with a policer at 115 Mbit/s a transfer lost 14 % of its packets this way.

With this option the sender asks whether the loss follows the send rate, after R-TCP (Zhu et al., NSDI 2026). When the 8 rounds of a gain cycle lose 8 % or more, with no queue on the path and no pause in sending, it paces for 4 rounds at 95 % of the rate that arrived. If the loss falls, it paces at 1.2 times that rate, and the loss must come back for 3 rounds in a row. Then it paces at 95 % again, and the loss must go again. The loss that stays is the random loss, and the cap is the send rate that delivers the rate of the policer. Steady random loss fails the first test, and a bottleneck that queues before it drops fails the queue test.

While the cap holds, the sender measures the random loss again and probes above the cap: first after 20 rounds, then at twice the interval each time, up to 160 rounds. A probe without loss removes the cap, and so does a queue. Only the pacing rate changes: the bandwidth filter, the gain cycle and the congestion window of BBR are the same.

In a simulation (200 Mbit/s, 100 ms RTT, a policer at 115 Mbit/s) the loss is the random loss plus 0.4 to 1.5 points, where plain BBR loses 9 to 13 %, and the delivery rate is within 2 % of plain BBR. Steady random loss of 5 % or 12 % gives no cap. It was not yet measured on a real line.

What it cannot tell apart: a bottleneck with a very short queue looks like a policer and gets a cap at its rate; a burst of random loss in step with the tests can give a cap, which the next probe removes (1 of 60 simulated runs, for 6 seconds); a policer that costs less than about 3 points of loss is left alone. After a policer lifts, the cap stays until the next probe, up to 160 rounds. A flow that pauses in most rounds gets no detection, and a limit under 50 packets per round (about 5 Mbit/s at 100 ms RTT) is not taken.

Set the log level to `debug` to see each decision: the lines start with `Policer: `, and `policed: rate ..., depth ..., random loss ..., cap ...` is a verdict.

It applies to the data this inbound sends to its clients (their downloads) over BBR, that is to a client that does not set `down_mbps`, or to every client with `ignore_client_bandwidth`, and to every path of `multipath`. For uploads, set it on the client.

#### brutal_debug

Enable debug information logging for Hysteria Brutal CC.

#### brutal_policing_aware

!!! question "Pasadizo only"

Make Brutal lower its rate when the path to the client cannot carry it. Brutal sends at the rate the client asked for whatever happens, which is right when the path loses packets at random and wrong when it has a limit below that rate (a policer, a shaper, a slower link): everything above the limit is lost, and Brutal then sends more to make up for the loss.

Random loss takes the same share of the packets at every rate, and a limit takes only what is above it. So when two periods in a row (one second each, or 8 round trips if that is longer) lose 1 % or more, the sender spends one period at 95 % of the rate that arrived. If that period loses the same share, the loss is random and the rate stays; the test repeats after 5 seconds, then 10, up to 60, and at once when the loss more than doubles. If it loses less, the path is limited, and the rate becomes the rate that arrived divided by the share the lower rate kept. While the rate is below the configured one, the sender probes: one period at 1.1 times the rate, and it keeps what the path delivered more. A probe that succeeds is followed by larger ones (1.25, 1.5, 2 times), a probe that fails doubles the wait to the next one from 5 up to 30 seconds.

In this mode the sender never sends above the configured rate, and does not send more to make up for loss: with 5 % random loss and 200 Mbit/s configured, 200 Mbit/s leave and 190 arrive, where plain Brutal sends 210. In a simulation with a policer at 115 Mbit/s and 200 configured, the rate is at the limit after 3 seconds and the loss after that is 0.4 %, where plain Brutal sends 250 Mbit/s and loses 54 %.

What it cannot tell apart: random loss that stops in the same second as the test looks like a limit, and costs speed until the probes have raised the rate again; a limit within 3 % of the rate, or one that loses less than 1 %, is left alone. A policer with a large burst lets each probe through for a moment, and the sender then loses a few per cent for some seconds until the next test takes the gain back.

Set `brutal_debug` to see each decision in the log.

It applies to the data this inbound sends to its clients (their downloads) over Brutal, that is to a client that sets `down_mbps`. For uploads, set it on the client.

#### careful_resume

!!! question "Pasadizo only"

Careful Resume ([RFC 9959](https://www.rfc-editor.org/rfc/rfc9959)) for the BBR congestion control. A new QUIC connection normally starts BBR from slow start, which on a path of 100 ms and 200 Mbit/s takes about two seconds to reach full speed. With Careful Resume, Pasadizo saves the bottleneck bandwidth and the minimum round trip time that BBR measures to each peer IP address (the /64 of an IPv6 address), for at most 4096 peers, and a new connection to the same address starts from half of that bandwidth, once the path is confirmed, instead of from slow start.

The connection goes through the phases of the RFC. It first sends as plain BBR until the initial window is acknowledged, and uses the saved values only when the round trip time is more than half and at most ten times the saved one. Then, for at most one round trip, it sends at half the saved bandwidth. If that meets congestion, the saved values are deleted and the connection falls back to half of what was delivered. Loss counts as congestion only when at least 8 packets and more than 5 % of the bytes were lost, because the paths this is for lose a few per cent at random. Only one connection at a time resumes from one set of saved values.

It applies to the data this inbound sends to its clients (their downloads) over BBR: a client that does not set `down_mbps`, or every client with `ignore_client_bandwidth`. A client with `down_mbps` gets Brutal, which has no slow start, and is not changed.

Measured with netem at 200 Mbit/s, 100 ms and 1 % loss, a new connection after a download carried 12.1 MB in its first second instead of 6.7 MB, and reached 90 % of full speed in 0.9 s instead of 1.6 s.

Set `log.level` to `debug` to see each phase change.

#### careful_resume.enabled

Enable Careful Resume.

#### careful_resume.lifetime

How long saved values may be reused after they were last measured.

`10m` is used by default.

#### careful_resume.state_file

A file that keeps the saved values across restarts. It is read at start and written every 10 seconds after a change and at stop. A file that cannot be read or written is logged as a warning and does not stop Pasadizo; values saved with a time in the future count as expired. Every inbound and outbound needs a file of its own.

Not kept if empty.

#### realm

!!! question "Since sing-box 1.14.0"

Register this inbound to a Hysteria Realm rendezvous service to enable NAT traversal.

See [Hysteria Realm](/configuration/service/hysteria-realm/) for the rendezvous service.

#### realm.server_url

==Required==

Realm rendezvous service URL.

#### realm.token

Bearer token for the realm. Must match one of `users[].token` configured on the realm.

#### realm.realm_id

==Required==

Slot identifier on the realm.

1–64 characters, must match `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`.

Outbounds must use the same `realm_id` to find this server.

#### realm.stun_servers

==Required==

List of STUN servers (`host` or `host:port`) used to discover public addresses.

#### realm.stun_domain_resolver

Set domain resolver to use for resolving STUN server domain names.

This option uses the same format as the [route DNS rule action](/configuration/dns/rule_action/#route) without the `action` field.

Setting this option directly to a string is equivalent to setting `server` of this options.

If empty, the default domain resolver is used.

#### realm.ip_version

Restrict realm connections (STUN, hole punching, and the resulting QUIC path) to a single IP version.

`4` or `6`. Both are used if empty.

The `listen` address must be compatible with the selected version.

#### realm.port_mapping

Maintain a UDP port mapping on the local gateway via UPnP or NAT-PMP.

Improves hole-punching reliability behind gateways that support it.

Requires IPv4: conflicts with `"ip_version": 6`.

#### realm.port_mapping.enabled

Enable port mapping.

#### realm.port_mapping.timeout

Timeout for gateway discovery and mapping operations.

`10s` is used by default.

#### realm.port_mapping.lifetime

Lease lifetime of the mapping.

`10m` is used by default.

#### realm.http_client

HTTP client used to talk to the realm.

See [HTTP Client](/configuration/shared/http-client/) for details.

#### multipath

!!! question "Pasadizo only"

Accept the paths a client adds to its QUIC connection with the multipath extension of [RFC 10069](https://www.rfc-editor.org/rfc/rfc10069), see [`multipath`](/configuration/outbound/hysteria2/#multipath) on the outbound.

This is a Pasadizo extension: the official Hysteria2 client and sing-box do not use it, and connect as before.
The server sends on every path of a connection that the client did not mark as a backup, and on a backup path only while no other path works.
The first path uses the congestion controller the connection negotiated; the paths the client adds use BBR, because the client's `down_mbps` is for the whole connection.
It answers on each path from the address the client sent to, so a client can reach the same server address over several uplinks.
Path MTU discovery is not used on a multipath connection.

#### multipath.enabled

Announce the multipath extension (the `initial_max_path_id` transport parameter) to clients.
