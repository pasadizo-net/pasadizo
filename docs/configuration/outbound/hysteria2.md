!!! quote "Changes in Pasadizo"

    :material-plus: [connections](#connections)  
    :material-plus: [careful_resume](#careful_resume)  
    :material-plus: [brutal_policing_aware](#brutal_policing_aware)  
    :material-plus: [brutal_budget](#brutal_budget)  
    :material-plus: [brutal_budget.socket](#brutal_budgetsocket)  
    :material-plus: [bbr_policer_detection](#bbr_policer_detection)  
    :material-plus: [multipath](#multipath)  
    :material-plus: [fake_tcp](#fake_tcp)  
    :material-plus: [eager_connect](#eager_connect)

!!! quote "Changes in sing-box 1.14.0"

    :material-plus: [hop_interval_max](#hop_interval_max)  
    :material-plus: [bbr_profile](#bbr_profile)  
    :material-plus: [disable_chrome_parrot](#disable_chrome_parrot)  
    :material-plus: [realm](#realm)  
    :material-alert: [obfs](#obfstype)

!!! quote "Changes in sing-box 1.11.0"

    :material-plus: [server_ports](#server_ports)  
    :material-plus: [hop_interval](#hop_interval)

### Structure

```json
{
  "type": "hysteria2",
  "tag": "hy2-out",

  "server": "127.0.0.1",
  "server_port": 1080,
  "server_ports": [
    "2080:3000"
  ],
  "hop_interval": "",
  "hop_interval_max": "",
  "up_mbps": 100,
  "down_mbps": 100,
  "obfs": {
    "type": "salamander",
    "password": "cry_me_a_r1ver"
  },
  "password": "goofy_ahh_password",
  "network": "tcp",
  "connections": 1,
  "tls": {},

  ... // QUIC Fields

  "bbr_profile": "",
  "bbr_policer_detection": false,
  "brutal_budget": {
    "name": "",
    "mbps": 0,
    "weight": 1,
    "socket": ""
  },
  "brutal_debug": false,
  "brutal_policing_aware": false,
  "disable_chrome_parrot": false,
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
    "ip_version": 0,
    "port_mapping": {
      "enabled": false,
      "timeout": "",
      "lifetime": ""
    },
    "http_client": {}
  },
  "multipath": {
    "paths": [
      {
        "backup": false,
        "up_mbps": 0,

        ... // Dial Fields
      }
    ]
  },
  "fake_tcp": {
    "enabled": false
  },
  "eager_connect": false,

  ... // Dial Fields
}
```

!!! note ""

    You can ignore the JSON Array [] tag when the content is only one item

!!! warning "Difference from official Hysteria2"

    The official Hysteria2 supports an authentication method called **userpass**,
    which essentially uses a combination of `<username>:<password>` as the actual password,
    while sing-box does not provide this alias.
    If you are planning to use sing-box with the official program,
    please note that you will need to fill the combination as the password.

### Fields

#### server

==Required==

The server address.

Conflicts with `realm`.

#### server_port

==Required==

The server port.

Ignored if `server_ports` is set.

Conflicts with `realm`.

#### server_ports

!!! question "Since sing-box 1.11.0"

Server port range list.

Conflicts with `server_port` and `realm`.

#### hop_interval

!!! question "Since sing-box 1.11.0"

Port hopping interval.

`30s` is used by default.

#### hop_interval_max

!!! question "Since sing-box 1.14.0"

Maximum port hopping interval, used for randomization.

If set, the actual hop interval will be randomly chosen between `hop_interval` and `hop_interval_max`.

#### up_mbps, down_mbps

Max bandwidth, in Mbps.

If empty, the BBR congestion control algorithm will be used instead of Hysteria CC.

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

#### password

Authentication password.

#### network

Enabled network

One of `tcp` `udp`.

Both is enabled by default.

#### connections

!!! question "Pasadizo only"

Number of independent Hysteria2 connections to keep to the server.

New TCP connections and UDP sessions are spread over them in round-robin order.
A connection that is closed is established again when it is next used.

`up_mbps` and `down_mbps` are divided evenly between the connections, so their total stays at the configured bandwidth.

`1` is used by default.

#### tls

==Required==

TLS configuration, see [TLS](/configuration/shared/tls/#outbound).

### QUIC Fields

See [QUIC Fields](/configuration/shared/quic/) for details.

#### bbr_profile

!!! question "Since sing-box 1.14.0"

BBR congestion control algorithm profile, one of `conservative` `standard` `aggressive`.

`standard` is used by default.

#### bbr_policer_detection

!!! question "Pasadizo only"

Make BBR look for a token-bucket policer on the path to the server, and hold its pacing rate at the rate of the policer.

A token-bucket policer passes a burst, then a fixed rate, and drops the rest without delay. BBR does not see it: its bandwidth is the best delivery rate of ten rounds, so a burst that the bucket passed becomes the rate it sends at, and everything above the rate of the policer is lost. On a line with a policer at 115 Mbit/s a transfer lost 14 % of its packets this way.

With this option the sender asks whether the loss follows the send rate, after R-TCP (Zhu et al., NSDI 2026). When the 8 rounds of a gain cycle lose 8 % or more, with no queue on the path and no pause in sending, it paces for 4 rounds at 95 % of the rate that arrived. If the loss falls, it paces at 1.2 times that rate, and the loss must come back for 3 rounds in a row. Then it paces at 95 % again, and the loss must go again. The loss that stays is the random loss, and the cap is the send rate that delivers the rate of the policer. Steady random loss fails the first test, and a bottleneck that queues before it drops fails the queue test.

While the cap holds, the sender measures the random loss again and probes above the cap: first after 20 rounds, then at twice the interval each time, up to 160 rounds. A probe without loss removes the cap, and so does a queue. Only the pacing rate changes: the bandwidth filter, the gain cycle and the congestion window of BBR are the same.

In a simulation (200 Mbit/s, 100 ms RTT, a policer at 115 Mbit/s) the loss is the random loss plus 0.4 to 1.5 points, where plain BBR loses 9 to 13 %, and the delivery rate is within 2 % of plain BBR. Steady random loss of 5 % or 12 % gives no cap. It was not yet measured on a real line.

What it cannot tell apart: a bottleneck with a very short queue looks like a policer and gets a cap at its rate; a burst of random loss in step with the tests can give a cap, which the next probe removes (1 of 60 simulated runs, for 6 seconds); a policer that costs less than about 3 points of loss is left alone. After a policer lifts, the cap stays until the next probe, up to 160 rounds. A flow that pauses in most rounds gets no detection, and a limit under 50 packets per round (about 5 Mbit/s at 100 ms RTT) is not taken.

Set the log level to `debug` to see each decision: the lines start with `Policer: `, and `policed: rate ..., depth ..., random loss ..., cap ...` is a verdict.

It applies to the data this outbound sends to the server (uploads) over BBR, that is when `up_mbps` is not set, and to the BBR paths of `multipath`. Downloads are sent by the server: set it on the Pasadizo Hysteria2 inbound there.

#### brutal_budget

!!! question "Pasadizo only"

Share one send rate between the Brutal senders that name the same budget.

```json
{
  "brutal_budget": {
    "name": "house",
    "mbps": 190,
    "weight": 1
  }
}
```

Brutal is per connection: each connection sends at its `up_mbps` whatever the others do. Several outbounds over one line then send several times the line when they are busy together, and a lower `up_mbps` for each holds one upload under the line when it is alone. With a budget each outbound can have the rate of the line as its `up_mbps`.

A budget is known by its name in the whole process. Every Hysteria2 inbound and outbound that names it, and every connection of each, is one sender in it. Each sender may send at its own rate, and the senders together send at most `mbps`. The split is made again every 100 milliseconds, by what each sender sent in the last one. A sender that used less than its share keeps what it used and a quarter on top. The rest goes in equal parts to the senders that used their shares. So one busy connection has almost the whole budget, N busy connections have 1/N each, and an idle connection keeps 1/400 of it. A connection that starts has its fair share after 300 to 400 milliseconds.

The budget is the rate on the wire. Brutal sends more than its rate to make up for loss, and with a budget it does that inside its share: senders that the budget holds send the budget and no more. Above it there is only the burst of the pacers, 4 milliseconds of the budget once.

In a simulation with a budget of 190 Mbit/s and every sender at 190: one busy connection sends 190 Mbit/s; 2, 4 and 8 busy connections send 190 together, in equal parts, where two without a budget send 380; one busy connection beside seven idle ones sends 186.

On a real line of about 190 Mbit/s with a policer at 200 (2026-12-03, four outbounds to one server): four uploads at `up_mbps` 100 each and no budget sent 192 Mbit/s and lost 58 % of their packets; with a budget of 190 and `up_mbps` 190 each they sent 45 Mbit/s each and lost 0.14 %, and one upload alone sent 179 Mbit/s.

With [brutal_policing_aware](#brutal_policing_aware) the sender asks for the rate of that mode, and the budget caps it. Set the budget at or under the rate of the line: a limit that all senders share and that is under the budget is not found by that mode, because the budget gives what one sender frees in a test to the others.

Senders that name one budget with different `mbps` get the highest of those that are connected, and a warning in the log. Set `brutal_debug` to see the share of each sender every two seconds.

`weight` is the weight of each connection of this outbound in the budget, 1 if it is not set. Senders that the budget holds share it in proportion to their weights: four busy connections of weights 4, 1, 1 and 1 have 4/7, 1/7, 1/7 and 1/7 of the budget. A sender that uses less than its part keeps what it uses and a quarter on top, as with equal weights, and the others share the rest by their weights. What no sender uses goes to the senders by their weights too. With weight 1 everywhere the split is the same as without weights. Senders in one budget may name different weights.

A weight is a share, not a strict priority. A connection with a high weight never takes the whole budget from a busy connection with a low weight: a strict priority would let a busy class starve the others. Interactive traffic (calls, SSH) is light: with equal weights a connection already keeps what it uses while that is under 1/N of the budget, and its weight raises that limit to its weight over the sum of the weights. A weight of 100 beside connections of weight 1 comes close to a priority and still leaves the others 1 %. A weight does not make a connection start faster: its share grows from 1/32 of the budget at most eight times per 100 milliseconds, as with equal weights.

In a simulation with a budget of 190 Mbit/s: one busy connection of weight 4 and three of weight 1 send 108.6 and 27.1 Mbit/s each; when the one of weight 4 has data for 19 Mbit/s, it sends that, and the three others send 55.3 Mbit/s each.

A weight is per connection, not per stream: one connection carries all the streams that are routed to its outbound. To give interactive traffic its share first, route it to an outbound of its own with a high weight, and the bulk traffic to outbounds of weight 1, all in one budget:

```json
{
  "outbounds": [
    {
      "type": "hysteria2",
      "tag": "exit-interactive",
      ... // the server, as for exit-bulk
      "up_mbps": 190,
      "brutal_budget": { "name": "house", "mbps": 190, "weight": 4 }
    },
    {
      "type": "hysteria2",
      "tag": "exit-bulk",
      ...
      "up_mbps": 190,
      "brutal_budget": { "name": "house", "mbps": 190 }
    }
  ],
  "route": {
    "rules": [
      { "action": "sniff" },
      { "protocol": ["ssh", "stun"], "outbound": "exit-interactive" }
    ],
    "final": "exit-bulk"
  }
}
```

With `connections`, each connection of the outbound has the weight: an outbound of four connections of weight 2 weighs 8 when all four are busy.

The weight of an outbound applies to its uploads only. The server sends the downloads with the budget and the weight of its inbound: to weight the downloads of the interactive traffic too, connect `exit-interactive` to an inbound of its own on the server, with a higher weight in the same budget.

The [metrics](../experimental/metrics.md#metrics) show each budget: its rate, its senders, their demand and shares, and the bytes they sent (`sing_box_brutal_budget_*`).

It applies to the data this outbound sends to the server (uploads) over Brutal, that is when `up_mbps` is set, and to the Brutal paths of `multipath`. With `connections`, `up_mbps` is divided between the connections as before, and each connection is a sender in the budget. Downloads are sent by the server: set it on the Pasadizo Hysteria2 inbound there.

#### brutal_budget.socket

!!! question "Pasadizo only"

The absolute path of a Unix socket that makes the budgets of several processes on one host one budget.

```json
{
  "brutal_budget": {
    "name": "house",
    "mbps": 190,
    "socket": "/run/pasadizo-budget/house.sock"
  }
}
```

A budget is known only in its own process. Two processes that send over one line, each with a budget of the rate of the line, together send up to twice the line. When both name the same socket they share one budget: each sender gets what it would get if all the senders were in one process.

The first process that finds nobody on the socket listens on it and coordinates. The others connect to it. Every 100 milliseconds each process sends the coordinator what each of its senders asks for, and the coordinator sends each process its share. A process splits its share between its own senders as before. A change reaches the senders one interval later than in one process.

The [weights](#brutal_budget) apply across the processes too: each process sends the weight of each of its senders with what it asks for, and the coordinator splits the rate by the weights of the senders of all the processes. A busy sender of weight 4 in one process and a busy sender of weight 1 in another have 4/5 and 1/5 of the budget, not a half each.

When the coordinator ends, the others keep their last share, and one of them takes over at its next interval. For 500 milliseconds a new coordinator gives no process more than it sends at, so the processes that still connect again are not above the budget together. The coordinator does the same for 500 milliseconds after it drops a process, because that process keeps its share while it connects again. So the share of a process that leaves goes to the others 500 milliseconds later. When a process has no share from a coordinator for 3 seconds, for example because the coordinator hangs, it sends at the full `mbps` of its own budget until it has a share again. The log says when a process joins, coordinates, takes over, loses the coordinator and falls back to its own budget.

A socket file that a crashed process left is replaced by the next process that finds nobody behind it. A file at the path that is not a socket is never replaced: the budget then works alone, with a warning. The coordinator removes the socket file when it stops. A process that coordinates makes its socket under the path with a dot and up to 8 hex digits added, and then renames it to the path. So when two processes start at once, only one of them coordinates. The path with these 9 bytes must fit in a Unix socket path: 107 bytes on Linux, 103 on macOS.

The coordinator gives the socket the mode `0660`, and changes the mode of nothing else. The processes may run as different users. Give the directory of the socket a group that all of them are in, and the mode `2770`, so that each can create and remove the socket, and the socket gets that group. For example, in a `tmpfiles.d` file:

```
d /run/pasadizo-budget 2770 root pasadizo -
```

Do not use the `RuntimeDirectory=` of one systemd service for it: systemd removes the directory when that service stops. Any process that can connect to the socket can ask for any share, so give the group only to the processes of the budget.

The `mbps` of the coordinator is the rate of the budget. A process that names another `mbps` uses the shares of the coordinator, with a warning. In one process, the rate is the highest `mbps` of the inbounds and outbounds that name the socket, so a reload that lowers `mbps` takes effect when the old inbound or outbound closes. All the Hysteria2 inbounds and outbounds of a process that name the budget use one connection to the socket. A second path for the same budget in one process waits, with a warning: the budget moves to it when every inbound and outbound with the first path has closed, for example at the end of a reload.

It works on Linux, macOS and the other Unix systems, not on Windows. It does not share a budget between hosts.

#### brutal_debug

Enable debug information logging for Hysteria Brutal CC.

#### brutal_policing_aware

!!! question "Pasadizo only"

Make Brutal lower its rate when the path to the server cannot carry it. Brutal sends at `up_mbps` whatever happens, which is right when the path loses packets at random and wrong when it has a limit below that rate (a policer, a shaper, a slower link): everything above the limit is lost, and Brutal then sends more to make up for the loss.

Random loss takes the same share of the packets at every rate, and a limit takes only what is above it. So when two periods in a row (one second each, or 8 round trips if that is longer) lose 1 % or more, the sender spends one period at 95 % of the rate that arrived. If that period loses the same share, the loss is random and the rate stays; the test repeats after 5 seconds, then 10, up to 60, and at once when the loss more than doubles. If it loses less, the path is limited, and the rate becomes the rate that arrived divided by the share the lower rate kept. While the rate is below the configured one, the sender probes: one period at 1.1 times the rate, and it keeps what the path delivered more. A probe that succeeds is followed by larger ones (1.25, 1.5, 2 times), a probe that fails doubles the wait to the next one from 5 up to 30 seconds.

In this mode the sender never sends above the configured rate, and does not send more to make up for loss: with 5 % random loss and 200 Mbit/s configured, 200 Mbit/s leave and 190 arrive, where plain Brutal sends 210. In a simulation with a policer at 115 Mbit/s and 200 configured, the rate is at the limit after 3 seconds and the loss after that is 0.4 %, where plain Brutal sends 250 Mbit/s and loses 54 %.

What it cannot tell apart: random loss that stops in the same second as the test looks like a limit, and costs speed until the probes have raised the rate again; a limit within 3 % of the rate, or one that loses less than 1 %, is left alone. A policer with a large burst lets each probe through for a moment, and the sender then loses a few per cent for some seconds until the next test takes the gain back.

When the application sends less than the rate, a test has stricter rules, so that bursts of traffic through an episode of loss do not take the rate down to what the application happened to send: it starts after five lossy periods in a row, it gives no verdict when the application did not send at the low rate, and the path counts as limited only if the loss comes back in one more period at the rate. A period lasts longer at a low rate (until 125 packets fit in it, up to 10 seconds), so a low rate still probes. Until release `.16` a connection with bursty traffic could lose its rate for good: one of five hours had 43 kB/s of 100 Mbit/s.

Set `brutal_debug` to see each decision in the log.

It applies to the data this outbound sends to the server (uploads) over Brutal, that is when `up_mbps` is set, and to the Brutal paths of `multipath`. Downloads are sent by the server: set it on the Pasadizo Hysteria2 inbound there.

#### disable_chrome_parrot

!!! question "Since sing-box 1.14.0"

Disable Chrome QUIC fingerprint parroting.

If it is not disabled, the client's QUIC handshake is made to parrot Chrome's, so that Hysteria traffic
is harder to identify by handshake fingerprinting.

To match Chrome, the client uses Chrome's own QUIC parameters, which override some settings:
`idle_timeout` is fixed at 30 seconds, `max_concurrent_streams` and `initial_packet_size` are replaced by
Chrome's values, and the receive windows start at Chrome's initial values before growing to the configured
maximums.

!!! warning ""

    Chrome does not declare support for Ed25519, so a server using an Ed25519 certificate will fail the
    handshake. Use an ECDSA or RSA certificate instead.

#### careful_resume

!!! question "Pasadizo only"

Careful Resume ([RFC 9959](https://www.rfc-editor.org/rfc/rfc9959)) for the BBR congestion control. A new QUIC connection normally starts BBR from slow start, which on a path of 100 ms and 200 Mbit/s takes about two seconds to reach full speed. With Careful Resume, Pasadizo saves the bottleneck bandwidth and the minimum round trip time that BBR measures to each peer IP address (the /64 of an IPv6 address), for at most 4096 peers, and a new connection to the same address starts from half of that bandwidth, once the path is confirmed, instead of from slow start.

The connection goes through the phases of the RFC. It first sends as plain BBR until the initial window is acknowledged, and uses the saved values only when the round trip time is more than half and at most ten times the saved one. Then, for at most one round trip, it sends at half the saved bandwidth. If that meets congestion, the saved values are deleted and the connection falls back to half of what was delivered. Loss counts as congestion only when at least 8 packets and more than 5 % of the bytes were lost, because the paths this is for lose a few per cent at random. Only one connection at a time resumes from one set of saved values.

It applies to the data this outbound sends to the server (uploads) over BBR, that is when `up_mbps` is not set; with `up_mbps` the upload uses Brutal, which has no slow start. Downloads are sent by the server, so Careful Resume for them is set on the server: the `careful_resume` of a Pasadizo Hysteria2 inbound, or `congestion.carefulResume` of [Pasadizo's Hysteria](https://github.com/pasadizo-net/hysteria). The connections of `connections` share one set of saved values.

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

Connect to a Hysteria2 server through a Hysteria Realm rendezvous service.

Conflicts with `server`, `server_port` and `server_ports`.

The TLS SNI defaults to the host portion of `server_url`. Set `tls.server_name` to match the certificate the Hysteria2 server presents.

See [Hysteria Realm](/configuration/service/hysteria-realm/) for the rendezvous service.

#### realm.server_url

==Required==

Realm rendezvous service URL.

#### realm.token

Bearer token for the realm. Must match one of `users[].token` configured on the realm.

#### realm.realm_id

==Required==

The same slot identifier the target Hysteria2 server registered.

#### realm.stun_servers

==Required==

List of STUN servers (`host` or `host:port`) used to discover this client's public addresses.

Domain names are resolved using [`domain_resolver`](/configuration/shared/dial/#domain_resolver) from Dial Fields.

#### realm.ip_version

Restrict realm connections (STUN, hole punching, and the resulting QUIC path) to a single IP version.

`4` or `6`. Both are used if empty.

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

Add more network paths to the QUIC connection with the multipath extension of [RFC 10069](https://www.rfc-editor.org/rfc/rfc10069), for example a second uplink of another provider.
The outbound's own Dial Fields open the first path; each entry of `paths` opens one more, to the same server address.
The server needs [`multipath`](/configuration/inbound/hysteria2/#multipath) on its Hysteria2 inbound: this is a Pasadizo extension, which the official Hysteria2 server and sing-box do not have.

All paths carry one QUIC connection, so a path that dies does not close a TCP connection or a UDP session.
A path that stops acknowledging packets for one probe timeout (PTO, a few round trips) is marked failed, its packets in flight are sent again on the other paths, and it is probed with a PING about once a second until it answers again.
A path that cannot be opened, or that the server closes, is opened again after 2 seconds, then after up to a minute.

Each path has its own congestion controller.
The first path uses the kind the outbound uses (Brutal with `up_mbps` and `down_mbps`, BBR without them); the paths in `paths` use BBR, or Brutal at their own `up_mbps` when the outbound uses Brutal and the path sets one, and the server sends on them with BBR.
Brutal never backs off, so Brutal at the outbound's bandwidth on every path would send that bandwidth once per path.
Both endpoints send on the path with the lowest round trip time first and use the other available paths when that one is limited by its congestion controller, so the paths are aggregated.

Requires `disable_chrome_parrot`: the imitated Chrome handshake uses zero-length connection IDs, which the multipath extension forbids.
Conflicts with `server_ports` and `realm`.
Path MTU discovery is not used on a multipath connection: every path uses `initial_packet_size`.

#### multipath.paths

The extra paths.

Each path takes [Dial Fields](/configuration/shared/dial/), such as `bind_interface`.

#### multipath.paths.backup

Use the path only while no other path works (`PATH_STATUS_BACKUP`).
The server follows the same rule, so no traffic goes over a metered backup path while the main path works, except a PING at each `keep_alive_period`.

#### multipath.paths.up_mbps

The bandwidth Brutal sends at on this path, in Mbps, when the outbound uses Brutal.

The path uses BBR if empty. The outbound's `up_mbps` is the upper limit.

#### fake_tcp

!!! question "Pasadizo only"

Carry the QUIC datagrams of the connection as TCP segments instead of UDP, for a path that drops UDP but passes TCP. The server needs [`fake_tcp`](/configuration/inbound/hysteria2/#fake_tcp) on its Hysteria2 inbound, which listens on TCP port `server_port`: this is a Pasadizo extension, which the official Hysteria2 server and sing-box do not have.

The kernel opens a real TCP connection to the server with the outbound's Dial Fields, so every NAT and connection tracker on the path, such as a home router, sees a complete handshake. After it, each QUIC datagram goes out through a raw socket as one segment of that connection, with flags ACK and PSH: the sequence number starts where the kernel's handshake left it and grows by the bytes sent, and the acknowledgment number is the end of the last segment received, so a tracker that checks the window accepts the segments. Each segment carries the timestamp option when the handshake negotiated it (with the kernel's timestamp clock, and the peer's last timestamp as the echo), and announces a window of 8 MiB, scaled with the handshake's window scale. The datagram is inside one TLS 1.2 application data record (5 bytes, `17 03 03` and the length), so the first bytes of the TCP payload look like TLS: the fully-encrypted-traffic rule that China's filter used in 2023 exempts a payload that starts so. The receiver splits a payload into records, so a segment that generic receive offload joined with the next ones is read whole.

The kernel's own socket stays open, so that its port stays taken and the server's segments find a socket. It cannot follow the data that the raw socket sent, so what it would send (acknowledgments and challenge acknowledgments) must not leave the host: Pasadizo sets the socket's TTL and hop limit to 1, and adds the port to an nftables table of its own, `inet pasadizo_faketcp_<pid>`, whose chain drops the TCP segments with TTL 1 from these ports at the priority of the raw table, before connection tracking, so they never change the state of the host's own connection tracking either. A drop in nftables is final whatever other tables accept, so no other ruleset lets them out. The table goes when the last fake TCP connection of the process closes; a table that a crashed process left is deleted at the next start. The raw segments leave with the system's TTL and are not matched.

A reset or a FIN from the path is ignored: a censor can forge one, and QUIC closes a dead connection by its idle timeout. A new QUIC connection opens a new TCP connection.

QUIC sends one packet per datagram on it, never a larger buffer with segmentation offload (GSO), and no ECN. One segment of 1500 bytes carries a datagram of at most 1443 bytes over IPv4 and 1423 bytes over IPv6 (with timestamps; 12 more without), 12 to 32 bytes less than UDP. A larger datagram is dropped as on a path with that MTU, so path MTU discovery settles under it. `initial_packet_size` may be at most 1423, or 1415 with `obfs`, and the `max_packet_size` of `gecko` at most 1423.

Linux only. Pasadizo needs `CAP_NET_RAW` for the raw socket and `CAP_NET_ADMIN` for the nftables table and for `TCP_REPAIR`, which reads the sequence numbers after the handshake: run it as root, or give it both with `AmbientCapabilities=` in its systemd unit.

Conflicts with `server_ports`, `realm`, `multipath`, `detour`, `netns`, `tcp_fast_open` and `tcp_multi_path`.

What it does not do: it never sends a segment again, so a middlebox that reassembles the TCP stream sees a gap for every lost datagram; and it does not imitate a TLS handshake, so the stream starts with application data.

#### fake_tcp.enabled

Carry the connection over fake TCP.

#### eager_connect

!!! question "Pasadizo only"

Send the request of a TCP connection when it is dialed, and wait for the server's answer, before the dial returns.

Without it, as in Hysteria2 and sing-box, the request goes out with the first payload and the server's answer is read with the first read. The dial then returns as soon as the QUIC connection is there, which says neither whether the server reached the destination nor whether the server still answers: a destination the server cannot open shows only as an error on the first read, and on a QUIC connection that died without a sign the connection waits for the QUIC idle timeout.

With it, the dial takes one round trip to the server more, the same as the CONNECT of an HTTP proxy, and then:

- a destination that the server could not open fails the dial with a destination error (`kind="destination"` in [`sing_box_outbound_dial_errors_total`](/configuration/experimental/metrics/)), on which groups do not fail over;
- a server that does not answer fails the dial at the end of its context, so that the [`race_delay`](/configuration/outbound/fallback/#race_delay) of a fallback group races the connection on its next member;
- the dial duration in the metrics is the time to the server's answer.

The client's first payload then waits for that round trip; use it on a member of a fallback group with `race_delay`, or where the metrics of the outbound matter more than the first round trip.

### Dial Fields

See [Dial Fields](/configuration/shared/dial/) for details.
