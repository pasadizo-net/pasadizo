---
icon: material/new-box
---

!!! question "Pasadizo only"

### Structure

```json
{
  "type": "fallback",
  "tag": "fallback",
  
  "outbounds": [
    "proxy-a",
    "proxy-b",
    "proxy-c"
  ],
  "url": "",
  "interval": "",
  "timeout": "",
  "idle_timeout": "",
  "recover_after": 3,
  "lazy": [],
  "stall_timeout": "",
  "race_delay": "",
  "interrupt_exist_connections": false
}
```

Uses the first outbound in the list whose last test succeeded.

When the selected outbound fails a test or a connection, the next available outbound in the list is selected.

An outbound earlier in the list is selected again only after it has passed `recover_after` consecutive tests.

Until the first test round has finished, the first outbound in the list is selected.

When an outbound in the list is a group (`urltest`, `fallback` or `loadbalance`) and its health changes between the tests of this group, for example when its own tests or its circuit breaker find all its outbounds unavailable, the outbound is selected again at once.

### Fields

#### outbounds

==Required==

List of outbound tags to test, in order of preference.

#### url

The URL to test. `https://www.gstatic.com/generate_204` will be used if empty.

#### interval

The test interval. `3m` will be used if empty.

#### timeout

!!! question "Pasadizo only"

The timeout of one URL test. `15s` will be used if empty.

A test that has no answer within it fails. A short timeout finds a dead path sooner: through a QUIC proxy whose packets are dropped, a test otherwise waits the full `15s`. With [`race_delay`](#race_delay), it is also how long the dial of an outbound that lost a race may take before the outbound is counted as without an answer.

#### idle_timeout

The idle timeout. `30m` will be used if empty.

#### recover_after

The number of consecutive successful tests an outbound earlier in the list must pass before it replaces the selected outbound. `3` will be used if empty.

When the selected outbound fails, an outbound that has passed this many tests is preferred over one that has not.

#### lazy

Outbounds of the list that are tested only while they are needed: when no outbound before them is available, or while one of them is the selected outbound. The first outbound cannot be lazy. Availability counts per network: when no outbound before a lazy one carries UDP, the lazy one is needed for UDP and is tested all the time.

Use it for a backup on a metered or slow link, such as mobile data or a satellite: while the outbounds before it work, it is never tested, so it costs no traffic, and it is never selected. When the last outbound before it fails a test, it is tested in the same round; when that outbound fails a connection between two rounds, a round starts at once.

The health of a lazy outbound that is not being tested is not reported to the [group webhook](/configuration/experimental/group-webhook/).

#### stall_timeout

!!! question "Pasadizo only"

An outbound that keeps its own transport connection to its server, which today is a Hysteria2 outbound with its QUIC connection, is unavailable at once when that connection has sent packets for this time and received none, as if its URL test had failed, until its next successful test. Disabled if empty; `5s` is a good start. It must be between `1s` and `20s`: a connection that receives nothing is closed by its own idle timeout, `30s` by default, and a closed connection is not stalled.

QUIC acknowledges every packet that asks for it, and an idle connection sends a keep alive that asks, so on a path that works packets always come back. A single packet without an answer does not count, since some packets are never answered: the connection has to keep sending. The check reads the connection's counters and sends nothing, so it costs no traffic and finds a dead path between two URL tests, also while no connection is being opened. With several connections (`connections` on the Hysteria2 outbound), the outbound is unavailable when all of them have stalled. Outbounds of other types are not affected.

On a line that loses packets, a short time can call a working path dead: a keep alive and its retransmissions can all be lost. The outbound then comes back with its next URL test.

#### race_delay

Races the outbounds for a new TCP connection: the selected outbound is dialed first, and when it has not opened the connection within this time, the next available outbound is dialed beside it, and so on down the list with the same time between two outbounds. The first outbound that opens the connection carries it. The other dials go on, as the next paragraphs describe, and a connection one of them still opens is closed. Disabled if empty; `500ms` is a good start, and it must be at least `10ms`.

Without it, when the selected outbound dies between two tests, every new connection waits on it until the next test finds it. With it, a new connection waits `race_delay` and then opens through the next outbound. This is Happy Eyeballs ([draft-ietf-happy-happyeyeballs-v3](https://datatracker.ietf.org/doc/draft-ietf-happy-happyeyeballs-v3/)) with the outbounds in place of the addresses.

The outbounds a connection races over are the selected one, then the available outbounds after it in the list, then those before it. An outbound whose last test failed takes no part, and neither does a `lazy` outbound that is not being tested, so a metered backup still costs no traffic while the outbounds before it work. Until the first test round has finished, every outbound that is tested takes part.

A dial that fails starts the next outbound at once, and that outbound is unavailable until its next successful test, as after a failed connection without a race. The connection fails only when every dial failed, with the last error. An outbound whose server answered that it could not reach the destination has not failed: no further outbound is started for that connection, and the outbound stays available.

An outbound whose dial had no answer when the winner opened the connection has lost the race, but losing says nothing yet: on a lossy path one lost SYN or TLS packet costs the outbound a retransmit of about a second, and the next outbound wins in that time. So the dial of an outbound that lost goes on after the race, also when the connection has already closed, until [`timeout`](#timeout) has passed since it started. When it opens its connection in that time, the connection is closed and nothing is counted: the outbound is slow, not dead. When it fails, the outbound is unavailable until its next successful test, as above. When it still has no answer at the end of `timeout`, it is ended and counted, and an outbound counted for `3` different destinations within `10s` is unavailable until its next successful test, and the next outbound is selected. One destination counts once, since it may be slow through that outbound alone. So a race changes neither the selected outbound nor what the [group webhook](/configuration/experimental/group-webhook/) reports until an outbound really fails, and a dead selected outbound is found about `timeout` after the first connections that lost on it; a shorter `timeout` finds it sooner.

Choose a time well above the usual time the first outbound takes to open a connection, or a second outbound is dialed for many connections that did not need it, which costs a handshake on that outbound each time.

A race tells a dead outbound from a working one only when the outbound's dial waits for its server. That holds for outbounds over TCP and TLS, such as Trojan, VLESS, VMess, Shadowsocks, NaiveProxy and AnyTLS, which connect to their server for each connection: the option helps most with these. A Hysteria2 or TUIC outbound opens a stream on the QUIC connection it already has without a round trip, so on a dead path its dial succeeds at once, wins the race, and the connection then has no answer. The race sees such an outbound fail only while it has to open a new QUIC connection. Use `stall_timeout` for these.

Packet connections (UDP) are not raced. An outbound that is a `loadbalance` group takes part, but its health is left to its own tests and circuit breaker.

The connection of an outbound that won a race while another outbound was selected belongs to the group like any other: it is interrupted with the others when the selected outbound changes and `interrupt_exist_connections` is set, and the Clash API shows it with the outbound that was selected.

#### interrupt_exist_connections

Interrupt existing connections when the selected outbound has changed.

Only inbound connections are affected by this setting, internal connections will always be interrupted.
