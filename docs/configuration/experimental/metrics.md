---
icon: material/new-box
---

!!! question "Pasadizo only"

# Metrics

A listener that serves Prometheus metrics and nothing else. Unlike `GET /metrics` of the [Clash API](./clash-api/), it does not expose the API's control endpoints, so it can be opened to a scraper on another host.

### Structure

```json
{
  "listen": "[::]:9000",
  "path": "/metrics",
  "username": "",
  "password": "",
  "sources": false
}
```

### Fields

#### listen

==Required==

The address to listen on, `host:port`.

#### path

The path of the metrics. `/metrics` will be used if empty.

Every other path answers `404 Not Found`, and every method but `GET` and `HEAD` answers `405 Method Not Allowed`.

#### username

HTTP basic authentication user name. Requests without the matching user name and password answer `401 Unauthorized`.

No authentication if empty: keep the listener on a trusted address or behind a firewall then.

#### password

HTTP basic authentication password. Needs `username`.

#### sources

Also serve the traffic and the open connections of each source address, per inbound: the numbers of the Clash API's `GET /stats/sources?group=inbound`.

Each client address that ever connected adds three series, so keep it off on a server that anyone can reach, and turn it on where the clients are known, such as a home gateway. The Clash API's `GET /metrics` never writes them.

The traffic of closed connections is kept per source address only when `sources` is on or the Clash API is enabled, and for at most 4096 source addresses and inbounds. When a new one would pass that, the 512 whose last connection closed longest ago are forgotten: their series disappear until they connect again, and then their counters start again at zero.

### Metrics

The response is in the Prometheus text format, version 0.0.4. The Clash API's `GET /metrics` returns the same metrics.

| Metric                                      | Type    | Labels              | Description                                                          |
|---------------------------------------------|---------|---------------------|----------------------------------------------------------------------|
| `sing_box_connections`                      | gauge   |                     | Number of open connections                                           |
| `sing_box_upload_bytes_total`               | counter |                     | Bytes sent through all outbounds                                     |
| `sing_box_download_bytes_total`             | counter |                     | Bytes received through all outbounds                                 |
| `sing_box_memory_inuse_bytes`               | gauge   |                     | Memory in use by the Go runtime                                      |
| `sing_box_outbound_connections`             | gauge   | `outbound`          | Number of open connections per outbound                              |
| `sing_box_outbound_upload_bytes_total`      | counter | `outbound`          | Bytes sent per outbound                                              |
| `sing_box_outbound_download_bytes_total`    | counter | `outbound`          | Bytes received per outbound                                          |
| `sing_box_outbound_delay_milliseconds`      | gauge   | `outbound`          | Delay of the last successful URL test                                |
| `sing_box_outbound_delay_timestamp_seconds` | gauge   | `outbound`          | Unix time of the last successful URL test                            |
| `sing_box_outbound_transport_connections`   | gauge   | `outbound`          | Open transport connections (QUIC) of the outbound to its server. This and the next four exist for outbounds that keep such connections, today Hysteria2 |
| `sing_box_outbound_transport_rtt_milliseconds` | gauge | `outbound`         | Smoothed round trip time of those connections, the highest of them; 0 without a connection |
| `sing_box_outbound_transport_packets_sent_total` | counter | `outbound`     | Packets sent on the open connections. Starts again at zero with a new connection |
| `sing_box_outbound_transport_packets_received_total` | counter | `outbound` | Packets received on the open connections                             |
| `sing_box_outbound_transport_packets_lost_total` | counter | `outbound`     | Packets declared lost on the open connections. `rate()` of it over `rate()` of the sent packets is the loss of the path to the server |
| `sing_box_inbound_transport_connections`    | gauge   | `inbound`           | Open transport connections (QUIC) that the inbound accepted from its clients. This and the next four exist for Hysteria2, Hysteria and TUIC inbounds |
| `sing_box_inbound_transport_rtt_milliseconds` | gauge | `inbound`           | Smoothed round trip time of those connections, the highest of them; 0 without a connection |
| `sing_box_inbound_transport_packets_sent_total` | counter | `inbound`       | Packets sent on the open connections. Starts again at zero with a new connection, and falls when one of them closes |
| `sing_box_inbound_transport_packets_received_total` | counter | `inbound`   | Packets received on the open connections                             |
| `sing_box_inbound_transport_packets_lost_total` | counter | `inbound`       | Packets declared lost on the open connections. `rate()` of it over `rate()` of the sent packets is the loss of the paths to the clients, in the direction the inbound sends |
| `sing_box_group_selected`                   | gauge   | `group`, `outbound` | `1` for the selected member of an outbound group, `0` for the others |
| `sing_box_brutal_budget_rate_bytes_per_second` | gauge | `budget`           | Rate of a shared Brutal budget of Hysteria2 (`brutal_budget`): the highest `mbps` of its senders, in bytes per second; 0 without a sender. This and the next four exist for each budget that a sender named since the start |
| `sing_box_brutal_budget_senders`            | gauge   | `budget`            | Senders in the budget, one per QUIC connection or multipath path that names it |
| `sing_box_brutal_budget_demand_bytes_per_second` | gauge | `budget`         | What the senders would send without the budget, as its last split estimated from what each sent. It has headroom: a sender that is not held asks for 1.25 times what it sent, and a held sender for up to 8 times its share. So a demand a little above the rate does not show that a sender is held back; a demand well above 1.25 times the rate does |
| `sing_box_brutal_budget_share_bytes_per_second` | gauge | `budget`          | Sum of the shares that the budget gave its senders; never above the rate |
| `sing_box_brutal_budget_sent_bytes_total`   | counter | `budget`            | Bytes of the QUIC packets that the senders sent, retransmissions included |
| `sing_box_inbound_connections_total`        | counter | `inbound`, `network` | Connections accepted per inbound; `network` is `tcp` or `udp`       |
| `sing_box_inbound_errors_total`             | counter | `inbound`           | Inbound connections that failed to route or to dial their outbound   |
| `sing_box_outbound_dials_total`             | counter | `outbound`          | Dials through the outbound                                           |
| `sing_box_outbound_dial_errors_total`       | counter | `outbound`, `kind`  | Failed dials through the outbound; `kind` is `destination` when the outbound's server answered and could not reach the destination (an HTTP CONNECT 503 or 403, a Hysteria2 server's error), else `path` |
| `sing_box_outbound_dial_duration_seconds`   | histogram | `outbound`        | Duration of dials through the outbound, failed ones included         |
| `sing_box_egress_guard_blocked_total`      | counter | `outbound`, `network`, `port` | Connections that [`route.egress_guard`](/configuration/route/#egress_guard) refused; `outbound` is `dns/<tag>`, `ntp` or `http-client/<tag>` for those components |
| `sing_box_egress_guard_recent`             | gauge   | `outbound`, `network`, `address`, `port`, `domain`, `url` | Refusals per destination, while the last one is less than 10 minutes old |
| `sing_box_egress_guard_recent_dropped_total` | counter |                   | Refusals of a new destination that `sing_box_egress_guard_recent` left out because it held 256 destinations |
| `sing_box_source_connections`               | gauge   | `source`, `inbound` | Number of open connections per source address; only with `sources`  |
| `sing_box_source_upload_bytes_total`        | counter | `source`, `inbound` | Bytes sent per source address; only with `sources`                   |
| `sing_box_source_download_bytes_total`      | counter | `source`, `inbound` | Bytes received per source address; only with `sources`               |
| `process_start_time_seconds`                | gauge   |                     | Start time of the process, in Unix seconds                           |

Traffic is counted on the outbound that finally handles the connection, not on the groups that select it.

A dial is counted on every outbound that opens one: the outbound that handles a connection, the `detour` of an outbound, and the member that a group dials when it is itself used as a detour. A connection through an outbound with a detour therefore counts one dial on each. URL tests and DNS queries through a detour are dials too.

The dial duration buckets are `0.05`, `0.1`, `0.25`, `0.5`, `1`, `2.5`, `5`, `10` and `30` seconds.

The transport counters are sums over the connections that are open at the scrape. An inbound has one connection per client, so the sum falls each time a client disconnects, and Prometheus takes each fall for a counter reset: `rate()` shows a spike when a client with a long connection leaves. An inbound also counts a connection that never authenticated, for example a probe that a Hysteria2 inbound answered with its masquerade.

The Brutal budgets are known in the whole process, so the metrics show every budget of the process, those of inbounds and of outbounds. A budget appears with its first sender, that is when the first connection that names it opens, and not when the configuration is read. It stays after its last sender left, with 0 senders, a rate and a share of 0, and its sent bytes; the counter does not fall when a sender leaves, and goes on after a reload. The demand and the share change every 100 milliseconds, so a scrape shows one moment of them; `rate()` of the sent bytes is the rate the senders really sent.

The egress guard metrics appear with the first refusal. A guarded UDP socket counts at most eight refused destinations a minute; the rest appear only in its summary log line. A destination stays in `sing_box_egress_guard_recent` until 10 minutes after its last refusal, so an alert can name it in its labels; the counter keeps the total. `sing_box_egress_guard_recent` holds at most 256 destinations, so that a client that sweeps addresses or ports cannot add a series per destination. While it is full, a refusal of a new destination counts in `sing_box_egress_guard_blocked_total` and in `sing_box_egress_guard_recent_dropped_total`, which appears with the first such refusal, and not in `sing_box_egress_guard_recent`.

`sing_box_inbound_errors_total` does not count connections that a client closed or canceled, nor connections that a `reject` rule refused.

Counters other than the transport counters start when the process starts and only increase; `process_start_time_seconds` tells a restart apart from a reset.

### Example

```json
{
  "experimental": {
    "metrics": {
      "listen": "[::]:9000"
    }
  }
}
```

Prometheus scrape configuration:

```yaml
scrape_configs:
  - job_name: pasadizo
    static_configs:
      - targets: ["proxy.example.com:9000"]
```

Example alerting rules:

```yaml
groups:
  - name: pasadizo
    rules:
      # More than 20% of the connections of an inbound fail.
      - alert: PasadizoInboundErrors
        expr: |
          sum by (inbound) (rate(sing_box_inbound_errors_total[5m]))
            / sum by (inbound) (rate(sing_box_inbound_connections_total[5m])) > 0.2
        for: 10m
      # An outbound keeps failing to dial for a reason of its own path. A
      # destination error is the server's answer for a destination it cannot
      # reach, such as a name that does not resolve: clients cause those.
      - alert: PasadizoOutboundDialErrors
        expr: rate(sing_box_outbound_dial_errors_total{kind="path"}[5m]) > 0.1
        for: 10m
      # p99 dial latency of an outbound above 5s.
      - alert: PasadizoOutboundSlowDials
        expr: histogram_quantile(0.99, sum by (outbound, le) (rate(sing_box_outbound_dial_duration_seconds_bucket[5m]))) > 5
        for: 10m
      - alert: PasadizoRestarted
        expr: changes(process_start_time_seconds[15m]) > 0
      # A direct connection went to an address outside route.egress_guard.
      - alert: PasadizoEgressRefused
        expr: increase(sing_box_egress_guard_recent[5m]) > 0 or (sing_box_egress_guard_recent unless sing_box_egress_guard_recent offset 5m)
        annotations:
          summary: "{{ $labels.outbound }} refused {{ $labels.url }} ({{ $labels.address }})"
```
