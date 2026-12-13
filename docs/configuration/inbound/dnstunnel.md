---
icon: material/new-box
---

!!! question "Pasadizo only"

### Structure

```json
{
  "type": "dnstunnel",
  "tag": "dns-in",

  ... // Listen Fields

  "domain": "t.example.com",
  "private_key": "",
  "alphabet": "",
  "record_types": [],
  "max_name_length": 0,
  "max_label_length": 0,
  "udp_size": 0,
  "idle_timeout": ""
}
```

The server of a DNS tunnel: the authoritative server of `domain`, on UDP port 53, for the [`dnstunnel` outbound](/configuration/outbound/dnstunnel/), which explains the protocol and the records the zone needs. Each stream of a client is a connection to the destination the stream names, routed as any other inbound's.

The inbound answers each query in `domain` that carries data with the data waiting for its client, or after a second without any. It answers other names and types in `domain` with no records (`NOERROR`), so a resolver that minimizes query names goes on, and names outside it with `REFUSED`. It does not serve DNS over TCP.

Binding port 53 needs `CAP_NET_BIND_SERVICE` or root.

### Listen Fields

See [Listen Fields](/configuration/shared/listen/) for details. `listen_port` is `53` if empty.

### Fields

#### domain

==Required==

The zone of the tunnel.

#### private_key

==Required==

The private key, 64 hexadecimal digits. Generate a pair with `pasadizo generate dnstunnel-keypair`; the clients take the public key.

#### alphabet

The alphabet of the names; it must be the same as the clients'. See [alphabet](/configuration/outbound/dnstunnel/#alphabet).

#### record_types

The question types the inbound answers with data: `TXT`, `A`, `AAAA` and `CNAME`. All four will be used if empty.

#### max_name_length

The longest target of a `CNAME` answer, as for the outbound's [max_name_length](/configuration/outbound/dnstunnel/#max_name_length). `253` will be used if empty.

#### max_label_length

The longest label of a `CNAME` target, up to `63`. `63` will be used if empty.

#### udp_size

The largest answer, from `512` to `4096`, and never above what the query advertises. `1232` will be used if empty, the size of DNS Flag Day 2020, which avoids fragmentation on nearly every path.

#### idle_timeout

Close a session when nothing has arrived from its client for this long. `2m` will be used if empty.
