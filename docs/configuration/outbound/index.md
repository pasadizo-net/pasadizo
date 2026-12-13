# Outbound

### Structure

```json
{
  "outbounds": [
    {
      "type": "",
      "tag": ""
    }
  ]
}
```

### Fields

| Type           | Format                         |
|----------------|--------------------------------|
| `direct`       | [Direct](./direct/)             |
| `bridge`       | [Bridge](./bridge/)             |
| `block`        | [Block](./block/)               |
| `socks`        | [SOCKS](./socks/)               |
| `http`         | [HTTP](./http/)                 |
| `shadowsocks`  | [Shadowsocks](./shadowsocks/)   |
| `vmess`        | [VMess](./vmess/)               |
| `trojan`       | [Trojan](./trojan/)             |
| `wireguard`    | [Wireguard](./wireguard/)       |
| `hysteria`     | [Hysteria](./hysteria/)         |
| `vless`        | [VLESS](./vless/)               |
| `shadowtls`    | [ShadowTLS](./shadowtls/)       |
| `tuic`         | [TUIC](./tuic/)                 |
| `hysteria2`    | [Hysteria2](./hysteria2/)       |
| `anytls`       | [AnyTLS](./anytls/)             |
| `snell`        | [Snell](./snell/)               |
| `tailcat`      | [Tailcat](./tailcat/)           |
| `tor`          | [Tor](./tor/)                   |
| `ssh`          | [SSH](./ssh/)                   |
| `dns`          | [DNS](./dns/)                   |
| `selector`     | [Selector](./selector/)         |
| `urltest`      | [URLTest](./urltest/)           |
| `loadbalance`  | [LoadBalance](./loadbalance/)   |
| `fallback`     | [Fallback](./fallback/)         |
| `naive`        | [NaiveProxy](./naive/)          |
| `gost`         | [gost](./gost/)                 |
| `dnstunnel`    | [DNS tunnel](./dnstunnel/)      |
| `icmp-tunnel`  | [ICMP Tunnel](./icmp-tunnel/)   |

#### tag

The tag of the outbound.

### Features

#### Outbounds that support IP connection

* `WireGuard`
