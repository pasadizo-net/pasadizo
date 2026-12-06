# MASQUE 客户端

!!! question "自 sing-box 1.15.0 起"

`masque-client` endpoint 是一个基于 HTTP 的 IP 代理（[RFC 9484](https://datatracker.ietf.org/doc/html/rfc9484)，CONNECT-IP）客户端。

## 结构

```json
{
  "type": "masque-client",
  "tag": "masque-client",

  "server": "127.0.0.1",
  "server_port": 443,
  "username": "",
  "password": "",
  "path": "",
  "headers": {},
  "version": 0,
  "disable_version_fallback": false,
  "tls": {},
  "address": [],
  "advertise_routes": [],
  "system": false,
  "name": "",
  "mtu": 1280,
  "on_demand": false,
  "warp": false,

  ... // HTTP2 字段 / QUIC 字段
  ... // UDP NAT 字段
  ... // 拨号字段
}
```

!!! note ""

    当内容只有一项时，可以忽略 JSON 数组 [] 标签

## 字段

### server

==必填==

服务器地址。

### server_port

==必填==

服务器端口。

### username

Basic 认证用户名。

### password

Basic 认证密码。

### path

IP 代理资源的 URI 模板路径，可以包含 `target` 和 `ipproto` 变量。

默认使用 `/.well-known/masque/ip/{target}/{ipproto}/`。

### headers

HTTP 请求的额外标头。

### version

HTTP 版本。

可用值：`1`、`2`、`3`。

默认使用 `3`。

当为 `2` 时，[QUIC 字段](#quic-字段) 替换为 [HTTP2 字段](#http2-字段)。

### disable_version_fallback

禁用自动回退到更低的 HTTP 版本。

### tls

TLS 配置，参阅 [TLS](/zh/configuration/shared/tls/#出站)。

HTTP/3 需要 TLS。

### address

用作接口本地地址的 IP 前缀列表。

设置后，不再向服务器请求地址，隧道建立后立即配置接口。
服务器分配的地址仍会替换它们。

用于不分配地址的服务器，例如 Cloudflare WARP。

### advertise_routes

向服务器声明的 IP 前缀列表。

服务器会把发往这些前缀的流量路由到此 endpoint，并在此作为入站流量处理。

### system

使用系统接口。

需要特权且不能与已有系统接口冲突。

如果禁用，sing-box 将使用内部网络栈。

### name

系统接口的自定义接口名称。

默认使用自动生成的 `masque` 接口名称。

### mtu

隧道 MTU。

默认使用 `1280`。

### on_demand

允许该 endpoint 在需要时断开连接。

### warp

连接到 Cloudflare WARP MASQUE 端点。

CONNECT-IP 请求使用 `cf-connect-ip` 协议而不是 `connect-ip`，并且 HTTP/3 设置中额外包含 draft-ietf-masque-h3-datagram-00 的 `SETTINGS_H3_DATAGRAM`（`0x276`）。

在 HTTP/2 上，请求是普通的 `CONNECT`，在 `cf-connect-proto` 请求头中指定 `cf-connect-ip`，而不是扩展 `CONNECT`；数据包以 DATAGRAM capsule 在流上传输，capsule 中是不带 context ID 的裸 IP 数据包。在 UDP 被阻断时，可以借此通过 TCP 连接 WARP。

需要 HTTP/2 或 HTTP/3。当 `version` 为 3 或未设置时，如果 HTTP/3 不可用，客户端会回退到 HTTP/2，除非设置了 `disable_version_fallback`。永远不会回退到 HTTP/1。

设备需要先在 WARP 注册。`pasadizo tools warp register` 会注册一个设备并输出可直接使用的此 endpoint；加上 `-o <tag>` 可通过配置中的出站访问 WARP API。设备 ID 和令牌输出到标准错误。

`pasadizo tools warp scan` 会用其他 WARP 边缘节点尝试此 endpoint，并按速度列出能传输流量的节点，供选择 `server`。它同样适用于 WARP 的 `wireguard` endpoint。每次尝试都保留配置中的出站和 DNS 服务器，因此 endpoint 上的 `detour` 仍然生效。

如需手动注册：
在 [TLS](/zh/configuration/shared/tls/#出站) 中将注册的密钥及其证书用作 `client_key` 和 `client_certificate`，并使用 `certificate_public_key_sha256` 固定端点公钥。
将 `address` 设置为注册时获得的地址，`path` 设置为 `/`，`Host` 请求头设置为 `cloudflareaccess.com`。

## HTTP2 字段

当 `version` 为 `2` 时。

参阅 [HTTP2 字段](/zh/configuration/shared/http2/)。

## QUIC 字段

当 `version` 为 `3`（默认）时。

参阅 [QUIC 字段](/zh/configuration/shared/quic/)。

## UDP NAT 字段

参阅 [UDP NAT 字段](/zh/configuration/shared/udp-nat/)。

## 拨号字段

参阅 [拨号字段](/zh/configuration/shared/dial/)。
