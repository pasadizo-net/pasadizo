!!! quote "sing-box 1.15.0 中的更改"

    :material-plus: [on_demand](#on_demand)

!!! quote "sing-box 1.14.0 中的更改"

    :material-plus: [udp_mapping](/zh/configuration/shared/udp-nat/#udp_mapping)  
    :material-plus: [udp_filtering](/zh/configuration/shared/udp-nat/#udp_filtering)  
    :material-plus: [udp_nat_max](/zh/configuration/shared/udp-nat/#udp_nat_max)

!!! question "自 sing-box 1.11.0 起"

### 结构

```json
{
  "type": "wireguard",
  "tag": "wg-ep",

  "system": false,
  "name": "",
  "mtu": 1408,
  "address": [],
  "private_key": "",
  "listen_port": 10000,
  "peers": [
    {
      "address": "127.0.0.1",
      "port": 10001,
      "public_key": "",
      "pre_shared_key": "",
      "allowed_ips": [],
      "persistent_keepalive_interval": 0,
      "reserved": [0, 0, 0]
    }
  ],

  ... // UDP NAT 字段

  "workers": 0,
  "on_demand": false,
  "noise": {
    "count": 0,
    "min_size": 40,
    "max_size": 70,
    "delay": "",
    "packets": []
  },

  ... // 拨号字段
}
```

!!! note ""

    当内容只有一项时，可以忽略 JSON 数组 [] 标签

### 字段

#### system

使用系统设备。

需要特权且不能与已有系统接口冲突。

#### name

为系统接口自定义设备名称。

#### mtu

WireGuard MTU。

默认使用 1408。

#### address

==必填==

接口的 IPv4/IPv6 地址或地址段的列表。

要分配给接口的 IP（v4 或 v6）地址段列表。

#### private_key

==必填==

WireGuard 需要 base64 编码的公钥和私钥。 这些可以使用 wg(8) 实用程序生成：

```shell
wg genkey
echo "private key" || wg pubkey
```

或 `sing-box generate wg-keypair`.

#### peers

==必填==

WireGuard 对等方的列表。

#### peers.address

对等方的 IP 地址。

#### peers.port

对等方的 WireGuard 端口。

#### peers.public_key

==必填==

对等方的 WireGuard 公钥。

#### peers.pre_shared_key

对等方的预共享密钥。

#### peers.allowed_ips

==必填==

对等方的允许 IP 地址。

#### peers.persistent_keepalive_interval

对等方的持久性保持活动间隔，以秒为单位。

默认禁用。

#### peers.reserved

对等方的保留字段字节。

`pasadizo tools warp register --tunnel wireguard` 会注册一个 Cloudflare WARP 设备，并输出带有该设备保留字节的 WireGuard endpoint。

#### workers

WireGuard worker 数量。

默认使用 CPU 数量。

#### on_demand

!!! question "自 sing-box 1.15.0 起"

允许该 endpoint 在需要时断开连接。

#### noise

!!! question "仅 Pasadizo"

在每次握手发起之前发送给对等方的数据包，用于向能识别 WireGuard 握手的观察者掩盖流量的开头。这些数据包不是 WireGuard 消息，标准的对等方会丢弃它们，因此对等方无需修改。

需要单个对等方，且不能设置 `listen_port`。

#### noise.count

随机字节数据包的数量。随机数据包的首字节不会是 1 到 4（WireGuard 消息类型）。

最多 128。

#### noise.min_size

#### noise.max_size

随机数据包的大小范围（字节）。默认 `40` 到 `70`，最大 1280。

#### noise.delay

两个噪声数据包之间的延迟，最多 `1s`。默认无延迟。

#### noise.packets

在随机数据包之前发送的数据包（十六进制），例如用于模仿其他协议的首个数据包。

### UDP NAT 字段

参阅 [UDP NAT 字段](/zh/configuration/shared/udp-nat/)。

### 拨号字段

参阅 [拨号字段](/zh/configuration/shared/dial/)。
