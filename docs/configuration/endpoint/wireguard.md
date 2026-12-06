!!! quote "Changes in sing-box 1.15.0"

    :material-plus: [on_demand](#on_demand)

!!! quote "Changes in sing-box 1.14.0"

    :material-plus: [udp_mapping](/configuration/shared/udp-nat/#udp_mapping)  
    :material-plus: [udp_filtering](/configuration/shared/udp-nat/#udp_filtering)  
    :material-plus: [udp_nat_max](/configuration/shared/udp-nat/#udp_nat_max)

!!! question "Since sing-box 1.11.0"

### Structure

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

  ... // UDP NAT Fields

  "workers": 0,
  "on_demand": false,
  "noise": {
    "count": 0,
    "min_size": 40,
    "max_size": 70,
    "delay": "",
    "packets": []
  },
 
  ... // Dial Fields
}
```

!!! note ""

    You can ignore the JSON Array [] tag when the content is only one item

### Fields

#### system

Use system interface.

Requires privilege and cannot conflict with exists system interfaces.

#### name

Custom interface name for system interface.

#### mtu

WireGuard MTU.

`1408` will be used by default.

#### address

==Required==

List of IP (v4 or v6) address prefixes to be assigned to the interface.

#### private_key

==Required==

WireGuard requires base64-encoded public and private keys. These can be generated using the wg(8) utility:

```shell
wg genkey
echo "private key" || wg pubkey
```

or `sing-box generate wg-keypair`.

#### peers

==Required==

List of WireGuard peers.

#### peers.address

WireGuard peer address.

#### peers.port

WireGuard peer port.

#### peers.public_key

==Required==

WireGuard peer public key.

#### peers.pre_shared_key

WireGuard peer pre-shared key.

#### peers.allowed_ips

==Required==

WireGuard allowed IPs.

#### peers.persistent_keepalive_interval

WireGuard persistent keepalive interval, in seconds.

Disabled by default.

#### peers.reserved

WireGuard reserved field bytes.

`pasadizo tools warp register --tunnel wireguard` registers a Cloudflare WARP device and prints a WireGuard endpoint for it, with the device's reserved bytes.

#### workers

WireGuard worker count.

CPU count is used by default.

#### on_demand

!!! question "Since sing-box 1.15.0"

Allow the endpoint to be disconnected when necessary.

#### noise

!!! question "Pasadizo only"

Packets sent to the peer before each handshake initiation, to blur the start of the flow for an observer that recognizes WireGuard handshakes. A standard peer drops them, as they are no WireGuard messages, so the peer needs no change.

Requires a single peer and no `listen_port`.

#### noise.count

Number of packets of random bytes. A random packet never starts with a byte of 1 to 4, which would be a WireGuard message type.

At most 128.

#### noise.min_size

#### noise.max_size

Size range of the random packets, in bytes. `40` to `70` by default, and at most 1280.

#### noise.delay

Delay between two noise packets, at most `1s`. None by default.

#### noise.packets

Packets sent before the random ones, in hex, for example to look like the first packet of another protocol.

### UDP NAT Fields

See [UDP NAT Fields](/configuration/shared/udp-nat/) for details.

### Dial Fields

See [Dial Fields](/configuration/shared/dial/) for details.
