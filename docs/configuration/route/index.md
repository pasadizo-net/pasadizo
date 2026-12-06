---
icon: material/alert-decagram
---

# Route

!!! quote "Pasadizo"

    :material-plus: [egress_guard](#egress_guard)

!!! quote "Changes in sing-box 1.14.0"

    :material-plus: [default_http_client](#default_http_client)  
    :material-plus: [find_neighbor](#find_neighbor)  
    :material-plus: [dhcp_lease_files](#dhcp_lease_files)

!!! quote "Changes in sing-box 1.12.0"

    :material-plus: [default_domain_resolver](#default_domain_resolver)  
    :material-note-remove: [geoip](./geoip/)  
    :material-note-remove: [geosite](./geosite/)

!!! quote "Changes in sing-box 1.11.0"

    :material-plus: [default_network_strategy](#default_network_strategy)  
    :material-plus: [default_network_type](#default_network_type)  
    :material-plus: [default_fallback_network_type](#default_fallback_network_type)  
    :material-plus: [default_fallback_delay](#default_fallback_delay)

!!! quote "Changes in sing-box 1.8.0"

    :material-plus: [rule_set](#rule_set)  
    :material-delete-clock: [geoip](./geoip/)  
    :material-delete-clock: [geosite](./geosite/)

### Structure

```json
{
  "route": {
    "rules": [],
    "rule_set": [],
    "final": "",
    "auto_detect_interface": false,
    "override_android_vpn": false,
    "default_interface": "",
    "default_mark": 0,
    "find_process": false,
    "find_neighbor": false,
    "dhcp_lease_files": [],
    "default_http_client": "",
    "default_domain_resolver": "", // or {}
    "default_network_strategy": "",
    "default_network_type": [],
    "default_fallback_network_type": [],
    "default_fallback_delay": "",
    "egress_guard": {},
    
    // Removed

    "geoip": {},
    "geosite": {}
  }
}
```

!!! note ""

    You can ignore the JSON Array [] tag when the content is only one item

### Fields

#### rules

List of [Route Rule](./rule/)

#### rule_set

!!! question "Since sing-box 1.8.0"

List of [rule-set](/configuration/rule-set/)

#### final

Default outbound tag. the first outbound will be used if empty.

#### auto_detect_interface

!!! quote ""

    Only supported on Linux, Windows and macOS.

Bind outbound connections to the default NIC by default to prevent routing loops under tun.

Takes no effect if `outbound.bind_interface` is set.

#### override_android_vpn

!!! quote ""

    Only supported on Android.

Accept Android VPN as upstream NIC when `auto_detect_interface` enabled.

#### default_interface

!!! quote ""

    Only supported on Linux, Windows and macOS.

Bind outbound connections to the specified NIC by default to prevent routing loops under tun.

Takes no effect if `auto_detect_interface` is set.

#### default_mark

!!! quote ""

    Only supported on Linux.

Set routing mark by default.

Takes no effect if `outbound.routing_mark` is set.

#### find_process

!!! quote ""

    Only supported on Linux, Windows, and macOS.

Enable process search for logging when no `process_name`, `process_path`, `package_name`, `user` or `user_id` rules exist.

#### find_neighbor

!!! question "Since sing-box 1.14.0"

!!! quote ""

    Only supported on Linux and macOS.

Enable neighbor resolution for logging when no `source_mac_address` or `source_hostname` rules exist.

See [Neighbor Resolution](/configuration/shared/neighbor/) for setup.

#### dhcp_lease_files

!!! question "Since sing-box 1.14.0"

!!! quote ""

    Only supported on Linux and macOS.

Custom DHCP lease file paths for hostname and MAC address resolution.

Automatically detected from common DHCP servers (dnsmasq, odhcpd, ISC dhcpd, Kea) if empty.

#### default_http_client

!!! question "Since sing-box 1.14.0"

Tag of the default [HTTP Client](/configuration/shared/http-client/) used by remote rule-sets.

If empty and `http_clients` is defined, the first HTTP client is used.

#### default_domain_resolver

!!! question "Since sing-box 1.12.0"

See [Dial Fields](/configuration/shared/dial/#domain_resolver) for details.

Can be overridden by `outbound.domain_resolver`.

#### default_network_strategy

!!! question "Since sing-box 1.11.0"

See [Dial Fields](/configuration/shared/dial/#network_strategy) for details.

Takes no effect if `outbound.bind_interface`, `outbound.inet4_bind_address` or `outbound.inet6_bind_address` is set.

Can be overridden by `outbound.network_strategy`.

Conflicts with `default_interface`.

#### default_network_type

!!! question "Since sing-box 1.11.0"

See [Dial Fields](/configuration/shared/dial/#network_type) for details.

#### default_fallback_network_type

!!! question "Since sing-box 1.11.0"

See [Dial Fields](/configuration/shared/dial/#fallback_network_type) for details.

#### default_fallback_delay

!!! question "Since sing-box 1.11.0"

See [Dial Fields](/configuration/shared/dial/#fallback_delay) for details.

#### egress_guard

!!! question "Pasadizo only"

The addresses that a `direct` outbound, and a DNS server, NTP or an HTTP client without `detour`, may reach. Such a connection leaves without a tunnel, so a route that sends a destination to `direct` by mistake, or a DNS server abroad, sends its traffic in the clear. The guard refuses such a connection before its first packet, logs it as a warning and counts it in the [metrics](/configuration/experimental/metrics/#metrics). No guard if empty.

```json
{
  "egress_guard": {
    "rule_set": ["geoip-ir"],
    "ip_cidr": ["77.104.112.0/22"],
    "exclude_outbound": ["starlink"],
    "exclude_dns_server": ["dns-plain"]
  }
}
```

The guard checks the address that the connection really goes to, after DNS: the address of a TCP connection, each destination of a UDP socket, and each ICMP flow. A name that resolves to several addresses is dialed on the allowed ones only, and is refused when none is allowed. Private, loopback, link-local, multicast, broadcast and shared (`100.64.0.0/10`) addresses are always allowed, so the local networks and their DNS servers stay reachable.

A UDP socket can send to many destinations, so it logs and counts a refused destination once a minute, and at most eight destinations a minute. The refusals past that are summed up in one line at the end of the minute or when the socket closes. The guard keeps no verdict per destination, so an update of a rule-set applies to the sockets that are already open.

The guard checks:

* every `direct` outbound, except those in `exclude_outbound`;
* every [DNS server](/configuration/dns/server/) without `detour`, except those in `exclude_dns_server`;
* [NTP](/configuration/ntp/) and every [HTTP client](/configuration/shared/http-client/) without `detour`.

A DNS server, NTP or an HTTP client with `detour` goes through that outbound, and so is checked when the outbound is a checked `direct` one. Its log line and its metrics name it as the outbound: `dns/<tag>`, `ntp`, or `http-client/<tag>`. NTP has no exclusion: point it at a server in the allowed ranges, or give it a `detour`.

A proxy outbound dials its server through a dialer of its own, which the guard does not see, so the server of a tunnel needs no entry here. The guard does not see either:

* a `bypass` rule without `outbound`, whose packets leave by the kernel's route without Pasadizo;
* the system resolver, which the `local` DNS server uses where Pasadizo does not dial the DNS servers itself (systemd-resolved on Linux, the platform resolver on Apple and Android);
* endpoints and services that dial on their own, such as WireGuard, Tailscale, the DERP and cloudflared services and the remote end of a `shadowtls` or `reality` handshake.

Block those at the firewall when they must not leave in the clear.

The log line and the `sing_box_egress_guard_recent` metric name the refused destination as a URL: the scheme from the port (`https` for TCP 443, `http` for 80, `quic` for UDP 443, `dns` for 53, `icmp`, else the network and the port), then the domain of the connection, or its address when it had none. The path is never known, because the connection is refused before it sends a request.

##### rule_set

Tags of [rule-sets](/configuration/rule-set/) whose IP CIDR rules hold the allowed addresses. Domain rules of the rule-set are ignored. The guard follows each update of the rule-set.

The guard reads the `ip_cidr` of each rule as the addresses that the rule matches, so it refuses a rule-set where that is not true: a rule with `invert`, a logical rule other than a plain `or`, and a rule that limits `ip_cidr` with another condition, such as `port`, `network` or a source. Pasadizo does not start with such a rule-set. When an update brings such a rule, the guard logs an error and allows none of the addresses of that rule-set until the next good update.

##### ip_cidr

Allowed address ranges, besides those of `rule_set`.

##### exclude_outbound

Tags of `direct` outbounds that the guard does not check, such as one bound to a tunnel interface (`bind_interface` of a WireGuard or OpenVPN device), whose traffic is encrypted although it is `direct` to Pasadizo. A `direct` outbound that is not named here is checked, so a new one is guarded by default.

##### exclude_dns_server

Tags of DNS servers without `detour` that the guard does not check, such as a server abroad that is asked in the clear on purpose. A DNS server that is not named here is checked, so a new one is guarded by default.
