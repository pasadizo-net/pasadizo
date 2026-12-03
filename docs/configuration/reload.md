---
icon: material/new-box
---

# Reload

!!! question "Pasadizo only"

    Upstream sing-box restarts on every reload. Pasadizo replaces outbounds and rules in place when nothing else changed.

`pasadizo run` reads its configuration again when it gets `SIGHUP` (`systemctl reload`, when the unit has `ExecReload=/bin/kill -HUP $MAINPID`). It reads and merges every `-c` file and `-C` directory again, as at the start. The new configuration is checked first; when it is not valid, the running instance is left alone and the log names the error. A configuration that did not change restarts the instance, as it always did: files it only names, such as certificates and local rule-sets, may have changed.

### Outbounds are replaced in place

When the new configuration differs from the running one **only in `outbounds`**, the outbounds are changed in the running instance:

* an outbound whose options did not change is kept, with its connections to its server, such as the QUIC connections of Hysteria2, and the connections that go through it;
* an outbound whose options changed gets a new instance under the same tag. New connections use the new instance at once, and so do route rules, DNS servers and anything else that names the outbound by its tag;
* the old instance keeps the connections it carries. It is closed when the last of them has ended, or when the drain timeout is over, whichever comes first. At the drain timeout, the connections it still carries are closed too, for every type of outbound;
* an added outbound is created. A removed outbound is closed in the same way as an old instance;
* an outbound that depends on a changed one is replaced too, because it holds that instance: a group with a changed member, and an outbound with a changed `detour`. The old instance of a detour stays open while an old outbound that dials through it is open.

The log says which outbounds were added, replaced and removed, then `reload: replaced the outbounds, connections are kept`.

The drain timeout is 5 minutes. Set it with `pasadizo run --reload-drain-timeout 10m`.

#### Groups

A `selector`, `urltest`, `fallback` or `loadbalance` group is replaced when its options change, its list of members included, and when one of its members is replaced. The new group takes over the state of the old one for the members it still has, so that the reload does not move traffic:

* `selector` keeps the selected member. When that member left the group, the group selects as at a start.
* `urltest` and `fallback` keep the selected members, whether their first test round is over, and the health they reported. `fallback` also keeps the count of passed tests for `recover_after`, and which `lazy` members are dormant.
* `loadbalance` keeps the members it found healthy. Its circuit breaker starts empty.

URL test results are stored by tag, so a replaced member keeps its last result until its next test. Connections that are open through a group stay open. The `interrupt_exist_connections` of the new group does not interrupt connections that were opened through the old one.

#### What is not kept

Only routed connections are counted. These use an old instance without being counted, and are closed with it, then open again through the new instance:

* the connections of DNS servers (DNS over TCP, TLS, HTTPS or QUIC), of rule-set downloads and of services that use a replaced outbound as `detour`;
* URL tests;
* flows that a TUN inbound forwards without a routed connection, to a `direct` or `bridge` outbound.

#### A new outbound that fails

When a new outbound cannot be created or started, for example because a certificate file it names is gone, every change of the reload is undone. The running outbounds stay, and the log says `reload: the running outbounds are kept`, with the error. The instance does not restart, because a restart would fail in the same way.

#### Restart instead

A change of outbounds restarts the instance in these cases, and the log names the reason:

| Case | Reason |
|------|--------|
| The running or the new configuration has no outbounds | The instance then has an implicit `direct` outbound. |
| An endpoint has a changed or removed outbound as `detour` | A reload does not replace endpoints. |
| A route or DNS rule names a changed or removed outbound in `preferred_by` | The rule holds the instance it found when it started. |

### Rules are replaced in place

When the new configuration differs from the running one **only in `route.rules` and `dns.rules`**, the rules are replaced in the running instance:

* connections that are open stay open, on the outbound they were routed to;
* new connections and DNS queries use the new rules;
* the DNS cache is cleared, because an answer cached under the old rules may come from a server the new rules no longer choose for that name.

The log says `reload: replaced the route and DNS rules, connections are kept`.

### Everything else restarts

Any other change, such as an inbound, an endpoint, a DNS server, a rule-set or the log level, restarts the instance as before, which closes every connection. A change of outbounds together with a change in another section restarts the instance too. The log names the sections that changed, for example `reload: restart, the configuration changed in log, outbounds`.

A change of rules also restarts the instance in these cases, and the log names the reason:

| Case | Reason |
|------|--------|
| The new rules use a rule-set that no rule used before | A rule-set that no rule uses is emptied after the start to save memory. |
| The new rules name a `clash_mode` that no rule named before | The list of modes that can be selected is built at the start. |
| A rule has `fair_share`, before or after | The rule owns its limiter: open connections would stay on the old one, and the limit would double until they close. |
| Rules that match a process, a neighbor (MAC address, hostname) or the Wi-Fi network appear for the first time, or the last of them is removed | Whether processes are looked up, neighbors resolved and the Wi-Fi state watched is decided at the start. |
