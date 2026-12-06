package adapter

import (
	"context"
	"net/netip"
)

// EgressGuard decides which addresses a direct outbound, and a DNS server, NTP
// or an HTTP client without a detour, may reach, from route.egress_guard.
// Those connections leave without a tunnel, so a wrong route or server there
// sends traffic in the clear; the guard refuses them instead and reports them.
type EgressGuard interface {
	// Guards reports whether the direct outbound with this tag is checked:
	// every one is, except those in exclude_outbound.
	Guards(outbound string) bool
	// GuardsDNSServer reports whether the DNS server with this tag is
	// checked when it has no detour: every one is, except those in
	// exclude_dns_server.
	GuardsDNSServer(tag string) bool
	// Allowed reports whether a direct connection may reach the address. It
	// neither logs nor counts.
	Allowed(address netip.Addr) bool
	// Check returns nil when a direct connection to the destination is
	// allowed. Otherwise it logs and counts the attempt and returns the error
	// that fails the connection. The connection's metadata in ctx names the
	// outbound and the domain in the log and the metrics.
	Check(ctx context.Context, network string, destination netip.AddrPort) error
	// Suppressed logs, in one line, count refusals that were not checked one
	// by one: those past the log limit of a guarded UDP socket.
	Suppressed(ctx context.Context, network string, count int)
}
