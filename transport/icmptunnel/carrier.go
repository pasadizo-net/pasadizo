package icmptunnel

import (
	"crypto/sha256"
	"encoding/binary"
	"net/netip"

	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
)

// CarrierOptions configure a socket carrier.
type CarrierOptions struct {
	// Server receives on every identifier and answers where each packet
	// came from; a client sends to Peer on its own identifiers.
	Server bool
	// Reverse swaps the ICMP types: the server sends echo requests and the
	// client answers with echo replies, for a client whose own requests do
	// not get out. The roles of the sessions stay the same.
	Reverse bool
	Peer    netip.Addr
	Bind    netip.Addr
	// Control applies the socket options of the dial or listen fields:
	// bind_interface, routing_mark and the like.
	Control control.Func
	// Mark is a firewall mark for a raw socket that Control left without
	// one, so that the reply filter tells the carrier's packets from the
	// kernel's own echo replies. Zero sets none.
	Mark uint32
	// Idents are a raw client's identifiers. A ping-socket client gets them
	// from the kernel.
	Idents  []uint16
	Handler Handler
	Logger  logger.ContextLogger
}

// RawSocket is a carrier on a raw ICMP socket.
type RawSocket interface {
	Carrier
	// Knock sends an empty echo on each identifier to the address, so that
	// a stateful firewall on the way sees the peer's answers as replies.
	Knock(to netip.Addr, idents []uint16) error
	// Mark returns the socket's firewall mark, which the reply filter must
	// let through.
	Mark() uint32
}

// IdentBase derives the first identifier of a reverse-mode client from the
// password, so that the server can knock on its lanes before the client
// spoke.
func IdentBase(password string) uint16 {
	sum := sha256.Sum256([]byte("pasadizo icmp-tunnel ident\x00" + password))
	return 0x1000 + binary.BigEndian.Uint16(sum[:2])%0xD000
}

// Lanes returns count identifiers from base.
func Lanes(base uint16, count int) []uint16 {
	idents := make([]uint16, count)
	for i := range idents {
		idents[i] = base + uint16(i)
	}
	return idents
}
