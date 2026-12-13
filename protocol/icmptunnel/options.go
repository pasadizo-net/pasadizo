// Package icmptunnel is the icmp-tunnel inbound and outbound: TCP streams in
// ICMP echo messages, for routes that pass nothing else. The transport is in
// transport/icmptunnel.
package icmptunnel

import (
	"time"

	"github.com/pasadizo-net/pasadizo/log"
	"github.com/pasadizo-net/pasadizo/option"
	"github.com/pasadizo-net/pasadizo/transport/icmptunnel"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	kernelRepliesDrop = "drop"
	kernelRepliesKeep = "keep"
	defaultLanes      = 4
	maxLanes          = 16
	// defaultMark marks the carrier's packets for the reply filter when no
	// routing_mark or route default sets one.
	defaultMark = 0x1c3b
	// peerTimeout is how long an address stays in the reply filter after
	// its session was last seen.
	peerTimeout    = 3 * time.Minute
	refreshEvery   = 30 * time.Second
	knockEvery     = 5 * time.Second
	destinationTTL = 30 * time.Second
)

func tunnelConfig(options option.ICMPTunnelOptions, logger log.ContextLogger) (icmptunnel.Config, error) {
	switch options.KernelReplies {
	case "", kernelRepliesDrop, kernelRepliesKeep:
	default:
		return icmptunnel.Config{}, E.New("unknown kernel_replies: ", options.KernelReplies)
	}
	if options.MaxMbps < 0 {
		return icmptunnel.Config{}, E.New("max_mbps must not be negative")
	}
	maxRate := float64(icmptunnel.DefaultMaxRate)
	if options.MaxMbps > 0 {
		maxRate = float64(options.MaxMbps) * 1e6 / 8
	}
	return icmptunnel.Config{
		Password:    options.Password,
		PayloadSize: options.PayloadSize,
		MaxRate:     maxRate,
		FEC:         !options.DisableFEC,
		Logger:      logger,
	}, nil
}
