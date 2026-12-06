//go:build with_quic

package gost_test

import (
	"context"
	"testing"

	box "github.com/pasadizo-net/pasadizo"
	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/pasadizo-net/pasadizo/include"
	"github.com/pasadizo-net/pasadizo/option"

	"github.com/stretchr/testify/require"
)

// The raw ICMP socket takes the controls of the dial fields, so it cannot go
// through another outbound; a detour is refused instead of ignored.
func TestGostICMPRefusesDetour(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(include.Context(context.Background()))
	defer cancel()
	_, err := box.New(box.Options{
		Context: ctx,
		Options: option.Options{
			Log: &option.LogOptions{Disabled: true},
			Outbounds: []option.Outbound{
				{Type: C.TypeDirect, Tag: "out", Options: &option.DirectOutboundOptions{}},
				{Type: C.TypeGost, Tag: "gost-icmp", Options: &option.GostOutboundOptions{
					DialerOptions: option.DialerOptions{Detour: "out"},
					ServerOptions: option.ServerOptions{Server: "192.0.2.1"},
					Transport:     "icmp",
					OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
						TLS: &option.OutboundTLSOptions{Enabled: true, ServerName: "node.example"},
					},
				}},
			},
		},
	})
	require.ErrorContains(t, err, "icmp transport: `detour` is not supported")
}

// Without tls the icmp transport does not verify the node's certificate, so
// it needs allow_insecure.
func TestGostICMPWithoutTLSNeedsAllowInsecure(t *testing.T) {
	t.Parallel()
	options := option.GostOutboundOptions{
		ServerOptions: option.ServerOptions{Server: "192.0.2.1"},
		Transport:     "icmp",
	}
	_, err := newBox(t, option.Outbound{Type: C.TypeGost, Tag: "gost", Options: &options})
	require.ErrorContains(t, err, "set allow_insecure to accept it")
	options.AllowInsecure = true
	_, err = newBox(t, option.Outbound{Type: C.TypeGost, Tag: "gost", Options: &options})
	require.NoError(t, err)
}
