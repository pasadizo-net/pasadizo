package warp_test

import (
	"context"
	"strings"
	"testing"

	box "github.com/pasadizo-net/pasadizo"
	"github.com/pasadizo-net/pasadizo/common/warp"
	"github.com/pasadizo-net/pasadizo/include"
	"github.com/pasadizo-net/pasadizo/option"
	"github.com/sagernet/sing/common/json"
)

func TestEndpointOptionsLoad(t *testing.T) {
	t.Parallel()
	device := warp.NewTestDevice(t)
	for _, tunnel := range []warp.Tunnel{warp.TunnelMASQUE, warp.TunnelWireGuard} {
		device.Tunnel = tunnel
		ctx := include.Context(context.Background())
		endpoint := device.EndpointOptions("warp")
		content, err := json.MarshalContext(ctx, option.Options{Endpoints: []option.Endpoint{endpoint}})
		if err != nil {
			t.Fatal(err)
		}
		options, err := json.UnmarshalExtendedContext[option.Options](ctx, content)
		if err != nil {
			t.Fatalf("%s: %v\n%s", tunnel, err, content)
		}
		instance, err := box.New(box.Options{Context: ctx, Options: options})
		if err != nil && strings.Contains(err.Error(), "not included in this build") {
			t.Logf("%s: %v", tunnel, err)
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v\n%s", tunnel, err, content)
		}
		instance.Close()
	}
}
