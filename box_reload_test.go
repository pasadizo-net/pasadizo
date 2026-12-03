package box_test

import (
	"context"
	"strings"
	"testing"

	box "github.com/pasadizo-net/pasadizo"
	"github.com/pasadizo-net/pasadizo/include"
	"github.com/pasadizo-net/pasadizo/option"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

func reloadTestOptions(t *testing.T, ctx context.Context, level string, suffix string, port string) option.Options {
	t.Helper()
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(`{
		"log": {"level": "`+level+`"},
		"dns": {
			"servers": [{"type": "local", "tag": "local"}],
			"rules": [{"domain_suffix": ["`+suffix+`"], "server": "local"}]
		},
		"inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 2080}],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"rules": [{"port": [`+port+`], "outbound": "direct"}], "final": "direct"}
	}`))
	require.NoError(t, err)
	return options
}

func TestRulesOnlyChange(t *testing.T) {
	t.Parallel()
	ctx := include.Context(context.Background())
	current := reloadTestOptions(t, ctx, "info", "example.org", "80")

	rulesOnly, changed, err := box.RulesOnlyChange(ctx, current, reloadTestOptions(t, ctx, "info", "example.org", "80"))
	require.NoError(t, err)
	require.True(t, rulesOnly)
	require.False(t, changed)

	// a route rule, a DNS rule, or both
	for _, next := range []option.Options{
		reloadTestOptions(t, ctx, "info", "example.org", "443"),
		reloadTestOptions(t, ctx, "info", "example.com", "80"),
		reloadTestOptions(t, ctx, "info", "example.com", "443"),
	} {
		rulesOnly, changed, err = box.RulesOnlyChange(ctx, current, next)
		require.NoError(t, err)
		require.True(t, rulesOnly)
		require.True(t, changed)
	}

	// anything else, with or without a change of rules
	for _, next := range []option.Options{
		reloadTestOptions(t, ctx, "debug", "example.org", "80"),
		reloadTestOptions(t, ctx, "debug", "example.com", "443"),
	} {
		rulesOnly, _, err = box.RulesOnlyChange(ctx, current, next)
		require.NoError(t, err)
		require.False(t, rulesOnly)
	}
}

func outboundsTestOptions(t *testing.T, ctx context.Context, level string, outbounds string) option.Options {
	t.Helper()
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(`{
		"log": {"level": "`+level+`"},
		"outbounds": [`+outbounds+`],
		"route": {"final": "g"}
	}`))
	require.NoError(t, err)
	return options
}

const (
	outboundA = `{"type": "socks", "tag": "a", "server": "127.0.0.1", "server_port": 1080}`
	outboundB = `{"type": "socks", "tag": "b", "server": "127.0.0.1", "server_port": 1081}`
	outboundC = `{"type": "socks", "tag": "c", "server": "127.0.0.1", "server_port": 1082}`
	// d dials through c
	outboundD = `{"type": "socks", "tag": "d", "server": "127.0.0.1", "server_port": 1083, "detour": "c"}`
	outboundG = `{"type": "selector", "tag": "g", "outbounds": ["a", "b"]}`
)

func TestChangedSections(t *testing.T) {
	t.Parallel()
	ctx := include.Context(context.Background())
	current := outboundsTestOptions(t, ctx, "info", outboundA+","+outboundG)
	for _, it := range []struct {
		next     option.Options
		sections []string
	}{
		{outboundsTestOptions(t, ctx, "info", outboundA+","+outboundG), nil},
		{outboundsTestOptions(t, ctx, "info", outboundB+","+outboundG), []string{"outbounds"}},
		{outboundsTestOptions(t, ctx, "debug", outboundA+","+outboundG), []string{"log"}},
		{outboundsTestOptions(t, ctx, "debug", outboundB+","+outboundG), []string{"log", "outbounds"}},
		{reloadTestOptions(t, ctx, "info", "example.org", "80"), []string{"dns", "inbounds", "outbounds", "route"}},
	} {
		sections, err := box.ChangedSections(ctx, current, it.next)
		require.NoError(t, err)
		require.Equal(t, it.sections, sections)
	}
}

func TestDiffOutbounds(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(include.Context(context.Background()))
	defer cancel()
	outbounds := []string{outboundA, outboundB, outboundC, outboundD, outboundG}
	current := outboundsTestOptions(t, ctx, "info", strings.Join(outbounds, ","))
	instance, err := box.New(box.Options{Context: ctx, Options: current})
	require.NoError(t, err)
	defer instance.Close()

	diff := func(outbounds ...string) box.OutboundChanges {
		t.Helper()
		changes, err := instance.DiffOutbounds(current, outboundsTestOptions(t, ctx, "info", strings.Join(outbounds, ",")))
		require.NoError(t, err)
		return changes
	}
	require.Equal(t, box.OutboundChanges{}, diff(outbounds...))

	// a member of the group changed: the group holds its instance
	changes := diff(strings.Replace(outboundA, "1080", "2080", 1), outboundB, outboundC, outboundD, outboundG)
	require.Equal(t, box.OutboundChanges{Replaced: []string{"a", "g"}}, changes)

	// the detour of d changed
	changes = diff(outboundA, outboundB, strings.Replace(outboundC, "1082", "2082", 1), outboundD, outboundG)
	require.Equal(t, box.OutboundChanges{Replaced: []string{"c", "d"}}, changes)

	// an outbound nothing depends on changed
	changes = diff(outboundA, outboundB, outboundC, strings.Replace(outboundD, "1083", "2083", 1), outboundG)
	require.Equal(t, box.OutboundChanges{Replaced: []string{"d"}}, changes)

	// the members of the group changed
	changes = diff(outboundA, outboundB, outboundC, outboundD, `{"type": "selector", "tag": "g", "outbounds": ["b", "a", "c"]}`)
	require.Equal(t, box.OutboundChanges{Replaced: []string{"g"}}, changes)

	// an outbound added, one removed, and the order changed
	changes = diff(outboundG, `{"type": "direct", "tag": "e"}`, outboundB, outboundA)
	require.Equal(t, box.OutboundChanges{Added: []string{"e"}, Removed: []string{"c", "d"}}, changes)

	// the removal of a member is a change of the group
	changes = diff(outboundA, outboundC, outboundD, `{"type": "selector", "tag": "g", "outbounds": ["a"]}`)
	require.Equal(t, box.OutboundChanges{Replaced: []string{"g"}, Removed: []string{"b"}}, changes)

	// without outbounds the instance has an implicit direct outbound
	_, err = instance.DiffOutbounds(current, option.Options{Route: current.Route})
	require.ErrorIs(t, err, box.ErrRestartRequired)
}
