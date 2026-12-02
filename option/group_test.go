package option

import (
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

func TestFallbackRaceDelayUnmarshalJSON(t *testing.T) {
	t.Parallel()
	var options FallbackOutboundOptions
	err := json.UnmarshalContext(context.Background(), []byte(`{"outbounds":["a","b"],"race_delay":"250ms"}`), &options)
	require.NoError(t, err)
	require.Equal(t, 250*time.Millisecond, time.Duration(options.RaceDelay))

	options = FallbackOutboundOptions{}
	err = json.UnmarshalContext(context.Background(), []byte(`{"outbounds":["a","b"]}`), &options)
	require.NoError(t, err)
	require.Zero(t, options.RaceDelay)

	content, err := json.Marshal(FallbackOutboundOptions{Outbounds: []string{"a"}})
	require.NoError(t, err)
	require.NotContains(t, string(content), "race_delay")

	err = json.UnmarshalContext(context.Background(), []byte(`{"outbounds":["a","b"],"race_delay":"soon"}`), &options)
	require.Error(t, err)
}
