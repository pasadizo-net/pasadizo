package option

import (
	"context"
	"testing"

	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

func TestV2RayXHTTPOptions(t *testing.T) {
	t.Parallel()
	content := `{"type":"xhttp","host":"example.org","path":"/x","mode":"packet-up","x_padding_bytes":"100-200","sc_max_each_post_bytes":500000,"sc_min_posts_interval_ms":"10-20","sc_max_buffered_posts":10}`
	options, err := json.UnmarshalExtendedContext[V2RayTransportOptions](context.Background(), []byte(content))
	require.NoError(t, err)
	require.Equal(t, C.V2RayTransportTypeXHTTP, options.Type)
	require.Equal(t, "example.org", options.XHTTPOptions.Host)
	require.Equal(t, &V2RayXHTTPRange{From: 100, To: 200}, options.XHTTPOptions.XPaddingBytes)
	require.Equal(t, &V2RayXHTTPRange{From: 500000, To: 500000}, options.XHTTPOptions.ScMaxEachPostBytes)
	require.Equal(t, &V2RayXHTTPRange{From: 10, To: 20}, options.XHTTPOptions.ScMinPostsIntervalMs)
	require.Equal(t, uint32(10), options.XHTTPOptions.ScMaxBufferedPosts)
	encoded, err := json.Marshal(options)
	require.NoError(t, err)
	require.JSONEq(t, content, string(encoded))

	for _, invalid := range []string{`"200-100"`, `"-5"`, `-5`, `"a-b"`, `"1-2-3"`, `true`} {
		var value V2RayXHTTPRange
		require.Error(t, json.Unmarshal([]byte(invalid), &value), invalid)
	}
	_, err = json.UnmarshalExtendedContext[V2RayTransportOptions](context.Background(), []byte(`{"type":"xhttp","xmux":{"maxConcurrency":1}}`))
	require.Error(t, err, "an option that is not implemented is refused")
}
