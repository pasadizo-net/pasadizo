package main

import (
	"testing"

	C "github.com/pasadizo-net/pasadizo/constant"
	"github.com/pasadizo-net/pasadizo/option"
)

func TestV2RayXHTTP(t *testing.T) {
	t.Run("self", func(t *testing.T) {
		testV2RayTransportSelf(t, &option.V2RayTransportOptions{
			Type: C.V2RayTransportTypeXHTTP,
		})
	})
	t.Run("self-small-posts", func(t *testing.T) {
		testV2RayTransportSelf(t, &option.V2RayTransportOptions{
			Type: C.V2RayTransportTypeXHTTP,
			XHTTPOptions: option.V2RayXHTTPOptions{
				Path:               "/xhttp",
				ScMaxEachPostBytes: &option.V2RayXHTTPRange{From: 1000, To: 2000},
			},
		})
	})
}
