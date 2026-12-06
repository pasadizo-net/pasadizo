package main

import (
	"context"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/pasadizo-net/pasadizo/common/warp"
	"github.com/pasadizo-net/pasadizo/log"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/spf13/cobra"
)

var (
	commandWARPFlagTunnel  string
	commandWARPFlagAPIHost string
	commandWARPFlagTag     string
)

var commandWARP = &cobra.Command{
	Use:   "warp",
	Short: "Cloudflare WARP tools",
}

var commandWARPRegister = &cobra.Command{
	Use:   "register",
	Short: "Register a WARP device and print an endpoint for it",
	Long: `Register a device with the Cloudflare WARP consumer API and print the endpoint that connects through it.

With --tunnel masque (the default), the device gets a MASQUE key and the endpoint is a masque-client in WARP mode. With --tunnel wireguard, it is a wireguard endpoint. A device carries one tunnel type.

The API calls go through the default outbound of the configuration, or the one named with --outbound, so a host that cannot reach the API can register through a proxy.

The endpoint goes to standard output. The device ID and token go to standard error: keep them to manage the device later.`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		err := registerWARP()
		if err != nil {
			log.Fatal(err)
		}
	},
}

func init() {
	commandWARPRegister.Flags().StringVar(&commandWARPFlagTunnel, "tunnel", string(warp.TunnelMASQUE), "Tunnel type: masque or wireguard")
	commandWARPRegister.Flags().StringVar(&commandWARPFlagAPIHost, "api-host", warp.DefaultAPIHost, "WARP API host")
	commandWARPRegister.Flags().StringVar(&commandWARPFlagTag, "tag", "warp", "Tag of the printed endpoint")
	commandWARP.AddCommand(commandWARPRegister)
	commandTools.AddCommand(commandWARP)
}

func registerWARP() error {
	instance, err := createPreStartedClient()
	if err != nil {
		return err
	}
	defer instance.Close()
	dialer, err := createDialer(instance, commandToolsFlagOutbound)
	if err != nil {
		return err
	}
	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, M.ParseSocksaddr(addr))
			},
			ForceAttemptHTTP2: true,
		},
		Timeout: 30 * time.Second,
	}
	defer httpClient.CloseIdleConnections()
	device, err := warp.Register(globalCtx, warp.Options{
		HTTPClient: httpClient,
		APIHost:    commandWARPFlagAPIHost,
		Tunnel:     warp.Tunnel(commandWARPFlagTunnel),
	})
	if err != nil {
		return err
	}
	os.Stderr.WriteString("DeviceID: " + device.ID + "\n")
	os.Stderr.WriteString("Token: " + device.Token + "\n")
	if device.Tunnel == warp.TunnelMASQUE && len(device.EndpointPublicKeySHA256) == 0 {
		log.Warn("the API gave no endpoint key to pin: set tls.certificate_public_key_sha256 before using the endpoint")
	}
	endpoint := device.EndpointOptions(commandWARPFlagTag)
	encoder := json.NewEncoderContext(globalCtx, os.Stdout)
	encoder.SetIndent("", "  ")
	err = encoder.Encode(&endpoint)
	if err != nil {
		return E.Cause(err, "encode endpoint")
	}
	return nil
}
