package main

import (
	"encoding/hex"
	"os"

	"github.com/pasadizo-net/pasadizo/log"
	"github.com/pasadizo-net/pasadizo/protocol/dnstunnel"

	"github.com/spf13/cobra"
)

func init() {
	commandGenerate.AddCommand(commandGenerateDNSTunnelKeyPair)
}

var commandGenerateDNSTunnelKeyPair = &cobra.Command{
	Use:   "dnstunnel-keypair",
	Short: "Generate DNS tunnel key pair",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		err := generateDNSTunnelKeyPair()
		if err != nil {
			log.Fatal(err)
		}
	},
}

func generateDNSTunnelKeyPair() error {
	privateKey, publicKey, err := dnstunnel.GenerateKeyPair()
	if err != nil {
		return err
	}
	os.Stdout.WriteString("PrivateKey: " + hex.EncodeToString(privateKey) + "\n")
	os.Stdout.WriteString("PublicKey: " + hex.EncodeToString(publicKey) + "\n")
	return nil
}
