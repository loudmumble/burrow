package cmd

import (
	"context"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/loudmumble/burrow/internal/darkwarden"
	"github.com/loudmumble/burrow/internal/marshald"
)

var version = "4.2.1"

// Build info variables — set via ldflags at build time:
//   go build -ldflags "-X cmd.commit=abc123 -X cmd.buildDate=2025-01-01"
var (
	commit    = "dev"
	buildDate = "unknown"
)

var (
	dwURL       string
	dwToken     string
	dwCA        string
	marshaldURL string
	dataDir     string
)

var rootCmd = &cobra.Command{
	Use:   "burrow",
	Short: "Network pivoting and tunneling tool",
	Long: `Burrow — Network pivoting and tunneling tool.

Burrow provides encrypted network tunnels through DNS, DNS-over-HTTPS,
and TCP transports. It supports relay chains, SOCKS proxies, port
forwarding, and mesh networking for red team operations.`,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		ctx := context.Background()
		if dwURL != "" {
			svidDir := dataDir + "/svid"
			var svid *darkwarden.SVID
			var err error
			svid, err = darkwarden.Load(svidDir)
			if err != nil {
				if dwToken == "" {
					return nil
				}
				trustCA := []byte(dwCA)
				if len(trustCA) == 0 {
					caPath := dataDir + "/ca.pem"
					if trustCA, err = os.ReadFile(caPath); err != nil {
						return fmt.Errorf("darkwarden: no CA: %w", err)
					}
				}
				svid, err = darkwarden.Enroll(ctx, dwURL, dwToken, trustCA)
				if err != nil {
					return fmt.Errorf("darkwarden enroll: %w", err)
				}
				svid.Save(svidDir)
			}
			go func() {
				darkwarden.AutoRenew(ctx, dwURL, svidDir, svid, 30*1000000000, nil)
			}()
		}
		if marshaldURL != "" {
			client := marshald.NewClient(marshaldURL, dataDir, "")
			if client != nil {
				go client.Register()
			}
		}
		return nil
	},
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func init() {
	rootCmd.AddCommand(versionCmd)
	rootCmd.PersistentFlags().StringVar(&dwURL, "dw-url", "", "Darkwarden authority URL")
	rootCmd.PersistentFlags().StringVar(&dwToken, "dw-token", "", "Darkwarden join token")
	rootCmd.PersistentFlags().StringVar(&dwCA, "dw-ca", "", "Darkwarden CA PEM")
	rootCmd.PersistentFlags().StringVar(&marshaldURL, "marshald-url", "", "Marshald URL")
	defaultDataDir := os.Getenv("BURROW_DATA_DIR")
	if defaultDataDir == "" {
		if home, err := os.UserHomeDir(); err == nil {
			defaultDataDir = home + "/.burrow"
		} else {
			defaultDataDir = ".burrow"
		}
	}
	rootCmd.PersistentFlags().StringVar(&dataDir, "data-dir", defaultDataDir, "Data directory")
}

// versionCmd prints version information.
var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version information",
	Run: func(cmd *cobra.Command, args []string) {
		cmd.Printf("burrow %s (commit: %s, built: %s)\n", version, commit, buildDate)
	},
}
