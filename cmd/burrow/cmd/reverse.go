package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/loudmumble/burrow/internal/tunnel"
	"github.com/spf13/cobra"
)

var tunnelReverseCmd = &cobra.Command{
	Use:   "reverse",
	Short: "Reverse tunnel with keepalive and auto-reconnect",
	Long: `Create a reverse tunnel that connects outbound to an agent/controller
with keepalive heartbeats and exponential backoff reconnection.

Example:
  burrow tunnel reverse -c 10.0.0.1:8443
  burrow tunnel reverse -c 10.0.0.1:8443 -r 127.0.0.1:22`,
	Example: `  burrow tunnel reverse -c 10.0.0.1:8443
  burrow tunnel reverse -c 10.0.0.1:8443 -r 127.0.0.1:22 --max-retries 5`,
	Run: func(cmd *cobra.Command, args []string) {
		listenAddr, _ := cmd.Flags().GetString("listen")
		exposeAddr, _ := cmd.Flags().GetString("expose")
		connectAddr, _ := cmd.Flags().GetString("connect")
		remote, _ := cmd.Flags().GetString("remote")
		maxRetries, _ := cmd.Flags().GetInt("max-retries")

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
		go func() {
			select {
			case <-sigChan:
				cancel()
			case <-ctx.Done():
			}
		}()

		if listenAddr != "" {
			if exposeAddr == "" {
				fmt.Fprintln(os.Stderr, "[!] --expose is required when using --listen controller mode")
				os.Exit(1)
			}
			ctrl := tunnel.NewReverseController(listenAddr, exposeAddr)
			if err := ctrl.StartWithContext(ctx); err != nil {
				fmt.Fprintf(os.Stderr, "[!] Error: %v\n", err)
				os.Exit(1)
			}
			fmt.Printf("[*] Reverse controller listening on %s, exposing remote target on %s\n",
				ctrl.ControlListenAddr(), ctrl.PublicListenAddr())
			<-ctx.Done()
			fmt.Println("\n[*] Shutting down...")
			ctrl.Stop()
			return
		}

		cfg := tunnel.DefaultReverseConfig()
		cfg.AgentAddr = connectAddr
		cfg.LocalTarget = remote
		cfg.MaxRetries = maxRetries

		rt := tunnel.NewReverseTunnelWithConfig(cfg)

		fmt.Printf("[*] Reverse tunnel: connecting outbound to %s -> %s\n", connectAddr, remote)
		fmt.Printf("[*] Max retries: %d, Keepalive: %v\n", maxRetries, cfg.KeepaliveInterval)

		if err := rt.ConnectOutbound(ctx); err != nil && ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "[!] Error: %v\n", err)
			os.Exit(1)
		}

		fmt.Println("\n[*] Shutting down...")
		rt.Stop()
	},
}

func init() {
	tunnelCmd.AddCommand(tunnelReverseCmd)

	tunnelReverseCmd.Flags().StringP("listen", "l", "", "Controller mode: listen address for outbound reverse tunnel")
	tunnelReverseCmd.Flags().String("expose", "", "Controller mode: local address exposing the remote target")
	tunnelReverseCmd.Flags().StringP("connect", "c", "0.0.0.0:8443", "Outbound mode: controller address to connect to")
	tunnelReverseCmd.Flags().StringP("remote", "r", "127.0.0.1:22", "Outbound mode: local target to forward streams to")
	tunnelReverseCmd.Flags().Int("max-retries", 10, "Maximum reconnection attempts")
}
