package cmd

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/loudmumble/burrow/internal/tunnel"
	"github.com/loudmumble/burrow/internal/udp"
	"github.com/spf13/cobra"
)

var tunnelCmd = &cobra.Command{
	Use:   "tunnel",
	Short: "TCP/UDP port forwarding and HTTP relay tunnels",
	Long: `Tunnel subcommands for port forwarding and HTTP-based relaying.

Port forwarding:
  tunnel local    — listen locally, forward to remote target (TCP or UDP)
  tunnel remote   — listen on agent, forward to operator (TCP or UDP)
  tunnel reverse  — outbound yamux-multiplexed reverse tunnel

HTTP relay (web-based pivoting):
  tunnel server   — HTTP relay server (runs on target)
  tunnel client   — HTTP relay client with local SOCKS5 (runs on operator)
  Default: AES-256-GCM encrypted, requires --key (-k).
  Use --basic (-B) for legacy mode.`,
}

func runPortForward(mode, listen, remote, proto string) {
	proto = strings.ToLower(strings.TrimSpace(proto))
	if proto != "tcp" && proto != "udp" {
		fmt.Fprintf(os.Stderr, "[!] Unsupported protocol %q (use tcp or udp)\n", proto)
		os.Exit(1)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if proto == "udp" {
		fwd := udp.NewForwarder(listen, remote)
		fmt.Printf("[*] %s UDP forward: %s -> %s\n", mode, listen, remote)
		if err := fwd.StartWithContext(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "[!] Error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("[*] UDP forwarder active on %s. Press Ctrl+C to stop.\n", fwd.Addr())

		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
		<-sigChan

		fmt.Println("\n[*] Shutting down...")
		cancel()
		fwd.Stop()

		bIn, bOut := fwd.BytesTransferred()
		fmt.Printf("[*] Bytes transferred: %d in, %d out\n", bIn, bOut)
		return
	}

	var t *tunnel.Tunnel
	if mode == "Remote" {
		t = tunnel.NewRemoteForward(listen, remote)
	} else {
		t = tunnel.NewLocalForward(listen, remote)
	}

	fmt.Printf("[*] %s TCP forward: %s -> %s\n", mode, listen, remote)
	if err := t.StartWithContext(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("[*] Tunnel active on %s. Press Ctrl+C to stop.\n", t.Addr())

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan

	fmt.Println("\n[*] Shutting down...")
	cancel()
	t.Stop()

	bIn, bOut := t.BytesTransferred()
	fmt.Printf("[*] Bytes transferred: %d in, %d out\n", bIn, bOut)
}

var tunnelLocalCmd = &cobra.Command{
	Use:   "local",
	Short: "Local port forward (listen locally, forward to remote)",
	Long: `Listen on a local address and forward all TCP or UDP traffic to a remote target.

Example:
  burrow tunnel local --listen 127.0.0.1:8080 --remote 10.0.0.5:80
  burrow tunnel local --listen 127.0.0.1:5353 --remote 10.0.0.5:53 --protocol udp`,
	Example: `  burrow tunnel local -l 127.0.0.1:8080 -r 10.0.0.5:80
  burrow tunnel local -l 127.0.0.1:5353 -r 10.0.0.5:53 -p udp`,
	Run: func(cmd *cobra.Command, args []string) {
		listen, _ := cmd.Flags().GetString("listen")
		remote, _ := cmd.Flags().GetString("remote")
		proto, _ := cmd.Flags().GetString("protocol")
		runPortForward("Local", listen, remote, proto)
	},
}

var tunnelRemoteCmd = &cobra.Command{
	Use:   "remote",
	Short: "Remote port forward (listen on remote, forward to local target)",
	Long: `Listen on a given address and forward all TCP or UDP traffic to a target.

Example:
  burrow tunnel remote --listen 0.0.0.0:9090 --remote 192.168.1.10:22
  burrow tunnel remote --listen 0.0.0.0:5353 --remote 192.168.1.10:53 --protocol udp`,
	Example: `  burrow tunnel remote -l 0.0.0.0:9090 -r 192.168.1.10:22
  burrow tunnel remote -l 0.0.0.0:5353 -r 192.168.1.10:53 -p udp`,
	Run: func(cmd *cobra.Command, args []string) {
		listen, _ := cmd.Flags().GetString("listen")
		remote, _ := cmd.Flags().GetString("remote")
		proto, _ := cmd.Flags().GetString("protocol")
		runPortForward("Remote", listen, remote, proto)
	},
}

func init() {
	rootCmd.AddCommand(tunnelCmd)
	tunnelCmd.AddCommand(tunnelLocalCmd)
	tunnelCmd.AddCommand(tunnelRemoteCmd)

	tunnelLocalCmd.Flags().StringP("listen", "l", "127.0.0.1:8080", "Local listen address (host:port)")
	tunnelLocalCmd.Flags().StringP("remote", "r", "", "Remote target address (host:port)")
	tunnelLocalCmd.Flags().StringP("protocol", "p", "tcp", "Protocol to forward (tcp or udp)")
	tunnelLocalCmd.MarkFlagRequired("remote")

	tunnelRemoteCmd.Flags().StringP("listen", "l", "0.0.0.0:9090", "Listen address (host:port)")
	tunnelRemoteCmd.Flags().StringP("remote", "r", "", "Target address (host:port)")
	tunnelRemoteCmd.Flags().StringP("protocol", "p", "tcp", "Protocol to forward (tcp or udp)")
	tunnelRemoteCmd.MarkFlagRequired("remote")
}

func parseEndpoint(endpoint string) (string, int) {
	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Invalid endpoint %s: %v\n", endpoint, err)
		os.Exit(1)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Invalid port %s: %v\n", portStr, err)
		os.Exit(1)
	}
	return host, port
}
