package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/loudmumble/burrow/internal/proxy"
	"github.com/spf13/cobra"
)

var dnsProxyCmd = &cobra.Command{
	Use:   "dns --forward <addr> [--socks5 <addr>] [--listen <addr>]",
	Short: "DNS proxy that forwards queries through a SOCKS5 proxy or directly",
	Long: `Start a DNS proxy server that forwards queries to an upstream DNS server.
When --socks5 is specified, queries are forwarded through the SOCKS5 proxy,
enabling DNS resolution through a pivot tunnel.`,
	Example: `  burrow proxy dns --forward 10.0.0.1:53 --socks5 127.0.0.1:1080
  burrow proxy dns --forward 8.8.8.8:53 --listen 127.0.0.1:5353`,
	Run: runDNSProxy,
}

func init() {
	proxyCmd.AddCommand(dnsProxyCmd)
	dnsProxyCmd.Flags().StringP("forward", "f", "", "Upstream DNS server address (required, e.g. 8.8.8.8:53)")
	dnsProxyCmd.Flags().StringP("socks5", "s", "", "SOCKS5 proxy address for forwarding queries (optional)")
	dnsProxyCmd.Flags().StringP("listen", "l", "127.0.0.1:5353", "Listen address for the DNS proxy")
}

func runDNSProxy(cmd *cobra.Command, args []string) {
	forwardAddr, _ := cmd.Flags().GetString("forward")
	socks5Addr, _ := cmd.Flags().GetString("socks5")
	listenAddr, _ := cmd.Flags().GetString("listen")

	if forwardAddr == "" {
		fmt.Fprintln(os.Stderr, "[!] Required flag: --forward <addr> (e.g. 8.8.8.8:53)")
		os.Exit(1)
	}

	cfg := proxy.DNSProxyConfig{
		ListenAddr:  listenAddr,
		ForwardAddr: forwardAddr,
		SOCKS5Addr:  socks5Addr,
	}

	dp := proxy.NewDNSProxy(cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := dp.Start(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		os.Exit(1)
	}

	method := "direct"
	if socks5Addr != "" {
		method = "via SOCKS5 " + socks5Addr
	}
	fmt.Fprintf(os.Stderr, "[*] DNS proxy listening on %s, forwarding to %s %s\n", listenAddr, forwardAddr, method)

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan

	fmt.Fprintln(os.Stderr, "\n[*] Shutting down DNS proxy...")
	dp.Stop()
	queries, bytes := dp.Stats()
	fmt.Fprintf(os.Stderr, "[*] DNS proxy stopped. Queries: %d, Bytes: %d\n", queries, bytes)
}