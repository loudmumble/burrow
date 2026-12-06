package cmd

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/loudmumble/burrow/internal/httptunnel"
	"github.com/spf13/cobra"
)

// tunnelCmd is declared in forward.go — these subcommands extend it.

var tunnelServerCmd = &cobra.Command{
	Use:   "server",
	Short: "Start HTTP tunnel server (runs on target)",
	Long: `Start an HTTP tunnel server that relays TCP connections via HTTP.

Default (pivotnacci-style): AES-256-GCM, commands in encrypted cookies,
  HTML-wrapped responses, always 200 OK — no signaturable query strings.
  Requires --key (-k).

Legacy mode (--basic, neo-reGeorg-style): XOR encoding, ?cmd= query params,
  X-Token auth header. No key required (unauthenticated if -k omitted).

Example:
  burrow tunnel server -l 0.0.0.0:8080 -k s3cret
  burrow tunnel server -l 0.0.0.0:443 -k s3cret --path /api/health
  burrow tunnel server -l :8080 -k mykey --basic`,
	Example: `  burrow tunnel server -l 0.0.0.0:8080 -k s3cret
  burrow tunnel server -l 0.0.0.0:443 -k s3cret --path /api/health
  burrow tunnel server -l :8080 -k mykey --basic`,
	Run: func(cmd *cobra.Command, args []string) {
		listen, _ := cmd.Flags().GetString("listen")
		key, _ := cmd.Flags().GetString("key")
		path, _ := cmd.Flags().GetString("path")
		basic, _ := cmd.Flags().GetBool("basic")
		secure := !basic

		if secure && key == "" {
			fmt.Fprintln(os.Stderr, "[!] Secure mode requires --key (-k). Use --basic for unauthenticated legacy mode.")
			os.Exit(1)
		}

		cfg := &httptunnel.ServerConfig{
			ListenAddr: listen,
			Path:       path,
			Secure:     secure,
		}
		if key != "" {
			cfg.Key = []byte(key)
		}

		srv := httptunnel.NewServer(cfg)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		mode := "secure (AES-256-GCM, pivotnacci-style)"
		if !secure {
			mode = "basic (XOR, neo-reGeorg-style)"
		}
		fmt.Printf("[*] Starting tunnel server on %s [%s]\n", listen, mode)
		if key != "" && !secure {
			fmt.Printf("[*] Authentication enabled (X-Token required)\n")
		}
		if path != "/b" && path != "" {
			fmt.Printf("[*] Tunnel path: %s\n", path)
		}

		errCh := make(chan error, 1)
		go func() {
			errCh <- srv.Start(ctx)
		}()

		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

		select {
		case err := <-errCh:
			if err != nil {
				fmt.Fprintf(os.Stderr, "[!] Error: %v\n", err)
				os.Exit(1)
			}
		case <-sigChan:
			fmt.Println("\n[*] Shutting down...")
			cancel()
		}
	},
}

var tunnelClientCmd = &cobra.Command{
	Use:   "client",
	Short: "Start HTTP tunnel client with local SOCKS5 (runs on attacker)",
	Long: `Start an HTTP tunnel client that provides a local SOCKS5 proxy.

All SOCKS5 traffic is tunneled through HTTP to the server, which relays
TCP connections to internal hosts.

Default (pivotnacci-style): secure mode — must match server's default.
Use --basic to connect to a server started with --basic.

Example:
  burrow tunnel client -c http://target:8080/b -k s3cret -l 127.0.0.1:1080
  burrow tunnel client -c https://target:443/app -k s3cret
  burrow tunnel client -c http://target:8080/api/health -k mykey --basic -l 0.0.0.0:9050`,
	Example: `  burrow tunnel client -c http://target:8080/b -k s3cret -l 127.0.0.1:1080
  burrow tunnel client -c https://target:443/app -k s3cret
  burrow tunnel client -c http://target/b -k mykey --basic`,
	Run: func(cmd *cobra.Command, args []string) {
		serverURL, _ := cmd.Flags().GetString("connect")
		key, _ := cmd.Flags().GetString("key")
		socksAddr, _ := cmd.Flags().GetString("listen")
		basic, _ := cmd.Flags().GetBool("basic")
		secure := !basic
		headers, _ := cmd.Flags().GetStringArray("header")
		maxRetries, _ := cmd.Flags().GetInt("max-retries")
		retryInterval, _ := cmd.Flags().GetDuration("retry-interval")

		if secure && key == "" {
			fmt.Fprintln(os.Stderr, "[!] Secure mode requires --key (-k). Use --basic for legacy mode.")
			os.Exit(1)
		}

		parsed, err := url.Parse(serverURL)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] Invalid tunnel server URL: %v\n", err)
			os.Exit(1)
		}
		switch parsed.Scheme {
		case "http", "https":
		case "smb", "ftp", "file":
			fmt.Fprintf(os.Stderr, "[!] Unsupported URL scheme %q: tunnel server must be an HTTP/HTTPS URL (the webshell is accessed via HTTP, not %s). Upload the webshell to a web root and use http://HOST/path/tunnel.aspx\n", parsed.Scheme, parsed.Scheme)
			os.Exit(1)
		default:
			fmt.Fprintf(os.Stderr, "[!] Unsupported URL scheme %q: tunnel server URL must be http:// or https://\n", parsed.Scheme)
			os.Exit(1)
		}

		customHeaders := make(map[string]string)
		for _, h := range headers {
			parts := strings.SplitN(h, ":", 2)
			if len(parts) != 2 {
				fmt.Fprintf(os.Stderr, "[!] Invalid header format %q: expected 'Name: Value'\n", h)
				os.Exit(1)
			}
			customHeaders[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}

		cfg := &httptunnel.ClientConfig{
			ServerURL:     serverURL,
			SocksAddr:     socksAddr,
			Secure:        secure,
			CustomHeaders: customHeaders,
			MaxRetries:    maxRetries,
			RetryInterval: retryInterval,
		}
		if key != "" {
			cfg.Key = []byte(key)
		}

		client := httptunnel.NewClient(cfg)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		mode := "secure (AES-256-GCM, pivotnacci-style)"
		if !secure {
			mode = "basic (XOR, neo-reGeorg-style)"
		}
		fmt.Printf("[*] Starting tunnel client [%s]\n", mode)
		fmt.Printf("[*] SOCKS5 proxy: %s\n", socksAddr)
		fmt.Printf("[*] Tunnel server: %s\n", serverURL)

		errCh := make(chan error, 1)
		go func() {
			errCh <- client.Start(ctx)
		}()

		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

		select {
		case err := <-errCh:
			if err != nil {
				fmt.Fprintf(os.Stderr, "[!] Error: %v\n", err)
				os.Exit(1)
			}
		case <-sigChan:
			fmt.Println("\n[*] Shutting down...")
			cancel()
		}
	},
}

func init() {
	// tunnelCmd is defined in forward.go — we add server/client subcommands here
	tunnelCmd.AddCommand(tunnelServerCmd)
	tunnelCmd.AddCommand(tunnelClientCmd)

// Server flags
	tunnelServerCmd.Flags().StringP("listen", "l", "0.0.0.0:8080", "Listen address (host:port)")
	tunnelServerCmd.Flags().StringP("key", "k", "", "Shared encryption/authentication key (required for secure mode)")
	tunnelServerCmd.Flags().String("path", "/b", "URL path for tunnel endpoint")
	tunnelServerCmd.Flags().BoolP("basic", "B", false, "Use basic (legacy neo-reGeorg-style) mode instead of secure default")
	// Client flags
	tunnelClientCmd.Flags().StringP("connect", "c", "", "Tunnel server URL (e.g., http://target:8080/b)")
	tunnelClientCmd.Flags().StringP("listen", "l", "127.0.0.1:1080", "Local SOCKS5 listen address")
	tunnelClientCmd.Flags().StringP("key", "k", "", "Shared encryption/authentication key (must match server)")
	tunnelClientCmd.Flags().BoolP("basic", "B", false, "Use basic (legacy neo-reGeorg-style) mode instead of secure default")
	tunnelClientCmd.Flags().StringArray("header", nil, "Custom HTTP header (format: 'Name: Value', repeatable)")
	tunnelClientCmd.Flags().Int("max-retries", 0, "Max reconnect attempts (0 = infinite)")
	tunnelClientCmd.Flags().Duration("retry-interval", 2*time.Second, "Initial reconnect backoff interval")
	tunnelClientCmd.MarkFlagRequired("connect")
}
