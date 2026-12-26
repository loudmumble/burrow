package cmd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/loudmumble/burrow/internal/auth"
	"github.com/loudmumble/burrow/internal/certgen"
	"github.com/loudmumble/burrow/internal/config"
	burrowcrypto "github.com/loudmumble/burrow/internal/crypto"
	"github.com/loudmumble/burrow/internal/daemon"
	"github.com/loudmumble/burrow/internal/httptunnel"
	"github.com/loudmumble/burrow/internal/listenmgr"
	"github.com/loudmumble/burrow/internal/mux"
	"github.com/loudmumble/burrow/internal/operator"
	"github.com/loudmumble/burrow/internal/payload"
	"github.com/loudmumble/burrow/internal/plugin/stdlib"
	"github.com/loudmumble/burrow/internal/protocol"
	"github.com/loudmumble/burrow/internal/relay"
	"github.com/loudmumble/burrow/internal/session"
	"github.com/loudmumble/burrow/internal/transport"
	_ "github.com/loudmumble/burrow/internal/transport/dns"
	_ "github.com/loudmumble/burrow/internal/transport/grpc"
	_ "github.com/loudmumble/burrow/internal/transport/http"
	_ "github.com/loudmumble/burrow/internal/transport/icmp"
	_ "github.com/loudmumble/burrow/internal/transport/quic"
	_ "github.com/loudmumble/burrow/internal/transport/raw"
	_ "github.com/loudmumble/burrow/internal/transport/ws"
	"github.com/loudmumble/burrow/internal/web"
	"github.com/spf13/cobra"
)

type swappableWriter struct {
	mu sync.RWMutex
	w  io.Writer
}

func (s *swappableWriter) Write(p []byte) (int, error) {
	s.mu.RLock()
	w := s.w
	s.mu.RUnlock()
	if w == nil {
		return len(p), nil
	}
	return w.Write(p)
}

func (s *swappableWriter) Set(w io.Writer) {
	s.mu.Lock()
	s.w = w
	s.mu.Unlock()
}

var (
	serverLogSwappable              = &swappableWriter{w: os.Stdout}
	serverErrLogSwappable           = &swappableWriter{w: os.Stderr}
	serverLog             io.Writer = serverLogSwappable
	serverErrLog          io.Writer = serverErrLogSwappable
)

func openServerLogFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}

	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("inspect log file: %w", err)
	}
	if !info.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("log file is not a regular file")
	}
	if perm := info.Mode().Perm(); perm&0077 != 0 {
		f.Close()
		return nil, fmt.Errorf("log file permissions %04o allow group or other access", perm)
	}

	return f, nil
}

func canDisplayGeneratedAPIToken(output *os.File, daemonChild bool) bool {
	if daemonChild {
		return false
	}
	info, err := output.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func logManagementStartupInfo(w io.Writer, scheme, webAddr string, enableAPI, webuiEnabled bool) {
	if enableAPI {
		fmt.Fprintln(w, "\n[!] ========================================")
		if webuiEnabled {
			fmt.Fprintln(w, "[!] WebUI & API ENABLED")
			fmt.Fprintf(w, "[!] URL: %s://%s/\n", scheme, webAddr)
		} else {
			fmt.Fprintln(w, "[!] MCP API ENABLED")
			fmt.Fprintf(w, "[!] Endpoint: %s://%s/api\n", scheme, webAddr)
		}
		fmt.Fprintln(w, "[!] API credentials are omitted from logs.")
		fmt.Fprintln(w, "[!] ========================================")
	} else if webuiEnabled {
		fmt.Fprintf(w, "\n[*] WebUI: %s://%s/\n", scheme, webAddr)
		fmt.Fprintln(w, "[*] API credentials are omitted from logs.")
	}
}

// tuiLogCapture captures log output for the TUI log panel.
// Mention stdlib to prevent unused import
var _ = stdlib.PortscanModule{}

type tuiLogCapture struct {
	mu      sync.Mutex
	entries []string
}

func (c *tuiLogCapture) Write(p []byte) (n int, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, line := range strings.Split(string(p), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) != "" {
			c.entries = append(c.entries, line)
		}
	}
	return len(p), nil
}

func (c *tuiLogCapture) drain() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	cp := make([]string, len(c.entries))
	copy(cp, c.entries)
	c.entries = c.entries[:0]
	return cp
}

var serverCmd = &cobra.Command{
	Use:   "server",
	Short: "Start the proxy server for agent connections",
	Long: `Start the Burrow proxy server that listens for incoming agent connections.

Agents connect back to this server to establish multiplexed tunnels. TLS is
enabled by default with auto-generated self-signed certificates stored in
~/.burrow/. Use --tui for an interactive dashboard, --webui for browser access,
or --mcp-api for programmatic control.`,
	Example: `  burrow server
  burrow server -l 0.0.0.0:11601 --tui
  burrow server --webui --mcp-api
  burrow server --cert server.pem --key server-key.pem
  burrow server -t ws -l 0.0.0.0:443`,
	Run: runServer,
}

func init() {
	rootCmd.AddCommand(serverCmd)

	serverCmd.Flags().StringP("listen", "l", "0.0.0.0:11601", "Listen address for agent connections")
	serverCmd.Flags().String("cert", "", "Path to TLS certificate PEM file")
	serverCmd.Flags().String("key", "", "Path to TLS private key PEM file")
	serverCmd.Flags().Bool("mcp-api", false, "Enable agent REST API for MCP server integration")
	serverCmd.Flags().String("api-token", "", "Token for API authentication (auto-generated only for interactive startup)")
	serverCmd.Flags().String("webui", "", "Enable WebUI dashboard (default: 127.0.0.1:9099)")
	serverCmd.Flags().Lookup("webui").NoOptDefVal = "127.0.0.1:9099"
	serverCmd.Flags().String("config", "", "Path to YAML configuration file")

	serverCmd.Flags().Bool("no-tls", false, "Disable TLS (use plain TCP)")
	serverCmd.Flags().Bool("mtls", false, "Require mutual TLS client certificates at startup")
	serverCmd.Flags().String("http-path", "", "Custom URL path or prefix for ws/http listeners (e.g. /api/v1/stream)")
	serverCmd.Flags().String("operators-file", "", "Path to YAML file defining multi-operator RBAC tokens and roles")
	serverCmd.Flags().StringP("transport", "t", "raw", "Transport protocol (raw, ws, dns, icmp, http, grpc, quic)")
	serverCmd.Flags().Bool("tui", false, "Launch interactive TUI dashboard")
	serverCmd.Flags().String("log-file", "", "Write server logs to file")
	serverCmd.Flags().Bool("daemon", false, "Run as daemon (requires --log-file)")
	serverCmd.Flags().Bool("_child", false, "Internal: daemon child process")
	serverCmd.Flags().MarkHidden("_child")
	serverCmd.Flags().String("pprof", "", "Enable pprof HTTP server on this address (e.g. 127.0.0.1:6060)")
}

func runServer(cmd *cobra.Command, _ []string) {
	var cfg config.ServerConfig
	configPath, _ := cmd.Flags().GetString("config")
	if configPath != "" {
		loaded, err := config.LoadServerConfig(configPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			os.Exit(1)
		}
		cfg = *loaded
	}
	config.ApplyServerDefaults(&cfg)

	var overrides config.ServerOverrides
	if cmd.Flags().Changed("listen") {
		v, _ := cmd.Flags().GetString("listen")
		overrides.Listen = &v
	}
	if cmd.Flags().Changed("transport") {
		v, _ := cmd.Flags().GetString("transport")
		overrides.Transport = &v
	}
	if cmd.Flags().Changed("no-tls") {
		v, _ := cmd.Flags().GetBool("no-tls")
		overrides.NoTLS = &v
	}
	if cmd.Flags().Changed("cert") {
		v, _ := cmd.Flags().GetString("cert")
		overrides.Cert = &v
	}
	if cmd.Flags().Changed("key") {
		v, _ := cmd.Flags().GetString("key")
		overrides.Key = &v
	}
	if cmd.Flags().Changed("tui") {
		v, _ := cmd.Flags().GetBool("tui")
		overrides.TUI = &v
	}
	if cmd.Flags().Changed("webui") {
		v, _ := cmd.Flags().GetString("webui")
		overrides.WebUI = &v
	}
	if cmd.Flags().Changed("mcp-api") {
		v, _ := cmd.Flags().GetBool("mcp-api")
		overrides.MCPAPI = &v
	}
	if cmd.Flags().Changed("api-token") {
		v, _ := cmd.Flags().GetString("api-token")
		overrides.APIToken = &v
	}
	if cmd.Flags().Changed("log-file") {
		v, _ := cmd.Flags().GetString("log-file")
		overrides.LogFile = &v
	}
	if cmd.Flags().Changed("daemon") {
		v, _ := cmd.Flags().GetBool("daemon")
		overrides.Daemon = &v
	}
	if cmd.Flags().Changed("mtls") {
		v, _ := cmd.Flags().GetBool("mtls")
		overrides.MTLS = &v
	}
	if cmd.Flags().Changed("http-path") {
		v, _ := cmd.Flags().GetString("http-path")
		overrides.HTTPPath = &v
	}
	if cmd.Flags().Changed("operators-file") {
		v, _ := cmd.Flags().GetString("operators-file")
		overrides.OperatorsFile = &v
	}
	overrides.Merge(&cfg)

	pidFile := "/run/burrow.pid"
	if homeDir, err := os.UserHomeDir(); err == nil {
		pidFile = homeDir + "/.burrow/burrow.pid"
	}
	if cfg.Daemon && !daemon.IsChild() {
		if cfg.LogFile == "" {
			fmt.Fprintln(os.Stderr, "[!] --log-file (or log_file in config) is required when running as daemon")
			os.Exit(1)
		}
		if err := daemon.Start(pidFile); err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if daemon.IsChild() {
		defer daemon.Cleanup(pidFile)
	}

	listen := cfg.Listen
	certPath := cfg.Cert
	keyPath := cfg.Key
	enableAPI := cfg.MCPAPI
	apiToken := cfg.APIToken
	webuiAddr := cfg.WebUI
	tuiEnabled := cfg.TUI
	noTLS := cfg.NoTLS
	transportName := cfg.Transport
	logFilePath := cfg.LogFile

	webuiEnabled := webuiAddr != ""

	// Set up log file and TUI log capture BEFORE spawning any background goroutines
	// so serverLog/serverErrLog writes are race-free and non-sensitive startup info
	// is captured in the TUI log panel.
	var logFile *os.File
	if logFilePath != "" {
		var openErr error
		logFile, openErr = openServerLogFile(logFilePath)
		if openErr != nil {
			fmt.Fprintf(os.Stderr, "[!] Failed to open log file: %v\n", openErr)
			os.Exit(1)
		}
		defer logFile.Close()
	}

	var logBuf *tuiLogCapture
	if tuiEnabled {
		logBuf = &tuiLogCapture{}
		if logFile != nil {
			serverLogSwappable.Set(io.MultiWriter(logBuf, logFile))
			serverErrLogSwappable.Set(io.MultiWriter(logBuf, logFile))
		} else {
			serverLogSwappable.Set(logBuf)
			serverErrLogSwappable.Set(logBuf)
		}
	} else if logFile != nil {
		serverLogSwappable.Set(io.MultiWriter(os.Stdout, logFile))
		serverErrLogSwappable.Set(io.MultiWriter(os.Stderr, logFile))
	} else {
		serverLogSwappable.Set(os.Stdout)
		serverErrLogSwappable.Set(os.Stderr)
	}

	if pprofAddr, _ := cmd.Flags().GetString("pprof"); pprofAddr != "" {
		go func() {
			fmt.Fprintf(serverLog, "[*] pprof listening on http://%s/debug/pprof/\n", pprofAddr)
			if err := http.ListenAndServe(pprofAddr, nil); err != nil {
				fmt.Fprintf(serverErrLog, "[!] pprof: %v\n", err)
			}
		}()
	}

	var tlsCfg *tls.Config
	var tlsCert tls.Certificate
	var fingerprint string

	if !noTLS {
		var err error
		if certPath != "" && keyPath != "" {
			tlsCert, err = certgen.LoadPEM(certPath, keyPath)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[!] Failed to load TLS cert: %v\n", err)
				os.Exit(1)
			}
			fmt.Fprintf(serverLog, "[*] Loaded TLS certificate from %s\n", certPath)
		} else {
			// Auto-persist self-signed cert to ~/.burrow/
			homeDir, homeErr := os.UserHomeDir()
			if homeErr != nil {
				fmt.Fprintf(os.Stderr, "[!] Cannot determine home directory: %v\n", homeErr)
				os.Exit(1)
			}
			certDir := filepath.Join(homeDir, ".burrow")
			certPath = filepath.Join(certDir, "server.pem")
			keyPath = filepath.Join(certDir, "server-key.pem")

			if _, statErr := os.Stat(certPath); statErr == nil {
				tlsCert, err = certgen.LoadPEM(certPath, keyPath)
				if err != nil {
					fmt.Fprintf(os.Stderr, "[!] Failed to load TLS cert from %s: %v\n", certPath, err)
					os.Exit(1)
				}
				fmt.Fprintf(serverLog, "[*] TLS certificate loaded from %s\n", certPath)
			} else {
				tlsCert, err = certgen.GenerateSelfSigned("Burrow", 365*24*time.Hour)
				if err != nil {
					fmt.Fprintf(os.Stderr, "[!] Failed to generate TLS cert: %v\n", err)
					os.Exit(1)
				}
				if mkErr := os.MkdirAll(certDir, 0700); mkErr != nil {
					fmt.Fprintf(os.Stderr, "[!] Failed to create cert directory %s: %v\n", certDir, mkErr)
					os.Exit(1)
				}
				certPEM, keyPEM, encErr := certgen.EncodePEM(tlsCert)
				if encErr != nil {
					fmt.Fprintf(os.Stderr, "[!] Failed to encode TLS cert: %v\n", encErr)
					os.Exit(1)
				}
				if saveErr := certgen.SavePEM(certPEM, keyPEM, certPath, keyPath); saveErr != nil {
					fmt.Fprintf(os.Stderr, "[!] Failed to save TLS cert: %v\n", saveErr)
					os.Exit(1)
				}
				fmt.Fprintf(serverLog, "[*] TLS certificate saved to %s\n", certPath)
			}
		}

		fingerprint, err = certgen.FingerprintFromTLSCert(tlsCert)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] Failed to compute fingerprint: %v\n", err)
			os.Exit(1)
		}
		// Only print fingerprint to stdout when TUI is not active;
		// when TUI is active, it is displayed in the dashboard header.
		if !tuiEnabled {
			fmt.Fprintf(serverLog, "[*] Fingerprint: %s\n", certgen.ShortFingerprint(fingerprint))
		}

		tlsCfg = certgen.TLSConfig(tlsCert, "")
	}

	certDir := ""
	if homeDir, err := os.UserHomeDir(); err == nil {
		certDir = filepath.Join(homeDir, ".burrow")
	}

	mgr := session.NewManager()
	mgr.SetLogWriters(serverLog, serverErrLog)

	// Load or generate Ed25519 upgrade signing key.
	if certDir != "" {
		keyPath := filepath.Join(certDir, "upgrade-key.pem")
		privKey, pubKey, err := loadOrGenerateUpgradeKey(keyPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] upgrade key: %v (upgrades will be unsigned)\n", err)
		} else {
			mgr.SetUpgradeKey(privKey, pubKey)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Issue 7: Start session timeout cleanup goroutine
	go func() {
		ticker := time.NewTicker(session.SessionCleanupInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				expired := mgr.CleanupExpiredSessions()
				if len(expired) > 0 {
					fmt.Fprintf(serverLog, "[*] Expired %d inactive session(s)\n", len(expired))
				}
			case <-ctx.Done():
				return
			}
		}
	}()

	// Issue 8: Set up audit logging if certDir exists
	if certDir != "" {
		auditPath := filepath.Join(certDir, "audit.log")
		auditLogger, err := session.NewAuditLogger(auditPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] Failed to open audit log: %v (audit logging disabled)\n", err)
		} else {
			mgr.SetAuditLogger(auditLogger)
			fmt.Fprintf(serverLog, "[*] Audit logging enabled: %s\n", auditPath)
		}
	}

	if _, ok := transport.Registry[transportName]; !ok {
		fmt.Fprintf(os.Stderr, "[!] Unknown transport: %s\n", transportName)
		os.Exit(1)
	}

	var lm *listenmgr.Manager
	lm = listenmgr.New(ctx, tlsCfg, func(conn net.Conn, tName string) {
		go handleAgentConn(conn, mgr, lm, tName, cfg.AutoBind, lm.GetVerifier(tName), noTLS, "")
	})
	if cfg.HTTPPath != "" {
		lm.SetProfile(transport.Profile{HTTPPath: cfg.HTTPPath})
	}
	defer lm.CloseAll()

	// By default, mTLS activates lazily on first payload generation via the Web API.
	// When --mtls (or server.mtls: true) is set, require mTLS from startup.
	useMTLS := false
	if cfg.MTLS {
		if tlsCfg == nil {
			fmt.Fprintln(os.Stderr, "[!] --mtls cannot be used with --no-tls")
			os.Exit(1)
		}
		if certDir == "" {
			fmt.Fprintln(os.Stderr, "[!] --mtls requires a certificate directory (~/.burrow)")
			os.Exit(1)
		}
		if mkErr := os.MkdirAll(certDir, 0700); mkErr != nil {
			fmt.Fprintf(os.Stderr, "[!] Failed to create cert directory %s: %v\n", certDir, mkErr)
			os.Exit(1)
		}
		caPath := filepath.Join(certDir, "ca.pem")
		caKeyPath := filepath.Join(certDir, "ca-key.pem")
		ca, caErr := certgen.LoadOrGenerateCA(caPath, caKeyPath, 10*365*24*time.Hour)
		if caErr != nil {
			fmt.Fprintf(os.Stderr, "[!] Failed to load/generate mTLS CA: %v\n", caErr)
			os.Exit(1)
		}
		tokenPath := filepath.Join(certDir, "auth-token.bin")
		records, tokenErr := auth.LoadOrGenerateTokenRecords(tokenPath)
		if tokenErr != nil {
			fmt.Fprintf(os.Stderr, "[!] Failed to load/generate auth token: %v\n", tokenErr)
			os.Exit(1)
		}
		cv, cvErr := auth.NewExpiringMultiChallengeVerifier(records)
		if cvErr != nil {
			fmt.Fprintf(os.Stderr, "[!] Failed to create challenge verifier: %v\n", cvErr)
			os.Exit(1)
		}
		lm.EnableMTLS(ca, cv, tokenPath)
		useMTLS = true
		fmt.Fprintf(serverLog, "[*] mTLS enabled at startup (CA: %s)\n", caPath)
	} else if !noTLS && certDir != "" && (transportName == "dns" || transportName == "doh" || transportName == "icmp") {
		// Authenticated E2E encryption on cleartext transports (DNS/DoH/ICMP)
		// requires a challenge-response verifier bound to the shared token.
		// Configure it at startup without forcing mTLS on TLS listeners or
		// adding a token-store dependency to TLS-only deployments.
		if mkErr := os.MkdirAll(certDir, 0700); mkErr != nil {
			fmt.Fprintf(os.Stderr, "[!] Failed to create cert directory %s: %v\n", certDir, mkErr)
			os.Exit(1)
		}
		tokenPath := filepath.Join(certDir, "auth-token.bin")
		records, tokenErr := auth.LoadOrGenerateTokenRecords(tokenPath)
		if tokenErr != nil {
			fmt.Fprintf(os.Stderr, "[!] Failed to load/generate auth token: %v\n", tokenErr)
			os.Exit(1)
		}
		cv, cvErr := auth.NewExpiringMultiChallengeVerifier(records)
		if cvErr != nil {
			fmt.Fprintf(os.Stderr, "[!] Failed to create challenge verifier: %v\n", cvErr)
			os.Exit(1)
		}
		lm.SetTokenVerifier(cv, tokenPath)
		fmt.Fprintf(serverLog, "[*] Cleartext E2E auth enabled (token: %s)\n", tokenPath)
	}

	useTLS := tlsCfg != nil
	if _, err := lm.AddListener(transportName, listen, useTLS, useMTLS); err != nil {
		fmt.Fprintf(os.Stderr, "[!] %s transport listen error: %v\n", transportName, err)
		os.Exit(1)
	}

	fmt.Fprintf(serverLog, "[*] Burrow server listening on %s (%s)\n", listen, transportName)

	webAddr := "127.0.0.1:9099"
	if webuiEnabled {
		webAddr = webuiAddr
	}

	scheme := "http"
	if tlsCfg != nil {
		scheme = "https"
	}

	// Default: always enable management API on localhost if no other WebUI/API options are set.
	// This ensures local tools like 'topology' work out of the box.
	if !enableAPI && !webuiEnabled && !tuiEnabled {
		enableAPI = true
	}

	if enableAPI || webuiEnabled || tuiEnabled {
		generatedAPIToken := false
		if apiToken == "" {
			if !canDisplayGeneratedAPIToken(os.Stdout, daemon.IsChild()) {
				fmt.Fprintln(os.Stderr, "[!] An explicit API token is required when startup output is not an interactive terminal; set --api-token or api_token in the server config")
				os.Exit(1)
			}
			b := make([]byte, 16)
			if _, err := rand.Read(b); err != nil {
				fmt.Fprintf(os.Stderr, "[!] Failed to generate API token: %v\n", err)
				os.Exit(1)
			}
			apiToken = hex.EncodeToString(b)
			generatedAPIToken = true
		}

		logManagementStartupInfo(serverLog, scheme, webAddr, enableAPI, webuiEnabled)
		if generatedAPIToken {
			fmt.Fprintf(os.Stdout, "\n[!] Generated API token (displayed once): %s\n", apiToken)
			fmt.Fprintln(os.Stdout, "[!] Enter this token in the WebUI or send it as a Bearer token.")
		}

		events := web.NewEventBus()
		mgr.SetEventBus(events)
		// Generate a separate ECDSA cert for the web server — browsers don't
		// support Ed25519 TLS, so the agent transport cert can't be reused.
		var webTLS *tls.Config
		if tlsCfg != nil {
			webCert, webCertErr := certgen.GenerateSelfSignedECDSA("Burrow WebUI", 365*24*time.Hour)
			if webCertErr != nil {
				fmt.Fprintf(serverErrLog, "[!] Failed to generate WebUI TLS cert: %v\n", webCertErr)
				os.Exit(1)
			}
			webTLS = &tls.Config{
				Certificates: []tls.Certificate{webCert},
				MinVersion:   tls.VersionTLS12,
			}
		}
		apiEnabled := enableAPI || webuiEnabled || tuiEnabled
		payloadGen := &payload.Generator{CertDir: certDir}
		webSrv := web.NewServer(webAddr, mgr, lm, payloadGen, events, apiToken, apiEnabled, webTLS, webuiEnabled, httptunnel.NewTunnelClientManager(), certDir)
		webSrv.SetFingerprint(fingerprint)
		if cfg.OperatorsFile != "" {
			opReg, opErr := operator.LoadOperatorsFile(cfg.OperatorsFile)
			if opErr != nil {
				fmt.Fprintf(os.Stderr, "[!] Failed to load operators file: %v\n", opErr)
				os.Exit(1)
			}
			webSrv.SetOperators(opReg)
			fmt.Fprintf(serverLog, "[*] Multi-operator RBAC loaded (%d operator(s) from %s)\n", len(opReg.ListOperators()), cfg.OperatorsFile)
		}

		go func() {
			if err := webSrv.Start(ctx); err != nil {
				fmt.Fprintf(serverErrLog, "[!] Web server error: %v\n", err)
			}
		}()
		defer webSrv.Stop()
	}

	if tuiEnabled {
		time.Sleep(200 * time.Millisecond)

		// Redirect global log package (used by netstack, quic-go, etc) to TUI
		oldLogOut := log.Writer()
		oldLogFlags := log.Flags()
		log.SetOutput(serverErrLog)
		log.SetFlags(log.Ldate | log.Ltime | log.Lmsgprefix)

		if err := RunTUI(mgr, lm, fingerprint, logBuf); err != nil {
			log.SetOutput(oldLogOut)
			log.SetFlags(oldLogFlags)
			if logFile != nil {
				serverLogSwappable.Set(io.MultiWriter(os.Stdout, logFile))
				serverErrLogSwappable.Set(io.MultiWriter(os.Stderr, logFile))
			} else {
				serverLogSwappable.Set(os.Stdout)
				serverErrLogSwappable.Set(os.Stderr)
			}
			fmt.Fprintf(os.Stderr, "[!] TUI error: %v\n", err)
			fmt.Fprintln(os.Stdout, "[*] TUI failed, server still running. Ctrl+C to stop.")
			sigChan := make(chan os.Signal, 1)
			signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
			<-sigChan
		}
		log.SetOutput(oldLogOut)
		log.SetFlags(oldLogFlags)
		fmt.Fprintln(os.Stdout, "\n[*] Shutting down...")
		mgr.Shutdown()
		cancel()
	} else {
		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
		<-sigChan
		fmt.Fprintln(os.Stdout, "\n[*] Shutting down...")
		mgr.Shutdown()
		cancel()
	}
}

func handleAgentConn(conn net.Conn, mgr *session.Manager, lm *listenmgr.Manager, transportName string, autoBind []config.AutoBindRule, verifier auth.Verifier, noTLS bool, parentSessionID string) {
	defer conn.Close()
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(serverErrLog, "[!] Panic in agent handler for %s: %v\n", conn.RemoteAddr(), r)
		}
	}()

	fmt.Fprintf(serverLog, "[*] New agent connection from %s\n", conn.RemoteAddr())
	relay.TuneConn(conn) // TCP_NODELAY on the transport — critical for interactive shells

	isCleartextTransport := transportName == "dns" || transportName == "doh" || transportName == "icmp"
	useAuthenticatedEncryption := !noTLS && isCleartextTransport

	// Encrypted cleartext transports must carry the selected token and verified
	// challenge transcript into the key exchange. Other transports retain their
	// existing verifier behavior.
	var sessionBinding *auth.SessionBinding
	if useAuthenticatedEncryption {
		bindingVerifier, ok := verifier.(auth.BindingVerifier)
		if !ok {
			fmt.Fprintf(serverErrLog, "[!] Auth failed from %s: authenticated e2e encryption is not configured\n", conn.RemoteAddr())
			return
		}
		var err error
		sessionBinding, err = bindingVerifier.VerifyBinding(conn)
		if err != nil {
			fmt.Fprintf(serverErrLog, "[!] Auth failed from %s: %v\n", conn.RemoteAddr(), err)
			return
		}
		if sessionBinding == nil {
			fmt.Fprintf(serverErrLog, "[!] Auth failed from %s: verifier returned no session binding\n", conn.RemoteAddr())
			return
		}
	} else if err := verifier.Verify(conn); err != nil {
		fmt.Fprintf(serverErrLog, "[!] Auth failed from %s: %v\n", conn.RemoteAddr(), err)
		return
	}
	credentialID, err := transport.PeerIdentity(conn)
	if err != nil {
		fmt.Fprintf(serverErrLog, "[!] TLS client authentication failed from %s: %v\n", conn.RemoteAddr(), err)
		return
	}

	if useAuthenticatedEncryption {
		encConn, err := burrowcrypto.WrapConn(
			conn,
			false,
			burrowcrypto.ChaCha20Poly1305,
			sessionBinding.PSK(),
			sessionBinding.Transcript(),
			transportName,
		)
		if err != nil {
			fmt.Fprintf(serverErrLog, "[!] E2E crypto handshake failed from %s: %v\n", conn.RemoteAddr(), err)
			return
		}
		conn = encConn
	}

	sess, err := mux.NewServerSession(conn)
	if err != nil {
		fmt.Fprintf(serverErrLog, "[!] Mux session error from %s: %v\n", conn.RemoteAddr(), err)
		return
	}
	defer sess.Close()
	ctrl, err := sess.Accept()
	if err != nil {
		fmt.Fprintf(serverErrLog, "[!] Accept control stream from %s: %v\n", conn.RemoteAddr(), err)
		return
	}
	defer ctrl.Close()
	msg, err := protocol.ReadMessage(ctrl)
	if err != nil {
		fmt.Fprintf(serverErrLog, "[!] Read handshake from %s: %v\n", conn.RemoteAddr(), err)
		return
	}
	handshake, err := protocol.DecodeHandshake(msg)
	if err != nil {
		fmt.Fprintf(serverErrLog, "[!] Decode handshake from %s: %v\n", conn.RemoteAddr(), err)
		return
	}
	sessionID := newSessionID()
	info := &session.Info{
		ID:        sessionID,
		Hostname:  handshake.Hostname,
		OS:        handshake.OS,
		Arch:      handshake.Arch,
		IPs:       handshake.IPs,
		PID:       handshake.PID,
		Remote:    conn.RemoteAddr().String(),
		CreatedAt: time.Now(),
		Active:    true,
		NumCPU:    handshake.NumCPU,
		Debugged:  handshake.Debugged,
	}
	info.Transport = transportName
	info.Version = handshake.Version
	info.CredentialID = credentialID
	info.ParentSessionID = parentSessionID
	// A reconnect may replace only a session authenticated by the same unique
	// client credential. Self-asserted hostnames never select an eviction target.
	if parentSessionID == "" && info.Identity() != "" {
		if existingID, found := mgr.FindByIdentity(info.Identity()); found {
			fmt.Fprintf(serverLog, "[*] Evicting stale session %s for reconnecting agent %s\n", existingID, handshake.Hostname)
			mgr.Remove(existingID)
		}
	}
	mgr.AddConn(info, sess, ctrl)
	defer mgr.Remove(sessionID)
	ackPayload := &protocol.HandshakeAckPayload{
		SessionID:    sessionID,
		ProxyVersion: version,
	}
	ackMsg, err := protocol.EncodeHandshakeAck(ackPayload)
	if err != nil {
		fmt.Fprintf(serverErrLog, "[!] Encode handshake ack: %v\n", err)
		return
	}
	if err := protocol.WriteMessage(ctrl, ackMsg); err != nil {
		fmt.Fprintf(serverErrLog, "[!] Send handshake ack to %s: %v\n", conn.RemoteAddr(), err)
		return
	}

	go acceptDataStreams(sess, mgr, lm, sessionID, autoBind, noTLS)

	// Auto-bind: apply configured rules for this transport type.
	if len(autoBind) > 0 {
		go func() {
			time.Sleep(500 * time.Millisecond)
			for _, rule := range autoBind {
				if rule.Transport != "" && rule.Transport != transportName {
					continue
				}
				switch rule.Action {
				case "socks5":
					listen := rule.Listen
					if listen == "" {
						listen = "127.0.0.1:1080"
					}
					if err := mgr.StartSOCKS5(sessionID, listen); err != nil {
						fmt.Fprintf(serverErrLog, "[!] Auto-bind: failed to start SOCKS5 on %s for session %s: %v\n", listen, sessionID, err)
					} else {
						fmt.Fprintf(serverLog, "[*] Auto-bind: started SOCKS5 on %s for session %s\n", listen, sessionID)
					}
				case "rsocks5":
					listen := rule.Listen
					if listen == "" {
						listen = "127.0.0.1:1080"
					}
					if err := mgr.SendSOCKS5StartWithAuth(sessionID, listen, rule.Username, rule.Password); err != nil {
						fmt.Fprintf(serverErrLog, "[!] Auto-bind: failed to start reverse SOCKS5 on %s for session %s: %v\n", listen, sessionID, err)
					} else {
						fmt.Fprintf(serverLog, "[*] Auto-bind: requested reverse SOCKS5 on %s for session %s\n", listen, sessionID)
					}
				case "tun":
					if err := mgr.StartTun(sessionID); err != nil {
						fmt.Fprintf(serverErrLog, "[!] Auto-bind: failed to start TUN for session %s: %v\n", sessionID, err)
					} else {
						fmt.Fprintf(serverLog, "[*] Auto-bind: started TUN for session %s\n", sessionID)
						if rule.RoutesFromAgent {
							for _, ip := range handshake.IPs {
								cidr := fmt.Sprintf("%s/32", ip)
								if _, routeErr := mgr.AddRoute(sessionID, cidr); routeErr != nil {
									fmt.Fprintf(serverErrLog, "[!] Auto-bind: failed to add route %s: %v\n", cidr, routeErr)
								} else {
									fmt.Fprintf(serverLog, "[*] Auto-bind: added route %s\n", cidr)
								}
							}
						}
					}
				}
			}
		}()
	}

	// Auto-restore TUN if previous session for this agent had it active.
	if mgr.WasTunActive(info.Identity()) {
		go func() {
			time.Sleep(500 * time.Millisecond) // let data stream acceptor start
			if mgr.IsTunActive(sessionID) {
				fmt.Fprintf(serverLog, "[*] TUN already active, skipping auto-restore\n")
				mgr.ClearTunPrev()
				return
			}
			if err := mgr.StartTun(sessionID); err != nil {
				fmt.Fprintf(serverErrLog, "[!] TUN auto-restore failed for %s: %v\n", sessionID, err)
			} else {
				routes := mgr.TunPrevRoutes()
				for _, cidr := range routes {
					if mgr.RouteMatchExists(sessionID, cidr) {
						fmt.Fprintf(serverLog, "[*] Route %s already exists, skipping auto-restore\n", cidr)
						continue
					}
					if _, routeErr := mgr.AddRoute(sessionID, cidr); routeErr != nil {
						fmt.Fprintf(serverErrLog, "[!] Auto-restore route %s failed: %v\n", cidr, routeErr)
					} else {
						fmt.Fprintf(serverLog, "[*] Route %s auto-restored\n", cidr)
					}
				}
				mgr.ClearTunPrev() // Only clear after successful restore
				fmt.Fprintf(serverLog, "[*] TUN auto-restored for reconnected agent %s\n", handshake.Hostname)
			}
		}()
	}

	// Auto-restore tunnels, routes, TAP, and SOCKS5 from previous session.
	if prev := mgr.PrevState(info.Identity()); prev != nil {
		go func() {
			time.Sleep(500 * time.Millisecond) // let data stream acceptor start
			restored := 0
			for _, tc := range prev.Tunnels {
				if mgr.TunnelMatchExists(sessionID, tc.Direction, tc.ListenAddr, tc.RemoteAddr, tc.Protocol) {
					fmt.Fprintf(serverLog, "[*] Tunnel %s %s→%s already exists, skipping auto-restore\n", tc.Direction, tc.ListenAddr, tc.RemoteAddr)
					continue
				}
				if _, err := mgr.AddTunnel(sessionID, tc.Direction, tc.ListenAddr, tc.RemoteAddr, tc.Protocol); err != nil {
					fmt.Fprintf(serverErrLog, "[!] Auto-restore tunnel %s %s→%s failed: %v\n", tc.Direction, tc.ListenAddr, tc.RemoteAddr, err)
				} else {
					fmt.Fprintf(serverLog, "[*] Tunnel %s %s→%s auto-restored\n", tc.Direction, tc.ListenAddr, tc.RemoteAddr)
					restored++
				}
			}
			for _, cidr := range prev.Routes {
				if mgr.RouteMatchExists(sessionID, cidr) {
					fmt.Fprintf(serverLog, "[*] Route %s already exists, skipping auto-restore\n", cidr)
					continue
				}
				if _, err := mgr.AddRoute(sessionID, cidr); err != nil {
					fmt.Fprintf(serverErrLog, "[!] Auto-restore route %s failed: %v\n", cidr, err)
				} else {
					fmt.Fprintf(serverLog, "[*] Route %s auto-restored\n", cidr)
					restored++
				}
			}
			if prev.TapAddr != "" {
				if mgr.IsTapActive(sessionID) {
					fmt.Fprintf(serverLog, "[*] TAP already active, skipping auto-restore\n")
				} else if err := mgr.StartTap(sessionID, prev.TapAddr, "", nil); err != nil {
					fmt.Fprintf(serverErrLog, "[!] TAP auto-restore failed for %s: %v\n", sessionID, err)
				} else {
					fmt.Fprintf(serverLog, "[*] TAP auto-restored for reconnected agent %s\n", handshake.Hostname)
					restored++
				}
			}
			if prev.SocksAddr != "" {
				if err := mgr.StartSOCKS5WithAuth(sessionID, prev.SocksAddr, prev.SocksUser, prev.SocksPass); err != nil {
					fmt.Fprintf(serverErrLog, "[!] SOCKS5 auto-restore failed for %s: %v\n", sessionID, err)
				} else {
					fmt.Fprintf(serverLog, "[*] SOCKS5 auto-restored on %s for reconnected agent %s\n", prev.SocksAddr, handshake.Hostname)
					restored++
				}
			}
			if restored > 0 {
				fmt.Fprintf(serverLog, "[*] Auto-restored %d items for reconnected agent %s\n", restored, handshake.Hostname)
			}
			mgr.ClearPrevState(info.Identity())
		}()
	}

	fmt.Fprintf(serverLog, "[*] Agent registered: session=%s host=%s os=%s ips=%v\n",
		sessionID, handshake.Hostname, handshake.OS, handshake.IPs)
	if err := serverCommandLoop(ctrl, mgr, sessionID); err != nil {
		fmt.Fprintf(serverErrLog, "[!] Session %s lost: %v\n", sessionID, err)
	}

	fmt.Fprintf(serverLog, "[*] Agent disconnected: session=%s\n", sessionID)
}

func serverCommandLoop(ctrl net.Conn, mgr *session.Manager, sessionID string) error {
	const pingInterval = 60 * time.Second

	msgCh := make(chan *protocol.Message, 32)
	errCh := make(chan error, 1)

	go func() {
		for {
			msg, err := protocol.ReadMessage(ctrl)
			if err != nil {
				select {
				case errCh <- err:
				default:
				}
				return
			}
			msgCh <- msg
		}
	}()

	ticker := time.NewTicker(pingInterval)
	defer ticker.Stop()

	// Semaphore: allows at most 1 concurrent ping goroutine.
	// Prevents accumulation when yamux sendCh is saturated by TUN traffic.
	pingInFlight := make(chan struct{}, 1)

	go func() {
		mgr.MarkPingSent(sessionID)
		mgr.RecordActivity(sessionID)
		if err := mgr.WriteCtrl(sessionID, protocol.NewPing()); err != nil {
			fmt.Fprintf(serverErrLog, "[!] initial ping failed for %s: %v\n", sessionID, err)
		}
	}()

	for {
		select {
		case err := <-errCh:
			return err

		case msg := <-msgCh:
			// Record activity on every control message to prevent timeout
			mgr.RecordActivity(sessionID)
			switch msg.Type {
			case protocol.MsgPong:
				mgr.MarkPongReceived(sessionID)
			case protocol.MsgTunnelAck:
				ack, err := protocol.DecodeTunnelAck(msg)
				if err != nil {
					fmt.Fprintf(serverErrLog, "[!] Bad tunnel ack: %v\n", err)
					continue
				}
				mgr.UpdateTunnelStatus(sessionID, ack.ID, ack.BoundAddr, ack.Error)
				if ack.Error != "" {
					fmt.Fprintf(serverErrLog, "[!] Tunnel %s error: %s\n", ack.ID, ack.Error)
				} else {
					fmt.Fprintf(serverLog, "[*] Tunnel %s active on %s\n", ack.ID, ack.BoundAddr)
				}
			case protocol.MsgListenerAck:
				ack, err := protocol.DecodeListenerAck(msg)
				if err != nil {
					fmt.Fprintf(serverErrLog, "[!] Bad listener ack: %v\n", err)
					continue
				}
				if ack.Error != "" {
					fmt.Fprintf(serverErrLog, "[!] Listener %s error: %s\n", ack.ID, ack.Error)
				} else {
					fmt.Fprintf(serverLog, "[*] Listener %s active on %s\n", ack.ID, ack.BoundAddr)
				}
			case protocol.MsgError:
				errStr, _ := protocol.DecodeError(msg)
				return fmt.Errorf("agent error: %s", errStr)
			case protocol.MsgTunStartAck:
				ack, err := protocol.DecodeTunStartAck(msg)
				if err != nil {
					fmt.Fprintf(serverErrLog, "[!] Bad TUN start ack: %v\n", err)
					continue
				}
				if ack.Error != "" {
					fmt.Fprintf(serverErrLog, "[!] Agent TUN start failed: %s\n", ack.Error)
					mgr.HandleTunAck(sessionID, ack.Error)
				} else {
					fmt.Fprintf(serverLog, "[*] Agent TUN mode ready\n")
					mgr.HandleTunAck(sessionID, "")
				}
			case protocol.MsgTapStartAck:
				ack, err := protocol.DecodeTapStartAck(msg)
				if err != nil {
					fmt.Fprintf(serverErrLog, "[!] Bad TAP start ack: %v\n", err)
					continue
				}
				if ack.Error != "" {
					fmt.Fprintf(serverErrLog, "[!] Agent TAP start failed: %s\n", ack.Error)
					mgr.HandleTapAck(sessionID, ack.Error)
				} else {
					fmt.Fprintf(serverLog, "[*] Agent TAP mode ready on %s\n", ack.Interface)
					mgr.HandleTapAck(sessionID, "")
				}
			case protocol.MsgTapStop:
				// Agent-initiated stop: sent when TAP data stream open fails after TapStartAck.
				// Clear server-side TAP state so it doesn't permanently appear active.
				if err := mgr.StopTap(sessionID); err != nil {
					fmt.Fprintf(serverErrLog, "[!] TAP stop (agent-initiated) failed: %v\n", err)
				} else {
					fmt.Fprintf(serverLog, "[*] Agent TAP mode stopped (agent-initiated)\n")
				}
			case protocol.MsgExecResponse:
				resp, err := protocol.DecodeExecResponse(msg)
				if err != nil {
					fmt.Fprintf(serverErrLog, "[!] Bad exec response: %v\n", err)
					continue
				}
				mgr.HandleExecResponse(sessionID, resp)
			case protocol.MsgFileDownloadResponse:
				resp, err := protocol.DecodeFileDownloadResponse(msg)
				if err != nil {
					fmt.Fprintf(serverErrLog, "[!] Bad file download response: %v\n", err)
					continue
				}
				mgr.HandleDownloadResponse(sessionID, resp)
			case protocol.MsgFileUploadResponse:
				resp, err := protocol.DecodeFileUploadResponse(msg)
				if err != nil {
					fmt.Fprintf(serverErrLog, "[!] Bad file upload response: %v\n", err)
					continue
				}
				mgr.HandleUploadResponse(sessionID, resp)
			case protocol.MsgFileUploadChunkAck:
				resp, err := protocol.DecodeFileUploadChunkAck(msg)
				if err != nil {
					fmt.Fprintf(serverErrLog, "[!] Bad file upload chunk ack: %v\n", err)
					continue
				}
				mgr.HandleUploadChunkAck(sessionID, resp)
			case protocol.MsgFileUploadComplete:
				resp, err := protocol.DecodeFileUploadComplete(msg)
				if err != nil {
					fmt.Fprintf(serverErrLog, "[!] Bad file upload complete: %v\n", err)
					continue
				}
				mgr.HandleUploadComplete(sessionID, resp)
			case protocol.MsgSOCKS5StartAck:
				ack, err := protocol.DecodeSOCKS5StartAck(msg)
				if err != nil {
					fmt.Fprintf(serverErrLog, "[!] Bad SOCKS5 start ack: %v\n", err)
					continue
				}
				ackErr := ack.Error
				if ackErr == "" && ack.ListenAddr == "" {
					ackErr = "agent returned an empty reverse SOCKS5 listen address"
				}
				if !mgr.HandleSOCKS5Ack(sessionID, ack.RequestID, ackErr, ack.ListenAddr) {
					fmt.Fprintf(serverErrLog, "[!] Rejected unsolicited or stale SOCKS5 start ack for session %s\n", sessionID)
					continue
				}
				if ackErr != "" {
					fmt.Fprintf(serverErrLog, "[!] Agent SOCKS5 start failed: %s\n", ackErr)
				} else {
					fmt.Fprintf(serverLog, "[*] Agent SOCKS5 proxy active on %s\n", ack.ListenAddr)
				}
			case protocol.MsgSOCKS5StopAck:
				ack, err := protocol.DecodeSOCKS5StopAck(msg)
				if err != nil {
					fmt.Fprintf(serverErrLog, "[!] Bad SOCKS5 stop ack: %v\n", err)
					continue
				}
				if ack.Error != "" {
					fmt.Fprintf(serverErrLog, "[!] Agent SOCKS5 stop failed: %s\n", ack.Error)
				} else {
					fmt.Fprintf(serverLog, "[*] Agent SOCKS5 proxy stopped\n")
				}
			default:
				fmt.Fprintf(serverErrLog, "[!] Unexpected message from agent: %s\n", msg.Type)
			}

		case <-ticker.C:
			// Dispatch async to prevent commandLoop from blocking for up to
			// ConnectionWriteTimeout (5 min) when TUN traffic saturates yamux's
			// sendCh. Semaphore ensures at most one ping goroutine runs at a time.
			select {
			case pingInFlight <- struct{}{}:
				go func() {
					defer func() { <-pingInFlight }()
					mgr.MarkPingSent(sessionID)
					mgr.RecordActivity(sessionID)
					if err := mgr.WriteCtrl(sessionID, protocol.NewPing()); err != nil {
						fmt.Fprintf(serverErrLog, "[!] ping failed for %s: %v\n", sessionID, err)
					}
				}()
			default:
				// Previous ping still in flight — skip this tick.
			}
		}
	}
}

func newSessionID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func acceptDataStreams(sess *mux.Session, mgr *session.Manager, lm *listenmgr.Manager, sessionID string, autoBind []config.AutoBindRule, noTLS bool) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(serverErrLog, "[!] Panic in data stream acceptor for %s: %v\n", sessionID, r)
		}
	}()
	for {
		stream, err := sess.Accept()
		if err != nil {
			// ErrConnectionWriteTimeout means sendWindowUpdate() (the SYN|ACK) couldn't be
			// enqueued in yamux's sendCh within ConnectionWriteTimeout because TUN traffic
			// was saturating the channel. This is transient — keep accepting so the goroutine
			// stays alive for the next stream open. The failed stream is orphaned in yamux
			// state but StreamOpenTimeout=0 prevents it from killing the session.
			if errors.Is(err, yamux.ErrConnectionWriteTimeout) {
				fmt.Fprintf(serverErrLog, "[!] Accept write timeout for %s (TUN saturation) — retrying\n", sessionID)
				continue
			}
			return
		}

		// Read the 1-byte stream type header in a goroutine so a slow or
		// misbehaving stream cannot block the accept loop and delay subsequent
		// streams (e.g., TUN data stream) from being accepted and acknowledged.
		go func(s net.Conn) {
			_ = s.SetDeadline(time.Now().Add(15 * time.Second))
			typeBuf := make([]byte, 1)
			if _, err := io.ReadFull(s, typeBuf); err != nil {
				s.Close()
				return
			}
			_ = s.SetDeadline(time.Time{})
			switch typeBuf[0] {
			case protocol.StreamRemoteTunnel:
				go handleRemoteTunnelStream(s, mgr, sessionID)
			case protocol.StreamTAP:
				mgr.HandleTapDataStream(sessionID, s)
			case protocol.StreamReverseSOCKS5:
				go handleReverseSOCKS5Stream(s, mgr, sessionID)
			case protocol.StreamReverseSOCKS5UDP:
				go handleReverseSOCKS5StreamUDP(s, mgr, sessionID)
			case protocol.StreamAgentRelay:
				go handleAgentRelayStream(s, mgr, lm, sessionID, autoBind, noTLS)
			default:
				fmt.Fprintf(serverErrLog, "[!] Unknown stream type 0x%02x from session %s\n", typeBuf[0], sessionID)
				s.Close()
			}
		}(stream)
	}
}

func handleAgentRelayStream(stream net.Conn, mgr *session.Manager, lm *listenmgr.Manager, parentSessionID string, autoBind []config.AutoBindRule, noTLS bool) {
	if !mgr.HasActiveRelay(parentSessionID) {
		fmt.Fprintf(serverErrLog, "[!] Agent relay stream rejected: no authorized relay listener on session %s\n", parentSessionID)
		stream.Close()
		return
	}
	conn := stream
	if !noTLS && lm != nil {
		if srvTLS := lm.ServerTLSConfig(); srvTLS != nil {
			conn = tls.Server(stream, srvTLS)
		}
	}
	handleAgentConn(conn, mgr, lm, "relay", autoBind, auth.NullVerifier{}, noTLS, parentSessionID)
}

func handleRemoteTunnelStream(stream net.Conn, mgr *session.Manager, sessionID string) {
	defer stream.Close()
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(serverErrLog, "[!] Panic in remote tunnel stream: %v\n", r)
		}
	}()
	lenBuf := make([]byte, 2)
	if _, err := io.ReadFull(stream, lenBuf); err != nil {
		fmt.Fprintf(serverErrLog, "[!] Remote tunnel: failed to read addr length: %v\n", err)
		return
	}
	addrLen := binary.BigEndian.Uint16(lenBuf)
	if addrLen == 0 || addrLen > 512 {
		fmt.Fprintf(serverErrLog, "[!] Remote tunnel: invalid addr length: %d\n", addrLen)
		return
	}
	addrBuf := make([]byte, addrLen)
	if _, err := io.ReadFull(stream, addrBuf); err != nil {
		fmt.Fprintf(serverErrLog, "[!] Remote tunnel: failed to read addr: %v\n", err)
		return
	}
	remoteAddr := string(addrBuf)

	// Enforce authorization: only dial targets that the operator explicitly
	// configured as an active remote tunnel on this session.
	tunnelID := mgr.FindTunnelByRemoteAddr(sessionID, remoteAddr)
	if tunnelID == "" {
		fmt.Fprintf(serverErrLog, "[!] Remote tunnel rejected: %s is not an authorized remote tunnel target for session %s\n", remoteAddr, sessionID)
		return
	}

	var conn net.Conn
	var dialErr error
	backoff := 100 * time.Millisecond
	maxBackoff := 5 * time.Second
	attempts := 0
	for attempts < 5 {
		conn, dialErr = net.DialTimeout("tcp4", remoteAddr, 10*time.Second)
		if dialErr == nil {
			break
		}
		attempts++
		if attempts == 1 {
			fmt.Fprintf(serverErrLog, "[!] Remote tunnel: failed to dial %s: %v (retrying...)\n", remoteAddr, dialErr)
		}
		time.Sleep(backoff)
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
	if dialErr != nil {
		return
	}
	defer conn.Close()

	relay.TuneConn(conn)

	// Bidirectional relay with per-tunnel and per-session byte tracking.
	done := make(chan struct{}, 2)
	go func() {
		// FROM TARGET TO AGENT = OUTBOUND (bytes leaving the server toward agent)
		defer func() { done <- struct{}{} }()
		var cw relay.CountingWriter
		if tunnelID != "" {
			cw = relay.CountingWriter{Target: stream, Added: func(n int64) { mgr.AddTunnelBytesOut(sessionID, tunnelID, n) }}
		} else {
			cw = relay.CountingWriter{Target: stream, Added: func(n int64) { mgr.AddBytesOut(sessionID, n) }}
		}
		relay.CopyBuffered(cw, conn)
		if tc, ok := stream.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
	}()
	go func() {
		// FROM AGENT TO TARGET = INBOUND (bytes arriving from agent at the server)
		defer func() { done <- struct{}{} }()
		var cw relay.CountingWriter
		if tunnelID != "" {
			cw = relay.CountingWriter{Target: conn, Added: func(n int64) { mgr.AddTunnelBytesIn(sessionID, tunnelID, n) }}
		} else {
			cw = relay.CountingWriter{Target: conn, Added: func(n int64) { mgr.AddBytesIn(sessionID, n) }}
		}
		relay.CopyBuffered(cw, stream)
		if tc, ok := conn.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
	}()
	<-done
	time.Sleep(50 * time.Millisecond)
	conn.Close()
	stream.Close()
	<-done
}

// loadOrGenerateUpgradeKey loads an Ed25519 keypair from a PEM file or generates a new one.
func loadOrGenerateUpgradeKey(path string) (ed25519.PrivateKey, []byte, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		block, _ := pem.Decode(data)
		if block != nil && block.Type == "ED25519 PRIVATE KEY" && len(block.Bytes) == ed25519.SeedSize {
			// Reconstruct private key from seed
			seed := make([]byte, ed25519.SeedSize)
			copy(seed, block.Bytes)
			key := ed25519.NewKeyFromSeed(seed)
			pub := key.Public().(ed25519.PublicKey)
			return key, pub, nil
		}
	}
	pubPath := path + ".pub"
	data, err = os.ReadFile(pubPath)
	if err == nil {
		block, _ := pem.Decode(data)
		if block != nil && block.Type == "ED25519 PUBLIC KEY" && len(block.Bytes) == ed25519.PublicKeySize {
			// Regenerate private key since we don't have it — create new pair
		}
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate upgrade key: %w", err)
	}
	pemData := pem.EncodeToMemory(&pem.Block{Type: "ED25519 PRIVATE KEY", Bytes: priv.Seed()})
	if err := os.WriteFile(path, pemData, 0600); err != nil {
		return priv, pub, fmt.Errorf("save upgrade key: %w", err)
	}
	pemData = pem.EncodeToMemory(&pem.Block{Type: "ED25519 PUBLIC KEY", Bytes: []byte(pub)})
	_ = os.WriteFile(pubPath, pemData, 0644) // best-effort
	return priv, pub, nil
}

func handleReverseSOCKS5Stream(stream net.Conn, mgr *session.Manager, sessionID string) {
	defer stream.Close()
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(serverErrLog, "[!] Panic in reverse SOCKS5 stream: %v\n", r)
		}
	}()

	if !mgr.IsReverseSOCKS5Active(sessionID) {
		fmt.Fprintf(serverErrLog, "[!] Reverse SOCKS5 TCP rejected: reverse SOCKS5 not active on session %s\n", sessionID)
		_, _ = stream.Write([]byte{0x00})
		return
	}

	// Wire format from NewReverseSessionDialer: [addr_len:2 BE][addr]
	lenBuf := make([]byte, 2)
	if _, err := io.ReadFull(stream, lenBuf); err != nil {
		return
	}
	addrLen := binary.BigEndian.Uint16(lenBuf)
	if addrLen == 0 || addrLen > 512 {
		fmt.Fprintf(serverErrLog, "[!] Reverse SOCKS5 TCP: invalid addr len %d\n", addrLen)
		return
	}
	addrBuf := make([]byte, addrLen)
	if _, err := io.ReadFull(stream, addrBuf); err != nil {
		return
	}
	target := string(addrBuf)
	if !mgr.IsReverseSOCKS5Active(sessionID) {
		fmt.Fprintf(serverErrLog, "[!] Reverse SOCKS5 TCP rejected: authorization ended before dial on session %s\n", sessionID)
		_, _ = stream.Write([]byte{0x00})
		return
	}

	// Prefer tcp4 unless target is an IPv6 literal.
	network := "tcp4"
	if strings.Contains(target, "[") {
		network = "tcp6"
	}
	conn, err := net.DialTimeout(network, target, 10*time.Second)
	if err != nil {
		fmt.Fprintf(serverErrLog, "[!] Reverse SOCKS5 TCP: dial %s failed: %v\n", target, err)
		// Signal failure; agent returns SOCKS5 host-unreachable to its client.
		_, _ = stream.Write([]byte{0x00})
		return
	}
	defer conn.Close()
	relay.TuneConn(conn)

	// Signal success; agent sends SOCKS5 reply-succeeded to its client.
	if _, err := stream.Write([]byte{0x01}); err != nil {
		return
	}

	// Bidirectional relay, properly half-closing each side.
	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		relay.CopyBuffered(conn, stream)
		if tc, ok := conn.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		relay.CopyBuffered(stream, conn)
		// yamux streams do not support CloseWrite; closing is sufficient.
		stream.Close()
	}()
	<-done
	conn.Close()
	stream.Close()
	<-done
}

// handleReverseSOCKS5StreamUDP handles a reverse SOCKS5 UDP relay stream opened by the agent.
// The agent sends [addr_len:2 BE][addr][payload_len:2 BE][payload].
// The server dials target over UDP from its own network, returns [resp_len:2 BE][resp].
func handleReverseSOCKS5StreamUDP(stream net.Conn, mgr *session.Manager, sessionID string) {
	defer stream.Close()
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(serverErrLog, "[!] Panic in reverse SOCKS5 UDP stream: %v\n", r)
		}
	}()

	if !mgr.IsReverseSOCKS5Active(sessionID) {
		fmt.Fprintf(serverErrLog, "[!] Reverse SOCKS5 UDP rejected: reverse SOCKS5 not active on session %s\n", sessionID)
		_, _ = stream.Write([]byte{0x00, 0x00})
		return
	}

	// Read target address.
	lenBuf := make([]byte, 2)
	if _, err := io.ReadFull(stream, lenBuf); err != nil {
		return
	}
	addrLen := binary.BigEndian.Uint16(lenBuf)
	if addrLen == 0 || addrLen > 512 {
		fmt.Fprintf(serverErrLog, "[!] Reverse SOCKS5 UDP: invalid addr len %d\n", addrLen)
		return
	}
	addrBuf := make([]byte, addrLen)
	if _, err := io.ReadFull(stream, addrBuf); err != nil {
		return
	}
	target := string(addrBuf)

	// Read payload.
	pLenBuf := make([]byte, 2)
	if _, err := io.ReadFull(stream, pLenBuf); err != nil {
		return
	}
	pLen := binary.BigEndian.Uint16(pLenBuf)
	var payload []byte
	if pLen > 0 {
		payload = make([]byte, pLen)
		if _, err := io.ReadFull(stream, payload); err != nil {
			return
		}
	}
	if !mgr.IsReverseSOCKS5Active(sessionID) {
		fmt.Fprintf(serverErrLog, "[!] Reverse SOCKS5 UDP rejected: authorization ended before dial on session %s\n", sessionID)
		_, _ = stream.Write([]byte{0x00, 0x00})
		return
	}

	// Dial and relay UDP from the operator's network.
	network := "udp4"
	if strings.Contains(target, "[") {
		network = "udp6"
	}
	udpConn, err := net.DialTimeout(network, target, 5*time.Second)
	if err != nil {
		fmt.Fprintf(serverErrLog, "[!] Reverse SOCKS5 UDP: dial %s failed: %v\n", target, err)
		// Write zero-length response to signal failure.
		_, _ = stream.Write([]byte{0x00, 0x00})
		return
	}
	defer udpConn.Close()

	_ = udpConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := udpConn.Write(payload); err != nil {
		_, _ = stream.Write([]byte{0x00, 0x00})
		return
	}

	_ = udpConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	respBuf := make([]byte, 65535)
	n, err := udpConn.Read(respBuf)
	if err != nil {
		_, _ = stream.Write([]byte{0x00, 0x00})
		return
	}

	// Write [resp_len:2 BE][resp bytes] back to agent.
	resp := respBuf[:n]
	respFrame := make([]byte, 2+len(resp))
	binary.BigEndian.PutUint16(respFrame[:2], uint16(len(resp)))
	copy(respFrame[2:], resp)
	_, _ = stream.Write(respFrame)
}
