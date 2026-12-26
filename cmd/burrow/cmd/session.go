package cmd

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
)

// sessionHTTPClient returns an HTTP client configured for the session commands.
// When using HTTPS with self-signed certs, TLS verification is skipped.
func sessionHTTPClient(useTLS bool) *http.Client {
	if useTLS {
		return &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
		}
	}
	return &http.Client{}
}

// sessionBaseURL constructs the base URL from address (or full URL) and TLS mode.
func sessionBaseURL(addr string, noTLS bool) string {
	trimmed := strings.TrimRight(strings.TrimSpace(addr), "/")
	if strings.HasPrefix(trimmed, "http://") || strings.HasPrefix(trimmed, "https://") {
		return trimmed
	}
	scheme := "https"
	if noTLS {
		scheme = "http"
	}
	return fmt.Sprintf("%s://%s", scheme, trimmed)
}

// newAuthRequest creates an HTTP request with the Authorization header set.
// Falls back to the BURROW_API_TOKEN environment variable when token is empty.
func newAuthRequest(method, reqURL string, body io.Reader, token string) (*http.Request, error) {
	req, err := http.NewRequest(method, reqURL, body)
	if err != nil {
		return nil, err
	}
	if token == "" {
		token = os.Getenv("BURROW_API_TOKEN")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req, nil
}

// doAuthGet performs an authenticated GET request.
func doAuthGet(client *http.Client, reqURL, token string) (*http.Response, error) {
	req, err := newAuthRequest(http.MethodGet, reqURL, nil, token)
	if err != nil {
		return nil, err
	}
	return client.Do(req)
}

var sessionCmd = &cobra.Command{
	Use:   "session",
	Short: "Manage agent sessions",
	Long: `View and interact with connected agent sessions.

These commands query the proxy server's session manager to display
connected agents, their tunnels, and routes.`,
}

var sessionListCmd = &cobra.Command{
	Use:   "list",
	Short: "List all active agent sessions",
	Long: `List all agents currently connected to the proxy server.

Example:
  burrow session list
  burrow session list --json
  burrow session list --webui 0.0.0.0:9099
  burrow session list --token <api-token>`,
	Run: func(cmd *cobra.Command, _ []string) {
		webuiAddr, _ := cmd.Flags().GetString("webui")
		token, _ := cmd.Flags().GetString("token")
		noTLS, _ := cmd.Flags().GetBool("no-tls")
		jsonOutput, _ := cmd.Flags().GetBool("json")

		client := sessionHTTPClient(!noTLS)
		baseURL := sessionBaseURL(webuiAddr, noTLS)
		apiURL := baseURL + "/api/sessions"

		resp, err := doAuthGet(client, apiURL, token)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] Failed to connect to server at %s: %v\n", webuiAddr, err)
			os.Exit(1)
		}
		defer resp.Body.Close()

		if resp.StatusCode == http.StatusUnauthorized {
			fmt.Fprintf(os.Stderr, "[!] Authentication failed (401). Check your --token value.\n")
			os.Exit(1)
		}

		var sessions []struct {
			ID        string   `json:"id"`
			Hostname  string   `json:"hostname"`
			OS        string   `json:"os"`
			IPs       []string `json:"ips"`
			Active    bool     `json:"active"`
			CreatedAt string   `json:"created_at"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&sessions); err != nil {
			fmt.Fprintf(os.Stderr, "[!] Failed to parse response: %v\n", err)
			os.Exit(1)
		}
		if jsonOutput {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(sessions)
			return
		}

		if len(sessions) == 0 {
			fmt.Println("[*] No active sessions")
			return
		}

		fmt.Println("[*] Active sessions:")
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tHostname\tOS\tIPs\tCreated")
		for _, s := range sessions {
			ips := strings.Join(s.IPs, ", ")
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", s.ID, s.Hostname, s.OS, ips, s.CreatedAt)
		}
		w.Flush()
	},
}

var sessionInfoCmd = &cobra.Command{
	Use:   "info [session-id]",
	Short: "Show details for an agent session",
	Long: `Display detailed information about a connected agent session including
hostname, OS, IP addresses, active tunnels, and routes.

Example:
  burrow session info abc123
  burrow session info abc123 --token <api-token>`,
	Args: cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		sessionID := args[0]
		webuiAddr, _ := cmd.Flags().GetString("webui")
		token, _ := cmd.Flags().GetString("token")
		noTLS, _ := cmd.Flags().GetBool("no-tls")

		client := sessionHTTPClient(!noTLS)
		baseURL := sessionBaseURL(webuiAddr, noTLS)

		resp, err := doAuthGet(client, baseURL+"/api/sessions/"+sessionID, token)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] Failed to connect: %v\n", err)
			os.Exit(1)
		}
		defer resp.Body.Close()

		if resp.StatusCode == http.StatusUnauthorized {
			fmt.Fprintf(os.Stderr, "[!] Authentication failed (401). Check your --token value.\n")
			os.Exit(1)
		}

		if resp.StatusCode == http.StatusNotFound {
			fmt.Fprintf(os.Stderr, "[!] Session %s not found\n", sessionID)
			os.Exit(1)
		}

		var sess struct {
			ID        string   `json:"id"`
			Hostname  string   `json:"hostname"`
			OS        string   `json:"os"`
			IPs       []string `json:"ips"`
			Active    bool     `json:"active"`
			CreatedAt string   `json:"created_at"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&sess); err != nil {
			fmt.Fprintf(os.Stderr, "[!] Failed to decode session info: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("[*] Session: %s\n", sess.ID)
		fmt.Printf("    Hostname:  %s\n", sess.Hostname)
		fmt.Printf("    OS:        %s\n", sess.OS)
		fmt.Printf("    IPs:       %s\n", strings.Join(sess.IPs, ", "))
		status := "inactive"
		if sess.Active {
			status = "active"
		}
		fmt.Printf("    Status:    %s\n", status)
		fmt.Printf("    Created:   %s\n", sess.CreatedAt)

		printSessionTunnels(client, baseURL, sessionID, token)
		printSessionRoutes(client, baseURL, sessionID, token)
	},
}

var sessionUseCmd = &cobra.Command{
	Use:   "use [session-id]",
	Short: "Select a session for interactive commands",
	Long: `Select an agent session for interactive tunnel and route management.

Commands available in the interactive shell:
  info                               Session details
  tunnels                            List tunnels
  routes                             List routes
  tunnel add <dir> <listen> <remote> Add a tunnel (dir: local|remote)
  tunnel rm <id>                     Remove a tunnel
  tunnel stop <id>                   Stop a tunnel (keep config)
  tunnel start <id>                  Restart a stopped tunnel
  route add <cidr>                   Add a route
  route rm <cidr>                    Remove a route
  tun start                          Start TUN interface (root required)
  tun stop                           Stop TUN interface
  tap start <cidr> [relay-ports]     Start TAP interface (root on both sides)
  tap stop                           Stop TAP interface
  socks5 start [listen]              Start SOCKS5 proxy (default 127.0.0.1:1080)
  socks5 stop                        Stop SOCKS5 proxy
  rsocks5 start [listen] [user pass] Start reverse SOCKS5 on agent (127.0.0.1:1080)
  rsocks5 stop                       Stop reverse SOCKS5
  exec <command>                     Execute a command on the agent
  download <remote> [local]          Download file from agent
  upload <local> <remote>            Upload file to agent
  label [<text>]                     Get or set session label
  scan <cidr> [ports]                Scan a subnet via the agent
  scan-results                       Show cached scan results
  sleep <seconds>                    Tell agent to sleep for N seconds
  upgrade <path>                     Push binary upgrade to agent
  kill                               Kill agent permanently (no reconnect)
  help                               Show available commands
  exit                               Exit interactive mode

Example:
  burrow session use abc123
  burrow session use abc123 --token <api-token>`,
	Args: cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		sessionID := args[0]
		webuiAddr, _ := cmd.Flags().GetString("webui")
		token, _ := cmd.Flags().GetString("token")
		noTLS, _ := cmd.Flags().GetBool("no-tls")

		client := sessionHTTPClient(!noTLS)
		baseURL := sessionBaseURL(webuiAddr, noTLS)

		resp, err := doAuthGet(client, baseURL+"/api/sessions/"+sessionID, token)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] Failed to connect: %v\n", err)
			os.Exit(1)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusUnauthorized {
			fmt.Fprintf(os.Stderr, "[!] Authentication failed (401). Check your --token value.\n")
			os.Exit(1)
		}
		if resp.StatusCode == http.StatusNotFound {
			fmt.Fprintf(os.Stderr, "[!] Session %s not found\n", sessionID)
			os.Exit(1)
		}

		fmt.Printf("[*] Session %s selected. Type 'help' for commands.\n", sessionID)
		scanner := bufio.NewScanner(os.Stdin)
		fmt.Print("burrow> ")
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				fmt.Print("burrow> ")
				continue
			}

			parts := strings.Fields(line)
			switch parts[0] {
			case "exit", "quit":
				return
			case "info":
				replInfo(client, baseURL, sessionID, token)
			case "tunnels":
				printSessionTunnels(client, baseURL, sessionID, token)
			case "routes":
				printSessionRoutes(client, baseURL, sessionID, token)
			case "tunnel":
				handleTunnelCmd(client, baseURL, sessionID, parts[1:], token)
			case "route":
				handleRouteCmd(client, baseURL, sessionID, parts[1:], token)
			case "tun":
				handleTunCmd(client, baseURL, sessionID, parts[1:], token)
			case "tap":
				handleTapCmd(client, baseURL, sessionID, parts[1:], token)
			case "socks5":
				handleSocks5Cmd(client, baseURL, sessionID, parts[1:], token)
			case "rsocks5":
				handleRSocks5Cmd(client, baseURL, sessionID, parts[1:], token)
			case "exec":
				if len(parts) < 2 {
					fmt.Fprintln(os.Stderr, "[!] Usage: exec <command>")
				} else {
					replExec(client, baseURL, sessionID, strings.Join(parts[1:], " "), token)
				}
			case "download":
				if len(parts) < 2 {
					fmt.Fprintln(os.Stderr, "[!] Usage: download <remote-path> [local-path]")
				} else {
					localPath := ""
					if len(parts) >= 3 {
						localPath = parts[2]
					}
					replDownload(client, baseURL, sessionID, parts[1], localPath, token)
				}
			case "upload":
				if len(parts) < 3 {
					fmt.Fprintln(os.Stderr, "[!] Usage: upload <local-path> <remote-path>")
				} else {
					replUpload(client, baseURL, sessionID, parts[1], parts[2], token)
				}
			case "label":
				if len(parts) < 2 {
					replGetLabel(client, baseURL, sessionID, token)
				} else {
					replSetLabel(client, baseURL, sessionID, strings.Join(parts[1:], " "), token)
				}
			case "scan":
				if len(parts) < 2 {
					fmt.Fprintln(os.Stderr, "[!] Usage: scan <cidr> [ports]")
				} else {
					ports := ""
					if len(parts) >= 3 {
						ports = parts[2]
					}
					replScan(client, baseURL, sessionID, parts[1], ports, token)
				}
			case "scan-results":
				replScanResults(client, baseURL, sessionID, token)
			case "kill":
				handleKillCmd(client, baseURL, sessionID, token)
			case "sleep":
				handleSleepCmd(client, baseURL, sessionID, parts[1:], token)
			case "upgrade":
				handleUpgradeCmd(client, baseURL, sessionID, parts[1:], token)
			case "help":
				fmt.Println("Commands:")
				fmt.Println("  info                               Session details")
				fmt.Println("  tunnels                            List tunnels")
				fmt.Println("  routes                             List routes")
				fmt.Println("  tunnel add <dir> <listen> <remote> Add tunnel")
				fmt.Println("  tunnel rm <id>                     Remove tunnel")
				fmt.Println("  tunnel stop <id>                   Stop a tunnel (keep config)")
				fmt.Println("  tunnel start <id>                  Restart a stopped tunnel")
				fmt.Println("  route add <cidr>                   Add a route")
				fmt.Println("  route rm <cidr>                    Remove a route")
				fmt.Println("  tun start                          Start TUN interface (root required)")
				fmt.Println("  tun stop                           Stop TUN interface")
				fmt.Println("  tap start <cidr> [relay-ports]     Start TAP interface (root required on both sides)")
				fmt.Println("  tap stop                           Stop TAP interface")
				fmt.Println("  socks5 start [listen]              Start SOCKS5 proxy (default: 127.0.0.1:1080)")
				fmt.Println("  socks5 stop                        Stop SOCKS5 proxy")
				fmt.Println("  rsocks5 start [listen] [user pass] Start reverse SOCKS5 on agent (default: 127.0.0.1:1080)")
				fmt.Println("  rsocks5 stop                       Stop reverse SOCKS5 proxy")
				fmt.Println("  exec <command>                     Execute a shell command on the agent")
				fmt.Println("  download <remote> [local]          Download file from agent")
				fmt.Println("  upload <local> <remote>            Upload file to agent")
				fmt.Println("  label [<text>]                     Get or set session label")
				fmt.Println("  scan <cidr> [ports]                Scan a subnet via the agent")
				fmt.Println("  scan-results                       Show cached scan results")
				fmt.Println("  sleep <seconds>                    Tell agent to sleep for N seconds")
				fmt.Println("  upgrade <path>                     Push binary upgrade to agent")
				fmt.Println("  kill                               Kill agent permanently (no reconnect)")
				fmt.Println("  exit                               Exit")
			default:
				fmt.Printf("Unknown command: %s (type 'help')\n", parts[0])
			}
			fmt.Print("burrow> ")
		}
	},
}

func init() {
	rootCmd.AddCommand(sessionCmd)
	sessionCmd.AddCommand(sessionListCmd)
	sessionCmd.AddCommand(sessionInfoCmd)
	sessionCmd.AddCommand(sessionUseCmd)
	sessionCmd.AddCommand(sessionUpgradeCmd)
	sessionCmd.AddCommand(sessionSleepCmd)
	sessionCmd.AddCommand(sessionRsocks5Cmd)
	sessionCmd.AddCommand(sessionExecCmd)
	sessionCmd.AddCommand(sessionDownloadCmd)
	sessionCmd.AddCommand(sessionUploadCmd)
	sessionCmd.AddCommand(sessionLabelCmd)

	sessionCmd.PersistentFlags().String("webui", "127.0.0.1:9099", "WebUI server address")
	sessionCmd.PersistentFlags().String("token", "", "API authentication token")
	sessionCmd.PersistentFlags().Bool("no-tls", false, "Use plain HTTP instead of HTTPS")
	sessionListCmd.Flags().Bool("json", false, "Output session list as JSON")
	sessionUpgradeCmd.Flags().String("binary", "", "Path to the binary to upgrade the agent with")
	sessionDownloadCmd.Flags().String("out", "", "Write downloaded file to this local path (default: stdout)")
	sessionRsocks5Cmd.Flags().String("username", "", "SOCKS5 username (required with password for non-loopback listeners)")
	sessionRsocks5Cmd.Flags().String("password", "", "SOCKS5 password (required with username for non-loopback listeners)")
}

func printSessionTunnels(client *http.Client, baseURL, sessionID, token string) {
	resp, err := doAuthGet(client, baseURL+"/api/sessions/"+sessionID+"/tunnels", token)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Failed to get tunnels: %v\n", err)
		return
	}
	defer resp.Body.Close()

	var tunnels []struct {
		ID         string `json:"id"`
		Direction  string `json:"direction"`
		ListenAddr string `json:"listen_addr"`
		RemoteAddr string `json:"remote_addr"`
		Protocol   string `json:"protocol"`
		Active     bool   `json:"active"`
		BytesIn    int64  `json:"bytes_in"`
		BytesOut   int64  `json:"bytes_out"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tunnels); err != nil {
		fmt.Fprintf(os.Stderr, "    Tunnels:   (decode error: %v)\n", err)
		return
	}

	if len(tunnels) == 0 {
		fmt.Println("    Tunnels:   (none)")
		return
	}
	fmt.Println("    Tunnels:")
	for _, t := range tunnels {
		status := "inactive"
		if t.Active {
			status = "active"
		}
		fmt.Printf("      [%s] %s %s -> %s (%s) [%s] %s\n",
			t.ID, t.Direction, t.ListenAddr, t.RemoteAddr, t.Protocol, status, humanBytes(t.BytesIn, t.BytesOut))
	}
}

func printSessionRoutes(client *http.Client, baseURL, sessionID, token string) {
	resp, err := doAuthGet(client, baseURL+"/api/sessions/"+sessionID+"/routes", token)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Failed to get routes: %v\n", err)
		return
	}
	defer resp.Body.Close()

	var routes []struct {
		CIDR   string `json:"cidr"`
		Active bool   `json:"active"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&routes); err != nil {
		fmt.Fprintf(os.Stderr, "    Routes:    (decode error: %v)\n", err)
		return
	}

	if len(routes) == 0 {
		fmt.Println("    Routes:    (none)")
		return
	}
	fmt.Println("    Routes:")
	for _, r := range routes {
		status := "inactive"
		if r.Active {
			status = "active"
		}
		fmt.Printf("      %s [%s]\n", r.CIDR, status)
	}
}

func replInfo(client *http.Client, baseURL, sessionID, token string) {
	resp, err := doAuthGet(client, baseURL+"/api/sessions/"+sessionID, token)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		return
	}
	defer resp.Body.Close()

	var sess struct {
		ID        string   `json:"id"`
		Hostname  string   `json:"hostname"`
		OS        string   `json:"os"`
		IPs       []string `json:"ips"`
		Active    bool     `json:"active"`
		CreatedAt string   `json:"created_at"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&sess); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Failed to decode session info: %v\n", err)
		return
	}

	fmt.Printf("  ID:        %s\n", sess.ID)
	fmt.Printf("  Hostname:  %s\n", sess.Hostname)
	fmt.Printf("  OS:        %s\n", sess.OS)
	fmt.Printf("  IPs:       %s\n", strings.Join(sess.IPs, ", "))
	fmt.Printf("  Created:   %s\n", sess.CreatedAt)
}

func handleTunnelCmd(client *http.Client, baseURL, sessionID string, args []string, token string) {
	if len(args) == 0 {
		fmt.Println("Usage: tunnel add <direction> <listen> <remote>  |  tunnel rm <id>")
		return
	}
	switch args[0] {
	case "add":
		if len(args) < 4 {
			fmt.Println("Usage: tunnel add <direction> <listen> <remote> [protocol]")
			return
		}
		proto := "tcp"
		if len(args) >= 5 {
			proto = args[4]
		}
		body := fmt.Sprintf(`{"direction":%q,"listen":%q,"remote":%q,"protocol":%q}`,
			args[1], args[2], args[3], proto)
		req, err := newAuthRequest(http.MethodPost,
			baseURL+"/api/sessions/"+sessionID+"/tunnels",
			strings.NewReader(body), token)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			respBody, _ := io.ReadAll(resp.Body)
			fmt.Fprintf(os.Stderr, "[!] Failed: %s\n", string(respBody))
			return
		}
		var result struct {
			ID string `json:"id"`
		}
		json.NewDecoder(resp.Body).Decode(&result)
		fmt.Printf("[+] Tunnel created: %s\n", result.ID)

	case "rm", "remove", "del":
		if len(args) < 2 {
			fmt.Println("Usage: tunnel rm <tunnel-id>")
			return
		}
		req, err := newAuthRequest(http.MethodDelete,
			baseURL+"/api/sessions/"+sessionID+"/tunnels/"+args[1], nil, token)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusNoContent {
			fmt.Printf("[-] Tunnel %s removed\n", args[1])
		} else {
			fmt.Fprintf(os.Stderr, "[!] Failed (status %d)\n", resp.StatusCode)
		}

	case "stop":
		if len(args) < 2 {
			fmt.Println("Usage: tunnel stop <tunnel-id>")
			return
		}
		req, err := newAuthRequest(http.MethodPost,
			baseURL+"/api/sessions/"+sessionID+"/tunnels/"+args[1]+"/stop", nil, token)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			fmt.Printf("[-] Tunnel %s stopped\n", args[1])
		} else {
			fmt.Fprintf(os.Stderr, "[!] Failed (status %d)\n", resp.StatusCode)
		}

	case "start":
		if len(args) < 2 {
			fmt.Println("Usage: tunnel start <tunnel-id>")
			return
		}
		req, err := newAuthRequest(http.MethodPost,
			baseURL+"/api/sessions/"+sessionID+"/tunnels/"+args[1]+"/start", nil, token)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			fmt.Printf("[+] Tunnel %s started\n", args[1])
		} else {
			fmt.Fprintf(os.Stderr, "[!] Failed (status %d)\n", resp.StatusCode)
		}

	default:
		fmt.Printf("Unknown tunnel subcommand: %s\n", args[0])
	}
}

func handleRouteCmd(client *http.Client, baseURL, sessionID string, args []string, token string) {
	if len(args) == 0 {
		fmt.Println("Usage: route add <cidr>  |  route rm <cidr>")
		return
	}
	switch args[0] {
	case "add":
		if len(args) < 2 {
			fmt.Println("Usage: route add <cidr>")
			return
		}
		body := fmt.Sprintf(`{"cidr":%q}`, args[1])
		req, err := newAuthRequest(http.MethodPost,
			baseURL+"/api/sessions/"+sessionID+"/routes",
			strings.NewReader(body), token)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			respBody, _ := io.ReadAll(resp.Body)
			fmt.Fprintf(os.Stderr, "[!] Failed: %s\n", string(respBody))
			return
		}
		fmt.Printf("[+] Route %s added\n", args[1])

	case "rm", "remove", "del":
		if len(args) < 2 {
			fmt.Println("Usage: route rm <cidr>")
			return
		}
		escaped := url.PathEscape(args[1])
		req, err := newAuthRequest(http.MethodDelete,
			baseURL+"/api/sessions/"+sessionID+"/routes/"+escaped, nil, token)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusNoContent {
			fmt.Printf("[-] Route %s removed\n", args[1])
		} else {
			fmt.Fprintf(os.Stderr, "[!] Failed (status %d)\n", resp.StatusCode)
		}

	default:
		fmt.Printf("Unknown route subcommand: %s\n", args[0])
	}
}

func handleTunCmd(client *http.Client, baseURL, sessionID string, args []string, token string) {
	if len(args) == 0 {
		fmt.Println("Usage: tun start | tun stop")
		return
	}
	switch args[0] {
	case "start":
		req, err := newAuthRequest(http.MethodPost, baseURL+"/api/sessions/"+sessionID+"/tun", nil, token)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			fmt.Fprintf(os.Stderr, "[!] TUN start failed: %s\n", string(body))
			return
		}
		var result map[string]string
		json.NewDecoder(resp.Body).Decode(&result)
		fmt.Printf("[+] TUN interface %s started (magic IP: %s)\n", result["interface"], result["magic_ip"])
		fmt.Println("[*] Routes added via 'route add' will auto-route through TUN")

	case "stop":
		req, err := newAuthRequest(http.MethodDelete, baseURL+"/api/sessions/"+sessionID+"/tun", nil, token)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			fmt.Println("[-] TUN interface stopped")
		} else {
			body, _ := io.ReadAll(resp.Body)
			fmt.Fprintf(os.Stderr, "[!] TUN stop failed: %s\n", string(body))
		}

	default:
		fmt.Printf("Unknown tun subcommand: %s\n", args[0])
	}
}

func handleTapCmd(client *http.Client, baseURL, sessionID string, args []string, token string) {
	if len(args) == 0 {
		fmt.Println("Usage: tap start <cidr> [relay-ports] | tap stop")
		fmt.Println("  cidr:        TAP IP address with CIDR (e.g. 10.10.10.200/24)")
		fmt.Println("  relay-ports: Comma-separated ports for inbound relay (e.g. 22,80,445)")
		return
	}
	switch args[0] {
	case "start":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "[!] CIDR required (e.g. 10.10.10.200/24)")
			return
		}
		cidr := args[1]
		body := map[string]interface{}{
			"cidr": cidr,
		}
		if len(args) >= 3 {
			ports := parseRelayPortsArg(args[2])
			if len(ports) > 0 {
				body["relay_ports"] = ports
			}
		}
		bodyJSON, err := json.Marshal(body)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		req, err := newAuthRequest(http.MethodPost, baseURL+"/api/sessions/"+sessionID+"/tap", strings.NewReader(string(bodyJSON)), token)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			respBody, _ := io.ReadAll(resp.Body)
			fmt.Fprintf(os.Stderr, "[!] TAP start failed: %s\n", string(respBody))
			return
		}
		fmt.Printf("[+] TAP interface started — %s assigned\n", cidr)

	case "stop":
		req, err := newAuthRequest(http.MethodDelete, baseURL+"/api/sessions/"+sessionID+"/tap", nil, token)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			fmt.Println("[-] TAP interface stopped")
		} else {
			respBody, _ := io.ReadAll(resp.Body)
			fmt.Fprintf(os.Stderr, "[!] TAP stop failed: %s\n", string(respBody))
		}

	default:
		fmt.Printf("Unknown tap subcommand: %s\n", args[0])
	}
}

func parseRelayPortsArg(s string) []map[string]interface{} {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	var ports []map[string]interface{}
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if parts := strings.SplitN(p, ":", 2); len(parts) == 2 {
			listen, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
			forward, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err1 != nil || err2 != nil {
				continue
			}
			ports = append(ports, map[string]interface{}{
				"listen":   listen,
				"forward": forward,
			})
		} else {
			port, err := strconv.Atoi(strings.TrimSpace(p))
			if err != nil {
				continue
			}
			ports = append(ports, map[string]interface{}{
				"listen":   port,
				"forward": port,
			})
		}
	}
	return ports
}

func handleSocks5Cmd(client *http.Client, baseURL, sessionID string, args []string, token string) {
	if len(args) == 0 {
		fmt.Println("Usage: socks5 start [listen] | socks5 stop")
		fmt.Println("  listen: SOCKS5 listen address (default: 127.0.0.1:1080)")
		return
	}
	switch args[0] {
	case "start":
		listen := "127.0.0.1:1080"
		if len(args) >= 2 {
			listen = args[1]
		}
		body := fmt.Sprintf(`{"listen":%q}`, listen)
		req, err := newAuthRequest(http.MethodPost, baseURL+"/api/sessions/"+sessionID+"/socks5", strings.NewReader(body), token)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
			respBody, _ := io.ReadAll(resp.Body)
			fmt.Fprintf(os.Stderr, "[!] SOCKS5 start failed: %s\n", string(respBody))
			return
		}
		var result map[string]string
		json.NewDecoder(resp.Body).Decode(&result)
		addr := result["listen"]
		if addr == "" {
			addr = listen
		}
		fmt.Printf("[+] SOCKS5 proxy started on %s\n", addr)

	case "stop":
		req, err := newAuthRequest(http.MethodDelete, baseURL+"/api/sessions/"+sessionID+"/socks5", nil, token)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			fmt.Println("[-] SOCKS5 proxy stopped")
		} else {
			respBody, _ := io.ReadAll(resp.Body)
			fmt.Fprintf(os.Stderr, "[!] SOCKS5 stop failed: %s\n", string(respBody))
		}

	default:
		fmt.Printf("Unknown socks5 subcommand: %s\n", args[0])
	}
}

func handleRSocks5Cmd(client *http.Client, baseURL, sessionID string, args []string, token string) {
	if len(args) == 0 {
		fmt.Println("Usage: rsocks5 start [listen] [username password] | rsocks5 stop")
		fmt.Println("  listen: Reverse SOCKS5 listen address (default: 127.0.0.1:1080)")
		fmt.Println("  username/password: required for non-loopback listeners")
		return
	}
	switch args[0] {
	case "start":
		listen := "127.0.0.1:1080"
		if len(args) >= 2 {
			listen = args[1]
		}
		username, password := "", ""
		if len(args) >= 3 {
			username = args[2]
		}
		if len(args) >= 4 {
			password = args[3]
		}
		body, _ := json.Marshal(map[string]string{"listen": listen, "username": username, "password": password})
		req, err := newAuthRequest(http.MethodPost, baseURL+"/api/sessions/"+sessionID+"/rsocks5", bytes.NewReader(body), token)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
			respBody, _ := io.ReadAll(resp.Body)
			fmt.Fprintf(os.Stderr, "[!] Reverse SOCKS5 start failed: %s\n", string(respBody))
			return
		}
		var result map[string]string
		json.NewDecoder(resp.Body).Decode(&result)
		addr := result["listen"]
		if addr == "" {
			addr = listen
		}
		fmt.Printf("[+] Reverse SOCKS5 started on agent at %s\n", addr)

	case "stop":
		req, err := newAuthRequest(http.MethodDelete, baseURL+"/api/sessions/"+sessionID+"/rsocks5", nil, token)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			fmt.Println("[-] Reverse SOCKS5 proxy stopped")
		} else {
			respBody, _ := io.ReadAll(resp.Body)
			fmt.Fprintf(os.Stderr, "[!] Reverse SOCKS5 stop failed: %s\n", string(respBody))
		}

	default:
		fmt.Printf("Unknown rsocks5 subcommand: %s\n", args[0])
	}
}

// handleKillCmd permanently kills the agent (MsgDie + teardown). The agent will not reconnect.
func handleKillCmd(client *http.Client, baseURL, sessionID string, token string) {
	fmt.Printf("[!] Kill agent %s permanently (no reconnect)? (y/N): ", sessionID)
	var confirm string
	fmt.Scanln(&confirm)
	if strings.ToLower(confirm) != "y" && strings.ToLower(confirm) != "yes" {
		fmt.Println("Aborted.")
		return
	}
	req, err := newAuthRequest(http.MethodPost, baseURL+"/api/sessions/"+sessionID+"/kill", nil, token)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		return
	}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		fmt.Printf("[-] Agent %s killed (will not reconnect)\n", sessionID)
	} else {
		respBody, _ := io.ReadAll(resp.Body)
		fmt.Fprintf(os.Stderr, "[!] Kill failed: %s\n", string(respBody))
	}
}

func replExec(client *http.Client, baseURL, sessionID, command, token string) {
	payload, _ := json.Marshal(map[string]string{"command": command})
	req, err := newAuthRequest(http.MethodPost, baseURL+"/api/sessions/"+sessionID+"/exec", bytes.NewReader(payload), token)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Exec failed: %v\n", err)
		return
	}
	defer resp.Body.Close()
	var result map[string]string
	json.NewDecoder(resp.Body).Decode(&result)
	if output := result["output"]; output != "" {
		fmt.Print(output)
		if !strings.HasSuffix(output, "\n") {
			fmt.Println()
		}
	}
	if errMsg := result["error"]; errMsg != "" {
		fmt.Fprintf(os.Stderr, "[!] %s\n", errMsg)
	}
}

func replDownload(client *http.Client, baseURL, sessionID, remotePath, localPath, token string) {
	payload, _ := json.Marshal(map[string]string{"file_path": remotePath})
	req, err := newAuthRequest(http.MethodPost, baseURL+"/api/sessions/"+sessionID+"/download", bytes.NewReader(payload), token)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Download failed: %v\n", err)
		return
	}
	defer resp.Body.Close()
	var result struct {
		Data  []byte `json:"data"`
		Error string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Decode failed: %v\n", err)
		return
	}
	if result.Error != "" {
		fmt.Fprintf(os.Stderr, "[!] %s\n", result.Error)
		return
	}
	if localPath != "" {
		if err := os.WriteFile(localPath, result.Data, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "[!] Write failed: %v\n", err)
			return
		}
		fmt.Printf("[+] %d bytes → %s\n", len(result.Data), localPath)
	} else {
		fmt.Printf("[+] %d bytes (use download <remote> <local> to save)\n", len(result.Data))
	}
}

func replUpload(client *http.Client, baseURL, sessionID, localPath, remotePath, token string) {
	data, err := os.ReadFile(localPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Read failed: %v\n", err)
		return
	}
	payload, _ := json.Marshal(map[string]interface{}{"file_path": remotePath, "data": data})
	req, err := newAuthRequest(http.MethodPost, baseURL+"/api/sessions/"+sessionID+"/upload", bytes.NewReader(payload), token)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Upload failed: %v\n", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		var result struct {
			Size  int64  `json:"size"`
			Error string `json:"error"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&result); err == nil && result.Error != "" {
			fmt.Fprintf(os.Stderr, "[!] Upload failed: %s\n", result.Error)
			return
		}
		fmt.Printf("[+] Uploaded %s → %s (%d bytes)\n", localPath, remotePath, len(data))
	} else {
		body, _ := io.ReadAll(resp.Body)
		fmt.Fprintf(os.Stderr, "[!] Upload failed: %s\n", string(body))
	}
}

func replGetLabel(client *http.Client, baseURL, sessionID, token string) {
	resp, err := doAuthGet(client, baseURL+"/api/sessions/"+sessionID+"/label", token)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		return
	}
	defer resp.Body.Close()
	var result map[string]string
	json.NewDecoder(resp.Body).Decode(&result)
	fmt.Printf("[*] Label: %q\n", result["label"])
}

func replSetLabel(client *http.Client, baseURL, sessionID, label, token string) {
	payload, _ := json.Marshal(map[string]string{"label": label})
	req, err := newAuthRequest(http.MethodPut, baseURL+"/api/sessions/"+sessionID+"/label", bytes.NewReader(payload), token)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Label failed: %v\n", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		fmt.Printf("[+] Label set to %q\n", label)
	} else {
		body, _ := io.ReadAll(resp.Body)
		fmt.Fprintf(os.Stderr, "[!] Failed: %s\n", string(body))
	}
}

func replScan(client *http.Client, baseURL, sessionID, cidr, ports, token string) {
	body := map[string]string{"cidr": cidr}
	if ports != "" {
		body["ports"] = ports
	}
	payload, _ := json.Marshal(body)
	req, err := newAuthRequest(http.MethodPost, baseURL+"/api/sessions/"+sessionID+"/scan", bytes.NewReader(payload), token)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	fmt.Printf("[*] Scanning %s...\n", cidr)
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Scan failed: %v\n", err)
		return
	}
	defer resp.Body.Close()
	var targets []struct {
		IP        string `json:"ip"`
		OpenPorts []int  `json:"open_ports"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&targets); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Decode failed: %v\n", err)
		return
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "IP\tPORTS")
	for _, t := range targets {
		portStrs := make([]string, len(t.OpenPorts))
		for i, p := range t.OpenPorts {
			portStrs[i] = fmt.Sprintf("%d", p)
		}
		fmt.Fprintf(tw, "%s\t%s\n", t.IP, strings.Join(portStrs, ","))
	}
	tw.Flush()
}

func replScanResults(client *http.Client, baseURL, sessionID, token string) {
	resp, err := doAuthGet(client, baseURL+"/api/sessions/"+sessionID+"/scan", token)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		return
	}
	defer resp.Body.Close()
	var targets []struct {
		IP        string `json:"ip"`
		OpenPorts []int  `json:"open_ports"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&targets); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Decode failed: %v\n", err)
		return
	}
	if len(targets) == 0 {
		fmt.Println("[*] No scan results cached.")
		return
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "IP\tPORTS")
	for _, t := range targets {
		portStrs := make([]string, len(t.OpenPorts))
		for i, p := range t.OpenPorts {
			portStrs[i] = fmt.Sprintf("%d", p)
		}
		fmt.Fprintf(tw, "%s\t%s\n", t.IP, strings.Join(portStrs, ","))
	}
	tw.Flush()
}

func handleSleepCmd(client *http.Client, baseURL, sessionID string, args []string, token string) {
	if len(args) == 0 {
		fmt.Fprintf(os.Stderr, "[!] Usage: sleep <seconds>\n")
		return
	}
	seconds, err := strconv.Atoi(args[0])
	if err != nil || seconds <= 0 {
		fmt.Fprintf(os.Stderr, "[!] Seconds must be a positive integer\n")
		return
	}
	payload, _ := json.Marshal(map[string]interface{}{
		"seconds": seconds,
	})
	req, err := newAuthRequest(http.MethodPost, baseURL+"/api/sessions/"+sessionID+"/sleep", bytes.NewReader(payload), token)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Sleep failed: %v\n", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		fmt.Printf("[+] Sleep command sent: %s will sleep for %d seconds\n", sessionID, seconds)
	} else {
		respBody, _ := io.ReadAll(resp.Body)
		fmt.Fprintf(os.Stderr, "[!] Sleep failed: %s\n", string(respBody))
	}
}

func handleUpgradeCmd(client *http.Client, baseURL, sessionID string, args []string, token string) {
	if len(args) == 0 {
		fmt.Fprintf(os.Stderr, "[!] Usage: upgrade <path-to-binary>\n")
		return
	}
	binaryPath := args[0]
	data, err := os.ReadFile(binaryPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Failed to read %s: %v\n", binaryPath, err)
		return
	}
	payload, _ := json.Marshal(map[string]interface{}{
		"binary": data,
	})
	req, err := newAuthRequest(http.MethodPost, baseURL+"/api/sessions/"+sessionID+"/upgrade", bytes.NewReader(payload), token)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Upgrade failed: %v\n", err)
		return
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == http.StatusOK {
		fmt.Printf("[+] Upgrade sent to session %s (%d bytes)\n", sessionID, len(data))
	} else {
		fmt.Fprintf(os.Stderr, "[!] Upgrade failed: %s\n", string(respBody))
	}
}

func humanBytes(bytesIn, bytesOut int64) string {
	const (
		KB = 1024
		MB = KB * 1024
		GB = MB * 1024
	)
	total := bytesIn + bytesOut
	switch {
	case total >= GB:
		return fmt.Sprintf("%.1fGB", float64(total)/float64(GB))
	case total >= MB:
		return fmt.Sprintf("%.1fMB", float64(total)/float64(MB))
	case total >= KB:
		return fmt.Sprintf("%.1fKB", float64(total)/float64(KB))
	default:
		return fmt.Sprintf("%dB", total)
	}
}

var sessionUpgradeCmd = &cobra.Command{
	Use:   "upgrade <session-id> --binary <path>",
	Short: "Push a binary upgrade to an agent",
	Long:  "Upload a new binary to the agent for in-place upgrade. On Linux the agent uses memfd_create for fileless execution.",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		sessionID := args[0]
		binaryPath, _ := cmd.Flags().GetString("binary")
		if binaryPath == "" {
			fmt.Fprintf(os.Stderr, "[!] --binary flag is required\n")
			os.Exit(1)
		}

		data, err := os.ReadFile(binaryPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] Failed to read %s: %v\n", binaryPath, err)
			os.Exit(1)
		}

		webuiAddr, _ := cmd.Flags().GetString("webui")
		token, _ := cmd.Flags().GetString("token")
		noTLS, _ := cmd.Flags().GetBool("no-tls")
		baseURL := sessionBaseURL(webuiAddr, noTLS)
		client := sessionHTTPClient(!noTLS)

		payload, _ := json.Marshal(map[string]interface{}{
			"binary": data,
		})
		req, err := newAuthRequest(http.MethodPost, baseURL+"/api/sessions/"+sessionID+"/upgrade", bytes.NewReader(payload), token)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			os.Exit(1)
		}
		req.Header.Set("Content-Type", "application/json")

		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] Upgrade failed: %v\n", err)
			os.Exit(1)
		}
		defer resp.Body.Close()

		respBody, _ := io.ReadAll(resp.Body)
		if resp.StatusCode == http.StatusOK {
			fmt.Printf("[+] Upgrade sent to session %s (%d bytes)\n", sessionID, len(data))
		} else {
			fmt.Fprintf(os.Stderr, "[!] Upgrade failed: %s\n", string(respBody))
			os.Exit(1)
		}
	},
}

var sessionSleepCmd = &cobra.Command{
	Use:   "sleep <session-id> <seconds>",
	Short: "Tell an agent to sleep for N seconds",
	Long:  "Send a sleep command to a connected agent. The agent will disconnect and reconnect after the specified duration.",
	Args:  cobra.ExactArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		sessionID := args[0]
		seconds, err := strconv.Atoi(args[1])
		if err != nil || seconds <= 0 {
			fmt.Fprintf(os.Stderr, "[!] Seconds must be a positive integer\n")
			os.Exit(1)
		}

		webuiAddr, _ := cmd.Flags().GetString("webui")
		token, _ := cmd.Flags().GetString("token")
		noTLS, _ := cmd.Flags().GetBool("no-tls")
		baseURL := sessionBaseURL(webuiAddr, noTLS)
		client := sessionHTTPClient(!noTLS)

		payload, _ := json.Marshal(map[string]interface{}{
			"seconds": seconds,
		})
		req, err := newAuthRequest(http.MethodPost, baseURL+"/api/sessions/"+sessionID+"/sleep", bytes.NewReader(payload), token)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			os.Exit(1)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] Sleep failed: %v\n", err)
			os.Exit(1)
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			fmt.Printf("[+] Sleep command sent: %s will sleep for %d seconds\n", sessionID, seconds)
		} else {
			respBody, _ := io.ReadAll(resp.Body)
			fmt.Fprintf(os.Stderr, "[!] Sleep failed: %s\n", string(respBody))
			os.Exit(1)
		}
	},
}

var sessionRsocks5Cmd = &cobra.Command{
	Use:   "rsocks5 <start|stop> <session-id> [listen]",
	Short: "Start or stop reverse SOCKS5 on an agent",
	Long:  "Start a reverse SOCKS5 proxy on the agent, or stop an existing one. Non-loopback listeners require --username and --password.",
	Args:  cobra.MinimumNArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		action := args[0]
		sessionID := args[1]

		webuiAddr, _ := cmd.Flags().GetString("webui")
		token, _ := cmd.Flags().GetString("token")
		noTLS, _ := cmd.Flags().GetBool("no-tls")
		baseURL := sessionBaseURL(webuiAddr, noTLS)
		client := sessionHTTPClient(!noTLS)

		switch action {
		case "start":
			listen := "127.0.0.1:1080"
			if len(args) >= 3 {
				listen = args[2]
			}
			username, _ := cmd.Flags().GetString("username")
			password, _ := cmd.Flags().GetString("password")
			body, _ := json.Marshal(map[string]string{"listen": listen, "username": username, "password": password})
			req, err := newAuthRequest(http.MethodPost, baseURL+"/api/sessions/"+sessionID+"/rsocks5", bytes.NewReader(body), token)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[!] %v\n", err)
				os.Exit(1)
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := client.Do(req)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[!] Reverse SOCKS5 start failed: %v\n", err)
				os.Exit(1)
			}
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated {
				var result map[string]string
				json.NewDecoder(resp.Body).Decode(&result)
				addr := result["listen"]
				if addr == "" {
					addr = listen
				}
				fmt.Printf("[+] Reverse SOCKS5 started on agent at %s\n", addr)
			} else {
				respBody, _ := io.ReadAll(resp.Body)
				fmt.Fprintf(os.Stderr, "[!] Reverse SOCKS5 start failed: %s\n", string(respBody))
				os.Exit(1)
			}

		case "stop":
			req, err := newAuthRequest(http.MethodDelete, baseURL+"/api/sessions/"+sessionID+"/rsocks5", nil, token)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[!] %v\n", err)
				os.Exit(1)
			}
			resp, err := client.Do(req)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[!] Reverse SOCKS5 stop failed: %v\n", err)
				os.Exit(1)
			}
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				fmt.Println("[-] Reverse SOCKS5 proxy stopped")
			} else {
				respBody, _ := io.ReadAll(resp.Body)
				fmt.Fprintf(os.Stderr, "[!] Reverse SOCKS5 stop failed: %s\n", string(respBody))
				os.Exit(1)
			}

		default:
			fmt.Fprintf(os.Stderr, "[!] Unknown action: %s (use start or stop)\n", action)
			os.Exit(1)
		}
	},
}

var sessionExecCmd = &cobra.Command{
	Use:   "exec <session-id> <command>",
	Short: "Execute a command on an agent",
	Long:  "Send a shell command to an agent and print the output.",
	Args:  cobra.MinimumNArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		sessionID := args[0]
		command := strings.Join(args[1:], " ")
		webuiAddr, _ := cmd.Flags().GetString("webui")
		token, _ := cmd.Flags().GetString("token")
		noTLS, _ := cmd.Flags().GetBool("no-tls")
		baseURL := sessionBaseURL(webuiAddr, noTLS)
		client := sessionHTTPClient(!noTLS)
		payload, _ := json.Marshal(map[string]string{"command": command})
		req, err := newAuthRequest(http.MethodPost, baseURL+"/api/sessions/"+sessionID+"/exec", bytes.NewReader(payload), token)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			os.Exit(1)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] Exec failed: %v\n", err)
			os.Exit(1)
		}
		defer resp.Body.Close()
		var result map[string]string
		json.NewDecoder(resp.Body).Decode(&result)
		if output := result["output"]; output != "" {
			fmt.Print(output)
		}
		if errMsg := result["error"]; errMsg != "" {
			fmt.Fprintf(os.Stderr, "[!] Error: %s\n", errMsg)
		}
	},
}

var sessionDownloadCmd = &cobra.Command{
	Use:   "download <session-id> <remote-path>",
	Short: "Download a file from an agent",
	Long:  "Download a file from the agent and write it to stdout or a local file.",
	Args:  cobra.ExactArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		sessionID := args[0]
		remotePath := args[1]
		outPath, _ := cmd.Flags().GetString("out")
		webuiAddr, _ := cmd.Flags().GetString("webui")
		token, _ := cmd.Flags().GetString("token")
		noTLS, _ := cmd.Flags().GetBool("no-tls")
		baseURL := sessionBaseURL(webuiAddr, noTLS)
		client := sessionHTTPClient(!noTLS)
		payload, _ := json.Marshal(map[string]string{"file_path": remotePath})
		req, err := newAuthRequest(http.MethodPost, baseURL+"/api/sessions/"+sessionID+"/download", bytes.NewReader(payload), token)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			os.Exit(1)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] Download failed: %v\n", err)
			os.Exit(1)
		}
		defer resp.Body.Close()
		var result struct {
			Data  []byte `json:"data"`
			Error string `json:"error"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
			fmt.Fprintf(os.Stderr, "[!] Decode failed: %v\n", err)
			os.Exit(1)
		}
		if result.Error != "" {
			fmt.Fprintf(os.Stderr, "[!] %s\n", result.Error)
			os.Exit(1)
		}
		if outPath != "" {
			if err := os.WriteFile(outPath, result.Data, 0644); err != nil {
				fmt.Fprintf(os.Stderr, "[!] Write failed: %v\n", err)
				os.Exit(1)
			}
			fmt.Printf("[+] Downloaded %d bytes to %s\n", len(result.Data), outPath)
		} else {
			os.Stdout.Write(result.Data)
		}
	},
}

var sessionUploadCmd = &cobra.Command{
	Use:   "upload <session-id> <local-path> <remote-path>",
	Short: "Upload a file to an agent",
	Long:  "Read a local file and upload it to the specified path on the agent.",
	Args:  cobra.ExactArgs(3),
	Run: func(cmd *cobra.Command, args []string) {
		sessionID := args[0]
		localPath := args[1]
		remotePath := args[2]
		data, err := os.ReadFile(localPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] Read failed: %v\n", err)
			os.Exit(1)
		}
		webuiAddr, _ := cmd.Flags().GetString("webui")
		token, _ := cmd.Flags().GetString("token")
		noTLS, _ := cmd.Flags().GetBool("no-tls")
		baseURL := sessionBaseURL(webuiAddr, noTLS)
		client := sessionHTTPClient(!noTLS)
		payload, _ := json.Marshal(map[string]interface{}{"file_path": remotePath, "data": data})
		req, err := newAuthRequest(http.MethodPost, baseURL+"/api/sessions/"+sessionID+"/upload", bytes.NewReader(payload), token)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			os.Exit(1)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] Upload failed: %v\n", err)
			os.Exit(1)
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			var result struct {
				Size  int64  `json:"size"`
				Error string `json:"error"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&result); err == nil && result.Error != "" {
				fmt.Fprintf(os.Stderr, "[!] Upload failed: %s\n", result.Error)
				os.Exit(1)
			}
			fmt.Printf("[+] Uploaded %s (%d bytes) to %s on agent\n", localPath, len(data), remotePath)
		} else {
			body, _ := io.ReadAll(resp.Body)
			fmt.Fprintf(os.Stderr, "[!] Upload failed: %s\n", string(body))
			os.Exit(1)
		}
	},
}

var sessionLabelCmd = &cobra.Command{
	Use:   "label <session-id> [label]",
	Short: "Get or set a session label",
	Long:  "Get the current label for a session, or set a new one. Omit label argument to clear.",
	Args:  cobra.RangeArgs(1, 2),
	Run: func(cmd *cobra.Command, args []string) {
		sessionID := args[0]
		webuiAddr, _ := cmd.Flags().GetString("webui")
		token, _ := cmd.Flags().GetString("token")
		noTLS, _ := cmd.Flags().GetBool("no-tls")
		baseURL := sessionBaseURL(webuiAddr, noTLS)
		client := sessionHTTPClient(!noTLS)
		if len(args) == 1 {
			resp, err := doAuthGet(client, baseURL+"/api/sessions/"+sessionID+"/label", token)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[!] %v\n", err)
				os.Exit(1)
			}
			defer resp.Body.Close()
			var result map[string]string
			json.NewDecoder(resp.Body).Decode(&result)
			fmt.Printf("[*] Label: %q\n", result["label"])
			return
		}
		label := args[1]
		payload, _ := json.Marshal(map[string]string{"label": label})
		req, err := newAuthRequest(http.MethodPut, baseURL+"/api/sessions/"+sessionID+"/label", bytes.NewReader(payload), token)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			os.Exit(1)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] Label failed: %v\n", err)
			os.Exit(1)
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			if label == "" {
				fmt.Printf("[-] Label cleared on session %s\n", sessionID)
			} else {
				fmt.Printf("[+] Label set to %q on session %s\n", label, sessionID)
			}
		} else {
			body, _ := io.ReadAll(resp.Body)
			fmt.Fprintf(os.Stderr, "[!] Failed: %s\n", string(body))
			os.Exit(1)
		}
	},
}
