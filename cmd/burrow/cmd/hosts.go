package cmd

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

var hostsCmd = &cobra.Command{
	Use:   "hosts <session-id>",
	Short: "Discover hosts on the target network via agent scan",
	Long: `Scan a subnet through a connected agent and output hosts-file format.
Each line: IP_ADDRESS HOSTNAME

By default, outputs to stdout only — never writes to /etc/hosts automatically.

Use --apply to write entries to /etc/hosts (requires confirmation unless --yes is set).
Use --apply-dry-run to see what would be written without writing.`,
	Example: `  burrow session hosts abc123 --subnet 10.0.0.0/24
  burrow session hosts abc123 --subnet 10.0.0.0/24 --apply-dry-run
  burrow session hosts abc123 --subnet 10.0.0.0/24 --apply`,
	Run: runHosts,
}

func init() {
	sessionCmd.AddCommand(hostsCmd)
	hostsCmd.Flags().String("subnet", "", "Subnet to scan (CIDR notation, e.g. 10.0.0.0/24)")
	hostsCmd.Flags().String("ports", "22,80,445,3389", "Ports to scan for service detection")
	hostsCmd.Flags().Bool("apply", false, "Write discovered hosts to /etc/hosts (prompts for confirmation)")
	hostsCmd.Flags().BoolP("yes", "y", false, "Skip confirmation prompt when using --apply")
	hostsCmd.Flags().Bool("apply-dry-run", false, "Show what would be written to /etc/hosts without writing")
}

type scanTarget struct {
	IP             string   `json:"ip"`
	OpenPorts      []int    `json:"open_ports"`
	Services       []string `json:"services"`
	ServiceDetails []struct {
		Port    int    `json:"port"`
		Service string `json:"service"`
		Banner  string `json:"banner"`
	} `json:"service_details"`
	Pivotable bool `json:"pivotable"`
}

type hostEntry struct {
	IP       string
	Hostname string
}

func runHosts(cmd *cobra.Command, args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "[!] Session ID required")
		os.Exit(1)
	}
	sessionID := args[0]

	subnet, _ := cmd.Flags().GetString("subnet")
	if subnet == "" {
		fmt.Fprintln(os.Stderr, "[!] --subnet is required (e.g. 10.0.0.0/24)")
		os.Exit(1)
	}

	apply, _ := cmd.Flags().GetBool("apply")
	dryRun, _ := cmd.Flags().GetBool("apply-dry-run")
	ports, _ := cmd.Flags().GetString("ports")

	webuiAddr, _ := cmd.Flags().GetString("webui")
	token, _ := cmd.Flags().GetString("token")
	noTLS, _ := cmd.Flags().GetBool("no-tls")

	baseURL := sessionBaseURL(webuiAddr, noTLS)

	scanReq := struct {
		CIDR  string `json:"cidr"`
		Ports string `json:"ports"`
	}{
		CIDR:  subnet,
		Ports: ports,
	}
	reqBody, _ := json.Marshal(scanReq)

	reqURL := fmt.Sprintf("%s/api/sessions/%s/scan", baseURL, sessionID)
	req, err := newAuthRequest(http.MethodPost, reqURL, bytes.NewReader(reqBody), token)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Failed to create request: %v\n", err)
		os.Exit(1)
	}
	req.Header.Set("Content-Type", "application/json")

	client := sessionHTTPClient(!noTLS)

	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Scan request failed: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		var errResp struct {
			Error string `json:"error"`
		}
		json.NewDecoder(resp.Body).Decode(&errResp)
		fmt.Fprintf(os.Stderr, "[!] Scan failed (HTTP %d): %s\n", resp.StatusCode, errResp.Error)
		os.Exit(1)
	}

	var targets []scanTarget
	if err := json.NewDecoder(resp.Body).Decode(&targets); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Failed to parse scan results: %v\n", err)
		os.Exit(1)
	}

	if len(targets) == 0 {
		fmt.Fprintln(os.Stderr, "[*] No hosts found")
		return
	}

	var entries []hostEntry
	for _, t := range targets {
		hostname := ""
		names, _ := net.LookupAddr(t.IP)
		if len(names) > 0 {
			hostname = strings.TrimSuffix(names[0], ".")
		}
		if hostname == "" {
			hostname = fmt.Sprintf("host-%s", strings.ReplaceAll(t.IP, ".", "-"))
		}
		entries = append(entries, hostEntry{IP: t.IP, Hostname: hostname})
		fmt.Printf("%s\t%s\n", t.IP, hostname)
	}

	if dryRun {
		fmt.Fprintln(os.Stderr, "\n--- Dry run: would write the following to /etc/hosts ---")
		for _, e := range entries {
			fmt.Fprintf(os.Stderr, "%s\t%s\t# burrow\n", e.IP, e.Hostname)
		}
		return
	}

	if apply {
		skipConfirm, _ := cmd.Flags().GetBool("yes")
		if !skipConfirm {
			fmt.Fprintf(os.Stderr, "\nWrite %d entries to /etc/hosts? [y/N]: ", len(entries))
			answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			answer = strings.ToLower(strings.TrimSpace(answer))
			if answer != "y" && answer != "yes" {
				fmt.Fprintln(os.Stderr, "[*] Aborted — /etc/hosts not modified.")
				return
			}
		}
		if err := removeBurrowEntries(); err != nil {
			fmt.Fprintf(os.Stderr, "[!] Failed to clean old entries: %v\n", err)
		}
		if err := writeHostsFile(entries); err != nil {
			fmt.Fprintf(os.Stderr, "[!] Failed to write /etc/hosts: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "[+] Wrote %d entries to /etc/hosts\n", len(entries))
	}
}

func writeHostsFile(entries []hostEntry) error {
	f, err := os.OpenFile("/etc/hosts", os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("open /etc/hosts: %w", err)
	}

	for _, e := range entries {
		if net.ParseIP(e.IP) == nil {
			continue
		}
		if e.Hostname == "" || strings.ContainsAny(e.Hostname, " \t\r\n#") {
			continue
		}
		line := fmt.Sprintf("%s\t%s\t# burrow\n", e.IP, e.Hostname)
		if _, err := f.WriteString(line); err != nil {
			f.Close()
			return fmt.Errorf("write /etc/hosts: %w", err)
		}
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close /etc/hosts: %w", err)
	}
	return nil
}

func removeBurrowEntries() error {
	data, err := os.ReadFile("/etc/hosts")
	if err != nil {
		return fmt.Errorf("read /etc/hosts: %w", err)
	}
	var lines []string
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.Contains(line, "# burrow") {
			lines = append(lines, line)
		}
	}
	return os.WriteFile("/etc/hosts", []byte(strings.Join(lines, "\n")), 0644)
}