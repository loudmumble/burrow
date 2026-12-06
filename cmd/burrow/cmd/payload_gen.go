package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/loudmumble/burrow/internal/payload"
	"github.com/loudmumble/burrow/internal/web"
	"github.com/spf13/cobra"
)

var payloadCmd = &cobra.Command{
	Use:   "payload",
	Short: "Payload generation commands",
}

var payloadGenCmd = &cobra.Command{
	Use:   "gen",
	Short: "Generate a mTLS-authenticated agent binary",
	Long: `Compile a stager binary with embedded mTLS certificates, server address,
and transport settings. Each invocation produces a unique binary with a
freshly signed agent certificate (72h default validity) and XOR-encoded
credentials for AV/EDR evasion.

Requires Go toolchain in PATH. Garble (garble build) is used automatically
if installed, otherwise falls back to go build -trimpath.

The server CA is loaded from ~/.burrow/ca.pem (generated on first run of
burrow server or burrow payload gen). Agent certs are signed fresh per payload.

Running this command automatically enables mTLS on the server's listener for
the target port — no server flags needed.`,
	Example: `  burrow payload gen --server 10.10.10.1:11601 --os linux --arch amd64
  burrow payload gen --server 10.10.10.1:443 --transport ws --os windows --arch amd64 --expiry 24h
  burrow payload gen --server 10.10.10.1:11601 --os linux --arch arm64`,
	Run: runPayloadGen,
}

func init() {
	rootCmd.AddCommand(payloadCmd)
	payloadCmd.AddCommand(payloadGenCmd)

	payloadGenCmd.Flags().StringP("server", "s", "", "Server address (required), e.g. 10.10.10.1:11601")
	payloadGenCmd.Flags().StringP("transport", "t", "raw", "Transport protocol (raw, ws)")
	payloadGenCmd.Flags().String("os", "linux", "Target OS (linux, windows, darwin)")
	payloadGenCmd.Flags().String("arch", "amd64", "Target architecture (amd64, arm64, 386)")
	payloadGenCmd.Flags().String("expiry", "", "Agent cert validity (e.g. 72h, 24h, or RFC3339 datetime). Default: 72h")
	payloadGenCmd.Flags().StringP("output", "o", "", "Output file path (default: burrow-agent-<os>-<arch>[.exe])")
	payloadGenCmd.Flags().Bool("garble", false, "Use garble for additional binary obfuscation (requires garble in PATH)")
	payloadGenCmd.MarkFlagRequired("server")
}

func runPayloadGen(cmd *cobra.Command, _ []string) {
	server, _ := cmd.Flags().GetString("server")
	transport, _ := cmd.Flags().GetString("transport")
	goos, _ := cmd.Flags().GetString("os")
	goarch, _ := cmd.Flags().GetString("arch")
	expiry, _ := cmd.Flags().GetString("expiry")
	output, _ := cmd.Flags().GetString("output")
	useGarble, _ := cmd.Flags().GetBool("garble")

	homeDir, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Cannot determine home directory: %v\n", err)
		os.Exit(1)
	}
	certDir := filepath.Join(homeDir, ".burrow")

	if err := os.MkdirAll(certDir, 0700); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Cannot create cert dir: %v\n", err)
		os.Exit(1)
	}

	cfg := web.PayloadGenConfig{
		Transport: transport,
		Server:    server,
		OS:        goos,
		Arch:      goarch,
		Expiry:    expiry,
		UseGarble: useGarble,
		Output:    output,
	}

	gen := &payload.Generator{CertDir: certDir}

	fmt.Fprintf(os.Stdout, "[*] Building %s/%s stager (%s, mTLS)...\n", goos, goarch, transport)
	start := time.Now()

	filename, data, err := gen.GenerateAgent(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Build failed: %v\n", err)
		os.Exit(1)
	}

	outPath := output
	if outPath == "" {
		outPath = filename
	}

	if err := os.WriteFile(outPath, data, 0755); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Write output: %v\n", err)
		os.Exit(1)
	}

	fmt.Fprintf(os.Stdout, "[+] Built in %s → %s (%d bytes)\n", time.Since(start).Round(time.Millisecond), outPath, len(data))
	fmt.Fprintf(os.Stdout, "[*] CA stored at %s\n", filepath.Join(certDir, "ca.pem"))
	fmt.Fprintf(os.Stdout, "[*] Run 'burrow server' and this payload will auto-upgrade the listener to mTLS on first gen.\n")
}
