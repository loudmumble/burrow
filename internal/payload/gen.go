package payload

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/loudmumble/burrow/internal/auth"
	"github.com/loudmumble/burrow/internal/certgen"
	"github.com/loudmumble/burrow/internal/web"
)

// DefaultExpiry is the default agent certificate validity duration.
const DefaultExpiry = 72 * time.Hour

// GenConfig describes a dynamic agent payload build request.
type GenConfig struct {
	Transport string
	Server    string
	OS        string
	Arch      string
	Expiry    time.Duration // 0 = DefaultExpiry
	UseGarble bool
	Output    string // output path; empty = auto-generated name
}

// Generator implements web.PayloadGenerator using the local Go toolchain.
// CertDir is the directory containing the server CA and auth token files.
type Generator struct {
	CertDir string
}

// GenerateAgent compiles a stager binary with embedded mTLS material and
// returns the suggested filename and binary data.
func (g *Generator) GenerateAgent(cfg web.PayloadGenConfig) (filename string, data []byte, err error) {
	expiry := DefaultExpiry
	if cfg.Expiry != "" {
		d, err := time.ParseDuration(cfg.Expiry)
		if err != nil {
			// Try parsing as absolute datetime (RFC3339)
			t, err2 := time.Parse(time.RFC3339, cfg.Expiry)
			if err2 != nil {
				return "", nil, fmt.Errorf("invalid expiry %q: %v", cfg.Expiry, err)
			}
			expiry = time.Until(t)
			if expiry <= 0 {
				return "", nil, fmt.Errorf("expiry %q is in the past", cfg.Expiry)
			}
		} else {
			expiry = d
		}
	}

	goos := cfg.OS
	if goos == "" {
		goos = "linux"
	}
	goarch := cfg.Arch
	if goarch == "" {
		goarch = "amd64"
	}
	transport := cfg.Transport
	if transport == "" {
		transport = "raw"
	}
	if transport != "raw" && transport != "ws" {
		return "", nil, fmt.Errorf("stager payloads only support 'raw' and 'ws' transports (requested: %s). For %s, use the full agent standalone.", transport, transport)
	}

	// Strictly validate server address and transport to prevent -ldflags flag injection.
	if strings.ContainsAny(cfg.Server, " \t\r\n'\"\\") || strings.HasPrefix(cfg.Server, "-") {
		return "", nil, fmt.Errorf("invalid server address %q", cfg.Server)
	}
	if _, _, err := net.SplitHostPort(cfg.Server); err != nil {
		return "", nil, fmt.Errorf("server must be host:port: %w", err)
	}
	switch transport {
	case "raw", "ws", "dns", "doh", "icmp", "http", "grpc", "quic":
	default:
		return "", nil, fmt.Errorf("unsupported transport %q", transport)
	}

	modRoot, err := findModuleRoot()
	if err != nil {
		return "", nil, fmt.Errorf("find module root: %w", err)
	}

	// Build ldflags starting with common values.
	ldParts := []string{
		"-s", "-w",
		fmt.Sprintf("-X main.defaultServer=%s", cfg.Server),
		fmt.Sprintf("-X main.defaultTransport=%s", transport),
	}

	caPath := filepath.Join(g.CertDir, "ca.pem")
	caKeyPath := filepath.Join(g.CertDir, "ca-key.pem")
	ca, err := certgen.LoadOrGenerateCA(caPath, caKeyPath, 10*365*24*time.Hour)
	if err != nil {
		return "", nil, fmt.Errorf("load/generate CA: %w", err)
	}

	tokenPath := filepath.Join(g.CertDir, "auth-token.bin")
	token, err := auth.LoadOrGenerateToken(tokenPath)
	if err != nil {
		return "", nil, fmt.Errorf("load/generate auth token: %w", err)
	}

	// Load Ed25519 upgrade public key for pinning in generated payloads.
	upgradePubKeyPath := filepath.Join(g.CertDir, "upgrade-key.pem.pub")
	var upgradePubKey []byte
	upgradePubData, err := os.ReadFile(upgradePubKeyPath)
	if err == nil {
		upgradePubKey = certgen.DecodePEMPublicKey(upgradePubData)
	}
	// If the pub key file doesn't exist yet, we proceed without pinning.
	// The server will create it on first startup; regenerated payloads will include it.

	_, agentCertPEM, agentKeyPEM, err := certgen.SignAgentCert(ca, expiry)
	if err != nil {
		return "", nil, fmt.Errorf("sign agent cert: %w", err)
	}

	xorKey := make([]byte, 32)
	if _, err := rand.Read(xorKey); err != nil {
		return "", nil, fmt.Errorf("generate xor key: %w", err)
	}

	xorEncode := func(b []byte) string {
		out := make([]byte, len(b))
		for i := range b {
			out[i] = b[i] ^ xorKey[i%len(xorKey)]
		}
		return base64.StdEncoding.EncodeToString(out)
	}

	ldParts = append(ldParts,
		fmt.Sprintf("-X main.defaultXORKey=%s", base64.StdEncoding.EncodeToString(xorKey)),
		fmt.Sprintf("-X main.defaultCACert=%s", xorEncode(ca.CertPEM)),
		fmt.Sprintf("-X main.defaultAgentCert=%s", xorEncode(agentCertPEM)),
		fmt.Sprintf("-X main.defaultAgentKey=%s", xorEncode(agentKeyPEM)),
		fmt.Sprintf("-X main.defaultToken=%s", xorEncode(token[:])),
	)

	// Embed Ed25519 upgrade public key for signature pinning.
	if len(upgradePubKey) == ed25519.PublicKeySize {
		ldParts = append(ldParts,
			fmt.Sprintf("-X main.defaultUpgradePubKey=%s", xorEncode(upgradePubKey)),
		)
	}

	// Embed the server's TLS certificate fingerprint (from server.pem) so generated
	// stagers verify the server's self-signed certificate rather than failing against
	// the client mTLS CA.
	if srvCertPEM, err := os.ReadFile(filepath.Join(g.CertDir, "server.pem")); err == nil {
		if blk, _ := pem.Decode(srvCertPEM); blk != nil {
			if srvCert, err := x509.ParseCertificate(blk.Bytes); err == nil {
				ldParts = append(ldParts,
					fmt.Sprintf("-X main.defaultFingerprint=%s", certgen.Fingerprint(srvCert)),
				)
			}
		}
	}

	// Strip characters unsafe for filenames or Content-Disposition headers.
	sanitize := strings.NewReplacer("\"", "", "\r", "", "\n", "", "/", "", "\\", "")
	outName := sanitize.Replace(filepath.Base(cfg.Output))
	if outName == "" || outName == "." || outName == ".." {
		outName = sanitize.Replace(fmt.Sprintf("burrow-agent-%s-%s", goos, goarch))
		if goos == "windows" {
			outName += ".exe"
		}
	}

	// Write to an isolated temp directory to prevent path traversal and concurrent build races.
	tmpDir, err := os.MkdirTemp("", "burrow-payload-*")
	if err != nil {
		return "", nil, fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	tmpOut := filepath.Join(tmpDir, outName)

	ldflags := strings.Join(ldParts, " ")

	var buildCmd *exec.Cmd
	if cfg.UseGarble {
		if _, err := exec.LookPath("garble"); err == nil {
			buildCmd = exec.Command("garble", "-literals", "-tiny", "build",
				"-trimpath", "-ldflags", ldflags, "-o", tmpOut, "./cmd/stager/")
		}
	}
	if buildCmd == nil {
		buildCmd = exec.Command("go", "build",
			"-trimpath", "-ldflags", ldflags, "-o", tmpOut, "./cmd/stager/")
	}

	buildCmd.Dir = modRoot
	buildCmd.Env = append(os.Environ(),
		"CGO_ENABLED=0",
		"GOOS="+goos,
		"GOARCH="+goarch,
	)

	if out, err := buildCmd.CombinedOutput(); err != nil {
		return "", nil, fmt.Errorf("build failed: %w\n%s", err, out)
	}

	binData, err := os.ReadFile(tmpOut)
	if err != nil {
		return "", nil, fmt.Errorf("read built binary: %w", err)
	}

	return outName, binData, nil
}

// findModuleRoot walks up from the current executable and then the CWD
// looking for go.mod. Returns the directory containing go.mod.
func findModuleRoot() (string, error) {
	// Try from executable location first (handles `build/burrow → .`)
	if exe, err := os.Executable(); err == nil {
		for d := filepath.Dir(exe); ; {
			if _, err := os.Stat(filepath.Join(d, "go.mod")); err == nil {
				return d, nil
			}
			parent := filepath.Dir(d)
			if parent == d {
				break
			}
			d = parent
		}
	}
	// Fallback: walk up from CWD
	cwd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("getwd: %w", err)
	}
	for d := cwd; ; {
		if _, err := os.Stat(filepath.Join(d, "go.mod")); err == nil {
			return d, nil
		}
		parent := filepath.Dir(d)
		if parent == d {
			break
		}
		d = parent
	}
	return "", fmt.Errorf("go.mod not found near executable or working directory")
}
