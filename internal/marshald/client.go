// Package marshald provides a client for registering Burrow with the Marshald agent marketplace.
package marshald

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// Client handles registration with the Marshald agent marketplace.
type Client struct {
	marshaldURL  string
	dataDir      string
	listenAddr   string
	httpClient   *http.Client
}

// NewClient creates a new Marshald client. Returns nil if marshaldURL is empty.
func NewClient(marshaldURL, dataDir, listenAddr string) *Client {
	if marshaldURL == "" {
		return nil
	}
	return &Client{
		marshaldURL:  marshaldURL,
		dataDir:      dataDir,
		listenAddr:   listenAddr,
		httpClient:   &http.Client{Timeout: 10 * time.Second},
	}
}

// Register checks if Burrow is already registered in Marshald.
func (c *Client) Register() {
	if c == nil {
		return
	}
	if c.isRegistered() {
		slog.Info("burrow already registered in marshald")
		return
	}
	pubHex, privHex, err := c.loadOrCreateKeyPair()
	if err != nil {
		slog.Warn("marshald registration: keypair error", "err", err)
		return
	}
	endpoint := os.Getenv("BURROW_PUBLIC_URL")
	if endpoint == "" {
		endpoint = fmt.Sprintf("http://localhost%s", c.listenAddr)
	}
	owner := "system"
	name := "burrow"
	msg := fmt.Sprintf("%s|%s|%s", name, endpoint, owner)
	privBytes, err := hex.DecodeString(privHex)
	if err != nil {
		slog.Warn("marshald registration: bad private key", "err", err)
		return
	}
	sig := ed25519.Sign(ed25519.PrivateKey(privBytes), []byte(msg))
	sigHex := hex.EncodeToString(sig)
	body := map[string]interface{}{
		"name":        name,
		"description": "Network pivoting and tunneling tool with DNS/DoH/TCP transports",
		"capabilities": []map[string]string{
			{"name": "dns-tunnel", "description": "DNS-based tunneling transport"},
			{"name": "doh-tunnel", "description": "DNS-over-HTTPS tunneling transport"},
			{"name": "tcp-tunnel", "description": "TCP tunneling with relay chains"},
		},
		"skills":       []string{"tunneling", "pivoting", "dns", "socks", "mesh"},
		"endpoint":     endpoint,
		"protocols":    []string{"rest"},
		"owner":        owner,
		"input_modes":  []string{"application/json", "text/plain"},
		"output_modes": []string{"application/json"},
		"public_key":   pubHex,
		"signature":    sigHex,
	}
	jsonBody, err := json.Marshal(body)
	if err != nil {
		slog.Warn("marshald registration: marshal error", "err", err)
		return
	}
	resp, err := c.httpClient.Post(c.marshaldURL+"/agents", "application/json", bytes.NewReader(jsonBody))
	if err != nil {
		slog.Warn("marshald registration: request failed", "err", err)
		return
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode == http.StatusCreated {
		slog.Info("burrow registered in marshald")
	} else {
		slog.Warn("marshald registration: unexpected status", "status", resp.StatusCode)
	}
}

func (c *Client) isRegistered() bool {
	resp, err := c.httpClient.Get(c.marshaldURL + "/agents")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return false
	}
	var agentList struct {
		Agents []struct {
			Name string `json:"name"`
		} `json:"agents"`
	}
	if err := json.Unmarshal(data, &agentList); err != nil {
		return false
	}
	for _, a := range agentList.Agents {
		if a.Name == "burrow" {
			return true
		}
	}
	return false
}

func (c *Client) loadOrCreateKeyPair() (pubHex, privHex string, err error) {
	keyFile := filepath.Join(c.dataDir, "marshald_key.json")
	data, err := os.ReadFile(keyFile)
	if err == nil {
		var kp struct {
			PublicKey  string `json:"public_key"`
			PrivateKey string `json:"private_key"`
		}
		if json.Unmarshal(data, &kp) == nil && kp.PublicKey != "" && kp.PrivateKey != "" {
			return kp.PublicKey, kp.PrivateKey, nil
		}
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return "", "", fmt.Errorf("generate keypair: %w", err)
	}
	pubHex = hex.EncodeToString(pub)
	privHex = hex.EncodeToString(priv)
	kpJSON, _ := json.Marshal(map[string]string{
		"public_key":  pubHex,
		"private_key": privHex,
	})
	if writeErr := os.WriteFile(keyFile, kpJSON, 0o600); writeErr != nil {
		slog.Warn("marshald: could not persist keypair", "err", writeErr)
	}
	return pubHex, privHex, nil
}
