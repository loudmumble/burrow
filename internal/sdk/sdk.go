// Package sdk provides a Go SDK for programmatic control of Burrow.
// Enables automation of multi-session workflows: scan → pivot → relay → dump.
//
// Usage:
//
//	client := sdk.NewClient("https://burrow.local:8443", "your-api-token")
//	sessions, _ := client.ListSessions()
//	client.AddTunnel(sessions[0].ID, "remote", "0.0.0.0:8080", "10.0.0.1:80", "tcp")
//	client.ScanSubnet(sessions[0].ID, "10.0.0.0/24", "")
package sdk

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/loudmumble/burrow/internal/certgen"
)

// Client is a Burrow REST API client for automation.
type Client struct {
	baseURL string
	token   string
	http    *http.Client
}

func cloneDefaultTransport(tlsCfg *tls.Config) *http.Transport {
	var tr *http.Transport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok && dt != nil {
		tr = dt.Clone()
	} else {
		tr = &http.Transport{Proxy: http.ProxyFromEnvironment}
	}
	if tlsCfg != nil {
		tr.TLSClientConfig = tlsCfg
	}
	return tr
}

// NewClient creates an SDK client pointed at the Burrow server with standard
// TLS certificate verification and environment proxy support enabled.
func NewClient(baseURL, token string) *Client {
	return &Client{
		baseURL: baseURL,
		token:   token,
		http: &http.Client{
			Timeout:   60 * time.Second,
			Transport: cloneDefaultTransport(&tls.Config{MinVersion: tls.VersionTLS12}),
		},
	}
}

// NewClientWithCA creates an SDK client that trusts the provided PEM-encoded
// CA or self-signed server certificate.
func NewClientWithCA(baseURL, token string, caPEM []byte) (*Client, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("sdk: invalid CA PEM certificate")
	}
	return &Client{
		baseURL: baseURL,
		token:   token,
		http: &http.Client{
			Timeout: 60 * time.Second,
			Transport: cloneDefaultTransport(&tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    pool,
			}),
		},
	}, nil
}

// NewClientWithFingerprint creates an SDK client that authenticates a
// self-signed Burrow server by verifying its SHA-256 certificate fingerprint
// (or colon-separated prefix of at least 4 bytes, e.g. "AB:CD:EF:01") before
// transmitting any bearer token.
func NewClientWithFingerprint(baseURL, token, fingerprint string) (*Client, error) {
	expected := strings.ToUpper(strings.TrimSpace(fingerprint))
	if len(expected) < 11 {
		return nil, fmt.Errorf("sdk: fingerprint prefix too short (%q): provide at least 4 bytes (e.g. AB:CD:EF:01)", fingerprint)
	}
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, //nolint:gosec // authenticated via VerifyPeerCertificate SHA-256 pin
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("no peer certificates presented")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("parse peer certificate: %w", err)
			}
			actual := certgen.Fingerprint(cert)
			if !strings.HasPrefix(actual, expected) {
				return fmt.Errorf("%w: expected %s, got %s", certgen.ErrFingerprintMismatch, expected, actual)
			}
			return nil
		},
	}
	return &Client{
		baseURL: baseURL,
		token:   token,
		http: &http.Client{
			Timeout:   60 * time.Second,
			Transport: cloneDefaultTransport(tlsCfg),
		},
	}, nil
}

// SessionInfo mirrors the server's session info.
type SessionInfo struct {
	ID       string   `json:"id"`
	Hostname string   `json:"hostname"`
	OS       string   `json:"os"`
	IPs      []string `json:"ips"`
	Active   bool     `json:"active"`
}

// ScanTarget mirrors the discovery target.
type ScanTarget struct {
	IP        string   `json:"ip"`
	OpenPorts []int    `json:"open_ports"`
	Services  []string `json:"services"`
	Pivotable bool     `json:"pivotable"`
}

// ListSessions returns all active sessions.
func (c *Client) ListSessions() ([]SessionInfo, error) {
	var result []SessionInfo
	err := c.get("/api/sessions", &result)
	return result, err
}

// AddTunnel creates a tunnel on a session.
func (c *Client) AddTunnel(sessionID, direction, listen, remote, proto string) error {
	body := map[string]string{
		"direction": direction, "listen": listen,
		"remote": remote, "protocol": proto,
	}
	return c.post(fmt.Sprintf("/api/sessions/%s/tunnels", sessionID), body, nil)
}

// AddRoute adds a network route to a session.
func (c *Client) AddRoute(sessionID, cidr string) error {
	return c.post(fmt.Sprintf("/api/sessions/%s/routes", sessionID), map[string]string{"cidr": cidr}, nil)
}

// StartTun activates TUN on a session.
func (c *Client) StartTun(sessionID string) error {
	return c.post(fmt.Sprintf("/api/sessions/%s/tun", sessionID), nil, nil)
}

// StopTun deactivates TUN on a session.
func (c *Client) StopTun(sessionID string) error {
	return c.del(fmt.Sprintf("/api/sessions/%s/tun", sessionID))
}

// StartSOCKS5 starts a SOCKS5 proxy on a session.
func (c *Client) StartSOCKS5(sessionID, listenAddr string) error {
	return c.post(fmt.Sprintf("/api/sessions/%s/socks5", sessionID), map[string]string{"listen": listenAddr}, nil)
}

// Exec runs a command on the agent and returns the output.
func (c *Client) Exec(sessionID, command string) (string, error) {
	var result struct {
		Output string `json:"output"`
	}
	err := c.post(fmt.Sprintf("/api/sessions/%s/exec", sessionID), map[string]string{"command": command}, &result)
	return result.Output, err
}

// Sleep sends the agent to sleep for the given duration.
func (c *Client) Sleep(sessionID string, seconds int64) error {
	return c.post(fmt.Sprintf("/api/sessions/%s/sleep", sessionID), map[string]int64{"seconds": seconds}, nil)
}

// ScanSubnet runs a port scan through the session.
func (c *Client) ScanSubnet(sessionID, cidr, ports string) ([]ScanTarget, error) {
	var result []ScanTarget
	err := c.post(fmt.Sprintf("/api/sessions/%s/scan", sessionID), map[string]string{"cidr": cidr, "ports": ports}, &result)
	return result, err
}

// Topology returns the ASCII network topology.
func (c *Client) Topology() (string, error) {
	var result struct {
		Topology string `json:"topology"`
	}
	err := c.get("/api/topology", &result)
	return result.Topology, err
}

func (c *Client) get(path string, result interface{}) error {
	req, err := http.NewRequest("GET", c.baseURL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, body)
	}
	if result != nil {
		return json.NewDecoder(resp.Body).Decode(result)
	}
	return nil
}

func (c *Client) post(path string, body interface{}, result interface{}) error {
	var bodyReader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(data)
	}
	req, err := http.NewRequest("POST", c.baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, b)
	}
	if result != nil {
		return json.NewDecoder(resp.Body).Decode(result)
	}
	return nil
}

func (c *Client) del(path string) error {
	req, err := http.NewRequest("DELETE", c.baseURL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, b)
	}
	return nil
}
