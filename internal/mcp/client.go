package mcp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// APIClient talks directly to the Burrow REST API over HTTP/HTTPS in-process,
// eliminating subprocess spawning and ensuring API tokens stay in memory/env.
type APIClient struct {
	BaseURL    string
	Token      string
	HTTPClient *http.Client
}

// NewAPIClient creates an APIClient from a base URL (or host:port) and token.
// Empty baseURL defaults to "https://127.0.0.1:9099".
func NewAPIClient(rawURL, token string, insecureSkipVerify bool) *APIClient {
	base := strings.TrimSpace(rawURL)
	if base == "" {
		base = "https://127.0.0.1:9099"
	}
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		base = "https://" + base
	}
	base = strings.TrimRight(base, "/")

	return &APIClient{
		BaseURL: base,
		Token:   strings.TrimSpace(token),
		HTTPClient: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion:         tls.VersionTLS12,
					InsecureSkipVerify: insecureSkipVerify,
				},
			},
		},
	}
}

func (c *APIClient) do(ctx context.Context, method, path string, body any) (string, error) {
	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return "", fmt.Errorf("marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bodyReader)
	if err != nil {
		return "", err
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("burrow API %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("burrow API %s %s returned %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return strings.TrimSpace(string(data)), nil
}

// WriteTools returns optional operational tools enabled only when --allow-write is set.
func WriteTools() []Tool {
	return []Tool{
		{
			Name:        "burrow_tunnels",
			Description: "List or create TCP/UDP/relay tunnels on an active Burrow session.",
			InputSchema: InputSchema{
				Type: "object",
				Properties: map[string]Property{
					"session_id": {Type: "string", Description: "Target session ID"},
					"action":     {Type: "string", Description: "Action: list or add", Enum: []string{"list", "add"}},
					"direction":  {Type: "string", Description: "Tunnel direction for add: local, remote, or relay", Enum: []string{"local", "remote", "relay"}},
					"listen":     {Type: "string", Description: "Listen address (host:port) for add"},
					"remote":     {Type: "string", Description: "Remote target address (host:port) for add"},
					"protocol":   {Type: "string", Description: "Protocol: tcp or udp (default tcp)", Enum: []string{"tcp", "udp"}},
				},
				Required: []string{"session_id", "action"},
			},
		},
		{
			Name:        "burrow_routes",
			Description: "List or add subnet routes on an active Burrow session.",
			InputSchema: InputSchema{
				Type: "object",
				Properties: map[string]Property{
					"session_id": {Type: "string", Description: "Target session ID"},
					"action":     {Type: "string", Description: "Action: list or add", Enum: []string{"list", "add"}},
					"cidr":       {Type: "string", Description: "CIDR subnet for add (e.g. 10.0.0.0/24)"},
				},
				Required: []string{"session_id", "action"},
			},
		},
		{
			Name:        "burrow_socks5",
			Description: "Start or stop a SOCKS5 proxy bound to an active Burrow session.",
			InputSchema: InputSchema{
				Type: "object",
				Properties: map[string]Property{
					"session_id": {Type: "string", Description: "Target session ID"},
					"action":     {Type: "string", Description: "Action: start or stop", Enum: []string{"start", "stop"}},
					"listen":     {Type: "string", Description: "Listen address (e.g. 127.0.0.1:1080) for start"},
				},
				Required: []string{"session_id", "action"},
			},
		},
	}
}

// RegisterNativeTools wires in-process Burrow REST API handlers onto srv.
// Read-only tools are always registered; operational write tools are added
// only when allowWrite is true.
func RegisterNativeTools(srv *Server, client *APIClient, allowWrite bool) {
	for _, t := range DefaultTools() {
		tool := t
		srv.RegisterTool(tool, makeNativeHandler(client, tool.Name))
	}
	if allowWrite {
		for _, t := range WriteTools() {
			tool := t
			srv.RegisterTool(tool, makeNativeHandler(client, tool.Name))
		}
	}
}

func makeNativeHandler(client *APIClient, toolName string) ToolHandler {
	return func(ctx context.Context, args map[string]any) (string, error) {
		switch toolName {
		case "burrow_sessions":
			return client.do(ctx, http.MethodGet, "/api/sessions", nil)

		case "burrow_session_info":
			id, _ := args["session_id"].(string)
			id = strings.TrimSpace(id)
			if id == "" {
				return "", fmt.Errorf("session_id is required")
			}
			return client.do(ctx, http.MethodGet, "/api/sessions/"+url.PathEscape(id), nil)

		case "burrow_topology":
			raw, err := client.do(ctx, http.MethodGet, "/api/topology", nil)
			if err != nil {
				return "", err
			}
			var parsed struct {
				Topology string `json:"topology"`
			}
			if json.Unmarshal([]byte(raw), &parsed) == nil && parsed.Topology != "" {
				return parsed.Topology, nil
			}
			return raw, nil

		case "burrow_scan":
			subnet, _ := args["subnet"].(string)
			subnet = strings.TrimSpace(subnet)
			if subnet == "" {
				return "", fmt.Errorf("subnet is required")
			}
			sid, _ := args["session_id"].(string)
			sid = strings.TrimSpace(sid)
			if sid == "" {
				// Pick first active session if none explicitly specified.
				raw, err := client.do(ctx, http.MethodGet, "/api/sessions", nil)
				if err != nil {
					return "", err
				}
				var sessions []struct {
					ID     string `json:"id"`
					Active bool   `json:"active"`
				}
				if err := json.Unmarshal([]byte(raw), &sessions); err != nil {
					return "", fmt.Errorf("decode sessions: %w", err)
				}
				for _, s := range sessions {
					if s.Active {
						sid = s.ID
						break
					}
				}
				if sid == "" {
					return "", fmt.Errorf("no active session available for scan")
				}
			}
			reqBody := map[string]any{"cidr": subnet}
			if portsStr, ok := args["ports"].(string); ok && strings.TrimSpace(portsStr) != "" {
				var ports []int
				for _, p := range strings.Split(portsStr, ",") {
					var n int
					if _, err := fmt.Sscanf(strings.TrimSpace(p), "%d", &n); err == nil && n > 0 && n <= 65535 {
						ports = append(ports, n)
					}
				}
				if len(ports) > 0 {
					reqBody["ports"] = ports
				}
			}
			return client.do(ctx, http.MethodPost, "/api/sessions/"+url.PathEscape(sid)+"/scan", reqBody)

		case "burrow_tunnels":
			sid, _ := args["session_id"].(string)
			action, _ := args["action"].(string)
			sid = strings.TrimSpace(sid)
			if sid == "" {
				return "", fmt.Errorf("session_id is required")
			}
			switch action {
			case "list":
				return client.do(ctx, http.MethodGet, "/api/sessions/"+url.PathEscape(sid)+"/tunnels", nil)
			case "add":
				dir, _ := args["direction"].(string)
				listen, _ := args["listen"].(string)
				remote, _ := args["remote"].(string)
				proto, _ := args["protocol"].(string)
				if proto == "" {
					proto = "tcp"
				}
				return client.do(ctx, http.MethodPost, "/api/sessions/"+url.PathEscape(sid)+"/tunnels", map[string]string{
					"direction": dir,
					"listen":    listen,
					"remote":    remote,
					"protocol":  proto,
				})
			default:
				return "", fmt.Errorf("unsupported action %q (use list or add)", action)
			}

		case "burrow_routes":
			sid, _ := args["session_id"].(string)
			action, _ := args["action"].(string)
			sid = strings.TrimSpace(sid)
			if sid == "" {
				return "", fmt.Errorf("session_id is required")
			}
			switch action {
			case "list":
				return client.do(ctx, http.MethodGet, "/api/sessions/"+url.PathEscape(sid)+"/routes", nil)
			case "add":
				cidr, _ := args["cidr"].(string)
				return client.do(ctx, http.MethodPost, "/api/sessions/"+url.PathEscape(sid)+"/routes", map[string]string{"cidr": cidr})
			default:
				return "", fmt.Errorf("unsupported action %q (use list or add)", action)
			}

		case "burrow_socks5":
			sid, _ := args["session_id"].(string)
			action, _ := args["action"].(string)
			sid = strings.TrimSpace(sid)
			if sid == "" {
				return "", fmt.Errorf("session_id is required")
			}
			switch action {
			case "start":
				listen, _ := args["listen"].(string)
				return client.do(ctx, http.MethodPost, "/api/sessions/"+url.PathEscape(sid)+"/socks5", map[string]string{"listen": listen})
			case "stop":
				return client.do(ctx, http.MethodDelete, "/api/sessions/"+url.PathEscape(sid)+"/socks5", nil)
			default:
				return "", fmt.Errorf("unsupported action %q (use start or stop)", action)
			}

		default:
			return "", fmt.Errorf("unknown tool: %s", toolName)
		}
	}
}
