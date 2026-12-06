package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func newMockBurrowAPI(t *testing.T, expectedToken string) (*httptest.Server, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var calls []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if expectedToken != "" {
			if got := r.Header.Get("Authorization"); got != "Bearer "+expectedToken {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}

		bodyBytes, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path)
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/sessions":
			_, _ = w.Write([]byte(`[{"id":"sess-1","hostname":"web01","active":true}]`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/sessions/sess-1":
			_, _ = w.Write([]byte(`{"id":"sess-1","hostname":"web01","active":true,"transport":"ws"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/topology":
			_, _ = w.Write([]byte(`{"topology":"[server] -> sess-1 (web01)"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/sessions/sess-1/scan":
			var req map[string]any
			_ = json.Unmarshal(bodyBytes, &req)
			resp, _ := json.Marshal(map[string]any{"cidr": req["cidr"], "ports": req["ports"], "hosts": []string{"10.0.0.5"}})
			_, _ = w.Write(resp)
		case r.Method == http.MethodGet && r.URL.Path == "/api/sessions/sess-1/tunnels":
			_, _ = w.Write([]byte(`[{"id":"tun-1","direction":"local","listen":"127.0.0.1:8080","remote":"10.0.0.5:80"}]`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/sessions/sess-1/tunnels":
			_, _ = w.Write(bodyBytes)
		case r.Method == http.MethodGet && r.URL.Path == "/api/sessions/sess-1/routes":
			_, _ = w.Write([]byte(`["10.0.0.0/24"]`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/sessions/sess-1/routes":
			_, _ = w.Write(bodyBytes)
		case r.Method == http.MethodPost && r.URL.Path == "/api/sessions/sess-1/socks5":
			_, _ = w.Write(bodyBytes)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/sessions/sess-1/socks5":
			_, _ = w.Write([]byte(`{"stopped":true}`))
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func runRPC(t *testing.T, srv *Server, reqs ...string) []Response {
	t.Helper()
	input := strings.Join(reqs, "\n") + "\n"
	var out bytes.Buffer
	srv.reader = newServerWithIO("burrow", "test", strings.NewReader(input), &out).reader
	srv.writer = &out

	if err := srv.Run(context.Background()); err != nil {
		t.Fatalf("srv.Run: %v", err)
	}

	var resps []Response
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var r Response
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("unmarshal response %q: %v", line, err)
		}
		resps = append(resps, r)
	}
	return resps
}

func TestNativeMCPReadOnlyMode(t *testing.T) {
	apiSrv, _ := newMockBurrowAPI(t, "secret-token")
	client := NewAPIClient(apiSrv.URL, "secret-token", true)

	srv := newServerWithIO("burrow", "test", strings.NewReader(""), io.Discard)
	RegisterNativeTools(srv, client, false)

	resps := runRPC(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"burrow_sessions","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"burrow_session_info","arguments":{"session_id":"sess-1"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"burrow_topology","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"burrow_scan","arguments":{"subnet":"10.0.0.0/24","ports":"22,80"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"burrow_tunnels","arguments":{"session_id":"sess-1","action":"list"}}}`,
	)

	if len(resps) != 6 {
		t.Fatalf("expected 6 responses, got %d", len(resps))
	}

	// 1. tools/list must contain only the 4 read-only DefaultTools().
	listMap, ok := resps[0].Result.(map[string]any)
	if !ok {
		t.Fatalf("unexpected tools/list result: %#v", resps[0].Result)
	}
	toolsSlice, ok := listMap["tools"].([]any)
	if !ok || len(toolsSlice) != len(DefaultTools()) {
		t.Fatalf("expected %d read-only tools, got %d", len(DefaultTools()), len(toolsSlice))
	}

	// 2. burrow_sessions
	if resps[1].Error != nil || !strings.Contains(extractToolText(t, resps[1]), "web01") {
		t.Fatalf("unexpected burrow_sessions response: %#v", resps[1])
	}

	// 3. burrow_session_info
	if resps[2].Error != nil || !strings.Contains(extractToolText(t, resps[2]), `"transport":"ws"`) {
		t.Fatalf("unexpected burrow_session_info response: %#v", resps[2])
	}

	// 4. burrow_topology unwraps the topology string
	if resps[3].Error != nil || extractToolText(t, resps[3]) != "[server] -> sess-1 (web01)" {
		t.Fatalf("unexpected burrow_topology response: %#v", resps[3])
	}

	// 5. burrow_scan auto-selects active session when session_id is omitted
	scanText := extractToolText(t, resps[4])
	if resps[4].Error != nil || !strings.Contains(scanText, "10.0.0.0/24") || !strings.Contains(scanText, "10.0.0.5") {
		t.Fatalf("unexpected burrow_scan response: %#v", resps[4])
	}

	// 6. burrow_tunnels must be rejected in read-only mode
	if resps[5].Error == nil {
		t.Fatalf("expected error calling write tool burrow_tunnels in read-only mode, got result: %#v", resps[5].Result)
	}
}

func TestNativeMCPWriteMode(t *testing.T) {
	apiSrv, _ := newMockBurrowAPI(t, "write-token")
	client := NewAPIClient(apiSrv.URL, "write-token", true)

	srv := newServerWithIO("burrow", "test", strings.NewReader(""), io.Discard)
	RegisterNativeTools(srv, client, true)

	resps := runRPC(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"burrow_tunnels","arguments":{"session_id":"sess-1","action":"list"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"burrow_tunnels","arguments":{"session_id":"sess-1","action":"add","direction":"local","listen":"127.0.0.1:9000","remote":"10.0.0.5:443","protocol":"tcp"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"burrow_routes","arguments":{"session_id":"sess-1","action":"list"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"burrow_routes","arguments":{"session_id":"sess-1","action":"add","cidr":"10.1.0.0/24"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"burrow_socks5","arguments":{"session_id":"sess-1","action":"start","listen":"127.0.0.1:1080"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"burrow_socks5","arguments":{"session_id":"sess-1","action":"stop"}}}`,
	)

	if len(resps) != 7 {
		t.Fatalf("expected 7 responses, got %d", len(resps))
	}

	listMap := resps[0].Result.(map[string]any)
	toolsSlice := listMap["tools"].([]any)
	wantCount := len(DefaultTools()) + len(WriteTools())
	if len(toolsSlice) != wantCount {
		t.Fatalf("expected %d tools in write mode, got %d", wantCount, len(toolsSlice))
	}

	for i := 1; i < len(resps); i++ {
		if resps[i].Error != nil {
			t.Fatalf("response %d returned unexpected error: %+v", i+1, resps[i].Error)
		}
	}

	if !strings.Contains(extractToolText(t, resps[2]), "10.0.0.5:443") {
		t.Fatalf("unexpected tunnel add result: %#v", resps[2].Result)
	}
	if !strings.Contains(extractToolText(t, resps[4]), "10.1.0.0/24") {
		t.Fatalf("unexpected route add result: %#v", resps[4].Result)
	}
	if !strings.Contains(extractToolText(t, resps[6]), "stopped") {
		t.Fatalf("unexpected socks5 stop result: %#v", resps[6].Result)
	}
}

func TestAPIClientAuthFailure(t *testing.T) {
	apiSrv, _ := newMockBurrowAPI(t, "correct-token")
	client := NewAPIClient(apiSrv.URL, "wrong-token", true)

	_, err := client.do(context.Background(), http.MethodGet, "/api/sessions", nil)
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 error for wrong token, got: %v", err)
	}
}

func extractToolText(t *testing.T, resp Response) string {
	t.Helper()
	resMap, ok := resp.Result.(map[string]any)
	if !ok {
		t.Fatalf("expected result map, got %#v", resp.Result)
	}
	content, ok := resMap["content"].([]any)
	if !ok || len(content) == 0 {
		t.Fatalf("expected non-empty content slice, got %#v", resMap["content"])
	}
	item, ok := content[0].(map[string]any)
	if !ok {
		t.Fatalf("expected content item map, got %#v", content[0])
	}
	text, _ := item["text"].(string)
	return text
}
