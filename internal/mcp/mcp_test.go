package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// drive runs the server over in-memory pipes against the given request lines
// and returns the decoded responses keyed by id.
func drive(t *testing.T, reg func(*Server), lines ...string) map[float64]Response {
	t.Helper()
	var out bytes.Buffer
	srv := newServerWithIO("burrow", "test", strings.NewReader(strings.Join(lines, "\n")+"\n"), &out)
	reg(srv)
	if err := srv.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	res := map[float64]Response{}
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if l == "" {
			continue
		}
		var r Response
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			t.Fatalf("decode %q: %v", l, err)
		}
		if id, ok := r.ID.(float64); ok {
			res[id] = r
		}
	}
	return res
}

func TestInitializeAndToolsList(t *testing.T) {
	res := drive(t, func(s *Server) {
		for _, tool := range DefaultTools() {
			s.RegisterTool(tool, func(context.Context, map[string]any) (string, error) { return "", nil })
		}
	},
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
	)

	if res[1].Error != nil {
		t.Fatalf("initialize errored: %+v", res[1].Error)
	}
	listed := res[2].Result.(map[string]any)["tools"].([]any)
	if len(listed) != 4 {
		t.Fatalf("want 4 tools, got %d", len(listed))
	}
}

func TestToolsCallDispatch(t *testing.T) {
	res := drive(t, func(s *Server) {
		s.RegisterTool(Tool{Name: "echo"}, func(_ context.Context, args map[string]any) (string, error) {
			return "got:" + args["v"].(string), nil
		})
	},
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"echo","arguments":{"v":"hi"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"missing"}}`,
	)

	content := res[7].Result.(map[string]any)["content"].([]any)[0].(map[string]any)
	if content["text"] != "got:hi" {
		t.Errorf("dispatch: got %v", content["text"])
	}
	if res[8].Error == nil {
		t.Error("expected error for unknown tool")
	}
}
