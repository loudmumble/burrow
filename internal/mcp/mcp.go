// Package mcp implements a Model Context Protocol (MCP) server over stdio.
// It uses JSON-RPC 2.0 as the transport, reading requests from stdin and
// writing responses to stdout — one JSON object per line.
//
// This is the fleet-standard MCP server (identical protocol layer across the
// Structured Anarchy fleet); only DefaultTools() is burrow-specific.
package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

// JSON-RPC 2.0 error codes.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
)

// Request is an incoming JSON-RPC 2.0 request.
type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// Response is an outgoing JSON-RPC 2.0 response.
type Response struct {
	JSONRPC string `json:"jsonrpc"`
	ID      any    `json:"id"`
	Result  any    `json:"result,omitempty"`
	Error   *Error `json:"error,omitempty"`
}

// Error is a JSON-RPC 2.0 error object.
type Error struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// ServerInfo identifies the MCP server.
type ServerInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Tool describes a callable tool exposed via MCP.
type Tool struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	InputSchema InputSchema `json:"inputSchema"`
}

// InputSchema is a JSON Schema fragment describing tool arguments.
type InputSchema struct {
	Type       string              `json:"type"`
	Properties map[string]Property `json:"properties"`
	Required   []string            `json:"required,omitempty"`
}

// Property is a single property within an InputSchema.
type Property struct {
	Type        string   `json:"type"`
	Description string   `json:"description"`
	Enum        []string `json:"enum,omitempty"`
}

// ToolCallParams carries the arguments for a tools/call request.
type ToolCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

// TextContent is the standard MCP content item for plain text tool output.
type TextContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// Resource describes a readable resource exposed via MCP.
type Resource struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Description string `json:"description"`
	MimeType    string `json:"mimeType"`
}

// ToolRegistration pairs a Tool definition with its handler.
type ToolRegistration struct {
	Tool    Tool
	Handler ToolHandler
}

// ToolHandler is the function signature for a tool implementation.
// It receives the call context and the parsed arguments map, and returns
// a plain-text result or an error.
type ToolHandler func(ctx context.Context, args map[string]any) (string, error)

// Server is the MCP stdio server.
type Server struct {
	info     ServerInfo
	tools    []Tool
	handlers map[string]ToolHandler
	reader   *bufio.Scanner
	writer   io.Writer
}

// NewServer creates a new MCP server with the given identity.
// Tools must be registered via RegisterTool before calling Run.
func NewServer(name, version string) *Server {
	return &Server{
		info: ServerInfo{
			Name:    name,
			Version: version,
		},
		tools:    []Tool{},
		handlers: make(map[string]ToolHandler),
		reader:   bufio.NewScanner(os.Stdin),
		writer:   os.Stdout,
	}
}

// newServerWithIO creates a server that reads from r and writes to w.
// Used in tests.
func newServerWithIO(name, version string, r io.Reader, w io.Writer) *Server {
	return &Server{
		info: ServerInfo{
			Name:    name,
			Version: version,
		},
		tools:    []Tool{},
		handlers: make(map[string]ToolHandler),
		reader:   bufio.NewScanner(r),
		writer:   w,
	}
}

// RegisterTool adds a tool definition and its handler to the server.
// Registering a tool with a name that is already registered overwrites
// the previous registration.
func (s *Server) RegisterTool(tool Tool, handler ToolHandler) {
	for i, t := range s.tools {
		if t.Name == tool.Name {
			s.tools[i] = tool
			s.handlers[tool.Name] = handler
			return
		}
	}
	s.tools = append(s.tools, tool)
	s.handlers[tool.Name] = handler
}

// Run starts the main JSON-RPC loop. It reads one line at a time from stdin,
// dispatches to the appropriate handler, and writes the response to stdout.
// It returns when ctx is cancelled or stdin is exhausted.
func (s *Server) Run(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		if !s.reader.Scan() {
			if err := s.reader.Err(); err != nil {
				return fmt.Errorf("stdin read error: %w", err)
			}
			// EOF — client closed the connection.
			return nil
		}

		line := strings.TrimSpace(s.reader.Text())
		if line == "" {
			continue
		}

		var req Request
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			resp := Response{
				JSONRPC: "2.0",
				ID:      nil,
				Error: &Error{
					Code:    CodeParseError,
					Message: fmt.Sprintf("parse error: %s", err),
				},
			}
			_ = s.send(resp)
			continue
		}

		if req.JSONRPC != "2.0" {
			_ = s.send(s.errorResponse(req.ID, CodeInvalidRequest, "jsonrpc must be \"2.0\""))
			continue
		}

		var resp Response
		switch req.Method {
		case "initialize":
			resp = s.handleInitialize(req)
		case "tools/list":
			resp = s.handleToolsList(req)
		case "tools/call":
			resp = s.handleToolsCall(ctx, req)
		case "resources/list":
			resp = s.handleResourcesList(req)
		case "resources/read":
			resp = s.handleResourcesRead(req)
		default:
			resp = s.errorResponse(req.ID, CodeMethodNotFound,
				fmt.Sprintf("method not found: %s", req.Method))
		}

		// JSON-RPC 2.0: notifications have no ID and MUST NOT receive a response.
		if req.ID == nil {
			continue
		}

		if err := s.send(resp); err != nil {
			return fmt.Errorf("write response: %w", err)
		}
	}
}

// handleInitialize responds to the MCP initialize handshake.
func (s *Server) handleInitialize(req Request) Response {
	result := map[string]any{
		"protocolVersion": "2024-11-05",
		"serverInfo":      s.info,
		"capabilities": map[string]any{
			"tools":     map[string]any{},
			"resources": map[string]any{},
		},
	}
	return Response{JSONRPC: "2.0", ID: req.ID, Result: result}
}

// handleToolsList responds with the list of registered tools.
func (s *Server) handleToolsList(req Request) Response {
	result := map[string]any{
		"tools": s.tools,
	}
	return Response{JSONRPC: "2.0", ID: req.ID, Result: result}
}

// handleToolsCall invokes a registered tool and returns its output.
func (s *Server) handleToolsCall(ctx context.Context, req Request) Response {
	var params ToolCallParams
	if len(req.Params) > 0 {
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return s.errorResponse(req.ID, CodeInvalidParams,
				fmt.Sprintf("invalid params: %s", err))
		}
	}

	if params.Name == "" {
		return s.errorResponse(req.ID, CodeInvalidParams, "tool name is required")
	}

	handler, ok := s.handlers[params.Name]
	if !ok {
		return s.errorResponse(req.ID, CodeMethodNotFound,
			fmt.Sprintf("unknown tool: %s", params.Name))
	}

	if params.Arguments == nil {
		params.Arguments = map[string]any{}
	}

	text, err := handler(ctx, params.Arguments)
	if err != nil {
		return s.errorResponse(req.ID, CodeInternalError, err.Error())
	}

	result := map[string]any{
		"content": []TextContent{
			{Type: "text", Text: text},
		},
	}
	return Response{JSONRPC: "2.0", ID: req.ID, Result: result}
}

// handleResourcesList returns an empty resource list.
func (s *Server) handleResourcesList(req Request) Response {
	result := map[string]any{
		"resources": []Resource{},
	}
	return Response{JSONRPC: "2.0", ID: req.ID, Result: result}
}

// handleResourcesRead returns an error since no static resources are registered.
func (s *Server) handleResourcesRead(req Request) Response {
	return s.errorResponse(req.ID, CodeMethodNotFound,
		"no static resources are registered; use tools/call to run burrow operations")
}

// send encodes resp as JSON and writes it to the writer followed by a newline.
func (s *Server) send(resp Response) error {
	data, err := json.Marshal(resp)
	if err != nil {
		return fmt.Errorf("marshal response: %w", err)
	}
	_, err = fmt.Fprintf(s.writer, "%s\n", data)
	return err
}

// errorResponse builds a JSON-RPC error response.
func (s *Server) errorResponse(id any, code int, message string) Response {
	return Response{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &Error{Code: code, Message: message},
	}
}

// DefaultTools returns the Tool schema definitions for burrow's agent-safe
// recon/visibility operations. Handlers are wired at the cmd layer via
// RegisterTool so this package stays free of internal dependencies.
func DefaultTools() []Tool {
	return []Tool{
		{
			Name:        "burrow_scan",
			Description: "Scan a network/subnet for live hosts, open ports, and services. Read-only reconnaissance.",
			InputSchema: InputSchema{
				Type: "object",
				Properties: map[string]Property{
					"subnet": {Type: "string", Description: "Target subnet in CIDR (e.g. 10.0.0.0/24)"},
					"ports":  {Type: "string", Description: "Comma-separated ports or ranges (e.g. 22,80,443,8000-9000). Optional."},
				},
				Required: []string{"subnet"},
			},
		},
		{
			Name:        "burrow_topology",
			Description: "Show the current pivot infrastructure topology (relays, tunnels, routes) from the Burrow server.",
			InputSchema: InputSchema{
				Type:       "object",
				Properties: map[string]Property{},
			},
		},
		{
			Name:        "burrow_sessions",
			Description: "List active agent/pivot sessions as JSON (id, host, transport, status).",
			InputSchema: InputSchema{
				Type:       "object",
				Properties: map[string]Property{},
			},
		},
		{
			Name:        "burrow_session_info",
			Description: "Get details for a single agent session by id.",
			InputSchema: InputSchema{
				Type: "object",
				Properties: map[string]Property{
					"session_id": {Type: "string", Description: "The session id to inspect"},
				},
				Required: []string{"session_id"},
			},
		},
	}
}
