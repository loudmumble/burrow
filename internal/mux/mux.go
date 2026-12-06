// Package mux provides stream multiplexing over a single connection using yamux.
//
// Allows multiple logical streams (each implementing net.Conn) over one TCP or
// WebSocket connection. Used for agent-proxy communication in Burrow.
package mux

import (
	"io"
	"net"
	"time"

	"github.com/hashicorp/yamux"
)

// yamux configuration constants.
const (
	defaultAcceptBacklog       = 256
	defaultMaxStreamWindowSize = 20 * 1024 * 1024
	defaultCWT                 = 120 * time.Second
)

// Session wraps a yamux.Session, providing multiplexed streams over a single connection.
type Session struct {
	session *yamux.Session
}

func makeConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.AcceptBacklog = defaultAcceptBacklog
	cfg.EnableKeepAlive = false
	cfg.ConnectionWriteTimeout = defaultCWT
	cfg.MaxStreamWindowSize = defaultMaxStreamWindowSize
	cfg.StreamOpenTimeout = 0
	cfg.LogOutput = io.Discard
	cfg.Logger = nil
	return cfg
}

// NewServerSession creates a server-side multiplexed session from an existing connection.
func NewServerSession(conn net.Conn) (*Session, error) {
	sess, err := yamux.Server(conn, makeConfig())
	if err != nil {
		return nil, err
	}
	return &Session{session: sess}, nil
}

// NewClientSession creates a client-side multiplexed session from an existing connection.
func NewClientSession(conn net.Conn) (*Session, error) {
	sess, err := yamux.Client(conn, makeConfig())
	if err != nil {
		return nil, err
	}
	return &Session{session: sess}, nil
}

// Open opens a new multiplexed stream.
func (s *Session) Open() (net.Conn, error) {
	return s.session.Open()
}

// Accept waits for and returns the next incoming stream.
func (s *Session) Accept() (net.Conn, error) {
	return s.session.Accept()
}

// Close closes the multiplexed session and the underlying connection.
func (s *Session) Close() error {
	return s.session.Close()
}

// IsClosed returns true if the session has been closed.
func (s *Session) IsClosed() bool {
	return s.session.IsClosed()
}

// NumStreams returns the number of currently active streams.
func (s *Session) NumStreams() int {
	return s.session.NumStreams()
}
