// Package ws provides a WebSocket-based transport for Burrow tunnel traffic
// over HTTP/HTTPS. It wraps nhooyr.io/websocket connections as net.Conn for
// seamless integration with yamux multiplexing.
package ws

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/loudmumble/burrow/internal/ntlm"
	"github.com/loudmumble/burrow/internal/transport"
	"nhooyr.io/websocket"
)

func init() {
	transport.Registry["ws"] = func() transport.Transport { return NewWSTransport() }
}

// WSTransport implements transport.Transport over WebSocket connections.
// On the server side it runs an HTTP(S) server that upgrades to WebSocket;
// on the client side it dials a ws:// or wss:// endpoint.
type WSTransport struct {
	httpServer *http.Server
	listener   net.Listener
	connCh     chan net.Conn
	mu         sync.Mutex
	ctx        context.Context
	cancel     context.CancelFunc
	addr          string
	closed        chan struct{}
	CustomHeaders http.Header
	proxy         transport.ProxyConfig
	profile       transport.Profile
}

// NewWSTransport creates a new WebSocket transport.
func NewWSTransport() *WSTransport {
	return &WSTransport{
		connCh: make(chan net.Conn, 64),
		closed: make(chan struct{}),
	}
}

// Name returns the transport identifier.
func (t *WSTransport) Name() string { return "ws" }

func (t *WSTransport) SetProxy(cfg transport.ProxyConfig) { t.proxy = cfg }

// SetProfile configures custom Host header, SNI, HTTP path, and headers.
func (t *WSTransport) SetProfile(p transport.Profile) {
	t.mu.Lock()
	t.profile = p
	t.mu.Unlock()
}

func normalizeWSPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

// Listen starts an HTTP(S) server on addr that upgrades incoming requests to
// WebSocket. Connections are available via Accept. Non-blocking.
func (t *WSTransport) Listen(ctx context.Context, addr string, tlsCfg *tls.Config) error {
	t.mu.Lock()
	t.ctx, t.cancel = context.WithCancel(ctx)
	// Reset closed channel so each Listen call gets its own; prevents double-close
	// panic if Listen is called again after a previous server goroutine exited.
	t.closed = make(chan struct{})
	wsPath := normalizeWSPath(t.profile.HTTPPath)
	t.mu.Unlock()

	network := transport.NetworkForAddr(addr, "tcp")
	ln, err := net.Listen(network, addr)
	if err != nil {
		return err
	}
	ln = transport.WrapListener(ln)

	t.mu.Lock()
	t.listener = ln
	t.addr = ln.Addr().String()
	t.mu.Unlock()

	mux := http.NewServeMux()
	mux.HandleFunc(wsPath, t.handleWebSocket)
	if wsPath != "/" {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		})
	}

	t.httpServer = &http.Server{
		Handler: mux,
	}

	go func() {
		var serveErr error
		if tlsCfg != nil {
			tlsLn := tls.NewListener(ln, tlsCfg)
			serveErr = t.httpServer.Serve(tlsLn)
		} else {
			serveErr = t.httpServer.Serve(ln)
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			log.Printf("[ws] server error: %v", serveErr)
		}
		close(t.closed)
	}()

	return nil
}

func (t *WSTransport) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	wsConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true, // Origin checking handled at auth layer
	})
	if err != nil {
		return
	}

	t.mu.Lock()
	srvCtx := t.ctx
	t.mu.Unlock()

	netConn := WebSocketNetConn(srvCtx, wsConn)
	if r.TLS != nil {
		netConn = transport.WithAuthenticatedIdentity(netConn, transport.VerifiedClientIdentity(*r.TLS))
	}
	select {
	case t.connCh <- netConn:
	case <-srvCtx.Done():
		netConn.Close()
	default:
		// Accept backlog full — close immediately so the agent sees a clean drop
		// and retries rather than hanging on a silently discarded connection.
		netConn.Close()
	}
}

// Accept returns the next inbound WebSocket connection as a net.Conn. Blocks.
func (t *WSTransport) Accept() (net.Conn, error) {
	t.mu.Lock()
	ctx := t.ctx
	t.mu.Unlock()

	if ctx == nil {
		return nil, errors.New("ws transport: not listening")
	}

	select {
	case conn := <-t.connCh:
		return conn, nil
	case <-ctx.Done():
		return nil, transport.ErrTransportClosed
	case <-t.closed:
		return nil, transport.ErrTransportClosed
	}
}

// applyWSProfileURL appends profile.HTTPPath when addr has no explicit path.
func applyWSProfileURL(addr, httpPath string) string {
	if strings.TrimSpace(httpPath) == "" {
		return addr
	}
	u, err := url.Parse(addr)
	if err != nil {
		return addr
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = normalizeWSPath(httpPath)
		return u.String()
	}
	return addr
}

func (t *WSTransport) mergedHeaders(profile transport.Profile) http.Header {
	if len(t.CustomHeaders) == 0 && len(profile.Headers) == 0 {
		return nil
	}
	h := make(http.Header)
	for k, vals := range t.CustomHeaders {
		for _, v := range vals {
			h.Add(k, v)
		}
	}
	for k, v := range profile.Headers {
		h.Set(k, v)
	}
	return h
}

// Dial connects to a WebSocket server at addr and returns a net.Conn.
// addr should be a ws:// or wss:// URL.
func (t *WSTransport) Dial(ctx context.Context, addr string, tlsCfg *tls.Config) (net.Conn, error) {
	t.mu.Lock()
	profile := t.profile
	t.mu.Unlock()

	addr = applyWSProfileURL(addr, profile.HTTPPath)
	if tlsCfg != nil && profile.SNI != "" {
		tlsCfg = tlsCfg.Clone()
		tlsCfg.ServerName = profile.SNI
	}

	if t.proxy.NTLM && t.proxy.URL != "" {
		return t.dialViaNTLMProxy(ctx, addr, tlsCfg, profile)
	}

	opts := &websocket.DialOptions{}
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	httpTransport := &http.Transport{
		TLSClientConfig: tlsCfg,
		DialContext: func(ctx context.Context, _, a string) (net.Conn, error) {
			network := transport.NetworkForAddr(a, "tcp")
			c, err := dialer.DialContext(ctx, network, a)
			if err != nil {
				return nil, err
			}
			transport.TuneConn(c)
			return c, nil
		},
	}
	if t.proxy.URL != "" {
		proxyURL, err := url.Parse(t.proxy.URL)
		if err != nil {
			return nil, fmt.Errorf("ws dial: invalid proxy URL: %w", err)
		}
		if t.proxy.User != "" {
			proxyURL.User = url.UserPassword(t.proxy.User, t.proxy.Pass)
		}
		httpTransport.Proxy = http.ProxyURL(proxyURL)
	}
	opts.HTTPClient = &http.Client{Transport: httpTransport}
	if hdrs := t.mergedHeaders(profile); len(hdrs) > 0 {
		opts.HTTPHeader = hdrs
	}
	if profile.HostHeader != "" {
		opts.Host = profile.HostHeader
	}

	wsConn, _, err := websocket.Dial(ctx, addr, opts)
	if err != nil {
		return nil, fmt.Errorf("websocket dial %s: %w", addr, err)
	}

	return WebSocketNetConn(ctx, wsConn), nil
}

func (t *WSTransport) dialViaNTLMProxy(ctx context.Context, addr string, tlsCfg *tls.Config, profile transport.Profile) (net.Conn, error) {
	proxyURL, err := url.Parse(t.proxy.URL)
	if err != nil {
		return nil, fmt.Errorf("ws dial: invalid proxy URL: %w", err)
	}

	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	dialFn := func(ctx context.Context, _, a string) (net.Conn, error) {
		network := transport.NetworkForAddr(a, "tcp")
		c, err := dialer.DialContext(ctx, network, a)
		if err != nil {
			return nil, err
		}
		transport.TuneConn(c)
		return c, nil
	}

	// Extract "host:port" for the CONNECT request. Strip scheme and any path/query.
	// wss://host:443/path → host:443
	// ws://host/path     → host:80 (add default port when missing)
	isWSS := strings.HasPrefix(addr, "wss://")
	connectTarget := addr
	for _, prefix := range []string{"wss://", "ws://"} {
		connectTarget = strings.TrimPrefix(connectTarget, prefix)
	}
	if idx := strings.Index(connectTarget, "/"); idx > 0 {
		connectTarget = connectTarget[:idx]
	}
	if _, _, err := net.SplitHostPort(connectTarget); err != nil {
		port := "80"
		if isWSS {
			port = "443"
		}
		connectTarget = net.JoinHostPort(strings.Trim(connectTarget, "[]"), port)
	}

	// Let http.Transport perform TLS over the CONNECT tunnel when dialing wss://
	// (avoiding a double-TLS handshake).
	httpTransport := &http.Transport{
		DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			return ntlmWSProxyConnect(dialCtx, dialFn, proxyURL, connectTarget, t.proxy.User, t.proxy.Pass)
		},
		TLSClientConfig: tlsCfg,
	}

	opts := &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: httpTransport},
	}
	if hdrs := t.mergedHeaders(profile); len(hdrs) > 0 {
		opts.HTTPHeader = hdrs
	}
	if profile.HostHeader != "" {
		opts.Host = profile.HostHeader
	}

	wsConn, _, err := websocket.Dial(ctx, addr, opts)
	if err != nil {
		return nil, fmt.Errorf("websocket dial %s through NTLM proxy: %w", addr, err)
	}
	return WebSocketNetConn(ctx, wsConn), nil
}

func ntlmWSProxyConnect(ctx context.Context, dialFn func(context.Context, string, string) (net.Conn, error), proxyURL *url.URL, targetAddr, user, pass string) (net.Conn, error) {
	proxyAddr := proxyURL.Host
	if !strings.Contains(proxyAddr, ":") {
		proxyAddr = proxyAddr + ":80"
	}

	conn, err := dialFn(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("connect to proxy %s: %w", proxyAddr, err)
	}

	domain, username := ntlm.SplitDomainUser(user)
	ntHash := ntlm.NtOWFv1(pass)

	connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", targetAddr, targetAddr, ntlm.BuildNegotiateMessage(domain))
	if _, err := fmt.Fprint(conn, connectReq); err != nil {
		conn.Close()
		return nil, fmt.Errorf("send NTLM negotiate: %w", err)
	}

	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("read proxy response: %w", err)
	}
	resp.Body.Close()

	if resp.StatusCode != 407 {
		if resp.StatusCode == 200 {
			return conn, nil
		}
		conn.Close()
		return nil, fmt.Errorf("proxy returned %d (expected 407 for NTLM)", resp.StatusCode)
	}

	authHeader := resp.Header.Get("Proxy-Authenticate")
	if authHeader == "" {
		conn.Close()
		return nil, fmt.Errorf("proxy missing Proxy-Authenticate header")
	}

	challenge, targetInfo, err := ntlm.ParseChallenge(authHeader)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("parse NTLM challenge: %w", err)
	}

	authMsg := ntlm.BuildAuthMessageV2(ntHash, challenge, targetInfo, domain, username, "WORKSTATION")
	connectReq = fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", targetAddr, targetAddr, authMsg)
	if _, err := fmt.Fprint(conn, connectReq); err != nil {
		conn.Close()
		return nil, fmt.Errorf("send NTLM auth: %w", err)
	}

	resp, err = http.ReadResponse(reader, nil)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("read NTLM auth response: %w", err)
	}
	resp.Body.Close()

	if resp.StatusCode != 200 {
		conn.Close()
		return nil, fmt.Errorf("NTLM proxy auth failed: %d %s", resp.StatusCode, resp.Status)
	}

	return conn, nil
}

// DialWithRetry connects with exponential backoff.
// maxRetries of 0 means try once (no retries). Negative means infinite retries.
func (t *WSTransport) DialWithRetry(ctx context.Context, addr string, tlsCfg *tls.Config, baseDelay time.Duration, maxRetries int) (net.Conn, error) {
	if baseDelay <= 0 {
		baseDelay = time.Second
	}

	var lastErr error
	for attempt := 0; ; attempt++ {
		if ctx.Err() != nil {
			if lastErr != nil {
				return nil, fmt.Errorf("context cancelled after %d attempts: %w", attempt, lastErr)
			}
			return nil, ctx.Err()
		}

		conn, err := t.Dial(ctx, addr, tlsCfg)
		if err == nil {
			return conn, nil
		}
		lastErr = err

		if maxRetries >= 0 && attempt >= maxRetries {
			return nil, fmt.Errorf("max retries (%d) exceeded: %w", maxRetries, lastErr)
		}

		delay := transport.Backoff(baseDelay, attempt)
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return nil, fmt.Errorf("context cancelled during backoff: %w", lastErr)
		}
	}
}

// Close gracefully shuts down the WebSocket transport with a 5-second timeout.
func (t *WSTransport) Close() error {
	t.mu.Lock()
	cancel := t.cancel
	srv := t.httpServer
	t.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if srv != nil {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		return srv.Shutdown(shutdownCtx)
	}
	return nil
}

// Addr returns the actual listen address after Listen. Useful when
// the listen address uses port 0.
func (t *WSTransport) Addr() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.addr
}

// WebSocketNetConn wraps a websocket.Conn as a net.Conn using the nhooyr.io
// websocket library's NetConn adapter with binary message framing.
func WebSocketNetConn(ctx context.Context, ws *websocket.Conn) net.Conn {
	return websocket.NetConn(ctx, ws, websocket.MessageBinary)
}
