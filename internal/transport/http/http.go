// Package http provides an HTTP-based transport for Burrow tunnel traffic.
// It simulates a persistent bidirectional net.Conn over sequential HTTP
// requests, making C2 traffic look like normal web browsing. Unlike the ws
// transport, this uses pure HTTP request/response polling — no WebSocket
// upgrade — so it works through proxies that block WebSocket.
package http

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/loudmumble/burrow/internal/ntlm"
	"github.com/loudmumble/burrow/internal/transport"
	"golang.org/x/net/netutil"
)

func init() {
	transport.Registry["http"] = func() transport.Transport {
		return NewHTTPTransport()
	}
}

// defaultPathPrefix is the URL path prefix for transport endpoints.
const defaultPathPrefix = "/t/"

// longPollTimeout is how long the server waits for outbound data before
// returning 204 No Content on a GET /t/data poll.
const longPollTimeout = 30 * time.Second

// chanBufSize is the buffer size for data channels in stream pairs.
const chanBufSize = 64

const (
	// maxDataBodySize bounds each HTTP allocation before data reaches the
	// virtual connection. clientConn.Write splits larger writes at this boundary.
	maxDataBodySize = 64 << 10

	// Stream and request quotas bound state created before the inner protocol is
	// authenticated. Per-source limits prevent one unauthenticated peer from
	// consuming the global allowance.
	maxStreams               = 64
	maxStreamsPerSource      = 8
	maxDataRequests          = 128
	maxDataRequestsPerSource = 16
	maxHTTPConnections       = 256
	streamQueueTimeout       = 5 * time.Second
	dataQueueTimeout         = 5 * time.Second
	streamIdleTimeout        = 2*longPollTimeout + 15*time.Second
	httpReadHeaderTimeout    = 5 * time.Second
	httpReadTimeout          = 15 * time.Second
	httpWriteTimeout         = longPollTimeout + 15*time.Second
	httpIdleTimeout          = 60 * time.Second
	httpMaxHeaderBytes       = 32 << 10
)

// connectResponse is the JSON body returned by POST /t/connect.
type connectResponse struct {
	ID string `json:"id"`
}

// ---------------------------------------------------------------------------
// streamConn — virtual net.Conn backed by buffered channels
// ---------------------------------------------------------------------------

// streamConn implements net.Conn over a pair of byte-slice channels.
// One side writes to outCh and reads from inCh; the peer sees the reverse.
type streamConn struct {
	id       string
	inCh     chan []byte // data arriving for this side
	outCh    chan []byte // data sent by this side
	local    net.Addr
	remote   net.Addr

	mu           sync.Mutex
	closed       bool
	closeCh      chan struct{}
	readBuf      []byte // leftover bytes from a previous read
	readDeadline time.Time
	onClose      func()

	wdl atomic.Pointer[time.Time] // write deadline
}

func newStreamConn(id string, inCh, outCh chan []byte, local, remote net.Addr) *streamConn {
	return &streamConn{
		id:      id,
		inCh:    inCh,
		outCh:   outCh,
		local:   local,
		remote:  remote,
		closeCh: make(chan struct{}),
	}
}

func (c *streamConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, io.EOF
	}
	// Drain leftover buffer first.
	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		c.readBuf = c.readBuf[n:]
		c.mu.Unlock()
		return n, nil
	}
	deadline := c.readDeadline
	c.mu.Unlock()

	// Build a timer channel for deadline support.
	var timer *time.Timer
	var timerCh <-chan time.Time
	if !deadline.IsZero() {
		d := time.Until(deadline)
		if d <= 0 {
			return 0, &timeoutError{}
		}
		timer = time.NewTimer(d)
		timerCh = timer.C
		defer timer.Stop()
	}

	select {
	case data, ok := <-c.inCh:
		if !ok {
			return 0, io.EOF
		}
		n := copy(p, data)
		if n < len(data) {
			c.mu.Lock()
			c.readBuf = append(c.readBuf, data[n:]...)
			c.mu.Unlock()
		}
		return n, nil
	case <-c.closeCh:
		return 0, io.EOF
	case <-timerCh:
		return 0, &timeoutError{}
	}
}

func (c *streamConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	c.mu.Unlock()

	// Copy the slice so the caller can reuse p.
	buf := make([]byte, len(p))
	copy(buf, p)

	wdl := c.wdl.Load()
	if wdl != nil && !wdl.IsZero() {
		delay := time.Until(*wdl)
		if delay <= 0 {
			return 0, os.ErrDeadlineExceeded
		}
		select {
		case c.outCh <- buf:
			return len(p), nil
		case <-c.closeCh:
			return 0, net.ErrClosed
		case <-time.After(delay):
			return 0, os.ErrDeadlineExceeded
		}
	}
	select {
	case c.outCh <- buf:
		return len(p), nil
	case <-c.closeCh:
		return 0, net.ErrClosed
	default:
		// Non-blocking path failed; wait up to 30s then error.
		select {
		case c.outCh <- buf:
			return len(p), nil
		case <-c.closeCh:
			return 0, net.ErrClosed
		case <-time.After(30 * time.Second):
			return 0, fmt.Errorf("http transport: write queue full after 30s")
		}
	}
}

func (c *streamConn) Close() error {
	var onClose func()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	onClose = c.onClose
	close(c.closeCh)
	if onClose != nil {
		onClose()
	}
	return nil
}

func (c *streamConn) LocalAddr() net.Addr { return c.local }
func (c *streamConn) RemoteAddr() net.Addr { return c.remote }
func (c *streamConn) SetDeadline(t time.Time) error {
	_ = c.SetWriteDeadline(t)
	return c.SetReadDeadline(t)
}
func (c *streamConn) SetWriteDeadline(t time.Time) error {
	c.wdl.Store(&t)
	return nil
}
func (c *streamConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.mu.Unlock()
	return nil
}

// timeoutError satisfies net.Error for deadline support.
type timeoutError struct{}

func (e *timeoutError) Error() string   { return "i/o timeout" }
func (e *timeoutError) Timeout() bool   { return true }
func (e *timeoutError) Temporary() bool { return true } //nolint:staticcheck // net.Error compat

// httpAddr implements net.Addr for HTTP transport addresses.
type httpAddr struct {
	addr string
}

func (a httpAddr) Network() string { return "http" }
func (a httpAddr) String() string  { return a.addr }

// ---------------------------------------------------------------------------
// clientConn — client-side virtual net.Conn using HTTP polling
// ---------------------------------------------------------------------------

// clientConn wraps HTTP request/response as a net.Conn for the dialing side.
type clientConn struct {
	streamID string
	baseURL  string
	client   *http.Client
	local    net.Addr
	remote   net.Addr
	profile  transport.Profile

	writeMu      sync.Mutex
	mu           sync.Mutex
	closed       bool
	closeCh      chan struct{}
	readBuf      []byte
	readDeadline time.Time
}

func applyHTTPProfile(req *http.Request, p transport.Profile) {
	for k, v := range p.Headers {
		req.Header.Set(k, v)
	}
	if p.HostHeader != "" {
		req.Host = p.HostHeader
	}
}

func (c *clientConn) Read(p []byte) (int, error) {
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return 0, io.EOF
		}
		// Drain leftover buffer first.
		if len(c.readBuf) > 0 {
			n := copy(p, c.readBuf)
			c.readBuf = c.readBuf[n:]
			c.mu.Unlock()
			return n, nil
		}
		deadline := c.readDeadline
		c.mu.Unlock()

		// Build context with deadline for the HTTP request.
		// Cancel must be called explicitly — defer inside a loop accumulates
		// cancel funcs on the stack and only fires them when Read returns,
		// leaking context/timer objects for every poll iteration.
		ctx := context.Background()
		var cancel context.CancelFunc
		if !deadline.IsZero() {
			d := time.Until(deadline)
			if d <= 0 {
				return 0, &timeoutError{}
			}
			ctx, cancel = context.WithDeadline(ctx, deadline)
		}

		url := c.baseURL + "data?s=" + c.streamID
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			if cancel != nil {
				cancel()
			}
			return 0, fmt.Errorf("http read: %w", err)
		}
		applyHTTPProfile(req, c.profile)

		resp, err := c.client.Do(req)
		if cancel != nil {
			cancel()
		}
		if err != nil {
			c.mu.Lock()
			closed := c.closed
			c.mu.Unlock()
			if closed {
				return 0, io.EOF
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			return 0, fmt.Errorf("http read: %w", err)
		}

		// Close body explicitly in each branch — defer inside a loop accumulates
		// unclosed bodies across iterations, leaking file descriptors.
		switch resp.StatusCode {
		case http.StatusOK:
			data, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				return 0, fmt.Errorf("http read body: %w", err)
			}
			if len(data) == 0 {
				continue
			}
			n := copy(p, data)
			if n < len(data) {
				c.mu.Lock()
				c.readBuf = append(c.readBuf, data[n:]...)
				c.mu.Unlock()
			}
			return n, nil
		case http.StatusNoContent:
			resp.Body.Close()
			// Optional jitter pause between empty long-poll cycles.
			if c.profile.PollJitter > 0 {
				pause := transport.JitterDuration(50*time.Millisecond, c.profile.PollJitter)
				timer := time.NewTimer(pause)
				select {
				case <-timer.C:
				case <-c.closeCh:
					timer.Stop()
					return 0, io.EOF
				}
			}
			// No data available yet — poll again instead of returning (0, nil)
			// which would violate the io.Reader contract and cause yamux to spin.
			continue
		case http.StatusGone:
			resp.Body.Close()
			return 0, io.EOF
		default:
			resp.Body.Close()
			return 0, fmt.Errorf("http read: unexpected status %d", resp.StatusCode)
		}
	}
}

func (c *clientConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, errors.New("write on closed connection")
	}
	c.mu.Unlock()

	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxDataBodySize {
			chunk = chunk[:maxDataBodySize]
		}
		if err := c.writeChunk(chunk); err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

func (c *clientConn) writeChunk(p []byte) error {
	url := c.baseURL + "data?s=" + c.streamID
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(p))
	if err != nil {
		return fmt.Errorf("http write: %w", err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	applyHTTPProfile(req, c.profile)

	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("http write: %w", err)
	}
	resp.Body.Close()

	if resp.StatusCode == http.StatusGone {
		return errors.New("write on closed connection")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("http write: unexpected status %d", resp.StatusCode)
	}
	return nil
}

func (c *clientConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	close(c.closeCh)
	c.mu.Unlock()

	// Best-effort close notification to server.
	url := c.baseURL + "close?s=" + c.streamID
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, nil)
	if err != nil {
		return nil
	}
	applyHTTPProfile(req, c.profile)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil // best effort
	}
	resp.Body.Close()
	return nil
}

func (c *clientConn) LocalAddr() net.Addr { return c.local }
func (c *clientConn) RemoteAddr() net.Addr { return c.remote }
func (c *clientConn) SetDeadline(t time.Time) error {
	_ = c.SetWriteDeadline(t)
	return c.SetReadDeadline(t)
}
func (c *clientConn) SetWriteDeadline(time.Time) error { return nil }
func (c *clientConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.mu.Unlock()
	return nil
}

// ---------------------------------------------------------------------------
// HTTPTransport — implements transport.Transport
// ---------------------------------------------------------------------------

// HTTPTransport implements transport.Transport over HTTP request/response
// polling. Server-side streams are managed via an HTTP server; client-side
// streams use an http.Client to poll for data.
type HTTPTransport struct {
	httpServer *http.Server
	listener   net.Listener
	connCh     chan net.Conn
	mu         sync.Mutex
	ctx        context.Context
	cancel     context.CancelFunc
	addr       string
	closed     chan struct{}
	proxy      transport.ProxyConfig
	profile    transport.Profile

	streams sync.Map

	quotaMu          sync.Mutex
	streamCount      int
	streamsBySource  map[string]int
	requestCount     int
	requestsBySource map[string]int
}

// NewHTTPTransport creates a new HTTP transport.
func NewHTTPTransport() *HTTPTransport {
	return &HTTPTransport{
		connCh:           make(chan net.Conn, 64),
		closed:           make(chan struct{}),
		streamsBySource:  make(map[string]int),
		requestsBySource: make(map[string]int),
	}
}

// Name returns the transport identifier.
func (t *HTTPTransport) Name() string { return "http" }

func (t *HTTPTransport) SetProxy(cfg transport.ProxyConfig) { t.proxy = cfg }

// SetProfile configures custom Host header, SNI, HTTP path prefix, headers, and polling jitter.
func (t *HTTPTransport) SetProfile(p transport.Profile) {
	t.mu.Lock()
	t.profile = p
	t.mu.Unlock()
}

func normalizeHTTPPrefix(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return defaultPathPrefix
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return p
}

// Listen starts an HTTP(S) server on addr. Non-blocking.
func (t *HTTPTransport) Listen(ctx context.Context, addr string, tlsCfg *tls.Config) error {
	t.mu.Lock()
	t.ctx, t.cancel = context.WithCancel(ctx)
	prefix := normalizeHTTPPrefix(t.profile.HTTPPath)
	t.mu.Unlock()

	network := transport.NetworkForAddr(addr, "tcp")
	ln, err := net.Listen(network, addr)
	if err != nil {
		return err
	}
	ln = transport.WrapListener(ln)
	ln = netutil.LimitListener(ln, maxHTTPConnections)

	t.mu.Lock()
	t.listener = ln
	t.addr = ln.Addr().String()
	t.mu.Unlock()

	mux := http.NewServeMux()
	mux.HandleFunc(prefix+"connect", t.handleConnect)
	mux.HandleFunc(prefix+"data", t.handleData)
	mux.HandleFunc(prefix+"close", t.handleClose)
	mux.HandleFunc("/", t.handleCover)

	t.httpServer = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: httpReadHeaderTimeout,
		ReadTimeout:       httpReadTimeout,
		WriteTimeout:      httpWriteTimeout,
		IdleTimeout:       httpIdleTimeout,
		MaxHeaderBytes:    httpMaxHeaderBytes,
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
			log.Printf("[http] server error: %v", serveErr)
		}
		close(t.closed)
	}()

	return nil
}

// handleCover serves a fake page on GET / for cover traffic.
func (t *HTTPTransport) handleCover(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, `<!DOCTYPE html><html><head><title>Welcome</title></head><body><h1>It works!</h1></body></html>`)
}

// handleConnect creates a new stream and returns its ID.
// POST /t/connect
func (t *HTTPTransport) handleConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	t.mu.Lock()
	srvCtx := t.ctx
	t.mu.Unlock()
	if srvCtx == nil || srvCtx.Err() != nil {
		http.Error(w, "server closed", http.StatusServiceUnavailable)
		return
	}

	source := requestSource(r)
	if status := t.reserveStream(source); status != 0 {
		http.Error(w, "stream limit reached", status)
		return
	}
	reserved := true
	defer func() {
		if reserved {
			t.releaseStream(source)
		}
	}()

	// Generate random stream ID.
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	streamID := hex.EncodeToString(idBytes)

	// Create channel pair: clientToServer and serverToClient.
	clientToServer := make(chan []byte, chanBufSize)
	serverToClient := make(chan []byte, chanBufSize)

	localAddr := httpAddr{addr: t.Addr()}
	remoteAddr := httpAddr{addr: r.RemoteAddr}

	// Server-side conn: reads from clientToServer, writes to serverToClient.
	srvConn := newStreamConn(streamID, clientToServer, serverToClient, localAddr, remoteAddr)
	srvConn.onClose = func() { t.streams.Delete(streamID) }
	var acceptedConn net.Conn = srvConn
	if r.TLS != nil {
		acceptedConn = transport.WithAuthenticatedIdentity(srvConn, transport.VerifiedClientIdentity(*r.TLS))
	}

	// Store both channels and the server conn for the HTTP handlers.
	t.streams.Store(streamID, &serverStream{
	ss := &serverStream{
		conn:           srvConn,
		clientToServer: clientToServer,
		serverToClient: serverToClient,
	}
	ss.idleTimer = time.AfterFunc(streamIdleTimeout, func() {
		_ = srvConn.Close()
	})
	srvConn.onClose = func() {
		ss.stopIdleTimer()
		t.streams.Delete(streamID)
		t.releaseStream(source)
	}

	// Store both channels and the server conn for the HTTP handlers. Ownership
	// of the quota passes to srvConn.Close from this point onward.
	t.streams.Store(streamID, ss)
	reserved = false

	// Enqueue the server-side conn for Accept().
	timer := time.NewTimer(streamQueueTimeout)
	defer timer.Stop()
	select {
	case t.connCh <- acceptedConn:
	case t.connCh <- srvConn:
		response, _ := json.Marshal(connectResponse{ID: streamID})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write(append(response, '\n')); err != nil {
			_ = srvConn.Close()
		}
	case <-r.Context().Done():
		_ = srvConn.Close()
	case <-srvCtx.Done():
		_ = srvConn.Close()
		http.Error(w, "server closed", http.StatusServiceUnavailable)
	case <-timer.C:
		_ = srvConn.Close()
		http.Error(w, "connection queue full", http.StatusServiceUnavailable)
	}
}

// serverStream holds both channel directions and the server-side conn.
type serverStream struct {
	conn           *streamConn
	clientToServer chan []byte // client writes here, server reads
	serverToClient chan []byte // server writes here, client reads

	idleMu    sync.Mutex
	idleTimer *time.Timer
	closed    bool
}

func (s *serverStream) touch() bool {
	s.idleMu.Lock()
	defer s.idleMu.Unlock()
	if s.closed {
		return false
	}
	s.idleTimer.Reset(streamIdleTimeout)
	return true
}

func (s *serverStream) stopIdleTimer() {
	s.idleMu.Lock()
	s.closed = true
	if s.idleTimer != nil {
		s.idleTimer.Stop()
	}
	s.idleMu.Unlock()
}

// handleData handles both POST (client→server) and GET (server→client) data.
// POST /t/data?s=<stream-id> — client sends data
// GET  /t/data?s=<stream-id> — client polls for data (long-poll)
func (t *HTTPTransport) handleData(w http.ResponseWriter, r *http.Request) {
	streamID := r.URL.Query().Get("s")
	if streamID == "" {
		http.Error(w, "missing stream id", http.StatusBadRequest)
		return
	}

	val, ok := t.streams.Load(streamID)
	if !ok {
		w.WriteHeader(http.StatusGone)
		return
	}
	ss := val.(*serverStream)
	if !ss.touch() {
		w.WriteHeader(http.StatusGone)
		return
	}

	source := requestSource(r)
	if status := t.reserveDataRequest(source); status != 0 {
		http.Error(w, "too many data requests", status)
		return
	}
	defer t.releaseDataRequest(source)

	switch r.Method {
	case http.MethodPost:
		t.handleDataPost(w, r, ss)
	case http.MethodGet:
		t.handleDataGet(w, r, ss)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (t *HTTPTransport) handleDataPost(w http.ResponseWriter, r *http.Request, ss *serverStream) {
	if r.ContentLength > maxDataBodySize {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxDataBodySize)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}

	if len(data) == 0 {
		w.WriteHeader(http.StatusOK)
		return
	}

	// Write data into the clientToServer channel.
	timer := time.NewTimer(dataQueueTimeout)
	defer timer.Stop()
	select {
	case ss.clientToServer <- data:
		w.WriteHeader(http.StatusOK)
	case <-ss.conn.closeCh:
		w.WriteHeader(http.StatusGone)
	case <-r.Context().Done():
		return
	case <-timer.C:
		http.Error(w, "data queue full", http.StatusServiceUnavailable)
	}
}

func (t *HTTPTransport) handleDataGet(w http.ResponseWriter, r *http.Request, ss *serverStream) {
	// Long-poll: wait up to longPollTimeout for data from server→client.
	timer := time.NewTimer(longPollTimeout)
	defer timer.Stop()

	select {
	case data, ok := <-ss.serverToClient:
		if !ok {
			w.WriteHeader(http.StatusGone)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		w.Write(data)
	case <-ss.conn.closeCh:
		w.WriteHeader(http.StatusGone)
	case <-r.Context().Done():
		return
	case <-timer.C:
		w.WriteHeader(http.StatusNoContent)
	}
}

func requestSource(r *http.Request) string {
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.VerifiedChains[0]) > 0 {
		fingerprint := sha256.Sum256(r.TLS.VerifiedChains[0][0].Raw)
		return "cert:" + hex.EncodeToString(fingerprint[:])
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

func (t *HTTPTransport) reserveStream(source string) int {
	t.quotaMu.Lock()
	defer t.quotaMu.Unlock()
	if t.streamCount >= maxStreams {
		return http.StatusServiceUnavailable
	}
	if t.streamsBySource[source] >= maxStreamsPerSource {
		return http.StatusTooManyRequests
	}
	t.streamCount++
	t.streamsBySource[source]++
	return 0
}

func (t *HTTPTransport) releaseStream(source string) {
	t.quotaMu.Lock()
	defer t.quotaMu.Unlock()
	if count := t.streamsBySource[source]; count > 1 {
		t.streamsBySource[source] = count - 1
	} else if count == 1 {
		delete(t.streamsBySource, source)
	}
	if t.streamCount > 0 {
		t.streamCount--
	}
}

func (t *HTTPTransport) reserveDataRequest(source string) int {
	t.quotaMu.Lock()
	defer t.quotaMu.Unlock()
	if t.requestCount >= maxDataRequests {
		return http.StatusServiceUnavailable
	}
	if t.requestsBySource[source] >= maxDataRequestsPerSource {
		return http.StatusTooManyRequests
	}
	t.requestCount++
	t.requestsBySource[source]++
	return 0
}

func (t *HTTPTransport) releaseDataRequest(source string) {
	t.quotaMu.Lock()
	defer t.quotaMu.Unlock()
	if count := t.requestsBySource[source]; count > 1 {
		t.requestsBySource[source] = count - 1
	} else if count == 1 {
		delete(t.requestsBySource, source)
	}
	if t.requestCount > 0 {
		t.requestCount--
	}
}

// handleClose closes a stream.
// POST /t/close?s=<stream-id>
func (t *HTTPTransport) handleClose(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	streamID := r.URL.Query().Get("s")
	if streamID == "" {
		http.Error(w, "missing stream id", http.StatusBadRequest)
		return
	}

	val, ok := t.streams.LoadAndDelete(streamID)
	if !ok {
		w.WriteHeader(http.StatusGone)
		return
	}
	ss := val.(*serverStream)
	ss.conn.Close()
	w.WriteHeader(http.StatusOK)
}

// Accept returns the next inbound virtual connection. Blocks.
func (t *HTTPTransport) Accept() (net.Conn, error) {
	t.mu.Lock()
	ctx := t.ctx
	t.mu.Unlock()

	if ctx == nil {
		return nil, errors.New("http transport: not listening")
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

// Dial connects to an HTTP transport server and returns a virtual net.Conn.
// addr should be host:port (plain HTTP) or host:port (HTTPS when tlsCfg != nil).
func (t *HTTPTransport) Dial(ctx context.Context, addr string, tlsCfg *tls.Config) (net.Conn, error) {
	t.mu.Lock()
	profile := t.profile
	t.mu.Unlock()

	scheme := "http"
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	dialFn := func(ctx context.Context, _, a string) (net.Conn, error) {
		network := transport.NetworkForAddr(a, "tcp")
		c, err := dialer.DialContext(ctx, network, a)
		if err != nil {
			return nil, err
		}
		transport.TuneConn(c)
		return c, nil
	}

	httpTransport := &http.Transport{
		DialContext: dialFn,
	}

	if t.proxy.URL != "" {
		proxyURL, err := url.Parse(t.proxy.URL)
		if err != nil {
			return nil, fmt.Errorf("http dial: invalid proxy URL: %w", err)
		}
		if t.proxy.User != "" {
			proxyURL.User = url.UserPassword(t.proxy.User, t.proxy.Pass)
		}
		if t.proxy.NTLM {
			ntlmTarget := strings.TrimPrefix(strings.TrimPrefix(addr, "https://"), "http://")
			if idx := strings.Index(ntlmTarget, "/"); idx > 0 {
				ntlmTarget = ntlmTarget[:idx]
			}
			if _, _, splitErr := net.SplitHostPort(ntlmTarget); splitErr != nil {
				port := "80"
				if tlsCfg != nil || strings.HasPrefix(addr, "https://") {
					port = "443"
				}
				ntlmTarget = net.JoinHostPort(strings.Trim(ntlmTarget, "[]"), port)
			}
			pURL := proxyURL
			pUser := t.proxy.User
			pPass := t.proxy.Pass
			httpTransport.DialContext = func(dialCtx context.Context, _, _ string) (net.Conn, error) {
				return ntlmProxyConnect(dialCtx, dialFn, pURL, ntlmTarget, pUser, pPass)
			}
		} else {
			httpTransport.Proxy = http.ProxyURL(proxyURL)
		}
	}

	if tlsCfg != nil {
		scheme = "https"
		cfg := tlsCfg.Clone()
		if profile.SNI != "" {
			cfg.ServerName = profile.SNI
		}
		httpTransport.TLSClientConfig = cfg
	}

	client := &http.Client{
		Transport: httpTransport,
		Timeout:   60 * time.Second,
	}

	// Strip scheme prefix if the caller passed a full URL (e.g. "http://host:port").
	host := addr
	for _, prefix := range []string{"https://", "http://"} {
		if strings.HasPrefix(host, prefix) {
			host = strings.TrimPrefix(host, prefix)
			if prefix == "https://" && tlsCfg == nil {
				scheme = "https"
			}
			break
		}
	}

	pathPrefix := normalizeHTTPPrefix(profile.HTTPPath)
	baseURL := fmt.Sprintf("%s://%s%s", scheme, host, pathPrefix)

	// POST <prefix>connect to create a stream.
	connectURL := baseURL + "connect"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, connectURL, nil)
	if err != nil {
		return nil, fmt.Errorf("http dial: %w", err)
	}
	applyHTTPProfile(req, profile)

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("http dial %s: %w", addr, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("http dial: connect returned %d", resp.StatusCode)
	}

	var cr connectResponse
	if err := json.NewDecoder(resp.Body).Decode(&cr); err != nil {
		return nil, fmt.Errorf("http dial: decode connect response: %w", err)
	}
	if cr.ID == "" {
		return nil, errors.New("http dial: empty stream id")
	}

	// Build a long-poll-friendly client (no global timeout).
	pollClient := &http.Client{
		Transport: httpTransport,
	}

	conn := &clientConn{
		streamID: cr.ID,
		baseURL:  baseURL,
		client:   pollClient,
		local:    httpAddr{addr: "client"},
		remote:   httpAddr{addr: addr},
		profile:  profile,
		closeCh:  make(chan struct{}),
	}
	return conn, nil
}

// Close gracefully shuts down the HTTP transport with a 5-second timeout.
func (t *HTTPTransport) Close() error {
	t.mu.Lock()
	cancel := t.cancel
	srv := t.httpServer
	t.mu.Unlock()

	if cancel != nil {
		cancel()
	}

	// Close all active streams.
	t.streams.Range(func(key, val any) bool {
		ss := val.(*serverStream)
		ss.conn.Close()
		t.streams.Delete(key)
		return true
	})

	if srv != nil {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		return srv.Shutdown(shutdownCtx)
	}
	return nil
}

// Addr returns the actual listen address after Listen.
func (t *HTTPTransport) Addr() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.addr
}

func ntlmProxyConnect(ctx context.Context, dialFn func(context.Context, string, string) (net.Conn, error), proxyURL *url.URL, targetAddr, user, pass string) (net.Conn, error) {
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
