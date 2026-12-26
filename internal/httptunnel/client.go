package httptunnel

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/loudmumble/burrow/internal/transport"
)

// SOCKS5 constants for the client-side SOCKS5 listener.
const (
	socksVersion   = 0x05
	authNoAuth     = 0x00
	authNoAccept   = 0xFF
	cmdConnect     = 0x01
	addrIPv4       = 0x01
	addrDomain     = 0x03
	addrIPv6       = 0x04
	repSucceeded   = 0x00
	repGeneralFail = 0x01
	repHostUnreach = 0x04
	repCmdNotSupp  = 0x07
	repAddrNotSupp = 0x08
)

// Client provides a local SOCKS5 proxy that tunnels through HTTP to the server.
type Client struct {
	serverURL       string
	key             []byte
	socksAddr       string
	secure          bool
	secKeys         *SecureKeys
	secureClientID  string
	secureServerID  string
	secureSessionMu sync.Mutex
	secureSequence  atomic.Uint64
	httpClient      *http.Client
	customHeaders   map[string]string
	logger          *log.Logger
	listener        net.Listener
	mu              sync.Mutex
	connWg          sync.WaitGroup
	maxRetries      int
	retryInterval   time.Duration
	bytesIn         atomic.Int64
	bytesOut        atomic.Int64
	initErr         error
}

// ClientConfig holds configuration for the HTTP tunnel client.
type ClientConfig struct {
	ServerURL     string // Full URL to the tunnel server endpoint
	Key           []byte
	SocksAddr     string            // Local SOCKS5 listen address
	Secure        bool              // enable secure mode (AES-GCM, cookie commands, HTML wrapping)
	CustomHeaders map[string]string // Extra HTTP headers (User-Agent, etc.) for blending
	Logger        *log.Logger
	MaxRetries    int           // Max reconnect attempts (0 = infinite)
	RetryInterval time.Duration // Initial reconnect backoff interval
}

// NewClient creates a new HTTP tunnel client.
func NewClient(cfg *ClientConfig) *Client {
	logger := cfg.Logger
	if logger == nil {
		logger = log.Default()
	}

	socksAddr := cfg.SocksAddr
	if socksAddr == "" {
		socksAddr = "127.0.0.1:1080"
	}

	maxRetries := cfg.MaxRetries
	retryInterval := cfg.RetryInterval
	if retryInterval == 0 {
		retryInterval = 2 * time.Second
	}

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
		},
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 100,
		IdleConnTimeout:     90 * time.Second,
	}

	c := &Client{
		serverURL:     cfg.ServerURL,
		key:           cfg.Key,
		socksAddr:     socksAddr,
		secure:        cfg.Secure,
		httpClient:    &http.Client{Transport: transport, Timeout: 30 * time.Second},
		customHeaders: cfg.CustomHeaders,
		logger:        logger,
		maxRetries:    maxRetries,
		retryInterval: retryInterval,
	}

	if cfg.Secure {
		keys, err := DeriveSecureKeys(cfg.Key)
		if err != nil {
			c.initErr = fmt.Errorf("tunnel-client: secure key derivation failed: %w", err)
		} else {
			c.secKeys = keys
			c.secureClientID, err = generateSecureID()
			if err != nil {
				c.initErr = fmt.Errorf("tunnel-client: secure session ID generation failed: %w", err)
			}
		}
	}

	return c
}

// Start begins the SOCKS5 listener. Blocks until context is cancelled.
// On connection failure, attempts to reconnect with exponential backoff.
func (c *Client) Start(ctx context.Context) error {
	if c.initErr != nil {
		return c.initErr
	}
	network := "tcp"
	if !strings.Contains(c.socksAddr, "[") {
		network = "tcp4"
	}

	for attempt := 0; ; attempt++ {
		ln, err := net.Listen(network, c.socksAddr)
		if err != nil {
			return err
		}

		c.mu.Lock()
		c.listener = ln
		c.mu.Unlock()

		c.logger.Printf("[httptunnel-client] SOCKS5 listening on %s -> %s", c.socksAddr, c.serverURL)

		acceptErr := make(chan error, 1)
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					if ctx.Err() != nil {
						c.connWg.Wait()
						acceptErr <- nil
						return
					}
					acceptErr <- err
					return
				}

				transport.TuneConn(conn)
				c.connWg.Add(1)
				go func() {
					defer c.connWg.Done()
					c.handleSOCKS5(ctx, conn)
				}()
			}
		}()

		select {
		case <-ctx.Done():
			ln.Close()
			c.connWg.Wait()
			return nil
		case err := <-acceptErr:
			if err == nil {
				return nil
			}
			c.logger.Printf("[httptunnel-client] Accept error: %v", err)
			ln.Close()
		}

		if c.maxRetries > 0 && attempt >= c.maxRetries {
			return fmt.Errorf("max reconnect attempts (%d) reached", c.maxRetries)
		}

		backoff := c.retryInterval * time.Duration(1<<uint(min(attempt, 6)))
		if backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
		c.logger.Printf("[httptunnel-client] Reconnecting in %v (attempt %d)...", backoff, attempt+1)

		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
	}
}

// Addr returns the listener address.
func (c *Client) Addr() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.listener != nil {
		return c.listener.Addr().String()
	}
	return ""
}

// Stats returns byte counts for the tunnel session.
func (c *Client) Stats() (bytesIn, bytesOut int64) {
	return c.bytesIn.Load(), c.bytesOut.Load()
}

// handleSOCKS5 processes a single SOCKS5 client connection.
func (c *Client) handleSOCKS5(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(30 * time.Second))

	// SOCKS5 greeting
	if err := c.socksGreeting(conn); err != nil {
		c.logger.Printf("[httptunnel-client] greeting error: %v", err)
		return
	}

	// SOCKS5 request — parse target
	target, err := c.socksRequest(conn)
	if err != nil {
		c.logger.Printf("[httptunnel-client] request error: %v", err)
		return
	}

	// Connect through HTTP tunnel
	sid, err := c.tunnelConnect(ctx, target)
	if err != nil {
		c.socksSendReply(conn, repHostUnreach)
		c.logger.Printf("[httptunnel-client] tunnel connect to %s failed: %v", target, err)
		return
	}

	// Send SOCKS5 success reply
	c.socksSendReply(conn, repSucceeded)
	conn.SetDeadline(time.Time{}) // Clear deadline for relay phase

	c.logger.Printf("[httptunnel-client] %s -> tunnel -> %s (sid: %s)", conn.RemoteAddr(), target, sid)

	// Relay data between SOCKS client and HTTP tunnel
	c.relayTunnel(ctx, conn, sid)
}

// socksGreeting handles SOCKS5 version/method negotiation (no-auth only).
func (c *Client) socksGreeting(conn net.Conn) error {
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return fmt.Errorf("read greeting: %w", err)
	}
	if header[0] != socksVersion {
		conn.Write([]byte{socksVersion, authNoAccept})
		return fmt.Errorf("unsupported SOCKS version: %d", header[0])
	}

	nMethods := int(header[1])
	if nMethods == 0 {
		conn.Write([]byte{socksVersion, authNoAccept})
		return fmt.Errorf("no auth methods")
	}

	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(conn, methods); err != nil {
		return fmt.Errorf("read methods: %w", err)
	}

	hasNoAuth := false
	for _, m := range methods {
		if m == authNoAuth {
			hasNoAuth = true
			break
		}
	}
	if !hasNoAuth {
		conn.Write([]byte{socksVersion, authNoAccept})
		return fmt.Errorf("no-auth method not offered")
	}

	conn.Write([]byte{socksVersion, authNoAuth})
	return nil
}

// socksRequest parses the SOCKS5 CONNECT request and returns the target address.
func (c *Client) socksRequest(conn net.Conn) (string, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return "", fmt.Errorf("read request: %w", err)
	}
	if header[0] != socksVersion {
		return "", fmt.Errorf("bad version in request: %d", header[0])
	}
	if header[1] != cmdConnect {
		c.socksSendReply(conn, repCmdNotSupp)
		return "", fmt.Errorf("unsupported command: %d", header[1])
	}

	atyp := header[3]
	var host string

	switch atyp {
	case addrIPv4:
		addr := make([]byte, 4)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return "", fmt.Errorf("read IPv4: %w", err)
		}
		host = net.IP(addr).String()

	case addrDomain:
		dlenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, dlenBuf); err != nil {
			return "", fmt.Errorf("read domain length: %w", err)
		}
		domain := make([]byte, dlenBuf[0])
		if _, err := io.ReadFull(conn, domain); err != nil {
			return "", fmt.Errorf("read domain: %w", err)
		}
		host = string(domain)

	case addrIPv6:
		addr := make([]byte, 16)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return "", fmt.Errorf("read IPv6: %w", err)
		}
		host = net.IP(addr).String()

	default:
		c.socksSendReply(conn, repAddrNotSupp)
		return "", fmt.Errorf("unsupported address type: %d", atyp)
	}

	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		return "", fmt.Errorf("read port: %w", err)
	}
	port := binary.BigEndian.Uint16(portBuf)

	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

// socksSendReply sends a SOCKS5 reply to the client.
func (c *Client) socksSendReply(conn net.Conn, rep byte) {
	resp := make([]byte, 10)
	resp[0] = socksVersion
	resp[1] = rep
	resp[2] = 0x00 // RSV
	resp[3] = addrIPv4
	// BND.ADDR and BND.PORT are zero
	conn.Write(resp)
}

// tunnelConnect sends a connect command to the HTTP tunnel server.
func (c *Client) tunnelConnect(ctx context.Context, target string) (string, error) {
	if c.secure {
		return c.secureTunnelConnect(ctx, target)
	}

	reqURL := fmt.Sprintf("%s?cmd=%s&target=%s", c.serverURL, CmdConnect, url.QueryEscape(target))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, nil)
	if err != nil {
		return "", fmt.Errorf("create request: %w", err)
	}
	c.setHeaders(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("http request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("server returned %d: %s", resp.StatusCode, string(body))
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("read response: %w", err)
	}

	var jsonBody []byte
	if len(c.key) > 0 {
		jsonBody, err = DecodePayload(string(body), c.key)
		if err != nil {
			return "", fmt.Errorf("decode response: %w", err)
		}
	} else {
		jsonBody = body
	}

	var cr connectResponse
	if err := json.Unmarshal(jsonBody, &cr); err != nil {
		return "", fmt.Errorf("parse response: %w", err)
	}
	if cr.SID == "" {
		return "", fmt.Errorf("empty session ID in response")
	}

	return cr.SID, nil
}

// relayTunnel relays data between a local connection and the HTTP tunnel.
func (c *Client) relayTunnel(ctx context.Context, conn net.Conn, sid string) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	done := make(chan struct{}, 2)

	// Send loop: read from SOCKS client, send to tunnel
	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 32768)
		for {
			if ctx.Err() != nil {
				return
			}
			conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, err := conn.Read(buf)
			if n > 0 {
				if sendErr := c.tunnelSend(ctx, sid, buf[:n]); sendErr != nil {
					c.logger.Printf("[httptunnel-client] send error sid=%s: %v", sid, sendErr)
					return
				}
			}
			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					continue
				}
				return
			}
		}
	}()

	// Recv loop: poll tunnel for data, write to SOCKS client
	go func() {
		defer func() { done <- struct{}{} }()
		backoff := 50 * time.Millisecond
		const maxBackoff = 1 * time.Second
		for {
			if ctx.Err() != nil {
				return
			}
			data, err := c.tunnelRecv(ctx, sid)
			if err != nil {
				c.logger.Printf("[httptunnel-client] recv error sid=%s: %v", sid, err)
				return
			}
			if len(data) > 0 {
				conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if _, err := conn.Write(data); err != nil {
					return
				}
				backoff = 50 * time.Millisecond
			} else {
				if backoff < maxBackoff {
					backoff = backoff * 2
					if backoff > maxBackoff {
						backoff = maxBackoff
					}
				}
			}
			time.Sleep(backoff)
		}
	}()

	// Wait for either direction to finish
	<-done
	cancel()

	// Disconnect the tunnel session
	c.tunnelDisconnect(context.Background(), sid)
}

// tunnelSend sends data to the tunnel server.
func (c *Client) tunnelSend(ctx context.Context, sid string, data []byte) error {
	if c.secure {
		return c.secureTunnelSend(ctx, sid, data)
	}

	url := fmt.Sprintf("%s?cmd=%s&sid=%s", c.serverURL, CmdSend, sid)

	var body string
	if len(c.key) > 0 {
		body = EncodePayload(data, c.key)
	} else {
		body = string(data)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		return err
	}
	c.setHeaders(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("send: server returned %d", resp.StatusCode)
	}

	c.bytesOut.Add(int64(len(data)))
	return nil
}

// tunnelRecv receives data from the tunnel server.
func (c *Client) tunnelRecv(ctx context.Context, sid string) ([]byte, error) {
	if c.secure {
		return c.secureTunnelRecv(ctx, sid)
	}

	url := fmt.Sprintf("%s?cmd=%s&sid=%s", c.serverURL, CmdRecv, sid)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, nil)
	if err != nil {
		return nil, err
	}
	c.setHeaders(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("recv: server returned %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if len(body) == 0 {
		return nil, nil
	}

	if len(c.key) > 0 {
		decoded, err := DecodePayload(string(body), c.key)
		if err != nil {
			return nil, err
		}
		c.bytesIn.Add(int64(len(decoded)))
		return decoded, nil
	}
	c.bytesIn.Add(int64(len(body)))
	return body, nil
}

// tunnelDisconnect sends a disconnect command to the tunnel server.
func (c *Client) tunnelDisconnect(ctx context.Context, sid string) {
	if c.secure {
		c.secureTunnelDisconnect(ctx, sid)
		return
	}

	url := fmt.Sprintf("%s?cmd=%s&sid=%s", c.serverURL, CmdDisconnect, sid)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, nil)
	if err != nil {
		return
	}
	c.setHeaders(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return
	}
	resp.Body.Close()
}

// setHeaders adds auth and custom headers to the request.
func (c *Client) setHeaders(req *http.Request) {
	if len(c.key) > 0 {
		req.Header.Set("X-Token", AuthToken(c.key))
	}
	for k, v := range c.customHeaders {
		req.Header.Set(k, v)
	}
}

// --- Secure mode client methods ---

func (c *Client) secureRequest(ctx context.Context, cmd SecureCommand, body string) (string, error) {
	if err := c.ensureSecureSession(ctx); err != nil {
		return "", err
	}

	sequence := c.secureSequence.Add(1)
	if sequence == 0 {
		return "", fmt.Errorf("secure command sequence exhausted")
	}
	cmd.ClientID = c.secureClientID
	cmd.ServerID = c.secureServerID
	cmd.Sequence = sequence
	return c.doSecureRequest(ctx, cmd, body)
}

func (c *Client) ensureSecureSession(ctx context.Context) error {
	c.secureSessionMu.Lock()
	defer c.secureSessionMu.Unlock()

	if c.secureServerID != "" {
		return nil
	}

	cmd := SecureCommand{Action: ActionPing, ClientID: c.secureClientID}
	html, err := c.doSecureRequest(ctx, cmd, "")
	if err != nil {
		return fmt.Errorf("secure handshake: %w", err)
	}

	status, data, err := UnwrapSecureResponse(html, c.secKeys.EncKey)
	if err != nil {
		return fmt.Errorf("secure handshake response: %w", err)
	}
	if status != StatusOK {
		return fmt.Errorf("secure handshake rejected")
	}

	var handshake secureHandshakeResponse
	if err := json.Unmarshal(data, &handshake); err != nil {
		return fmt.Errorf("secure handshake decode: %w", err)
	}
	if handshake.ServerID == "" {
		return fmt.Errorf("secure handshake returned empty server ID")
	}
	c.secureServerID = handshake.ServerID
	return nil
}

func (c *Client) doSecureRequest(ctx context.Context, cmd SecureCommand, body string) (string, error) {
	cookieValue, err := EncodeSecureCommandWithBody(cmd, c.secKeys.EncKey, []byte(body))
	if err != nil {
		return "", fmt.Errorf("encode command: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.serverURL, strings.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("create request: %w", err)
	}

	req.AddCookie(&http.Cookie{
		Name:  c.secKeys.CookieName,
		Value: cookieValue,
	})
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	for k, v := range c.customHeaders {
		req.Header.Set(k, v)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("http request: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("read response: %w", err)
	}

	return string(respBody), nil
}

func (c *Client) secureTunnelConnect(ctx context.Context, target string) (string, error) {
	cmd := SecureCommand{Action: ActionConnect, Target: target}
	html, err := c.secureRequest(ctx, cmd, "")
	if err != nil {
		return "", err
	}

	status, data, err := UnwrapSecureResponse(html, c.secKeys.EncKey)
	if err != nil {
		return "", fmt.Errorf("unwrap response: %w", err)
	}

	if status == StatusError {
		return "", fmt.Errorf("server error: %s", string(data))
	}
	if status == StatusEmpty {
		return "", fmt.Errorf("empty response from server")
	}

	var cr connectResponse
	if err := json.Unmarshal(data, &cr); err != nil {
		return "", fmt.Errorf("parse response: %w", err)
	}
	if cr.SID == "" {
		return "", fmt.Errorf("empty session ID")
	}
	return cr.SID, nil
}

func (c *Client) secureTunnelSend(ctx context.Context, sid string, data []byte) error {
	encoded, err := EncodeSecurePayload(data, c.secKeys.EncKey)
	if err != nil {
		return fmt.Errorf("encode payload: %w", err)
	}

	cmd := SecureCommand{Action: ActionSend, SID: sid}
	html, err := c.secureRequest(ctx, cmd, encoded)
	if err != nil {
		return err
	}

	status, errData, err := UnwrapSecureResponse(html, c.secKeys.EncKey)
	if err != nil {
		return fmt.Errorf("unwrap response: %w", err)
	}
	if status == StatusError {
		return fmt.Errorf("server error: %s", string(errData))
	}

	c.bytesOut.Add(int64(len(data)))
	return nil
}

func (c *Client) secureTunnelRecv(ctx context.Context, sid string) ([]byte, error) {
	cmd := SecureCommand{Action: ActionRecv, SID: sid}
	html, err := c.secureRequest(ctx, cmd, "")
	if err != nil {
		return nil, err
	}

	status, data, err := UnwrapSecureResponse(html, c.secKeys.EncKey)
	if err != nil {
		return nil, fmt.Errorf("unwrap response: %w", err)
	}

	switch status {
	case StatusOK:
		c.bytesIn.Add(int64(len(data)))
		return data, nil
	case StatusEmpty:
		return nil, nil
	case StatusError:
		return nil, fmt.Errorf("server error: %s", string(data))
	}
	return nil, nil
}

func (c *Client) secureTunnelDisconnect(ctx context.Context, sid string) {
	cmd := SecureCommand{Action: ActionDisconnect, SID: sid}
	c.secureRequest(ctx, cmd, "")
}
