// Package doh provides a DNS-over-HTTPS (DoH) transport for Burrow.
// Agent traffic is encoded as DNS queries sent to standard DoH providers
// (Cloudflare, Google) — indistinguishable from normal web browsing.
//
// This is a data channel using DNS TXT queries to encode/decode payloads,
// routed through HTTPS to DoH resolvers. It reuses the existing DNS
// transport framing but wraps it in standard DoH HTTP requests.
package doh

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/loudmumble/burrow/internal/transport"
	dnstransport "github.com/loudmumble/burrow/internal/transport/dns"
	"github.com/loudmumble/burrow/internal/transport/reliable"
)

func init() {
	transport.Registry["doh"] = func() transport.Transport { return New() }
}

// Resolver endpoints for DNS-over-HTTPS.
var defaultResolvers = []string{
	"https://cloudflare-dns.com/dns-query",
	"https://dns.google/dns-query",
}

// Transport implements the DoH transport.
type Transport struct {
	resolvers []string
	client    *http.Client // optional override for custom resolvers / tests
	profile   transport.Profile
	mu        sync.Mutex
}

// New creates a DoH transport with default public resolvers.
func New() *Transport {
	return &Transport{
		resolvers: defaultResolvers,
	}
}

// NewWithResolvers creates a DoH transport using custom resolver URLs and optional HTTP client.
func NewWithResolvers(resolvers []string, client *http.Client) *Transport {
	if len(resolvers) == 0 {
		resolvers = defaultResolvers
	}
	return &Transport{
		resolvers: resolvers,
		client:    client,
	}
}

// Name returns the transport identifier.
func (t *Transport) Name() string { return "doh" }

// SetProfile configures custom headers, Host header, and polling jitter.
func (t *Transport) SetProfile(p transport.Profile) {
	t.mu.Lock()
	t.profile = p
	t.mu.Unlock()
}

// Listen is not supported for DoH — it's a client-side transport only.
func (t *Transport) Listen(ctx context.Context, addr string, tlsCfg *tls.Config) error {
	return fmt.Errorf("doh: listen not supported (use server-side DNS transport)")
}

// Accept is not supported for DoH.
func (t *Transport) Accept() (net.Conn, error) {
	return nil, fmt.Errorf("doh: accept not supported")
}

// Dial creates a connection that tunnels data through DoH queries.
// The addr parameter is the C2 domain (e.g., "c2.example.com").
// Note: tlsCfg (which carries the C2 server's TLS fingerprint pin) is intentionally
// NOT applied to the public DoH resolver HTTPS client, which verifies against system CAs.
func (t *Transport) Dial(ctx context.Context, addr string, _ *tls.Config) (net.Conn, error) {
	domain := strings.TrimSpace(addr)
	if h, _, err := net.SplitHostPort(domain); err == nil {
		domain = h
	}
	domain = strings.TrimSuffix(domain, ".")

	t.mu.Lock()
	client := t.client
	resolvers := append([]string(nil), t.resolvers...)
	profile := t.profile
	t.mu.Unlock()

	if client == nil {
		client = &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
				},
			},
		}
	}

	sid := randomHex(8)
	ep := &dohEndpoint{
		sessionID: sid,
		domain:    domain,
		resolvers: resolvers,
		client:    client,
		profile:   profile,
		recvCh:    make(chan []byte, 128),
		stopCh:    make(chan struct{}),
		pollDone:  make(chan struct{}),
	}
	go ep.pollLoop()

	conn := reliable.NewConn(ep, reliable.Config{
		MaxPayload:         maxWriteChunk - reliable.HeaderSize,
		WindowSize:         16,
		RetransmitInterval: 300 * time.Millisecond,
	})
	return conn, nil
}

func (t *Transport) DialWithRetry(ctx context.Context, addr string, tlsCfg *tls.Config, baseDelay time.Duration, maxRetries int) (net.Conn, error) {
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

// Close is a no-op for the transport (connections close individually).
func (t *Transport) Close() error { return nil }

// Addr returns empty — DoH has no local listen address.
func (t *Transport) Addr() string { return "" }

type dohAddr struct {
	session string
}

func (a *dohAddr) Network() string { return "doh" }
func (a *dohAddr) String() string  { return "doh://" + a.session }

// dohEndpoint implements reliable.PacketEndpoint over DoH TXT queries using
// the canonical DNS tunnel framing (<base32-labels>.<seq>.<sid>.t.tun.<domain>).
type dohEndpoint struct {
	sessionID string
	domain    string
	resolvers []string
	client    *http.Client
	profile   transport.Profile

	recvCh   chan []byte
	stopCh   chan struct{}
	pollDone chan struct{}
	once     sync.Once

	sendMu sync.Mutex
	seq    atomic.Uint32
	closed atomic.Bool
}

func (e *dohEndpoint) enqueueDownstream(data []byte) {
	if len(data) == 0 {
		return
	}
	select {
	case e.recvCh <- data:
	case <-e.stopCh:
	default:
	}
}

func (e *dohEndpoint) pollLoop() {
	defer close(e.pollDone)
	for {
		delay := transport.JitterDuration(100*time.Millisecond, e.profile.PollJitter)
		timer := time.NewTimer(delay)
		select {
		case <-e.stopCh:
			timer.Stop()
			return
		case <-timer.C:
		}

		// Drain queued downstream packets immediately when responses are non-empty.
		for {
			select {
			case <-e.stopCh:
				return
			default:
			}
			e.sendMu.Lock()
			seq := e.seq.Add(1) - 1
			qname := dnstransport.BuildQueryName(nil, seq, e.sessionID, e.domain)
			data, err := e.queryTXT(qname, int64(seq))
			if err == nil && len(data) > 0 {
				e.enqueueDownstream(data)
			}
			e.sendMu.Unlock()
			if err != nil || len(data) == 0 {
				break
			}
		}
	}
}

// maxWriteChunk keeps base32-encoded labels + seq + sid + t.tun + domain under 253 chars.
const maxWriteChunk = 80

func (e *dohEndpoint) SendPacket(pkt []byte) error {
	if e.closed.Load() {
		return net.ErrClosed
	}

	e.sendMu.Lock()
	defer e.sendMu.Unlock()

	seq := e.seq.Add(1) - 1
	qname := dnstransport.BuildQueryName(pkt, seq, e.sessionID, e.domain)
	resp, err := e.queryTXT(qname, int64(seq))
	if err != nil {
		return err
	}
	if len(resp) > 0 {
		e.enqueueDownstream(resp)
	}
	return nil
}

func (e *dohEndpoint) RecvPacket() ([]byte, error) {
	select {
	case data := <-e.recvCh:
		return data, nil
	case <-e.stopCh:
		return nil, io.EOF
	}
}

func (e *dohEndpoint) Close() error {
	e.once.Do(func() {
		e.closed.Store(true)
		close(e.stopCh)
		<-e.pollDone
	})
	return nil
}

func (e *dohEndpoint) LocalAddr() net.Addr  { return &dohAddr{session: e.sessionID} }
func (e *dohEndpoint) RemoteAddr() net.Addr { return &dohAddr{session: e.sessionID} }

type dohJSONResponse struct {
	Status int `json:"Status"`
	Answer []struct {
		Type int    `json:"type"`
		Data string `json:"data"`
	} `json:"Answer"`
}

// queryTXT sends a DoH JSON query (type=TXT) and returns the base64-decoded downstream payload.
func (e *dohEndpoint) queryTXT(name string, seqVal int64) ([]byte, error) {
	resolver := e.resolvers[int(seqVal)%len(e.resolvers)]
	qname := strings.TrimSuffix(name, ".")
	reqURL := fmt.Sprintf("%s?name=%s&type=TXT", resolver, url.QueryEscape(qname))

	req, err := http.NewRequest(http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-json")
	for k, v := range e.profile.Headers {
		req.Header.Set(k, v)
	}
	if e.profile.HostHeader != "" {
		req.Host = e.profile.HostHeader
	}

	resp, err := e.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("doh query: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh query status %d", resp.StatusCode)
	}

	var parsed dohJSONResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("doh decode json: %w", err)
	}
	for _, ans := range parsed.Answer {
		if ans.Type != 16 { // TXT record
			continue
		}
		txt := parseTXTData(ans.Data)
		if txt == "" {
			return nil, nil
		}
		decoded, err := base64.StdEncoding.DecodeString(txt)
		if err != nil {
			return nil, nil
		}
		return decoded, nil
	}
	return nil, nil
}

// parseTXTData strips DNS TXT quoting (e.g. `"chunk1" "chunk2"` -> `chunk1chunk2`).
func parseTXTData(raw string) string {
	s := strings.TrimSpace(raw)
	if !strings.Contains(s, "\"") {
		return s
	}
	var out strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		if s[i] == '"' {
			inQuote = !inQuote
			continue
		}
		if inQuote {
			out.WriteByte(s[i])
		}
	}
	return out.String()
}

func chunkString(s string, size int) []string {
	var chunks []string
	for len(s) > 0 {
		if len(s) < size {
			size = len(s)
		}
		chunks = append(chunks, s[:size])
		s = s[size:]
	}
	return chunks
}

func randomHex(n int) string {
	b := make([]byte, (n+1)/2)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b)[:n]
}

type timeoutError struct{}

func (e *timeoutError) Error() string   { return "i/o timeout" }
func (e *timeoutError) Timeout() bool   { return true }
func (e *timeoutError) Temporary() bool { return true }
