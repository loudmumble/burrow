// Package dns provides a DNS tunnel transport for Burrow. It encodes tunnel
// traffic inside DNS queries and responses, allowing data exfiltration through
// networks that only permit DNS traffic. Upstream data (client->server) is
// base32-encoded in query subdomain labels; downstream data (server->client) is
// base64-encoded in TXT records. The client polls the server periodically to
// pull downstream data, and all packets are protected by the shared reliable
// sliding-window ARQ shim so sessions survive packet loss and resolver reordering.
//
// Query format: <data-labels>.<seq>.<session-id>.t.tun.
// Response format: TXT record containing base64-encoded payload.
package dns

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base32"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/loudmumble/burrow/internal/transport"
	"github.com/loudmumble/burrow/internal/transport/reliable"
)

func init() {
	transport.Registry["dns"] = func() transport.Transport { return NewDNSTransport() }
}

// b32 is base32 without padding, safe for DNS labels (case-insensitive).
var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

const (
	// maxLabelLen is the max characters per DNS label.
	maxLabelLen = 63
	// maxPayloadPerQuery is the max raw bytes encodable per query (~110 bytes
	// after base32 encoding across multiple labels of 63 chars each).
	maxPayloadPerQuery = 110
	// maxTXTPayload is the max raw bytes in a single TXT response.
	maxTXTPayload = 400
	// pollInterval is how often the client polls for downstream data.
	pollInterval = 50 * time.Millisecond
	// tunnelZone is the fixed DNS zone suffix for tunnel queries.
	tunnelZone = "t.tun."
)

// ---------------------------------------------------------------------------
// DNSTransport: implements transport.Transport and transport.ProfileSetter
// ---------------------------------------------------------------------------

// DNSTransport implements transport.Transport over DNS query-response pairs
// with reliable ARQ framing.
type DNSTransport struct {
	server    *mdns.Server
	sessions  map[string]*tunnelSession
	connCh    chan net.Conn
	mu        sync.Mutex
	addr      string
	done      chan struct{}
	closeOnce sync.Once
	profile   transport.Profile
}

// tunnelSession holds per-session packet endpoint and reliable conn on the server.
type tunnelSession struct {
	ep   *dnsServerEndpoint
	conn *reliable.Conn
}

// NewDNSTransport creates a new DNS tunnel transport.
func NewDNSTransport() *DNSTransport {
	return &DNSTransport{
		sessions: make(map[string]*tunnelSession),
		connCh:   make(chan net.Conn, 64),
		done:     make(chan struct{}),
	}
}

// Name returns the transport identifier.
func (t *DNSTransport) Name() string { return "dns" }

// SetProfile configures polling jitter for DNS client connections.
func (t *DNSTransport) SetProfile(p transport.Profile) {
	t.mu.Lock()
	t.profile = p
	t.mu.Unlock()
}

// Listen starts a UDP DNS server on addr (e.g. ":15353") that handles tunnel
// queries. Non-blocking: returns once the server is accepting packets.
func (t *DNSTransport) Listen(_ context.Context, addr string, _ *tls.Config) error {
	network := transport.NetworkForAddr(addr, "udp")
	pc, err := net.ListenPacket(network, addr)
	if err != nil {
		return fmt.Errorf("dns transport listen: %w", err)
	}
	transport.TunePacketConn(pc)

	t.mu.Lock()
	t.addr = pc.LocalAddr().String()
	t.mu.Unlock()

	mux := mdns.NewServeMux()
	mux.HandleFunc(".", t.handleDNS)

	started := make(chan struct{})
	t.server = &mdns.Server{
		PacketConn:        pc,
		Handler:           mux,
		NotifyStartedFunc: func() { close(started) },
	}

	go func() {
		if err := t.server.ActivateAndServe(); err != nil {
			log.Printf("[dns] server error: %v", err)
		}
	}()

	<-started
	return nil
}

// handleDNS processes an incoming DNS query, extracts the upstream reliable
// packet from subdomain labels, delivers it to the session, and returns one
// queued downstream reliable packet in a TXT record.
func (t *DNSTransport) handleDNS(w mdns.ResponseWriter, r *mdns.Msg) {
	if len(r.Question) == 0 {
		return
	}

	q := r.Question[0]
	name := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	parts := strings.Split(name, ".")

	// Locate the "t.tun" zone marker (supports both direct "<data>.<seq>.<sid>.t.tun"
	// and delegated DoH domains "<data>.<seq>.<sid>.t.tun.<domain>").
	zi := -1
	for i := 2; i < len(parts)-1; i++ {
		if parts[i] == "t" && parts[i+1] == "tun" {
			zi = i
			break
		}
	}
	if zi < 3 {
		replyNXDomain(w, r)
		return
	}

	sessionID := parts[zi-1]
	dataLabels := parts[:zi-2]

	// Decode upstream packet from data labels
	var payload []byte
	if len(dataLabels) > 0 {
		encoded := strings.Join(dataLabels, "")
		if encoded != "" && encoded != "p" {
			dec, err := b32.DecodeString(strings.ToUpper(encoded))
			if err != nil {
				replyNXDomain(w, r)
				return
			}
			payload = dec
		}
	}

	// Get or create session
	t.mu.Lock()
	sess, exists := t.sessions[sessionID]
	if !exists {
		sid := sessionID
		ep := newDNSServerEndpoint(sid, func() {
			t.mu.Lock()
			delete(t.sessions, sid)
			t.mu.Unlock()
		})
		rconn := reliable.NewConn(ep, reliable.Config{
			MaxPayload:         maxTXTPayload - reliable.HeaderSize,
			WindowSize:         16,
			RetransmitInterval: 200 * time.Millisecond,
		})
		sess = &tunnelSession{ep: ep, conn: rconn}
		t.sessions[sessionID] = sess
		t.mu.Unlock()

		select {
		case t.connCh <- rconn:
		case <-t.done:
			rconn.Close()
			return
		default:
			rconn.Close()
			replyNXDomain(w, r)
			return
		}
	} else {
		t.mu.Unlock()
	}

	// Deliver upstream reliable packet (if non-poll)
	if len(payload) > 0 {
		sess.ep.deliverUpstream(payload)
	}

	// Pop one queued downstream reliable packet for the TXT response
	downstream := sess.ep.popDownstream()

	msg := new(mdns.Msg)
	msg.SetReply(r)
	msg.Authoritative = true

	txtVal := ""
	if len(downstream) > 0 {
		txtVal = base64.StdEncoding.EncodeToString(downstream)
	}
	msg.Answer = append(msg.Answer, &mdns.TXT{
		Hdr: mdns.RR_Header{
			Name:   q.Name,
			Rrtype: mdns.TypeTXT,
			Class:  mdns.ClassINET,
			Ttl:    0,
		},
		Txt: splitTXT(txtVal),
	})

	if err := w.WriteMsg(msg); err != nil {
		log.Printf("[dns] write response for session %s: %v", sessionID, err)
	}
}

// Accept returns the next inbound connection from a DNS tunnel client. Blocks.
func (t *DNSTransport) Accept() (net.Conn, error) {
	select {
	case conn := <-t.connCh:
		return conn, nil
	case <-t.done:
		return nil, transport.ErrTransportClosed
	}
}

// Dial creates a client-side reliable DNS tunnel connection to a server at addr.
// addr should be "host:port" (e.g. "127.0.0.1:15353").
func (t *DNSTransport) Dial(_ context.Context, addr string, _ *tls.Config) (net.Conn, error) {
	t.mu.Lock()
	jitter := t.profile.PollJitter
	t.mu.Unlock()

	ep := newDNSClientEndpoint(randomHex(8), addr, jitter)
	conn := reliable.NewConn(ep, reliable.Config{
		MaxPayload:         maxPayloadPerQuery - reliable.HeaderSize,
		WindowSize:         16,
		RetransmitInterval: 200 * time.Millisecond,
	})
	return conn, nil
}

func (t *DNSTransport) DialWithRetry(ctx context.Context, addr string, tlsCfg *tls.Config, baseDelay time.Duration, maxRetries int) (net.Conn, error) {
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

// Close shuts down the DNS transport and all sessions.
func (t *DNSTransport) Close() error {
	var err error
	t.closeOnce.Do(func() {
		close(t.done)

		t.mu.Lock()
		sessions := make([]*tunnelSession, 0, len(t.sessions))
		for _, s := range t.sessions {
			sessions = append(sessions, s)
		}
		t.sessions = make(map[string]*tunnelSession)
		t.mu.Unlock()

		for _, s := range sessions {
			s.conn.Close()
		}

		if t.server != nil {
			err = t.server.Shutdown()
		}
	})
	return err
}

// Addr returns the actual listen address after Listen.
func (t *DNSTransport) Addr() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.addr
}

// ---------------------------------------------------------------------------
// dnsServerEndpoint: server-side reliable.PacketEndpoint
// ---------------------------------------------------------------------------

type dnsServerEndpoint struct {
	addr      *dnsAddr
	inCh      chan []byte
	outCh     chan []byte
	closed    chan struct{}
	closeOnce sync.Once
	onClose   func()
}

func newDNSServerEndpoint(sessionID string, onClose func()) *dnsServerEndpoint {
	return &dnsServerEndpoint{
		addr:    &dnsAddr{session: sessionID},
		inCh:    make(chan []byte, 128),
		outCh:   make(chan []byte, 128),
		closed:  make(chan struct{}),
		onClose: onClose,
	}
}

func (e *dnsServerEndpoint) deliverUpstream(pkt []byte) {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case e.inCh <- cp:
	case <-e.closed:
	default:
	}
}

func (e *dnsServerEndpoint) popDownstream() []byte {
	select {
	case pkt := <-e.outCh:
		return pkt
	default:
		return nil
	}
}

func (e *dnsServerEndpoint) SendPacket(pkt []byte) error {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case e.outCh <- cp:
		return nil
	case <-e.closed:
		return net.ErrClosed
	default:
		// Queue full; drop so reliable ARQ retransmits when space frees.
		return nil
	}
}

func (e *dnsServerEndpoint) RecvPacket() ([]byte, error) {
	select {
	case pkt := <-e.inCh:
		return pkt, nil
	case <-e.closed:
		return nil, io.EOF
	}
}

func (e *dnsServerEndpoint) Close() error {
	e.closeOnce.Do(func() {
		close(e.closed)
		if e.onClose != nil {
			e.onClose()
		}
	})
	return nil
}

func (e *dnsServerEndpoint) LocalAddr() net.Addr  { return e.addr }
func (e *dnsServerEndpoint) RemoteAddr() net.Addr { return e.addr }

// ---------------------------------------------------------------------------
// dnsClientEndpoint: client-side reliable.PacketEndpoint
// ---------------------------------------------------------------------------

type dnsClientEndpoint struct {
	sessionID  string
	serverAddr string
	pollJitter int
	addr       *dnsAddr
	inCh       chan []byte
	closed     chan struct{}
	pollDone   chan struct{}
	closeOnce  sync.Once

	sendMu sync.Mutex
	seq    uint32
	client *mdns.Client
}

func newDNSClientEndpoint(sessionID, serverAddr string, pollJitter int) *dnsClientEndpoint {
	e := &dnsClientEndpoint{
		sessionID:  sessionID,
		serverAddr: serverAddr,
		pollJitter: pollJitter,
		addr:       &dnsAddr{session: sessionID},
		inCh:       make(chan []byte, 128),
		closed:     make(chan struct{}),
		pollDone:   make(chan struct{}),
		client: &mdns.Client{
			Net:     transport.NetworkForAddr(serverAddr, "udp"),
			Timeout: 2 * time.Second,
		},
	}
	go e.pollLoop()
	return e
}

func (e *dnsClientEndpoint) enqueueDownstream(pkt []byte) {
	if len(pkt) == 0 {
		return
	}
	select {
	case e.inCh <- pkt:
	case <-e.closed:
	default:
	}
}

func (e *dnsClientEndpoint) doQuery(data []byte) ([]byte, error) {
	seq := e.seq
	e.seq++

	qname := buildQueryName(data, seq, e.sessionID)
	msg := new(mdns.Msg)
	msg.SetQuestion(qname, mdns.TypeTXT)
	msg.RecursionDesired = false

	resp, _, err := e.client.Exchange(msg, e.serverAddr)
	if err != nil {
		return nil, err
	}
	return extractTXTPayload(resp), nil
}

func (e *dnsClientEndpoint) pollLoop() {
	defer close(e.pollDone)
	for {
		delay := transport.JitterDuration(pollInterval, e.pollJitter)
		timer := time.NewTimer(delay)
		select {
		case <-e.closed:
			timer.Stop()
			return
		case <-timer.C:
		}

		// Drain any burst of queued downstream packets immediately.
		for {
			select {
			case <-e.closed:
				return
			default:
			}
			e.sendMu.Lock()
			resp, err := e.doQuery(nil)
			if err == nil && len(resp) > 0 {
				e.enqueueDownstream(resp)
			}
			e.sendMu.Unlock()
			if err != nil || len(resp) == 0 {
				break
			}
		}
	}
}

func (e *dnsClientEndpoint) SendPacket(pkt []byte) error {
	select {
	case <-e.closed:
		return net.ErrClosed
	default:
	}

	e.sendMu.Lock()
	resp, err := e.doQuery(pkt)
	if err == nil && len(resp) > 0 {
		e.enqueueDownstream(resp)
	}
	e.sendMu.Unlock()
	return err
}

func (e *dnsClientEndpoint) RecvPacket() ([]byte, error) {
	select {
	case pkt := <-e.inCh:
		return pkt, nil
	case <-e.closed:
		return nil, io.EOF
	}
}

func (e *dnsClientEndpoint) Close() error {
	e.closeOnce.Do(func() {
		close(e.closed)
		<-e.pollDone
	})
	return nil
}

func (e *dnsClientEndpoint) LocalAddr() net.Addr  { return e.addr }
func (e *dnsClientEndpoint) RemoteAddr() net.Addr { return e.addr }

// ---------------------------------------------------------------------------
// dnsAddr: net.Addr for DNS tunnel connections
// ---------------------------------------------------------------------------

type dnsAddr struct {
	session string
}

func (a *dnsAddr) Network() string { return "dns" }
func (a *dnsAddr) String() string  { return "dns://" + a.session }

// ---------------------------------------------------------------------------
// Protocol helpers
// ---------------------------------------------------------------------------

// BuildQueryName constructs the canonical DNS tunnel query name:
// <base32-labels>.<seq>.<sessionID>.t.tun.[<domain>.]
// When data is empty, uses the poll marker "p".
func BuildQueryName(data []byte, seq uint32, sessionID, domain string) string {
	var labels []string

	if len(data) > 0 {
		encoded := strings.ToLower(b32.EncodeToString(data))
		for len(encoded) > 0 {
			end := maxLabelLen
			if end > len(encoded) {
				end = len(encoded)
			}
			labels = append(labels, encoded[:end])
			encoded = encoded[end:]
		}
	} else {
		labels = append(labels, "p") // poll/keepalive marker
	}

	labels = append(labels, fmt.Sprintf("%d", seq), sessionID, "t", "tun")
	d := strings.Trim(strings.TrimSpace(domain), ".")
	if d != "" && d != "t.tun" {
		labels = append(labels, d)
	}
	return strings.Join(labels, ".") + "."
}

func buildQueryName(data []byte, seq uint32, sessionID string) string {
	return BuildQueryName(data, seq, sessionID, "")
}

// extractTXTPayload extracts and base64-decodes the payload from a TXT response.
func extractTXTPayload(msg *mdns.Msg) []byte {
	if msg == nil {
		return nil
	}
	for _, rr := range msg.Answer {
		txt, ok := rr.(*mdns.TXT)
		if !ok {
			continue
		}
		joined := strings.Join(txt.Txt, "")
		if joined == "" {
			return nil
		}
		data, err := base64.StdEncoding.DecodeString(joined)
		if err != nil {
			return nil
		}
		return data
	}
	return nil
}

// splitTXT splits a string into chunks of at most 255 bytes for TXT records.
func splitTXT(s string) []string {
	if s == "" {
		return []string{""}
	}
	var chunks []string
	for len(s) > 0 {
		end := 255
		if end > len(s) {
			end = len(s)
		}
		chunks = append(chunks, s[:end])
		s = s[end:]
	}
	return chunks
}

// replyNXDomain sends an NXDOMAIN response for non-tunnel queries.
func replyNXDomain(w mdns.ResponseWriter, r *mdns.Msg) {
	msg := new(mdns.Msg)
	msg.SetReply(r)
	msg.Rcode = mdns.RcodeNameError
	if err := w.WriteMsg(msg); err != nil {
		log.Printf("[dns] write NXDOMAIN response: %v", err)
	}
}

// randomHex generates n random hex characters.
func randomHex(n int) string {
	b := make([]byte, (n+1)/2)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b)[:n]
}
