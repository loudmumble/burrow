// Package icmp provides an ICMP echo-based transport for Burrow tunnel traffic.
// It embeds tunnel data in ICMP Echo Request (client->server, Type 8) and
// Echo Reply (server->client, Type 0) packets, allowing traffic through
// networks that block TCP/UDP but permit ICMP (ping).
//
// Sessions are demultiplexed by (remoteAddr, echo.ID) so multiple agents behind
// the same NAT gateway can connect concurrently, and wrapped with the shared
// reliable ARQ shim so yamux sessions survive packet loss and reordering.
//
// Two modes are supported:
//   - "ip4:icmp" (production): uses raw ICMP sockets, requires root or CAP_NET_RAW
//   - "udp4" (testing): uses plain UDP sockets carrying ICMP-framed payloads, no root required
package icmp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/loudmumble/burrow/internal/transport"
	"github.com/loudmumble/burrow/internal/transport/reliable"
	goicmp "golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

const (
	// protocolICMP is the IANA protocol number for ICMPv4.
	protocolICMP = 1

	// maxPayload is the maximum tunnel payload per ICMP packet.
	// Keeps total packet size well within typical 1500-byte MTU.
	maxPayload = 1400

	// icmpMagic identifies Burrow ICMP tunnel frames so stray OS pings are ignored.
	icmpMagic0 byte = 'B'
	icmpMagic1 byte = 'R'
	icmpHdrLen      = 2
)

func init() {
	transport.Registry["icmp"] = func() transport.Transport { return NewICMPTransport(false) }
}

// ICMPTransport implements transport.Transport over ICMP echo request/reply
// packets with reliable sliding-window framing.
type ICMPTransport struct {
	UseUDP    bool // true = "udp4" (no root), false = "ip4:icmp" (root)
	listener  net.PacketConn
	sessions  map[string]*icmpSession
	connCh    chan net.Conn
	mu        sync.Mutex
	addr      string
	done      chan struct{}
	closeOnce sync.Once
}

type icmpSession struct {
	ep   *icmpEndpoint
	conn *reliable.Conn
}

func NewICMPTransport(useUDP bool) *ICMPTransport {
	return &ICMPTransport{
		UseUDP:   useUDP,
		sessions: make(map[string]*icmpSession),
		connCh:   make(chan net.Conn, 64),
		done:     make(chan struct{}),
	}
}

// Name returns the transport identifier.
func (t *ICMPTransport) Name() string { return "icmp" }

func (t *ICMPTransport) openPacketConn(addr string) (net.PacketConn, error) {
	var pc net.PacketConn
	var err error
	if t.UseUDP {
		pc, err = net.ListenPacket("udp4", addr)
	} else {
		host := addr
		if h, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
			host = h
		}
		pc, err = goicmp.ListenPacket("ip4:icmp", host)
	}
	if err == nil {
		transport.TunePacketConn(pc)
	}
	return pc, err
}

func (t *ICMPTransport) resolveAddr(addr string) (net.Addr, error) {
	if t.UseUDP {
		return net.ResolveUDPAddr("udp4", addr)
	}
	host := addr
	if h, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
		host = h
	}
	return net.ResolveIPAddr("ip4", host)
}

// Listen starts an ICMP listener on addr. For "udp4" mode, addr should be
// "host:port" (use port 0 for auto-assign). For "ip4:icmp" mode, addr should
// be an IP address like "0.0.0.0". Non-blocking.
func (t *ICMPTransport) Listen(_ context.Context, addr string, _ *tls.Config) error {
	pc, err := t.openPacketConn(addr)
	if err != nil {
		return fmt.Errorf("icmp transport listen: %w", err)
	}

	t.mu.Lock()
	t.listener = pc
	t.addr = pc.LocalAddr().String()
	t.mu.Unlock()

	go t.recvLoop()
	return nil
}

// recvLoop reads incoming ICMP Echo Request packets, demultiplexes by
// (remoteAddr, echo.ID), and delivers reliable frames to the session.
func (t *ICMPTransport) recvLoop() {
	buf := make([]byte, 65535)

	t.mu.Lock()
	pc := t.listener
	t.mu.Unlock()
	if pc == nil {
		return
	}

	for {
		select {
		case <-t.done:
			return
		default:
		}

		if err := pc.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
			return
		}

		n, raddr, err := pc.ReadFrom(buf)
		if err != nil {
			if isTimeout(err) {
				continue
			}
			return
		}

		msg, err := goicmp.ParseMessage(protocolICMP, buf[:n])
		if err != nil {
			continue
		}

		// Server accepts Echo Request (Type 8) packets only; ignore our own
		// Echo Replies (Type 0) and unrelated ICMP control messages.
		if msg.Type != ipv4.ICMPTypeEcho {
			continue
		}

		echo, ok := msg.Body.(*goicmp.Echo)
		if !ok || len(echo.Data) < icmpHdrLen+reliable.HeaderSize {
			continue
		}
		if echo.Data[0] != icmpMagic0 || echo.Data[1] != icmpMagic1 {
			continue
		}

		payload := echo.Data[icmpHdrLen:]
		key := fmt.Sprintf("%s#%d", raddr.String(), echo.ID)

		t.mu.Lock()
		sess, exists := t.sessions[key]
		isNew := false
		if !exists {
			sessionKey := key
			ep := newICMPEndpoint(pc, raddr, echo.ID, false)
			ep.onClose = func() {
				t.mu.Lock()
				delete(t.sessions, sessionKey)
				t.mu.Unlock()
			}
			rconn := reliable.NewConn(ep, reliable.Config{
				MaxPayload:         maxPayload - icmpHdrLen - reliable.HeaderSize,
				WindowSize:         16,
				RetransmitInterval: 150 * time.Millisecond,
			})
			sess = &icmpSession{ep: ep, conn: rconn}
			t.sessions[key] = sess
			isNew = true
		}
		sess.ep.deliver(payload)
		t.mu.Unlock()

		if isNew {
			select {
			case t.connCh <- sess.conn:
			case <-t.done:
				sess.conn.Close()
				return
			}
		}
	}
}

// Accept returns the next inbound ICMP connection. Blocks until available.
func (t *ICMPTransport) Accept() (net.Conn, error) {
	t.mu.Lock()
	pc := t.listener
	t.mu.Unlock()

	if pc == nil {
		return nil, errors.New("icmp transport: not listening")
	}

	select {
	case conn := <-t.connCh:
		return conn, nil
	case <-t.done:
		return nil, transport.ErrTransportClosed
	}
}

// Dial connects to an ICMP endpoint at addr and returns a reliable net.Conn.
// For "udp4" mode, addr is "host:port". For "ip4:icmp", addr is an IP.
func (t *ICMPTransport) Dial(_ context.Context, addr string, _ *tls.Config) (net.Conn, error) {
	clientAddr := ""
	if t.UseUDP {
		clientAddr = "0.0.0.0:0"
	}
	pc, err := t.openPacketConn(clientAddr)
	if err != nil {
		return nil, fmt.Errorf("icmp transport dial: %w", err)
	}

	remoteAddr, err := t.resolveAddr(addr)
	if err != nil {
		pc.Close()
		return nil, fmt.Errorf("icmp resolve addr %s: %w", addr, err)
	}

	sessionID := rand.IntN(65534) + 1
	ep := newICMPEndpoint(pc, remoteAddr, sessionID, true)
	go ep.clientRecvLoop()

	conn := reliable.NewConn(ep, reliable.Config{
		MaxPayload:         maxPayload - icmpHdrLen - reliable.HeaderSize,
		WindowSize:         16,
		RetransmitInterval: 150 * time.Millisecond,
	})
	return conn, nil
}

func (t *ICMPTransport) DialWithRetry(ctx context.Context, addr string, tlsCfg *tls.Config, baseDelay time.Duration, maxRetries int) (net.Conn, error) {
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

// Close shuts down the ICMP transport. Safe to call multiple times.
func (t *ICMPTransport) Close() error {
	var err error
	t.closeOnce.Do(func() {
		close(t.done)

		t.mu.Lock()
		pc := t.listener
		sessions := make([]*icmpSession, 0, len(t.sessions))
		for _, s := range t.sessions {
			sessions = append(sessions, s)
		}
		t.sessions = make(map[string]*icmpSession)
		t.mu.Unlock()

		for _, s := range sessions {
			s.conn.Close()
		}
		if pc != nil {
			err = pc.Close()
		}
	})
	return err
}

// Addr returns the actual listen address after Listen.
func (t *ICMPTransport) Addr() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.addr
}

// ---------------------------------------------------------------------------
// icmpEndpoint — reliable.PacketEndpoint over ICMP Echo Request/Reply
// ---------------------------------------------------------------------------

type icmpEndpoint struct {
	pc        net.PacketConn
	remote    net.Addr
	sessionID int
	isClient  bool // true = sends Echo Request (Type 8), receives Echo Reply (Type 0)
	onClose   func()

	seq       atomic.Uint32
	inCh      chan []byte
	done      chan struct{}
	closeOnce sync.Once
	writeMu   sync.Mutex
}

func newICMPEndpoint(pc net.PacketConn, remote net.Addr, id int, isClient bool) *icmpEndpoint {
	return &icmpEndpoint{
		pc:        pc,
		remote:    remote,
		sessionID: id,
		isClient:  isClient,
		inCh:      make(chan []byte, 128),
		done:      make(chan struct{}),
	}
}

func (e *icmpEndpoint) deliver(pkt []byte) {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case e.inCh <- cp:
	case <-e.done:
	default:
		// Drop on overflow; reliable ARQ will retransmit.
	}
}

func (e *icmpEndpoint) SendPacket(pkt []byte) error {
	select {
	case <-e.done:
		return net.ErrClosed
	default:
	}

	e.writeMu.Lock()
	defer e.writeMu.Unlock()

	msgType := ipv4.ICMPTypeEchoReply
	if e.isClient {
		msgType = ipv4.ICMPTypeEcho
	}

	data := make([]byte, icmpHdrLen+len(pkt))
	data[0] = icmpMagic0
	data[1] = icmpMagic1
	copy(data[icmpHdrLen:], pkt)

	seq := int(e.seq.Add(1)) & 0xFFFF
	msg := &goicmp.Message{
		Type: msgType,
		Code: 0,
		Body: &goicmp.Echo{
			ID:   e.sessionID & 0xFFFF,
			Seq:  seq,
			Data: data,
		},
	}

	wb, err := msg.Marshal(nil)
	if err != nil {
		return fmt.Errorf("icmp marshal: %w", err)
	}
	if _, err := e.pc.WriteTo(wb, e.remote); err != nil {
		return fmt.Errorf("icmp write: %w", err)
	}
	return nil
}

func (e *icmpEndpoint) RecvPacket() ([]byte, error) {
	select {
	case pkt := <-e.inCh:
		return pkt, nil
	case <-e.done:
		return nil, io.EOF
	}
}

// clientRecvLoop reads ICMP Echo Reply (Type 0) packets on the client's PacketConn.
func (e *icmpEndpoint) clientRecvLoop() {
	buf := make([]byte, 65535)
	for {
		select {
		case <-e.done:
			return
		default:
		}

		if err := e.pc.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
			return
		}

		n, _, err := e.pc.ReadFrom(buf)
		if err != nil {
			if isTimeout(err) {
				continue
			}
			return
		}

		msg, err := goicmp.ParseMessage(protocolICMP, buf[:n])
		if err != nil {
			continue
		}

		// Client accepts Echo Reply (Type 0) packets only.
		if msg.Type != ipv4.ICMPTypeEchoReply {
			continue
		}

		echo, ok := msg.Body.(*goicmp.Echo)
		if !ok || echo.ID != e.sessionID || len(echo.Data) < icmpHdrLen+reliable.HeaderSize {
			continue
		}
		if echo.Data[0] != icmpMagic0 || echo.Data[1] != icmpMagic1 {
			continue
		}

		e.deliver(echo.Data[icmpHdrLen:])
	}
}

func (e *icmpEndpoint) Close() error {
	var err error
	e.closeOnce.Do(func() {
		close(e.done)
		if e.onClose != nil {
			e.onClose()
		}
		if e.isClient {
			err = e.pc.Close()
		}
	})
	return err
}

func (e *icmpEndpoint) LocalAddr() net.Addr  { return e.pc.LocalAddr() }
func (e *icmpEndpoint) RemoteAddr() net.Addr { return e.remote }

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
