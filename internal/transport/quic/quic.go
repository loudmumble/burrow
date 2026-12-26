package quic

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"github.com/loudmumble/burrow/internal/certgen"
	"github.com/loudmumble/burrow/internal/transport"

	quicGo "github.com/quic-go/quic-go"
)

func init() {
	transport.Registry["quic"] = func() transport.Transport { return NewQUICTransport() }
}

type QUICTransport struct {
	listener *quicGo.Listener
	connCh   chan net.Conn
	mu       sync.Mutex
	ctx      context.Context
	cancel   context.CancelFunc
	addr     string
	closed   chan struct{}
	logger   *log.Logger
}

func NewQUICTransport() *QUICTransport {
	return &QUICTransport{
		connCh: make(chan net.Conn, 64),
		closed: make(chan struct{}),
		logger: log.Default(),
	}
}

func (t *QUICTransport) Name() string { return "quic" }

func cloneTLSConfig(cfg *tls.Config) *tls.Config {
	if cfg == nil {
		return &tls.Config{}
	}
	return cfg.Clone()
}

func (t *QUICTransport) Listen(ctx context.Context, addr string, tlsCfg *tls.Config) error {
	if tlsCfg == nil {
		tlsCfg = mustGenerateTLS()
	}
	localCfg := cloneTLSConfig(tlsCfg)
	localCfg.NextProtos = append(localCfg.NextProtos, "burrow-quic")

	ln, err := quicGo.ListenAddr(addr, localCfg, &quicGo.Config{
		MaxIdleTimeout:  90 * time.Second,
		KeepAlivePeriod: 15 * time.Second,
	})
	if err != nil {
		return fmt.Errorf("quic listen: %w", err)
	}

	t.logger.Printf("[quic] Listening on %s (UDP)", ln.Addr().String())

	t.mu.Lock()
	t.listener = ln
	t.ctx, t.cancel = context.WithCancel(ctx)
	t.addr = ln.Addr().String()
	t.mu.Unlock()

	go t.acceptLoop(ln)

	return nil
}

func (t *QUICTransport) acceptLoop(ln *quicGo.Listener) {
	for {
		conn, err := ln.Accept(t.ctx)
		if err != nil {
			select {
			case <-t.ctx.Done():
			default:
			}
			return
		}

		go func(qc *quicGo.Conn) {
			identity := transport.VerifiedClientIdentity(qc.ConnectionState().TLS)
			for {
				stream, err := qc.AcceptStream(t.ctx)
				if err != nil {
					qc.CloseWithError(0, "accept stream failed")
					return
				}
				baseConn := &quicStreamConn{
					stream:   stream,
					qconn:    nil, // server-side: do NOT close the parent conn on stream close
					localFn:  qc.LocalAddr,
					remoteFn: qc.RemoteAddr,
				}
				sc := transport.WithAuthenticatedIdentity(baseConn, identity)
				select {
				case t.connCh <- sc:
				case <-t.ctx.Done():
					stream.Close()
					qc.CloseWithError(0, "closing")
					return
				}
			}
		}(conn)
	}
}

func (t *QUICTransport) Accept() (net.Conn, error) {
	t.mu.Lock()
	ctx := t.ctx
	t.mu.Unlock()
	if ctx == nil {
		return nil, transport.ErrTransportClosed
	}
	select {
	case conn, ok := <-t.connCh:
		if !ok {
			return nil, transport.ErrTransportClosed
		}
		return conn, nil
	case <-ctx.Done():
		return nil, transport.ErrTransportClosed
	}
}

func (t *QUICTransport) Dial(ctx context.Context, addr string, tlsCfg *tls.Config) (net.Conn, error) {
	return t.dialWithRetryInternal(ctx, addr, tlsCfg, 2*time.Second, 3)
}

func (t *QUICTransport) DialWithRetry(ctx context.Context, addr string, tlsCfg *tls.Config, baseDelay time.Duration, maxRetries int) (net.Conn, error) {
	return t.dialWithRetryInternal(ctx, addr, tlsCfg, baseDelay, maxRetries)
}

func (t *QUICTransport) dialWithRetryInternal(ctx context.Context, addr string, tlsCfg *tls.Config, baseDelay time.Duration, maxRetries int) (net.Conn, error) {
	var lastErr error
	for attempt := 0; ; attempt++ {
		conn, err := t.dialOnce(ctx, addr, tlsCfg)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if maxRetries >= 0 && attempt >= maxRetries {
			return nil, fmt.Errorf("quic dial: %d attempts failed: %w", attempt+1, lastErr)
		}

		backoff := transport.Backoff(baseDelay, attempt)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(backoff):
		}
	}
}

func (t *QUICTransport) dialOnce(ctx context.Context, addr string, tlsCfg *tls.Config) (net.Conn, error) {
	if tlsCfg == nil {
		tlsCfg = &tls.Config{InsecureSkipVerify: true} //nolint:gosec
	}
	localCfg := cloneTLSConfig(tlsCfg)
	localCfg.NextProtos = append(localCfg.NextProtos, "burrow-quic")

	qconn, err := quicGo.DialAddr(ctx, addr, localCfg, &quicGo.Config{
		MaxIdleTimeout:  90 * time.Second,
		KeepAlivePeriod: 15 * time.Second,
	})
	if err != nil {
		return nil, fmt.Errorf("quic dial: %w", err)
	}

	stream, err := qconn.OpenStreamSync(ctx)
	if err != nil {
		qconn.CloseWithError(0, err.Error())
		return nil, fmt.Errorf("quic dial: open stream: %w", err)
	}

	return &quicStreamConn{
		stream:   stream,
		qconn:    qconn,
		localFn:  qconn.LocalAddr,
		remoteFn: qconn.RemoteAddr,
	}, nil
}

func (t *QUICTransport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cancel != nil {
		t.cancel()
	}
	if t.listener != nil {
		t.listener.Close()
	}
	return nil
}

func (t *QUICTransport) Addr() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.addr
}

type quicStreamConn struct {
	stream   *quicGo.Stream
	qconn    *quicGo.Conn // non-nil only for client-side conns; closed on Close()
	localFn  func() net.Addr
	remoteFn func() net.Addr
}

func (c *quicStreamConn) Read(b []byte) (int, error)  { return (*c.stream).Read(b) }
func (c *quicStreamConn) Write(b []byte) (int, error) { return (*c.stream).Write(b) }
func (c *quicStreamConn) Close() error {
	(*c.stream).CancelRead(0)
	(*c.stream).Close()
	if c.qconn != nil {
		// Brief drain: let the peer receive any in-flight stream data before
		// the connection-level CLOSE frame discards it.
		time.Sleep(50 * time.Millisecond)
		c.qconn.CloseWithError(0, "done")
	}
	return nil
}
func (c *quicStreamConn) LocalAddr() net.Addr                { return c.localFn() }
func (c *quicStreamConn) RemoteAddr() net.Addr               { return c.remoteFn() }
func (c *quicStreamConn) SetDeadline(t time.Time) error      { return (*c.stream).SetDeadline(t) }
func (c *quicStreamConn) SetReadDeadline(t time.Time) error  { return (*c.stream).SetReadDeadline(t) }
func (c *quicStreamConn) SetWriteDeadline(t time.Time) error { return (*c.stream).SetWriteDeadline(t) }

func mustGenerateTLS() *tls.Config {
	tlsCert, err := certgen.GenerateSelfSigned("burrow-quic", 365*24*time.Hour)
	if err != nil {
		panic(fmt.Sprintf("quic: generate TLS cert: %v", err))
	}
	return &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
	}
}
