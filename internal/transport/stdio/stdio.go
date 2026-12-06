package stdio

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/loudmumble/burrow/internal/transport"
)

func init() {
	transport.Registry["stdio"] = func() transport.Transport { return NewStdioTransport() }
}

type StdioTransport struct {
	closed    bool
	mu        sync.Mutex
	conn      *stdioConn
	done      chan struct{}
	closeOnce sync.Once
}

func NewStdioTransport() *StdioTransport {
	return &StdioTransport{
		done: make(chan struct{}),
	}
}

func (t *StdioTransport) Name() string { return "stdio" }

// Listen is unsupported — stdio transport has no listening endpoint.
func (t *StdioTransport) Listen(_ context.Context, _ string, _ *tls.Config) error {
	return errors.New("stdio transport does not support listening")
}

func (t *StdioTransport) Accept() (net.Conn, error) {
	<-t.done
	return nil, errors.New("stdio transport closed")
}

// Dial returns a net.Conn wrapping os.Stdin/os.Stdout. addr and tlsCfg are ignored.
func (t *StdioTransport) Dial(_ context.Context, _ string, _ *tls.Config) (net.Conn, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, errors.New("stdio transport closed")
	}
	conn := newStdioConn()
	t.conn = conn
	return conn, nil
}

func (t *StdioTransport) Close() error {
	t.closeOnce.Do(func() {
		t.mu.Lock()
		t.closed = true
		if t.conn != nil {
			t.conn.Close()
		}
		t.mu.Unlock()
		close(t.done)
	})
	return nil
}

func (t *StdioTransport) Addr() string { return "stdio" }

type stdioConn struct {
	r      io.Reader
	w      io.Writer
	dataCh chan []byte
	errCh  chan error
	once   sync.Once
	stopCh chan struct{}
	rbuf   []byte
	mu     sync.Mutex
	closed bool
}

// NewStdioConn creates a stdioConn wrapping os.Stdin/os.Stdout with an
// interruptible background reader. Exported for use by cmd packages that
// bypass the transport dial path.
func NewStdioConn() *stdioConn { return newStdioConn() }

func newStdioConn() *stdioConn {
	c := &stdioConn{
		r:      os.Stdin,
		w:      os.Stdout,
		dataCh: make(chan []byte, 16),
		errCh:  make(chan error, 1),
		stopCh: make(chan struct{}),
	}
	// Start background reader goroutine so Read is interruptible via stopCh.
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := c.r.Read(buf)
			if n > 0 {
				cp := make([]byte, n)
				copy(cp, buf[:n])
				select {
				case c.dataCh <- cp:
				case <-c.stopCh:
					return
				}
			}
			if err != nil {
				select {
				case c.errCh <- err:
				case <-c.stopCh:
				}
				return
			}
		}
	}()
	return c
}

func (c *stdioConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	if len(c.rbuf) > 0 {
		n := copy(b, c.rbuf)
		c.rbuf = c.rbuf[n:]
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()

	// Drain any already-buffered chunk before checking errCh/stopCh so final
	// data written before EOF is never lost when both channels are ready.
	select {
	case data := <-c.dataCh:
		n := copy(b, data)
		c.mu.Lock()
		if n < len(data) {
			c.rbuf = append(c.rbuf, data[n:]...)
		}
		c.mu.Unlock()
		return n, nil
	default:
	}

	select {
	case data := <-c.dataCh:
		n := copy(b, data)
		c.mu.Lock()
		if n < len(data) {
			c.rbuf = append(c.rbuf, data[n:]...)
		}
		c.mu.Unlock()
		return n, nil
	case err := <-c.errCh:
		select {
		case data := <-c.dataCh:
			n := copy(b, data)
			c.mu.Lock()
			if n < len(data) {
				c.rbuf = append(c.rbuf, data[n:]...)
			}
			c.mu.Unlock()
			// Re-queue error so subsequent Read observes it after draining.
			select {
			case c.errCh <- err:
			default:
			}
			return n, nil
		default:
			return 0, err
		}
	case <-c.stopCh:
		return 0, io.EOF
	}
}

func (c *stdioConn) Write(b []byte) (int, error) {
	return c.w.Write(b)
}

func (c *stdioConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	close(c.stopCh)
	return nil
}

func (c *stdioConn) LocalAddr() net.Addr  { return &stdioAddr{} }
func (c *stdioConn) RemoteAddr() net.Addr { return &stdioAddr{} }

func (c *stdioConn) SetDeadline(_ time.Time) error      { return nil }
func (c *stdioConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *stdioConn) SetWriteDeadline(_ time.Time) error { return nil }

type stdioAddr struct{}

func (a *stdioAddr) Network() string { return "stdio" }
func (a *stdioAddr) String() string  { return "stdio" }
