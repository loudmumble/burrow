package grpc

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"github.com/loudmumble/burrow/internal/transport"

	pb "github.com/loudmumble/burrow/internal/transport/grpc/proto"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
)

func init() {
	transport.Registry["grpc"] = func() transport.Transport { return NewGRPCTransport() }
}

type GRPCTransport struct {
	server   *grpc.Server
	listener net.Listener
	connCh   chan net.Conn
	mu       sync.Mutex
	ctx      context.Context
	cancel   context.CancelFunc
	addr     string
	closed   chan struct{}
	logger   *log.Logger
	profile  transport.Profile
}

func NewGRPCTransport() *GRPCTransport {
	return &GRPCTransport{
		connCh: make(chan net.Conn, 64),
		closed: make(chan struct{}),
		logger: log.Default(),
	}
}

func (t *GRPCTransport) Name() string { return "grpc" }

// SetProfile configures SNI, authority (HostHeader), and custom gRPC metadata headers.
func (t *GRPCTransport) SetProfile(p transport.Profile) {
	t.mu.Lock()
	t.profile = p
	t.mu.Unlock()
}

func (t *GRPCTransport) Listen(ctx context.Context, addr string, tlsCfg *tls.Config) error {
	var opts []grpc.ServerOption
	if tlsCfg != nil {
		cfg := tlsCfg.Clone()
		if cfg.MinVersion == 0 {
			cfg.MinVersion = tls.VersionTLS12
		}
		opts = append(opts, grpc.Creds(credentials.NewTLS(cfg)))
	}

	server := grpc.NewServer(opts...)
	pb.RegisterTunnelServer(server, &tunnelServer{t: t})

	network := transport.NetworkForAddr(addr, "tcp")
	ln, err := net.Listen(network, addr)
	if err != nil {
		return fmt.Errorf("grpc listen: %w", err)
	}
	ln = transport.WrapListener(ln)

	t.mu.Lock()
	t.server = server
	t.listener = ln
	t.ctx, t.cancel = context.WithCancel(ctx)
	t.addr = ln.Addr().String()
	t.mu.Unlock()

	t.logger.Printf("[grpc] Listening on %s", t.addr)

	go server.Serve(ln)

	return nil
}

func (t *GRPCTransport) Accept() (net.Conn, error) {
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

func (t *GRPCTransport) Dial(ctx context.Context, addr string, tlsCfg *tls.Config) (net.Conn, error) {
	return t.dialWithRetry(ctx, addr, tlsCfg, 2*time.Second, 3)
}

func (t *GRPCTransport) DialWithRetry(ctx context.Context, addr string, tlsCfg *tls.Config, baseDelay time.Duration, maxRetries int) (net.Conn, error) {
	return t.dialWithRetry(ctx, addr, tlsCfg, baseDelay, maxRetries)
}

func (t *GRPCTransport) dialWithRetry(ctx context.Context, addr string, tlsCfg *tls.Config, baseDelay time.Duration, maxRetries int) (net.Conn, error) {
	var lastErr error
	for attempt := 0; ; attempt++ {
		conn, err := t.dialOnce(ctx, addr, tlsCfg)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if maxRetries >= 0 && attempt >= maxRetries {
			return nil, fmt.Errorf("grpc dial: %d attempts failed: %w", attempt+1, lastErr)
		}

		backoff := transport.Backoff(baseDelay, attempt)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(backoff):
		}
	}
}

func (t *GRPCTransport) dialOnce(ctx context.Context, addr string, tlsCfg *tls.Config) (net.Conn, error) {
	t.mu.Lock()
	profile := t.profile
	t.mu.Unlock()

	var opts []grpc.DialOption
	if tlsCfg != nil {
		cfg := tlsCfg.Clone()
		if profile.SNI != "" {
			cfg.ServerName = profile.SNI
		}
		creds := credentials.NewTLS(cfg)
		opts = append(opts, grpc.WithTransportCredentials(creds))
	} else {
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	}
	if profile.HostHeader != "" {
		opts = append(opts, grpc.WithAuthority(profile.HostHeader))
	}

	conn, err := grpc.NewClient(addr, opts...)
	if err != nil {
		return nil, fmt.Errorf("grpc dial: %w", err)
	}

	dialCtx := ctx
	if len(profile.Headers) > 0 {
		dialCtx = metadata.NewOutgoingContext(dialCtx, metadata.New(profile.Headers))
	}

	client := pb.NewTunnelClient(conn)
	stream, err := client.Connect(dialCtx)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("grpc dial: connect stream: %w", err)
	}

	gc := &grpcConn{stream: stream, conn: conn}
	// If the stream context is cancelled before Close() is called (e.g. server
	// reset), close the ClientConn so it doesn't leak.
	go func() {
		<-stream.Context().Done()
		gc.once.Do(func() {
			stream.CloseSend()
			conn.Close()
		})
	}()
	return gc, nil
}

func (t *GRPCTransport) Close() error {
	t.mu.Lock()
	if t.cancel != nil {
		t.cancel()
	}
	server := t.server
	t.mu.Unlock()
	// GracefulStop blocks until all RPCs complete — must be called without t.mu
	// held, otherwise any concurrent Addr() call deadlocks.
	if server != nil {
		server.GracefulStop()
	}
	return nil
}

func (t *GRPCTransport) Addr() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.addr
}

type tunnelServer struct {
	pb.UnimplementedTunnelServer
	t *GRPCTransport
}

func (s *tunnelServer) Connect(stream pb.Tunnel_ConnectServer) error {
	done := make(chan struct{})
	baseConn := &grpcServerConn{stream: stream, done: done}
	var conn net.Conn = baseConn
	if remotePeer, ok := peer.FromContext(stream.Context()); ok {
		if tlsInfo, ok := remotePeer.AuthInfo.(credentials.TLSInfo); ok {
			conn = transport.WithAuthenticatedIdentity(baseConn, transport.VerifiedClientIdentity(tlsInfo.State))
		}
	}
	select {
	case s.t.connCh <- conn:
	case <-s.t.ctx.Done():
		return io.EOF
	}
	// Block until the conn is closed by the upper layer.
	select {
	case <-done:
	case <-s.t.ctx.Done():
	case <-stream.Context().Done():
	}
	return nil
}

type grpcServerConn struct {
	stream    pb.Tunnel_ConnectServer
	done      chan struct{}
	closeOnce sync.Once
	rmu       sync.Mutex
	rbuf      []byte
}

func (c *grpcServerConn) Read(b []byte) (int, error) {
	c.rmu.Lock()
	if len(c.rbuf) > 0 {
		n := copy(b, c.rbuf)
		c.rbuf = c.rbuf[n:]
		c.rmu.Unlock()
		return n, nil
	}
	c.rmu.Unlock()
	msg, err := c.stream.Recv()
	if err != nil {
		return 0, err
	}
	n := copy(b, msg.Data)
	if n < len(msg.Data) {
		c.rmu.Lock()
		c.rbuf = append(c.rbuf[:0], msg.Data[n:]...)
		c.rmu.Unlock()
	}
	return n, nil
}

func (c *grpcServerConn) Write(b []byte) (int, error) {
	err := c.stream.Send(&pb.DataFrame{Data: b})
	return len(b), err
}

func (c *grpcServerConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.done)
	})
	return nil
}

func (c *grpcServerConn) LocalAddr() net.Addr                { return &addrProto{"grpc", "server"} }
func (c *grpcServerConn) RemoteAddr() net.Addr               { return &addrProto{"grpc", "agent"} }
func (c *grpcServerConn) SetDeadline(t time.Time) error      { return nil }
func (c *grpcServerConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *grpcServerConn) SetWriteDeadline(t time.Time) error { return nil }

type addrProto struct {
	network string
	addr    string
}

func (a *addrProto) Network() string { return a.network }
func (a *addrProto) String() string  { return a.addr }

type grpcConn struct {
	stream pb.Tunnel_ConnectClient
	conn   *grpc.ClientConn
	rmu    sync.Mutex
	rbuf   []byte
	once   sync.Once
}

func (c *grpcConn) Read(b []byte) (int, error) {
	c.rmu.Lock()
	if len(c.rbuf) > 0 {
		n := copy(b, c.rbuf)
		c.rbuf = c.rbuf[n:]
		c.rmu.Unlock()
		return n, nil
	}
	c.rmu.Unlock()
	msg, err := c.stream.Recv()
	if err != nil {
		return 0, err
	}
	n := copy(b, msg.Data)
	if n < len(msg.Data) {
		c.rmu.Lock()
		c.rbuf = append(c.rbuf[:0], msg.Data[n:]...)
		c.rmu.Unlock()
	}
	return n, nil
}

func (c *grpcConn) Write(b []byte) (int, error) {
	err := c.stream.Send(&pb.DataFrame{Data: b})
	return len(b), err
}

func (c *grpcConn) Close() error {
	var err error
	c.once.Do(func() {
		c.stream.CloseSend()
		err = c.conn.Close()
	})
	return err
}

func (c *grpcConn) LocalAddr() net.Addr { return &addrProto{"grpc", "client"} }
func (c *grpcConn) RemoteAddr() net.Addr {
	return &addrProto{network: "grpc", addr: c.conn.Target()}
}
func (c *grpcConn) SetDeadline(t time.Time) error      { return nil }
func (c *grpcConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *grpcConn) SetWriteDeadline(t time.Time) error { return nil }
