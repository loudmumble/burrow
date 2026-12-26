package tunnel

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/loudmumble/burrow/internal/certgen"
)

func reverseTLSCredentials(t *testing.T) (tls.Certificate, *certgen.CABundle, tls.Certificate) {
	t.Helper()
	serverCert, err := certgen.GenerateSelfSigned("Burrow Reverse Controller", time.Hour)
	if err != nil {
		t.Fatalf("generate controller certificate: %v", err)
	}
	clientCA, err := certgen.GenerateCA("Burrow Reverse Client CA", time.Hour)
	if err != nil {
		t.Fatalf("generate client CA: %v", err)
	}
	clientCert, _, _, err := certgen.SignAgentCert(clientCA, time.Hour)
	if err != nil {
		t.Fatalf("generate client certificate: %v", err)
	}
	return serverCert, clientCA, clientCert
}

func startEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	return ln.Addr().String()
}

func TestLocalForward(t *testing.T) {
	echoAddr := startEchoServer(t)

	tun := NewLocalForward("127.0.0.1:0", echoAddr)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := tun.StartWithContext(ctx); err != nil {
		t.Fatalf("start tunnel: %v", err)
	}
	defer tun.Stop()

	listenAddr := tun.Addr()
	if listenAddr == "" {
		t.Fatal("tunnel has no listen address")
	}

	conn, err := net.DialTimeout("tcp", listenAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial tunnel: %v", err)
	}
	defer conn.Close()

	msg := []byte("tunnel forward test")
	conn.Write(msg)

	buf := make([]byte, len(msg))
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}

	if string(buf) != string(msg) {
		t.Fatalf("echo = %q, want %q", buf, msg)
	}
}

func TestRemoteForward(t *testing.T) {
	echoAddr := startEchoServer(t)

	tun := NewRemoteForward("127.0.0.1:0", echoAddr)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := tun.StartWithContext(ctx); err != nil {
		t.Fatalf("start tunnel: %v", err)
	}
	defer tun.Stop()

	conn, err := net.DialTimeout("tcp", tun.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial tunnel: %v", err)
	}
	defer conn.Close()

	msg := []byte("remote forward test")
	conn.Write(msg)

	buf := make([]byte, len(msg))
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}

	if string(buf) != string(msg) {
		t.Fatalf("echo = %q, want %q", buf, msg)
	}
}

func TestReverseTunnelForward(t *testing.T) {
	echoAddr := startEchoServer(t)

	cfg := DefaultReverseConfig()
	cfg.AgentAddr = "127.0.0.1:0"
	cfg.LocalTarget = echoAddr

	rt := NewReverseTunnelWithConfig(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := rt.StartWithContext(ctx); err != nil {
		t.Fatalf("start reverse tunnel: %v", err)
	}
	defer rt.Stop()

	addr := rt.Addr()
	if addr == "" {
		t.Fatal("reverse tunnel has no address")
	}

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial reverse tunnel: %v", err)
	}
	defer conn.Close()

	msg := []byte("reverse tunnel echo")
	conn.Write(msg)

	buf := make([]byte, len(msg))
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}

	if string(buf) != string(msg) {
		t.Fatalf("echo = %q, want %q", buf, msg)
	}
}

func TestTunnelStop(t *testing.T) {
	echoAddr := startEchoServer(t)
	tun := NewLocalForward("127.0.0.1:0", echoAddr)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := tun.StartWithContext(ctx); err != nil {
		t.Fatal(err)
	}

	addr := tun.Addr()
	tun.Stop()

	_, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err == nil {
		t.Fatal("connection should fail after stop")
	}

	if tun.Status != StatusClosed {
		t.Fatalf("status = %v, want closed", tun.Status)
	}
}

func TestTunnelBytesTransferred(t *testing.T) {
	echoAddr := startEchoServer(t)
	tun := NewLocalForward("127.0.0.1:0", echoAddr)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tun.StartWithContext(ctx)
	defer tun.Stop()

	conn, _ := net.DialTimeout("tcp", tun.Addr(), time.Second)
	msg := []byte("bytes test")
	conn.Write(msg)

	buf := make([]byte, len(msg))
	conn.SetReadDeadline(time.Now().Add(time.Second))
	io.ReadFull(conn, buf)
	conn.Close()

	time.Sleep(50 * time.Millisecond)

	bIn, bOut := tun.BytesTransferred()
	if bIn == 0 && bOut == 0 {
		t.Fatal("no bytes transferred")
	}
}

func TestBackoffDelay(t *testing.T) {
	cfg := DefaultReverseConfig()
	rt := NewReverseTunnelWithConfig(cfg)

	d0 := rt.backoffDelay(0)
	d1 := rt.backoffDelay(1)
	d5 := rt.backoffDelay(5)

	if d0 <= 0 {
		t.Fatal("delay at attempt 0 should be positive")
	}
	if d1 <= d0/2 {
		t.Fatalf("delay should increase: d0=%v d1=%v", d0, d1)
	}

	if d5 > cfg.MaxDelay+time.Duration(float64(cfg.MaxDelay)*cfg.Jitter)+time.Millisecond {
		t.Fatalf("delay %v exceeds max %v", d5, cfg.MaxDelay)
	}
}

func TestReverseControllerRequiresMutualTLS(t *testing.T) {
	ctrl := NewReverseController("127.0.0.1:0", "127.0.0.1:0")
	if err := ctrl.StartWithContext(context.Background()); err == nil {
		ctrl.Stop()
		t.Fatal("controller started without mutual TLS credentials")
	}
}

func TestReverseControllerRejectsUnexpectedClientIdentity(t *testing.T) {
	serverCert, clientCA, _ := reverseTLSCredentials(t)
	expectedClient, _, _, err := certgen.SignAgentCert(clientCA, time.Hour)
	if err != nil {
		t.Fatalf("generate expected client certificate: %v", err)
	}
	ctrl := NewReverseControllerWithTLS(
		"127.0.0.1:0",
		"127.0.0.1:0",
		serverCert,
		clientCA.Pool(),
		certgen.Fingerprint(expectedClient.Leaf),
	)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ctrl.StartWithContext(ctx); err != nil {
		t.Fatalf("StartWithContext controller: %v", err)
	}
	defer ctrl.Stop()

	unexpectedCert, _, _, err := certgen.SignAgentCert(clientCA, time.Hour)
	if err != nil {
		t.Fatalf("generate unexpected client certificate: %v", err)
	}
	cfg := DefaultReverseConfig()
	cfg.AgentAddr = ctrl.ControlListenAddr()
	cfg.TLSCertificate = unexpectedCert
	cfg.ControllerFingerprint = certgen.Fingerprint(serverCert.Leaf)
	rt := NewReverseTunnelWithConfig(cfg)
	tlsConfig, err := rt.controllerTLSConfig()
	if err != nil {
		t.Fatalf("controllerTLSConfig: %v", err)
	}
	conn, err := rt.dialController(ctx, tlsConfig)
	if err == nil {
		// In TLS 1.3 the client handshake returns after sending Finished,
		// before the server evaluates VerifyConnection and sends its alert.
		// Reading from conn must fail immediately with the server's rejection
		// alert or close, never succeed or time out waiting on an open session.
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var buf [1]byte
		_, readErr := conn.Read(buf[:])
		conn.Close()
		if readErr == nil {
			t.Fatal("controller accepted a trusted certificate with the wrong pinned identity")
		}
		if ne, ok := readErr.(net.Error); ok && ne.Timeout() {
			t.Fatalf("controller kept connection open instead of rejecting unexpected client identity: %v", readErr)
		}
	}

	ctrl.mu.Lock()
	sess := ctrl.activeSes
	ctrl.mu.Unlock()
	if sess != nil {
		t.Fatal("unexpected client identity installed an active yamux session")
	}
}

func TestReverseTunnelConnectOutboundYamux(t *testing.T) {
	echoAddr := startEchoServer(t)
	serverCert, clientCA, clientCert := reverseTLSCredentials(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Controller side: accepts outbound yamux connection and exposes a local port.
	ctrl := NewReverseControllerWithTLS(
		"127.0.0.1:0",
		"127.0.0.1:0",
		serverCert,
		clientCA.Pool(),
		certgen.Fingerprint(clientCert.Leaf),
	)
	if err := ctrl.StartWithContext(ctx); err != nil {
		t.Fatalf("StartWithContext controller: %v", err)
	}
	defer ctrl.Stop()

	// Remote side: connects outbound to controller and forwards streams to echoAddr.
	cfg := DefaultReverseConfig()
	cfg.AgentAddr = ctrl.ControlListenAddr()
	cfg.LocalTarget = echoAddr
	cfg.MaxRetries = 2
	cfg.TLSCertificate = clientCert
	cfg.ControllerFingerprint = certgen.Fingerprint(serverCert.Leaf)
	rt := NewReverseTunnelWithConfig(cfg)

	go func() {
		_ = rt.ConnectOutbound(ctx)
	}()
	defer rt.Stop()

	// Wait briefly for the outbound yamux session to register on the controller.
	var conn net.Conn
	var err error
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, err = net.DialTimeout("tcp", ctrl.PublicListenAddr(), time.Second)
		if err == nil {
			msg := []byte("yamux-reverse-echo")
			if _, wErr := conn.Write(msg); wErr == nil {
				buf := make([]byte, len(msg))
				_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				if _, rErr := io.ReadFull(conn, buf); rErr == nil && string(buf) == string(msg) {
					conn.Close()
					return
				}
			}
			conn.Close()
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("reverse tunnel yamux round-trip did not succeed before timeout")
}
