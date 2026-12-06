package pivot

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/loudmumble/burrow/internal/proxy"
)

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

func TestChainEstablish(t *testing.T) {
	echoAddr := startEchoServer(t)
	host, port := parseHostPort(t, echoAddr)

	chain := NewChain([]Hop{{Host: host, Port: port}})

	if err := chain.Establish(); err != nil {
		t.Fatalf("Establish: %v", err)
	}
	defer chain.Close()

	if !chain.IsActive() {
		t.Fatal("chain should be active")
	}
	if chain.Depth() != 1 {
		t.Fatalf("depth = %d, want 1", chain.Depth())
	}
	if chain.Latency() <= 0 {
		t.Fatal("latency should be positive")
	}
}

func TestChainEstablishFail(t *testing.T) {
	chain := NewChain([]Hop{{Host: "192.0.2.1", Port: 1}})
	chain.dialTimeout = 200 * time.Millisecond

	err := chain.Establish()
	if err == nil {
		t.Fatal("should fail to connect to unreachable host")
	}
	if chain.IsActive() {
		t.Fatal("chain should not be active after failure")
	}
}

func TestChainRoute(t *testing.T) {
	chain := NewChain([]Hop{
		{Host: "10.0.0.1", Port: 22},
		{Host: "10.0.0.2", Port: 443},
		{Host: "10.0.0.3", Port: 8443},
	})

	expected := "10.0.0.1:22 -> 10.0.0.2:443 -> 10.0.0.3:8443"
	if route := chain.Route(); route != expected {
		t.Fatalf("route = %q, want %q", route, expected)
	}
}

func TestChainEmptyRoute(t *testing.T) {
	chain := NewChain(nil)
	if route := chain.Route(); route != "(empty chain)" {
		t.Fatalf("route = %q, want empty chain", route)
	}
}

func TestChainListener(t *testing.T) {
	echoAddr := startEchoServer(t)
	host, port := parseHostPort(t, echoAddr)

	chain := NewChain([]Hop{{Host: host, Port: port}})
	if err := chain.Establish(); err != nil {
		t.Fatalf("Establish: %v", err)
	}
	defer chain.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := chain.StartListener(ctx, "127.0.0.1:0"); err != nil {
		t.Fatalf("StartListener: %v", err)
	}

	conn, err := net.DialTimeout("tcp", chain.listenAddr, time.Second)
	if err != nil {
		t.Fatalf("dial listener: %v", err)
	}
	defer conn.Close()

	msg := []byte("pivot relay test")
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

func TestChainDial(t *testing.T) {
	echoAddr := startEchoServer(t)
	host, port := parseHostPort(t, echoAddr)

	chain := NewChain([]Hop{{Host: host, Port: port}})
	if err := chain.Establish(); err != nil {
		t.Fatal(err)
	}
	defer chain.Close()

	conn, err := chain.Dial("tcp", echoAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	conn.Close()
}

func TestChainDialNotEstablished(t *testing.T) {
	chain := NewChain([]Hop{{Host: "10.0.0.1", Port: 22}})
	_, err := chain.Dial("tcp", "10.0.0.1:22")
	if err == nil {
		t.Fatal("Dial should fail on unestablished chain")
	}
}

func TestChainClose(t *testing.T) {
	echoAddr := startEchoServer(t)
	host, port := parseHostPort(t, echoAddr)

	chain := NewChain([]Hop{{Host: host, Port: port}})
	chain.Establish()
	chain.Close()

	if chain.IsActive() {
		t.Fatal("chain should not be active after close")
	}
}

func TestHopEndpoint(t *testing.T) {
	h := Hop{Host: "10.0.0.1", Port: 8443}
	if ep := h.Endpoint(); ep != "10.0.0.1:8443" {
		t.Fatalf("endpoint = %q, want 10.0.0.1:8443", ep)
	}
}

func TestChainSOCKS5Forward(t *testing.T) {
	// Test Dial through SOCKS5 proxy to reach a target (echo server).
	// This is the primary use case: Burrow agent acts as SOCKS5 proxy to reach internal targets.
	echoAddr := startEchoServer(t)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	s5 := proxy.NewSOCKS5("127.0.0.1", 0, "", "")
	go s5.StartWithContext(ctx)

	var s5Addr string
	for i := 0; i < 50; i++ {
		s5Addr = s5.Addr()
		if s5Addr != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if s5Addr == "" {
		t.Fatal("SOCKS5 proxy did not start")
	}
	s5Host, s5Port := parseHostPort(t, s5Addr)

	// Single-hop chain: SOCKS5 proxy
	chain := NewChain([]Hop{{Host: s5Host, Port: s5Port}})

	if err := chain.Establish(); err != nil {
		t.Fatalf("Establish: %v", err)
	}
	defer chain.Close()

	if !chain.IsActive() {
		t.Fatal("chain should be active")
	}
	if chain.Depth() != 1 {
		t.Fatalf("depth = %d, want 1", chain.Depth())
	}
	if chain.Latency() <= 0 {
		t.Fatal("latency should be positive")
	}

	// Dial through SOCKS5 to reach echo server
	conn, err := chain.Dial("tcp", echoAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	msg := []byte("socks5 dial echo")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}

	buf := make([]byte, len(msg))
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != string(msg) {
		t.Fatalf("echo = %q, want %q", buf, msg)
	}
}

func parseHostPort(t *testing.T, addr string) (string, int) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	var port int
	for _, c := range portStr {
		port = port*10 + int(c-'0')
	}
	return host, port
}

func startLocalSOCKS5(t *testing.T, ctx context.Context) (string, int) {
	t.Helper()
	s5 := proxy.NewSOCKS5("127.0.0.1", 0, "", "")
	go s5.StartWithContext(ctx)
	for i := 0; i < 50; i++ {
		if addr := s5.Addr(); addr != "" {
			return parseHostPort(t, addr)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("SOCKS5 proxy did not start")
	return "", 0
}

func TestChainMultiHopSOCKS5AndClose(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echoAddr := startEchoServer(t)
	echoHost, echoPort := parseHostPort(t, echoAddr)

	h1, p1 := startLocalSOCKS5(t, ctx)
	h2, p2 := startLocalSOCKS5(t, ctx)

	// 1. Multi-hop listener relay: hop1(SOCKS5) -> hop2(SOCKS5) -> echoServer
	// Previously failed due to double SOCKS5 handshake on echoServer.
	relayChain := NewChain([]Hop{
		{Host: h1, Port: p1},
		{Host: h2, Port: p2},
		{Host: echoHost, Port: echoPort},
	})
	if err := relayChain.Establish(); err != nil {
		t.Fatalf("Establish multi-hop relay chain: %v", err)
	}
	if err := relayChain.StartListener(ctx, "127.0.0.1:0"); err != nil {
		t.Fatalf("StartListener: %v", err)
	}

	conn, err := net.DialTimeout("tcp", relayChain.listenAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial listener: %v", err)
	}
	msg := []byte("two-hop-socks5-relay")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, len(msg))
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != string(msg) {
		t.Fatalf("got %q, want %q", buf, msg)
	}

	// Close chain while connection is STILL OPEN — must not deadlock!
	closeDone := make(chan struct{})
	go func() {
		_ = relayChain.Close()
		close(closeDone)
	}()
	select {
	case <-closeDone:
	case <-time.After(3 * time.Second):
		t.Fatal("Chain.Close() deadlocked with active relayed connection")
	}
	conn.Close()

	// 2. Multi-hop Dial: hop1(SOCKS5) -> hop2(SOCKS5) -> Dial(echoAddr)
	dialChain := NewChain([]Hop{
		{Host: h1, Port: p1},
		{Host: h2, Port: p2},
	})
	if err := dialChain.Establish(); err != nil {
		t.Fatalf("Establish dial chain: %v", err)
	}
	defer dialChain.Close()

	dConn, err := dialChain.Dial("tcp", echoAddr)
	if err != nil {
		t.Fatalf("Dial through 2 SOCKS5 hops: %v", err)
	}
	defer dConn.Close()

	msg2 := []byte("two-hop-socks5-dial")
	if _, err := dConn.Write(msg2); err != nil {
		t.Fatal(err)
	}
	buf2 := make([]byte, len(msg2))
	dConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(dConn, buf2); err != nil {
		t.Fatal(err)
	}
	if string(buf2) != string(msg2) {
		t.Fatalf("got %q, want %q", buf2, msg2)
	}
}
