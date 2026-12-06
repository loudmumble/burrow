package icmp

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/loudmumble/burrow/internal/transport"
	"github.com/loudmumble/burrow/internal/transport/reliable"
	goicmp "golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// Compile-time interface compliance checks.
var _ transport.Transport = (*ICMPTransport)(nil)
var _ reliable.PacketEndpoint = (*icmpEndpoint)(nil)

func TestRegistered(t *testing.T) {
	ctor, ok := transport.Registry["icmp"]
	if !ok {
		t.Fatal("icmp transport not registered in transport.Registry")
	}
	tr := ctor()
	if tr.Name() != "icmp" {
		t.Fatalf("Name() = %q, want %q", tr.Name(), "icmp")
	}
}

func TestName(t *testing.T) {
	tr := NewICMPTransport(true)
	if tr.Name() != "icmp" {
		t.Fatalf("Name() = %q, want %q", tr.Name(), "icmp")
	}
}

func TestListenClose(t *testing.T) {
	tr := NewICMPTransport(true)
	err := tr.Listen(context.Background(), "127.0.0.1:0", nil)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}

	addr := tr.Addr()
	if addr == "" {
		t.Fatal("Addr() returned empty after Listen")
	}

	if err := tr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Double close should be safe.
	if err := tr.Close(); err != nil {
		t.Fatalf("Double Close: %v", err)
	}
}

func TestBidirectionalSmallData(t *testing.T) {
	srv := NewICMPTransport(true)
	if err := srv.Listen(context.Background(), "127.0.0.1:0", nil); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer srv.Close()

	addr := srv.Addr()

	// Dial a client.
	client := NewICMPTransport(true)
	clientConn, err := client.Dial(context.Background(), addr, nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer clientConn.Close()

	// Accept on server side.
	acceptDone := make(chan struct{})
	var serverConn net.Conn
	var acceptErr error
	go func() {
		defer close(acceptDone)
		conn, err := srv.Accept()
		if err != nil {
			acceptErr = err
			return
		}
		serverConn = conn
	}()

	// Client writes upstream data — triggers session creation.
	upstream := []byte("hello server")
	n, err := clientConn.Write(upstream)
	if err != nil {
		t.Fatalf("client Write: %v", err)
	}
	if n != len(upstream) {
		t.Fatalf("client Write: wrote %d, want %d", n, len(upstream))
	}

	// Wait for accept.
	select {
	case <-acceptDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Accept timed out")
	}
	if acceptErr != nil {
		t.Fatalf("Accept: %v", acceptErr)
	}
	defer serverConn.Close()

	// Server reads upstream data.
	buf := make([]byte, 256)
	n, err = serverConn.Read(buf)
	if err != nil {
		t.Fatalf("server Read: %v", err)
	}
	if string(buf[:n]) != string(upstream) {
		t.Fatalf("server Read: got %q, want %q", buf[:n], upstream)
	}

	// Server writes downstream data.
	downstream := []byte("hello client")
	n, err = serverConn.Write(downstream)
	if err != nil {
		t.Fatalf("server Write: %v", err)
	}
	if n != len(downstream) {
		t.Fatalf("server Write: wrote %d, want %d", n, len(downstream))
	}

	// Client reads downstream data.
	readDone := make(chan []byte, 1)
	go func() {
		b := make([]byte, 256)
		nn, _ := clientConn.Read(b)
		readDone <- b[:nn]
	}()

	select {
	case got := <-readDone:
		if string(got) != string(downstream) {
			t.Fatalf("client Read: got %q, want %q", got, downstream)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("client Read timed out waiting for downstream data")
	}
}

func TestLargerTransfer(t *testing.T) {
	srv := NewICMPTransport(true)
	if err := srv.Listen(context.Background(), "127.0.0.1:0", nil); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer srv.Close()

	client := NewICMPTransport(true)
	clientConn, err := client.Dial(context.Background(), srv.Addr(), nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer clientConn.Close()

	// Accept server connection.
	var serverConn net.Conn
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		conn, _ := srv.Accept()
		serverConn = conn
	}()

	// Generate data larger than maxPayload (1400 bytes) to force multi-packet.
	bigData := make([]byte, 5000)
	for i := range bigData {
		bigData[i] = byte(i % 256)
	}

	// Client writes big data (will be chunked across multiple ICMP packets).
	n, err := clientConn.Write(bigData)
	if err != nil {
		t.Fatalf("client Write big data: %v", err)
	}
	if n != len(bigData) {
		t.Fatalf("client Write: wrote %d, want %d", n, len(bigData))
	}

	select {
	case <-acceptDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Accept timed out")
	}
	defer serverConn.Close()

	// Server reads all the data.
	var received []byte
	deadline := time.After(5 * time.Second)
	for len(received) < len(bigData) {
		buf := make([]byte, 4096)
		readCh := make(chan int, 1)
		go func() {
			nn, _ := serverConn.Read(buf)
			readCh <- nn
		}()
		select {
		case nn := <-readCh:
			received = append(received, buf[:nn]...)
		case <-deadline:
			t.Fatalf("server Read timed out: received %d/%d bytes", len(received), len(bigData))
		}
	}

	if !bytes.Equal(received, bigData) {
		t.Fatalf("data mismatch: got %d bytes, want %d bytes", len(received), len(bigData))
	}
}

func TestICMP_EchoReplySymmetry(t *testing.T) {
	srv := NewICMPTransport(true)
	if err := srv.Listen(context.Background(), "127.0.0.1:0", nil); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer srv.Close()

	rawPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer rawPC.Close()

	srvAddr, err := net.ResolveUDPAddr("udp4", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}

	// Send a valid reliable DATA packet wrapped in ICMP Echo Request (Type 8).
	ep := newICMPEndpoint(rawPC, srvAddr, 4242, true)
	rc := reliable.NewConn(ep, reliable.Config{MaxPayload: 500})
	// Don't start clientRecvLoop; read the raw reply directly from rawPC!
	if _, err := rc.Write([]byte("ping-symmetry")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	defer rc.Close()

	// Accept on server and write a reply.
	srvConn, err := srv.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer srvConn.Close()

	_ = rawPC.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := rawPC.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom raw server reply: %v", err)
	}
	msg, err := goicmp.ParseMessage(protocolICMP, buf[:n])
	if err != nil {
		t.Fatalf("ParseMessage: %v", err)
	}
	if msg.Type != ipv4.ICMPTypeEchoReply {
		t.Fatalf("server sent ICMP type %v, want %v (Echo Reply)", msg.Type, ipv4.ICMPTypeEchoReply)
	}
	echo, ok := msg.Body.(*goicmp.Echo)
	if !ok || echo.ID != 4242 {
		t.Fatalf("unexpected echo body/ID: %+v", msg.Body)
	}
}

func TestICMP_MultiClientSameAddrDistinctIDs(t *testing.T) {
	srv := NewICMPTransport(true)
	if err := srv.Listen(context.Background(), "127.0.0.1:0", nil); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer srv.Close()

	// Single shared PacketConn (same source IP:port) hosting two clients with distinct echo.IDs.
	sharedPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sharedPC.Close()

	srvAddr, err := net.ResolveUDPAddr("udp4", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}

	ep1 := newICMPEndpoint(sharedPC, srvAddr, 1001, true)
	ep1.isClient = true
	ep2 := newICMPEndpoint(sharedPC, srvAddr, 1002, true)
	ep2.isClient = true
	// Override Close so closing one doesn't close sharedPC mid-test.
	c1 := reliable.NewConn(&nonClosingEndpoint{ep1}, reliable.Config{MaxPayload: 500})
	c2 := reliable.NewConn(&nonClosingEndpoint{ep2}, reliable.Config{MaxPayload: 500})
	defer c1.Close()
	defer c2.Close()

	// Demux incoming server Echo Replies back to ep1/ep2 by echo.ID.
	go func() {
		buf := make([]byte, 4096)
		for {
			n, _, err := sharedPC.ReadFrom(buf)
			if err != nil {
				return
			}
			msg, err := goicmp.ParseMessage(protocolICMP, buf[:n])
			if err != nil || msg.Type != ipv4.ICMPTypeEchoReply {
				continue
			}
			echo, ok := msg.Body.(*goicmp.Echo)
			if !ok || len(echo.Data) < icmpHdrLen+reliable.HeaderSize {
				continue
			}
			switch echo.ID {
			case 1001:
				ep1.deliver(echo.Data[icmpHdrLen:])
			case 1002:
				ep2.deliver(echo.Data[icmpHdrLen:])
			}
		}
	}()

	if _, err := c1.Write([]byte("from-client-1001")); err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Write([]byte("from-client-1002")); err != nil {
		t.Fatal(err)
	}

	s1, err := srv.Accept()
	if err != nil {
		t.Fatalf("Accept 1: %v", err)
	}
	defer s1.Close()

	s2, err := srv.Accept()
	if err != nil {
		t.Fatalf("Accept 2: %v", err)
	}
	defer s2.Close()

	readMsg := func(c net.Conn) string {
		b := make([]byte, 16)
		if _, err := io.ReadFull(c, b); err != nil {
			t.Fatalf("ReadFull: %v", err)
		}
		return string(b)
	}

	got := map[string]bool{
		readMsg(s1): true,
		readMsg(s2): true,
	}
	if !got["from-client-1001"] || !got["from-client-1002"] {
		t.Fatalf("unexpected demuxed messages: %+v", got)
	}
}

type nonClosingEndpoint struct {
	*icmpEndpoint
}

func (n *nonClosingEndpoint) Close() error {
	n.closeOnce.Do(func() { close(n.done) })
	return nil
}
