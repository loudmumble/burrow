package quic

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"testing"
	"time"

	"github.com/loudmumble/burrow/internal/certgen"
	"github.com/loudmumble/burrow/internal/transport"
)

func TestQUICTransportRoundTrip(t *testing.T) {
	if _, ok := transport.Registry["quic"]; !ok {
		t.Fatal("quic transport not registered")
	}

	cert, err := certgen.GenerateSelfSigned("burrow-quic-test", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateSelfSigned: %v", err)
	}
	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}
	cliTLS := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec
		MinVersion:         tls.VersionTLS13,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	srv := NewQUICTransport()
	if srv.Name() != "quic" {
		t.Fatalf("Name() = %q, want quic", srv.Name())
	}
	if err := srv.Listen(ctx, "127.0.0.1:0", srvTLS); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer srv.Close()

	srvErr := make(chan error, 1)
	go func() {
		conn, err := srv.Accept()
		if err != nil {
			srvErr <- err
			return
		}
		defer conn.Close()

		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		if err != nil {
			srvErr <- err
			return
		}
		_, err = conn.Write(buf[:n])
		srvErr <- err
	}()

	cli := NewQUICTransport()
	conn, err := cli.DialWithRetry(ctx, srv.Addr(), cliTLS, 50*time.Millisecond, 2)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	payload := []byte("hello-quic-burrow")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}

	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(reply, payload) {
		t.Fatalf("echo mismatch: got %q, want %q", reply, payload)
	}

	if err := <-srvErr; err != nil {
		t.Fatalf("server error: %v", err)
	}
}
