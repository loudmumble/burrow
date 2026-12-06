package grpc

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

func TestGRPCTransportPlaintextRoundTrip(t *testing.T) {
	if _, ok := transport.Registry["grpc"]; !ok {
		t.Fatal("grpc transport not registered")
	}

	srv := NewGRPCTransport()
	if srv.Name() != "grpc" {
		t.Fatalf("Name() = %q, want grpc", srv.Name())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := srv.Listen(ctx, "127.0.0.1:0", nil); err != nil {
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

		buf := make([]byte, 4) // deliberately smaller than payload to exercise rbuf
		var got []byte
		for len(got) < len("hello-grpc-burrow") {
			n, err := conn.Read(buf)
			if err != nil {
				srvErr <- err
				return
			}
			got = append(got, buf[:n]...)
		}
		_, err = conn.Write(got)
		srvErr <- err
	}()

	cli := NewGRPCTransport()
	cli.SetProfile(transport.Profile{
		HostHeader: "cdn.example.internal",
		Headers:    map[string]string{"x-burrow-test": "1"},
	})
	conn, err := cli.DialWithRetry(ctx, srv.Addr(), nil, 50*time.Millisecond, 2)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	payload := []byte("hello-grpc-burrow")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("client Write: %v", err)
	}

	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("client ReadFull: %v", err)
	}
	if !bytes.Equal(reply, payload) {
		t.Fatalf("echo mismatch: got %q, want %q", reply, payload)
	}

	if err := <-srvErr; err != nil {
		t.Fatalf("server handler error: %v", err)
	}
}

func TestGRPCTransportTLSRoundTrip(t *testing.T) {
	cert, err := certgen.GenerateSelfSigned("burrow-grpc-test", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateSelfSigned: %v", err)
	}
	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
	cliTLS := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec
		MinVersion:         tls.VersionTLS12,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	srv := NewGRPCTransport()
	if err := srv.Listen(ctx, "127.0.0.1:0", srvTLS); err != nil {
		t.Fatalf("Listen TLS: %v", err)
	}
	defer srv.Close()

	done := make(chan error, 1)
	go func() {
		conn, err := srv.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		if err != nil {
			done <- err
			return
		}
		_, err = conn.Write(buf[:n])
		done <- err
	}()

	cli := NewGRPCTransport()
	cli.SetProfile(transport.Profile{SNI: "burrow-grpc-test"})
	conn, err := cli.DialWithRetry(ctx, srv.Addr(), cliTLS, 50*time.Millisecond, 2)
	if err != nil {
		t.Fatalf("Dial TLS: %v", err)
	}
	defer conn.Close()

	msg := []byte("tls-grpc-ok")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("got %q, want %q", got, msg)
	}
	if err := <-done; err != nil {
		t.Fatalf("server error: %v", err)
	}
}
