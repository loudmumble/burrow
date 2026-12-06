package stdio

import (
	"bytes"
	"context"
	"io"
	"os"
	"testing"

	"github.com/loudmumble/burrow/internal/transport"
)

func TestStdioTransportMetadataAndListen(t *testing.T) {
	if _, ok := transport.Registry["stdio"]; !ok {
		t.Fatal("stdio transport not registered")
	}

	tr := NewStdioTransport()
	if tr.Name() != "stdio" {
		t.Fatalf("Name() = %q, want stdio", tr.Name())
	}
	if tr.Addr() != "stdio" {
		t.Fatalf("Addr() = %q, want stdio", tr.Addr())
	}
	if err := tr.Listen(context.Background(), "", nil); err == nil {
		t.Fatal("expected error from Listen on stdio transport")
	}

	// Closing unblocks Accept and makes subsequent Dial fail.
	acceptDone := make(chan error, 1)
	go func() {
		_, err := tr.Accept()
		acceptDone <- err
	}()
	if err := tr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := <-acceptDone; err == nil {
		t.Fatal("expected error from Accept after Close")
	}
	if _, err := tr.Dial(context.Background(), "", nil); err == nil {
		t.Fatal("expected error from Dial after Close")
	}
}

func TestStdioTransportDialReadWrite(t *testing.T) {
	origIn, origOut := os.Stdin, os.Stdout
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe stdin: %v", err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()
		t.Fatalf("os.Pipe stdout: %v", err)
	}

	os.Stdin = inR
	os.Stdout = outW
	defer func() {
		os.Stdin = origIn
		os.Stdout = origOut
		_ = inW.Close()
		_ = inR.Close()
		_ = outW.Close()
		_ = outR.Close()
	}()

	tr := NewStdioTransport()
	conn, err := tr.Dial(context.Background(), "", nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}

	// Write to simulated stdin and read back in chunks smaller than the message
	// to exercise rbuf buffering.
	msg := []byte("hello-stdio-burrow")
	if _, err := inW.Write(msg); err != nil {
		t.Fatalf("write stdin pipe: %v", err)
	}
	_ = inW.Close()

	var got []byte
	buf := make([]byte, 5)
	for len(got) < len(msg) {
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("conn.Read: %v", err)
		}
		got = append(got, buf[:n]...)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("Read got %q, want %q", got, msg)
	}

	// Write via conn and read from simulated stdout.
	outMsg := []byte("reply-stdio")
	if _, err := conn.Write(outMsg); err != nil {
		t.Fatalf("conn.Write: %v", err)
	}
	outBuf := make([]byte, len(outMsg))
	if _, err := io.ReadFull(outR, outBuf); err != nil {
		t.Fatalf("ReadFull stdout pipe: %v", err)
	}
	if !bytes.Equal(outBuf, outMsg) {
		t.Fatalf("Write got %q, want %q", outBuf, outMsg)
	}

	if conn.LocalAddr().Network() != "stdio" || conn.RemoteAddr().String() != "stdio" {
		t.Fatalf("unexpected addr: local=%v remote=%v", conn.LocalAddr(), conn.RemoteAddr())
	}

	if err := tr.Close(); err != nil {
		t.Fatalf("tr.Close: %v", err)
	}
}
