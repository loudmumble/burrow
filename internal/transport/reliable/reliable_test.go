package reliable

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	mrand "math/rand/v2"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

type dummyAddr string

func (a dummyAddr) Network() string { return "sim" }
func (a dummyAddr) String() string  { return string(a) }

// lossyEndpoint simulates an unreliable network with configurable drop,
// reorder, and duplicate rates between two peers.
type lossyEndpoint struct {
	name     string
	peer     *lossyEndpoint
	inCh     chan []byte
	closeCh  chan struct{}
	once     sync.Once
	dropPct  int
	dupPct   int
	reordPct int

	mu      sync.Mutex
	delayed [][]byte
	rng     *mrand.Rand
}

func newLossyPair(dropPct, dupPct, reordPct int) (*lossyEndpoint, *lossyEndpoint) {
	a := &lossyEndpoint{
		name:     "A",
		inCh:     make(chan []byte, 256),
		closeCh:  make(chan struct{}),
		dropPct:  dropPct,
		dupPct:   dupPct,
		reordPct: reordPct,
		rng:      mrand.New(mrand.NewPCG(42, 1001)),
	}
	b := &lossyEndpoint{
		name:     "B",
		inCh:     make(chan []byte, 256),
		closeCh:  make(chan struct{}),
		dropPct:  dropPct,
		dupPct:   dupPct,
		reordPct: reordPct,
		rng:      mrand.New(mrand.NewPCG(99, 2002)),
	}
	a.peer = b
	b.peer = a
	return a, b
}

func (e *lossyEndpoint) deliver(pkt []byte) {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case e.peer.inCh <- cp:
	case <-e.peer.closeCh:
	default:
		// Channel full -> drop like a congested link.
	}
}

func (e *lossyEndpoint) SendPacket(pkt []byte) error {
	select {
	case <-e.closeCh:
		return net.ErrClosed
	default:
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	if e.dropPct > 0 && e.rng.IntN(100) < e.dropPct {
		return nil // simulate packet drop
	}

	if e.reordPct > 0 && e.rng.IntN(100) < e.reordPct {
		cp := make([]byte, len(pkt))
		copy(cp, pkt)
		e.delayed = append(e.delayed, cp)
		return nil
	}

	e.deliver(pkt)
	if e.dupPct > 0 && e.rng.IntN(100) < e.dupPct {
		e.deliver(pkt) // duplicate
	}

	// Flush any delayed packets now (reordered after this packet).
	for _, d := range e.delayed {
		e.deliver(d)
	}
	e.delayed = e.delayed[:0]
	return nil
}

func (e *lossyEndpoint) RecvPacket() ([]byte, error) {
	select {
	case pkt := <-e.inCh:
		return pkt, nil
	case <-e.closeCh:
		return nil, io.EOF
	}
}

func (e *lossyEndpoint) Close() error {
	e.once.Do(func() { close(e.closeCh) })
	return nil
}

func (e *lossyEndpoint) LocalAddr() net.Addr  { return dummyAddr(e.name) }
func (e *lossyEndpoint) RemoteAddr() net.Addr { return dummyAddr(e.peer.name) }

func TestReliable_LossReorderDuplicate(t *testing.T) {
	epA, epB := newLossyPair(20, 10, 15) // 20% drop, 10% dup, 15% reorder
	cfg := Config{
		MaxPayload:         100,
		WindowSize:         16,
		RetransmitInterval: 20 * time.Millisecond,
		MaxRTO:             100 * time.Millisecond,
		MaxRetries:         60,
	}
	connA := NewConn(epA, cfg)
	connB := NewConn(epB, cfg)
	defer connA.Close()
	defer connB.Close()

	// Send 16 KB concurrently in both directions.
	const size = 16 * 1024
	sendA := make([]byte, size)
	sendB := make([]byte, size)
	if _, err := rand.Read(sendA); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(sendB); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 4)

	wg.Add(4)
	go func() {
		defer wg.Done()
		if _, err := connA.Write(sendA); err != nil {
			errCh <- err
		}
	}()
	go func() {
		defer wg.Done()
		if _, err := connB.Write(sendB); err != nil {
			errCh <- err
		}
	}()
	go func() {
		defer wg.Done()
		got := make([]byte, size)
		if _, err := io.ReadFull(connB, got); err != nil {
			errCh <- err
			return
		}
		if !bytes.Equal(got, sendA) {
			errCh <- errors.New("B received corrupted data from A")
		}
	}()
	go func() {
		defer wg.Done()
		got := make([]byte, size)
		if _, err := io.ReadFull(connA, got); err != nil {
			errCh <- err
			return
		}
		if !bytes.Equal(got, sendB) {
			errCh <- errors.New("A received corrupted data from B")
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("bidirectional lossy transfer failed: %v", err)
	}
}

func TestReliable_DynamicReadDeadline(t *testing.T) {
	epA, epB := newLossyPair(0, 0, 0)
	connA := NewConn(epA, Config{})
	connB := NewConn(epB, Config{})
	defer connA.Close()
	defer connB.Close()

	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 16)
		_, err := connA.Read(buf)
		errCh <- err
	}()

	time.Sleep(40 * time.Millisecond)
	_ = connA.SetReadDeadline(time.Now().Add(20 * time.Millisecond))

	select {
	case err := <-errCh:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("expected ErrDeadlineExceeded, got %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("Read did not wake on dynamic SetReadDeadline")
	}
}

func TestReliable_MaxRetriesClosesCleanly(t *testing.T) {
	epA, epB := newLossyPair(100, 0, 0) // 100% packet loss
	connA := NewConn(epA, Config{
		MaxPayload:         64,
		WindowSize:         4,
		RetransmitInterval: 10 * time.Millisecond,
		MaxRTO:             20 * time.Millisecond,
		MaxRetries:         3,
	})
	defer epB.Close()

	_, _ = connA.Write([]byte("hello"))

	// Wait for retransmit loop to exceed MaxRetries and close connA cleanly.
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 16)
		_, err := connA.Read(buf)
		done <- err
	}()

	select {
	case err := <-done:
		if err != io.EOF {
			t.Fatalf("expected io.EOF after MaxRetries close, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("conn did not close cleanly after MaxRetries")
	}
}
