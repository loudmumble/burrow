package crypto

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"sync"
	"testing"
)

func TestEncryptedConnBidirectional(t *testing.T) {
	for _, suite := range []CipherSuite{ChaCha20Poly1305, AES256GCM} {
		cRaw, sRaw := net.Pipe()
		defer cRaw.Close()
		defer sRaw.Close()

		var (
			client *EncryptedConn
			server *EncryptedConn
			cErr   error
			sErr   error
			wg     sync.WaitGroup
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			client, cErr = WrapConn(cRaw, true, suite)
		}()
		go func() {
			defer wg.Done()
			server, sErr = WrapConn(sRaw, false, suite)
		}()
		wg.Wait()
		if cErr != nil || sErr != nil {
			t.Fatalf("suite %d handshake failed: client=%v server=%v", suite, cErr, sErr)
		}

		// Large multi-chunk bidirectional transfer (> 100 KB) with small partial reads.
		cPayload := make([]byte, 100*1024+137)
		sPayload := make([]byte, 80*1024+41)
		_, _ = rand.Read(cPayload)
		_, _ = rand.Read(sPayload)

		errCh := make(chan error, 4)
		go func() {
			_, err := client.Write(cPayload)
			errCh <- err
		}()
		go func() {
			_, err := server.Write(sPayload)
			errCh <- err
		}()
		go func() {
			got := make([]byte, len(cPayload))
			// Read in small 511-byte increments to exercise readBuf overflow path.
			off := 0
			for off < len(got) {
				end := off + 511
				if end > len(got) {
					end = len(got)
				}
				n, err := server.Read(got[off:end])
				if err != nil {
					errCh <- err
					return
				}
				off += n
			}
			if !bytes.Equal(got, cPayload) {
				errCh <- io.ErrUnexpectedEOF
				return
			}
			errCh <- nil
		}()
		go func() {
			got := make([]byte, len(sPayload))
			_, err := io.ReadFull(client, got)
			if err != nil {
				errCh <- err
				return
			}
			if !bytes.Equal(got, sPayload) {
				errCh <- io.ErrUnexpectedEOF
				return
			}
			errCh <- nil
		}()

		for i := 0; i < 4; i++ {
			if err := <-errCh; err != nil {
				t.Fatalf("suite %d transfer error: %v", suite, err)
			}
		}
		client.Close()
		server.Close()
	}
}

func TestEncryptedConnSuiteMismatch(t *testing.T) {
	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	var cErr, sErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, cErr = WrapConn(cRaw, true, ChaCha20Poly1305)
	}()
	go func() {
		defer wg.Done()
		_, sErr = WrapConn(sRaw, false, AES256GCM)
	}()
	wg.Wait()
	if cErr == nil || sErr == nil {
		t.Fatalf("expected suite mismatch error on both sides: client=%v server=%v", cErr, sErr)
	}
}
