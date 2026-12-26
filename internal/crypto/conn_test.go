package crypto

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"sync"
	"testing"
)

func testHandshakeAuth() ([]byte, []byte) {
	return bytes.Repeat([]byte{0x5a}, KeySize), []byte("verified-challenge-response")
}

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
		psk, transcript := testHandshakeAuth()
		wg.Add(2)
		go func() {
			defer wg.Done()
			client, cErr = WrapConn(cRaw, true, suite, psk, transcript, "test-transport")
		}()
		go func() {
			defer wg.Done()
			server, sErr = WrapConn(sRaw, false, suite, psk, transcript, "test-transport")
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
	psk, transcript := testHandshakeAuth()
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, cErr = WrapConn(cRaw, true, ChaCha20Poly1305, psk, transcript, "test-transport")
	}()
	go func() {
		defer wg.Done()
		_, sErr = WrapConn(sRaw, false, AES256GCM, psk, transcript, "test-transport")
	}()
	wg.Wait()
	if cErr == nil || sErr == nil {
		t.Fatalf("expected suite mismatch error on both sides: client=%v server=%v", cErr, sErr)
	}
}

func TestEncryptedConnTransportContextMismatch(t *testing.T) {
	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	psk, transcript := testHandshakeAuth()
	var cErr, sErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, cErr = WrapConn(cRaw, true, ChaCha20Poly1305, psk, transcript, "dns")
	}()
	go func() {
		defer wg.Done()
		_, sErr = WrapConn(sRaw, false, ChaCha20Poly1305, psk, transcript, "icmp")
	}()
	wg.Wait()
	if cErr == nil || sErr == nil {
		t.Fatalf("expected transport context mismatch on both sides: client=%v server=%v", cErr, sErr)
	}
}

func TestEncryptedConnDoHUsesDNSWireContext(t *testing.T) {
	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	psk, transcript := testHandshakeAuth()
	var cErr, sErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, cErr = WrapConn(cRaw, true, ChaCha20Poly1305, psk, transcript, "doh")
	}()
	go func() {
		defer wg.Done()
		_, sErr = WrapConn(sRaw, false, ChaCha20Poly1305, psk, transcript, "dns")
	}()
	wg.Wait()
	if cErr != nil || sErr != nil {
		t.Fatalf("DoH/DNS wire context handshake failed: client=%v server=%v", cErr, sErr)
	}
}

func TestEncryptedConnRejectsSplitHandshake(t *testing.T) {
	clientRaw, clientMITM := net.Pipe()
	serverRaw, serverMITM := net.Pipe()
	defer clientRaw.Close()
	defer clientMITM.Close()
	defer serverRaw.Close()
	defer serverMITM.Close()

	psk, transcript := testHandshakeAuth()
	errCh := make(chan error, 2)
	go func() {
		_, err := WrapConn(clientRaw, true, ChaCha20Poly1305, psk, transcript, "dns")
		errCh <- err
	}()
	go func() {
		_, err := WrapConn(serverRaw, false, ChaCha20Poly1305, psk, transcript, "dns")
		errCh <- err
	}()

	var clientHello, serverHello [connHandshakeSize]byte
	if _, err := io.ReadFull(clientMITM, clientHello[:]); err != nil {
		t.Fatalf("read client hello: %v", err)
	}
	if _, err := io.ReadFull(serverMITM, serverHello[:]); err != nil {
		t.Fatalf("read server hello: %v", err)
	}

	clientFacingKey, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate client-facing key: %v", err)
	}
	serverFacingKey, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate server-facing key: %v", err)
	}
	clientPeerHello := serverHello
	copy(clientPeerHello[5:], clientFacingKey.Public[:])
	serverPeerHello := clientHello
	copy(serverPeerHello[5:], serverFacingKey.Public[:])
	if _, err := clientMITM.Write(clientPeerHello[:]); err != nil {
		t.Fatalf("write substituted client peer hello: %v", err)
	}
	if _, err := serverMITM.Write(serverPeerHello[:]); err != nil {
		t.Fatalf("write substituted server peer hello: %v", err)
	}

	var clientConfirmation, serverConfirmation [confirmationSize]byte
	if _, err := io.ReadFull(clientMITM, clientConfirmation[:]); err != nil {
		t.Fatalf("read client confirmation: %v", err)
	}
	if _, err := io.ReadFull(serverMITM, serverConfirmation[:]); err != nil {
		t.Fatalf("read server confirmation: %v", err)
	}
	if _, err := clientMITM.Write(serverConfirmation[:]); err != nil {
		t.Fatalf("relay server confirmation: %v", err)
	}
	if _, err := serverMITM.Write(clientConfirmation[:]); err != nil {
		t.Fatalf("relay client confirmation: %v", err)
	}

	if firstErr, secondErr := <-errCh, <-errCh; firstErr == nil || secondErr == nil {
		t.Fatalf("split handshake unexpectedly succeeded: first=%v second=%v", firstErr, secondErr)
	}
}
