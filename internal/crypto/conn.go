package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	connHandshakeMagic   = "BC02"
	connHandshakeSize    = 4 + 1 + KeySize // magic(4) + suite(1) + X25519 pubkey(32)
	confirmationSize     = sha256.Size
	maxPlaintextChunk    = 32 * 1024     // 32 KB per encrypted record
	maxWireFrameSize     = 64*1024 + 128 // upper bound to prevent OOM DoS on malformed length
	defaultHandshakeWait = 15 * time.Second
)

// EncryptedConn wraps a net.Conn with a PSK-authenticated X25519 ephemeral key
// exchange and directional AEAD per-record encryption.
type EncryptedConn struct {
	conn net.Conn
	sess *Session

	readMu  sync.Mutex
	readBuf []byte

	writeMu sync.Mutex
}

// WrapConn performs a PSK-authenticated ephemeral X25519 handshake over conn.
// The derived keys and explicit key confirmation bind both ephemeral keys,
// peer roles, transport context, and the preceding authentication transcript.
func WrapConn(conn net.Conn, isInitiator bool, suite CipherSuite, psk, authTranscript []byte, transportContext string) (*EncryptedConn, error) {
	if conn == nil {
		return nil, errors.New("crypto: nil conn")
	}
	if len(psk) != KeySize {
		return nil, fmt.Errorf("crypto: handshake PSK must be %d bytes", KeySize)
	}
	if len(authTranscript) == 0 {
		return nil, errors.New("crypto: empty authentication transcript")
	}
	if transportContext == "" {
		return nil, errors.New("crypto: empty transport context")
	}
	transportContext = canonicalTransportContext(transportContext)
	sess, err := NewSession(suite)
	if err != nil {
		return nil, fmt.Errorf("crypto: new session: %w", err)
	}

	// Apply a bounded handshake deadline, then clear it on return.
	_ = conn.SetDeadline(time.Now().Add(defaultHandshakeWait))
	defer func() {
		_ = conn.SetDeadline(time.Time{})
	}()

	var localHello [connHandshakeSize]byte
	copy(localHello[0:4], connHandshakeMagic)
	localHello[4] = byte(suite)
	pub := sess.LocalPublicKey()
	copy(localHello[5:], pub[:])

	var peerHello [connHandshakeSize]byte
	if err := exchangeHandshakeFrame(conn, localHello[:], peerHello[:]); err != nil {
		return nil, fmt.Errorf("crypto: read handshake: %w", err)
	}

	if string(peerHello[0:4]) != connHandshakeMagic {
		return nil, fmt.Errorf("crypto: invalid handshake magic %q", peerHello[0:4])
	}
	if CipherSuite(peerHello[4]) != suite {
		return nil, fmt.Errorf("crypto: cipher suite mismatch (local=%d, peer=%d)", suite, peerHello[4])
	}

	var peerPub [KeySize]byte
	copy(peerPub[:], peerHello[5:])

	initiatorHello, responderHello := localHello[:], peerHello[:]
	if !isInitiator {
		initiatorHello, responderHello = peerHello[:], localHello[:]
	}
	transcriptHash := handshakeTranscriptHash(transportContext, authTranscript, initiatorHello, responderHello)
	sendConfirmationKey, recvConfirmationKey, err := sess.setPeerPublicKeyAuthenticated(peerPub, isInitiator, psk, transcriptHash)
	if err != nil {
		return nil, fmt.Errorf("crypto: derive authenticated directional keys: %w", err)
	}

	localRole, peerRole := "initiator", "responder"
	if !isInitiator {
		localRole, peerRole = peerRole, localRole
	}
	localConfirmation := handshakeConfirmation(sendConfirmationKey, transcriptHash, localRole)
	var peerConfirmation [confirmationSize]byte
	if err := exchangeHandshakeFrame(conn, localConfirmation[:], peerConfirmation[:]); err != nil {
		return nil, fmt.Errorf("crypto: exchange key confirmation: %w", err)
	}
	expectedConfirmation := handshakeConfirmation(recvConfirmationKey, transcriptHash, peerRole)
	if !hmac.Equal(peerConfirmation[:], expectedConfirmation[:]) {
		return nil, errors.New("crypto: peer key confirmation failed")
	}

	return &EncryptedConn{
		conn: conn,
		sess: sess,
	}, nil
}

func exchangeHandshakeFrame(conn net.Conn, local, peer []byte) error {
	writeErrCh := make(chan error, 1)
	go func() {
		writeErrCh <- writeAll(conn, local)
	}()

	if _, err := io.ReadFull(conn, peer); err != nil {
		_ = conn.Close()
		<-writeErrCh
		return err
	}
	if err := <-writeErrCh; err != nil {
		_ = conn.Close()
		return err
	}
	return nil
}

func writeAll(conn net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := conn.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func canonicalTransportContext(transportContext string) string {
	// DoH uses the DNS tunnel framing and terminates at the server's DNS
	// listener, so both names identify the same wire-protocol context.
	if transportContext == "doh" {
		return "dns"
	}
	return transportContext
}

func handshakeTranscriptHash(transportContext string, authTranscript, initiatorHello, responderHello []byte) [sha256.Size]byte {
	transcript := []byte("burrow-ake-v2")
	transcript = appendLengthPrefixed(transcript, []byte(transportContext))
	transcript = appendLengthPrefixed(transcript, authTranscript)
	transcript = appendLengthPrefixed(transcript, initiatorHello)
	transcript = appendLengthPrefixed(transcript, responderHello)
	return sha256.Sum256(transcript)
}

func appendLengthPrefixed(dst, value []byte) []byte {
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(value)))
	dst = append(dst, length[:]...)
	return append(dst, value...)
}

func handshakeConfirmation(key [KeySize]byte, transcriptHash [sha256.Size]byte, role string) [confirmationSize]byte {
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte("burrow-ake-v2/confirm/" + role))
	_, _ = mac.Write(transcriptHash[:])
	var confirmation [confirmationSize]byte
	copy(confirmation[:], mac.Sum(nil))
	return confirmation
}

// Read decrypts the next record (or drains buffered plaintext) into p.
func (c *EncryptedConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		c.readBuf = c.readBuf[n:]
		return n, nil
	}

	var lenBuf [4]byte
	if _, err := io.ReadFull(c.conn, lenBuf[:]); err != nil {
		return 0, err
	}
	frameLen := binary.BigEndian.Uint32(lenBuf[:])
	if frameLen < FrameHeaderSize || frameLen > maxWireFrameSize {
		return 0, fmt.Errorf("crypto: invalid frame length %d", frameLen)
	}

	frame := make([]byte, frameLen)
	if _, err := io.ReadFull(c.conn, frame); err != nil {
		return 0, err
	}

	plaintext, err := c.sess.Decrypt(frame, nil)
	if err != nil {
		return 0, err
	}

	n := copy(p, plaintext)
	if n < len(plaintext) {
		c.readBuf = append(c.readBuf[:0], plaintext[n:]...)
	}
	return n, nil
}

// Write encrypts p in chunks of at most maxPlaintextChunk bytes and writes framed records.
func (c *EncryptedConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxPlaintextChunk {
			chunk = chunk[:maxPlaintextChunk]
		}
		frame, err := c.sess.Encrypt(chunk, nil)
		if err != nil {
			return total, err
		}

		wire := make([]byte, 4+len(frame))
		binary.BigEndian.PutUint32(wire[:4], uint32(len(frame)))
		copy(wire[4:], frame)

		if _, err := c.conn.Write(wire); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (c *EncryptedConn) Close() error                       { return c.conn.Close() }
func (c *EncryptedConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *EncryptedConn) RemoteAddr() net.Addr               { return c.conn.RemoteAddr() }
func (c *EncryptedConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *EncryptedConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *EncryptedConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }
