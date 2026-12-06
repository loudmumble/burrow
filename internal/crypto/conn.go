package crypto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	connHandshakeMagic   = "BC01"
	connHandshakeSize    = 4 + 1 + KeySize // magic(4) + suite(1) + X25519 pubkey(32)
	maxPlaintextChunk    = 32 * 1024       // 32 KB per encrypted record
	maxWireFrameSize     = 64*1024 + 128   // upper bound to prevent OOM DoS on malformed length
	defaultHandshakeWait = 15 * time.Second
)

// EncryptedConn wraps a net.Conn with an X25519 ephemeral key exchange and
// directional AEAD (ChaCha20-Poly1305 or AES-256-GCM) per-record encryption.
type EncryptedConn struct {
	conn net.Conn
	sess *Session

	readMu  sync.Mutex
	readBuf []byte

	writeMu sync.Mutex
}

// WrapConn performs an ephemeral X25519 handshake over conn, derives distinct
// directional keys (initiator vs responder), and returns an EncryptedConn.
func WrapConn(conn net.Conn, isInitiator bool, suite CipherSuite) (*EncryptedConn, error) {
	if conn == nil {
		return nil, errors.New("crypto: nil conn")
	}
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

	// Send local hello concurrently so synchronous transports (e.g. net.Pipe) cannot deadlock.
	writeErrCh := make(chan error, 1)
	go func() {
		_, wErr := conn.Write(localHello[:])
		writeErrCh <- wErr
	}()

	var peerHello [connHandshakeSize]byte
	if _, err := io.ReadFull(conn, peerHello[:]); err != nil {
		_ = conn.Close()
		<-writeErrCh
		return nil, fmt.Errorf("crypto: read handshake: %w", err)
	}
	if wErr := <-writeErrCh; wErr != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("crypto: write handshake: %w", wErr)
	}

	if string(peerHello[0:4]) != connHandshakeMagic {
		return nil, fmt.Errorf("crypto: invalid handshake magic %q", peerHello[0:4])
	}
	if CipherSuite(peerHello[4]) != suite {
		return nil, fmt.Errorf("crypto: cipher suite mismatch (local=%d, peer=%d)", suite, peerHello[4])
	}

	var peerPub [KeySize]byte
	copy(peerPub[:], peerHello[5:])
	if err := sess.SetPeerPublicKeyDirectional(peerPub, isInitiator); err != nil {
		return nil, fmt.Errorf("crypto: derive directional keys: %w", err)
	}

	return &EncryptedConn{
		conn: conn,
		sess: sess,
	}, nil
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
