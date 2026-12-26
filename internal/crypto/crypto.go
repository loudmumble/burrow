// Package crypto provides WireGuard-style encryption for tunnel traffic.
//
// Implements X25519 key exchange and ChaCha20-Poly1305/AES-256-GCM frame encryption
// for securing data in transit through Burrow tunnels.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"

	"crypto/sha256"
)

// CipherSuite identifies the AEAD cipher used for frame encryption.
type CipherSuite int

const (
	// ChaCha20Poly1305 is the default cipher suite (WireGuard-style).
	ChaCha20Poly1305 CipherSuite = iota
	// AES256GCM uses AES-256 in GCM mode.
	AES256GCM
)

const (
	// KeySize is the size of X25519 keys and derived symmetric keys (32 bytes).
	KeySize = 32
	// NonceSize is 12 bytes for both ChaCha20-Poly1305 and AES-256-GCM.
	NonceSize = 12
	// CounterSize is 4 bytes for the frame counter prefix.
	CounterSize = 4
	// FrameHeaderSize is CounterSize + NonceSize.
	FrameHeaderSize = CounterSize + NonceSize
	// MaxFrameSize limits individual encrypted frames to 64KB.
	MaxFrameSize = 65536
	// DefaultRotationInterval is the key rotation interval (1 hour).
	DefaultRotationInterval = time.Hour
)

var (
	// ErrPeerKeyNotSet is returned when attempting crypto operations without a peer key.
	ErrPeerKeyNotSet = errors.New("peer public key not set")
	// ErrFrameTooShort is returned when an encrypted frame is smaller than the header.
	ErrFrameTooShort = errors.New("frame too short")
	// ErrDecryptFailed is returned when AEAD decryption fails (tampered data).
	ErrDecryptFailed = errors.New("decryption failed: invalid ciphertext or tag")
	// ErrReplayDetected is returned when a decrypted frame has an already-seen counter.
	ErrReplayDetected = errors.New("replay detected: counter not advancing")
	// ErrCounterExhausted is returned when the send counter exceeds uint32 max.
	ErrCounterExhausted = errors.New("counter exhausted: rotate key before sending more data")
)

// KeyPair holds an X25519 private/public key pair.
type KeyPair struct {
	Private [KeySize]byte
	Public  [KeySize]byte
}

// GenerateKeyPair creates a new X25519 key pair.
func GenerateKeyPair() (*KeyPair, error) {
	kp := &KeyPair{}
	if _, err := rand.Read(kp.Private[:]); err != nil {
		return nil, fmt.Errorf("generate key pair: %w", err)
	}
	// Clamp private key per X25519 spec
	kp.Private[0] &= 248
	kp.Private[31] &= 127
	kp.Private[31] |= 64

	pub, err := curve25519.X25519(kp.Private[:], curve25519.Basepoint)
	if err != nil {
		return nil, fmt.Errorf("compute public key: %w", err)
	}
	copy(kp.Public[:], pub)
	return kp, nil
}

// DeriveSharedKey performs X25519 ECDH and derives a 256-bit key via HKDF-SHA256.
func DeriveSharedKey(privateKey, peerPublicKey [KeySize]byte) ([KeySize]byte, error) {
	var derived [KeySize]byte

	shared, err := curve25519.X25519(privateKey[:], peerPublicKey[:])
	if err != nil {
		return derived, fmt.Errorf("ECDH exchange: %w", err)
	}

	hkdfReader := hkdf.New(sha256.New, shared, nil, []byte("burrow-tunnel-v1"))
	if _, err := io.ReadFull(hkdfReader, derived[:]); err != nil {
		return derived, fmt.Errorf("HKDF derive: %w", err)
	}
	return derived, nil
}

// DeriveDirectionalKeys performs X25519 ECDH and derives distinct 256-bit send and
// receive keys via HKDF-SHA256 so peers never share a key/nonce space or allow reflection.
func DeriveDirectionalKeys(privateKey, peerPublicKey [KeySize]byte, isInitiator bool) (sendKey, recvKey [KeySize]byte, err error) {
	shared, err := curve25519.X25519(privateKey[:], peerPublicKey[:])
	if err != nil {
		return sendKey, recvKey, fmt.Errorf("ECDH exchange: %w", err)
	}
	var c2s, s2c [KeySize]byte
	if _, err := io.ReadFull(hkdf.New(sha256.New, shared, nil, []byte("burrow-c2s-v1")), c2s[:]); err != nil {
		return sendKey, recvKey, fmt.Errorf("HKDF derive c2s: %w", err)
	}
	if _, err := io.ReadFull(hkdf.New(sha256.New, shared, nil, []byte("burrow-s2c-v1")), s2c[:]); err != nil {
		return sendKey, recvKey, fmt.Errorf("HKDF derive s2c: %w", err)
	}
	if isInitiator {
		return c2s, s2c, nil
	}
	return s2c, c2s, nil
}

type authenticatedDirectionalKeys struct {
	sendTraffic      [KeySize]byte
	recvTraffic      [KeySize]byte
	sendConfirmation [KeySize]byte
	recvConfirmation [KeySize]byte
}

func deriveAuthenticatedDirectionalKeys(privateKey, peerPublicKey [KeySize]byte, isInitiator bool, psk []byte, transcriptHash [sha256.Size]byte) (authenticatedDirectionalKeys, error) {
	var keys authenticatedDirectionalKeys
	shared, err := curve25519.X25519(privateKey[:], peerPublicKey[:])
	if err != nil {
		return keys, fmt.Errorf("ECDH exchange: %w", err)
	}

	derive := func(label string, out *[KeySize]byte) error {
		info := make([]byte, 0, len(label)+len(transcriptHash))
		info = append(info, "burrow-ake-v2/"...)
		info = append(info, label...)
		info = append(info, transcriptHash[:]...)
		if _, err := io.ReadFull(hkdf.New(sha256.New, shared, psk, info), out[:]); err != nil {
			return fmt.Errorf("HKDF derive %s: %w", label, err)
		}
		return nil
	}

	var c2sTraffic, s2cTraffic, c2sConfirmation, s2cConfirmation [KeySize]byte
	for label, out := range map[string]*[KeySize]byte{
		"c2s-traffic":      &c2sTraffic,
		"s2c-traffic":      &s2cTraffic,
		"c2s-confirmation": &c2sConfirmation,
		"s2c-confirmation": &s2cConfirmation,
	} {
		if err := derive(label, out); err != nil {
			return keys, err
		}
	}

	if isInitiator {
		keys.sendTraffic = c2sTraffic
		keys.recvTraffic = s2cTraffic
		keys.sendConfirmation = c2sConfirmation
		keys.recvConfirmation = s2cConfirmation
	} else {
		keys.sendTraffic = s2cTraffic
		keys.recvTraffic = c2sTraffic
		keys.sendConfirmation = s2cConfirmation
		keys.recvConfirmation = c2sConfirmation
	}
	return keys, nil
}

// newAEAD creates an AEAD cipher from the given key and suite.
func newAEAD(key [KeySize]byte, suite CipherSuite) (cipher.AEAD, error) {
	switch suite {
	case ChaCha20Poly1305:
		return chacha20poly1305.New(key[:])
	case AES256GCM:
		block, err := aes.NewCipher(key[:])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	default:
		return nil, fmt.Errorf("unsupported cipher suite: %d", suite)
	}
}

// buildNonce creates a 12-byte nonce: 4 zero bytes + 4-byte BE counter + 4 random bytes.
func buildNonce(counter uint32) ([NonceSize]byte, error) {
	var nonce [NonceSize]byte
	// First 4 bytes: zero padding
	// Next 4 bytes: big-endian counter
	binary.BigEndian.PutUint32(nonce[4:8], counter)
	// Last 4 bytes: random
	if _, err := rand.Read(nonce[8:]); err != nil {
		return nonce, err
	}
	return nonce, nil
}

func bindCounterAAD(counterBytes, aad []byte) []byte {
	out := make([]byte, len(counterBytes)+len(aad))
	copy(out, counterBytes)
	copy(out[len(counterBytes):], aad)
	return out
}

// EncryptFrame encrypts plaintext into a framed message:
// counter(4) || nonce(12) || ciphertext+tag
// The 4-byte counter header is bound into the AEAD AAD so it cannot be tampered with.
func EncryptFrame(key [KeySize]byte, plaintext []byte, counter uint32, suite CipherSuite, aad []byte) ([]byte, error) {
	aead, err := newAEAD(key, suite)
	if err != nil {
		return nil, fmt.Errorf("create AEAD: %w", err)
	}

	nonce, err := buildNonce(counter)
	if err != nil {
		return nil, fmt.Errorf("build nonce: %w", err)
	}

	frame := make([]byte, FrameHeaderSize+len(plaintext)+aead.Overhead())
	binary.BigEndian.PutUint32(frame[:CounterSize], counter)
	copy(frame[CounterSize:FrameHeaderSize], nonce[:])

	effectiveAAD := bindCounterAAD(frame[:CounterSize], aad)
	ciphertext := aead.Seal(frame[FrameHeaderSize:FrameHeaderSize], nonce[:], plaintext, effectiveAAD)
	return frame[:FrameHeaderSize+len(ciphertext)], nil
}

// DecryptFrame decrypts a framed message, returning the authenticated counter and plaintext.
func DecryptFrame(key [KeySize]byte, frame []byte, suite CipherSuite, aad []byte) (uint32, []byte, error) {
	if len(frame) < FrameHeaderSize {
		return 0, nil, ErrFrameTooShort
	}

	aead, err := newAEAD(key, suite)
	if err != nil {
		return 0, nil, fmt.Errorf("create AEAD: %w", err)
	}

	counter := binary.BigEndian.Uint32(frame[:CounterSize])
	var nonce [NonceSize]byte
	copy(nonce[:], frame[CounterSize:FrameHeaderSize])
	if binary.BigEndian.Uint32(nonce[4:8]) != counter {
		return 0, nil, ErrDecryptFailed
	}
	ciphertext := frame[FrameHeaderSize:]

	effectiveAAD := bindCounterAAD(frame[:CounterSize], aad)
	plaintext, err := aead.Open(nil, nonce[:], ciphertext, effectiveAAD)
	if err != nil {
		return 0, nil, ErrDecryptFailed
	}
	return counter, plaintext, nil
}

// Session manages an encrypted tunnel session with counter tracking and key rotation.
type Session struct {
	localKey    *KeyPair
	peerPublic  [KeySize]byte
	sendKey     [KeySize]byte
	recvKey     [KeySize]byte
	suite       CipherSuite
	hasPeer     bool
	hasShared   bool
	sendCounter atomic.Uint64
	recvCounter atomic.Uint64
	keyCreated  time.Time
	rotationInt time.Duration
	mu          sync.RWMutex
}

// NewSession creates a new crypto session with a fresh key pair.
func NewSession(suite CipherSuite) (*Session, error) {
	kp, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	return &Session{
		localKey:    kp,
		suite:       suite,
		keyCreated:  time.Now(),
		rotationInt: DefaultRotationInterval,
	}, nil
}

// LocalPublicKey returns this session's public key for sharing with the peer.
func (s *Session) LocalPublicKey() [KeySize]byte {
	return s.localKey.Public
}

// SetPeerPublicKey sets the peer's public key and derives the shared secret.
func (s *Session) SetPeerPublicKey(peerPub [KeySize]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.peerPublic = peerPub
	s.hasPeer = true

	shared, err := DeriveSharedKey(s.localKey.Private, peerPub)
	if err != nil {
		return err
	}
	s.sendKey = shared
	s.recvKey = shared
	s.hasShared = true
	s.keyCreated = time.Now()
	s.sendCounter.Store(0)
	s.recvCounter.Store(0)
	return nil
}

// SetPeerPublicKeyDirectional sets the peer's public key and derives distinct send/recv keys.
func (s *Session) SetPeerPublicKeyDirectional(peerPub [KeySize]byte, isInitiator bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.peerPublic = peerPub
	s.hasPeer = true

	sendKey, recvKey, err := DeriveDirectionalKeys(s.localKey.Private, peerPub, isInitiator)
	if err != nil {
		return err
	}
	s.sendKey = sendKey
	s.recvKey = recvKey
	s.hasShared = true
	s.keyCreated = time.Now()
	s.sendCounter.Store(0)
	s.recvCounter.Store(0)
	return nil
}

func (s *Session) setPeerPublicKeyAuthenticated(peerPub [KeySize]byte, isInitiator bool, psk []byte, transcriptHash [sha256.Size]byte) (sendConfirmation, recvConfirmation [KeySize]byte, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	keys, err := deriveAuthenticatedDirectionalKeys(s.localKey.Private, peerPub, isInitiator, psk, transcriptHash)
	if err != nil {
		return sendConfirmation, recvConfirmation, err
	}
	s.peerPublic = peerPub
	s.hasPeer = true
	s.sendKey = keys.sendTraffic
	s.recvKey = keys.recvTraffic
	s.hasShared = true
	s.keyCreated = time.Now()
	s.sendCounter.Store(0)
	s.recvCounter.Store(0)
	return keys.sendConfirmation, keys.recvConfirmation, nil
}

// Encrypt encrypts plaintext with the session's send key, auto-incrementing the counter.
func (s *Session) Encrypt(plaintext []byte, aad []byte) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if !s.hasShared {
		return nil, ErrPeerKeyNotSet
	}

	cnt := s.sendCounter.Add(1) - 1
	if cnt > math.MaxUint32 {
		return nil, ErrCounterExhausted
	}
	counter := uint32(cnt)
	return EncryptFrame(s.sendKey, plaintext, counter, s.suite, aad)
}

// Decrypt decrypts a frame with the session's receive key.
func (s *Session) Decrypt(frame []byte, aad []byte) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if !s.hasShared {
		return nil, ErrPeerKeyNotSet
	}

	counter, plaintext, err := DecryptFrame(s.recvKey, frame, s.suite, aad)
	if err != nil {
		return nil, err
	}

	// Enforce strictly advancing counters for anti-replay.
	next := uint64(counter) + 1
	for {
		current := s.recvCounter.Load()
		if next <= current {
			return nil, ErrReplayDetected
		}
		if s.recvCounter.CompareAndSwap(current, next) {
			break
		}
	}
	return plaintext, nil
}

// NeedsRotation returns true if the session key should be rotated.
func (s *Session) NeedsRotation() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return time.Since(s.keyCreated) > s.rotationInt
}

// RotateKey generates a new key pair and resets counters. Returns new public key.
func (s *Session) RotateKey() ([KeySize]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	kp, err := GenerateKeyPair()
	if err != nil {
		return [KeySize]byte{}, err
	}
	s.localKey = kp
	s.hasShared = false
	s.sendCounter.Store(0)
	s.recvCounter.Store(0)
	return kp.Public, nil
}

// SendCounter returns the current send counter value.
func (s *Session) SendCounter() uint64 {
	return s.sendCounter.Load()
}

// RecvCounter returns the current recv counter value.
func (s *Session) RecvCounter() uint64 {
	return s.recvCounter.Load()
}
