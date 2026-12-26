// Package auth provides app-layer authentication for transports that cannot
// use TLS client certificates (DNS, ICMP). A pre-shared 32-byte token is
// embedded in generated payloads and sent as the first bytes of a new connection.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

const TokenLen = 32
const ChallengeLen = 16
const HMACLen = 32

// TokenExpiryLen is the size of the Unix timestamp appended to token storage (uint64 LE).
const TokenExpiryLen = 8
// TokenRecordLen is the total size of one token+expiry record on disk.
const TokenRecordLen = TokenLen + TokenExpiryLen

// DefaultTokenExpiry is how long a token remains valid before rotation is required.
const DefaultTokenExpiry = 90 * 24 * time.Hour // 90 days

// DefaultRotationGrace is the overlap window during rotation (old token stays valid).
const DefaultRotationGrace = 24 * time.Hour

// ErrAuthFailed is returned by Verify when the agent token does not match.
var ErrAuthFailed = errors.New("agent authentication failed")

// Verifier is implemented by types that perform app-layer authentication.
type Verifier interface {
	Verify(conn net.Conn) error
	TokenHash() string // SHA256 hex of auth token; empty for NullVerifier
}

// BindingVerifier authenticates a connection and returns the verified secret
// and challenge transcript for binding a subsequent encrypted key exchange.
type BindingVerifier interface {
	Verifier
	VerifyBinding(conn net.Conn) (*SessionBinding, error)
}

// SessionBinding contains the authenticated material needed to bind an
// encrypted key exchange to the challenge-response authentication.
type SessionBinding struct {
	psk        [TokenLen]byte
	transcript [ChallengeLen + HMACLen]byte
}

// NewSessionBinding validates and copies a challenge-response transcript.
func NewSessionBinding(token, challenge, response []byte) (*SessionBinding, error) {
	if len(token) != TokenLen {
		return nil, fmt.Errorf("auth token must be %d bytes, got %d", TokenLen, len(token))
	}
	if len(challenge) != ChallengeLen {
		return nil, fmt.Errorf("auth challenge must be %d bytes, got %d", ChallengeLen, len(challenge))
	}
	if len(response) != HMACLen || !hmac.Equal(response, Response(token, challenge)) {
		return nil, fmt.Errorf("%w: invalid challenge-response transcript", ErrAuthFailed)
	}

	binding := &SessionBinding{}
	copy(binding.psk[:], token)
	copy(binding.transcript[:ChallengeLen], challenge)
	copy(binding.transcript[ChallengeLen:], response)
	return binding, nil
}

// PSK returns a copy of the authenticated pre-shared key.
func (b *SessionBinding) PSK() []byte {
	if b == nil {
		return nil
	}
	psk := make([]byte, TokenLen)
	copy(psk, b.psk[:])
	return psk
}

// Transcript returns a copy of the verified challenge-response transcript.
func (b *SessionBinding) Transcript() []byte {
	if b == nil {
		return nil
	}
	transcript := make([]byte, len(b.transcript))
	copy(transcript, b.transcript[:])
	return transcript
}

// NullVerifier accepts all connections without any check. Used for TLS transports
// where client certificates handle authentication at the TLS layer.
type NullVerifier struct{}

func (NullVerifier) Verify(_ net.Conn) error { return nil }

func (NullVerifier) TokenHash() string { return "" }

// TokenVerifier reads exactly TokenLen bytes from conn and compares them
// against the stored token using a constant-time comparison.
type TokenVerifier struct {
	token   [TokenLen]byte
	timeout time.Duration
}

// NewTokenVerifier creates a TokenVerifier from a TokenLen-byte token slice.
func NewTokenVerifier(token []byte) (*TokenVerifier, error) {
	if len(token) != TokenLen {
		return nil, fmt.Errorf("auth token must be %d bytes, got %d", TokenLen, len(token))
	}
	v := &TokenVerifier{timeout: 10 * time.Second}
	copy(v.token[:], token)
	return v, nil
}

// Token returns a copy of the stored token for embedding in generated payloads.
func (v *TokenVerifier) Token() []byte {
	t := make([]byte, TokenLen)
	copy(t, v.token[:])
	return t
}

// TokenHash returns the SHA256 hex digest of the stored token.
func (v *TokenVerifier) TokenHash() string {
	h := sha256.Sum256(v.token[:])
	return hex.EncodeToString(h[:])
}

// Verify reads the auth token from conn and returns ErrAuthFailed if it does not match.
func (v *TokenVerifier) Verify(conn net.Conn) error {
	if v.timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(v.timeout))
		defer conn.SetDeadline(time.Time{}) //nolint:errcheck
	}
	buf := make([]byte, TokenLen)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return fmt.Errorf("%w: read token: %v", ErrAuthFailed, err)
	}
	if !hmac.Equal(buf, v.token[:]) {
		return fmt.Errorf("%w: token mismatch", ErrAuthFailed)
	}
	return nil
}

// WriteToken writes the auth token to conn. Called by the agent before the mux session.
func WriteToken(conn net.Conn, token []byte, timeout time.Duration) error {
	if timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(timeout))
		defer conn.SetDeadline(time.Time{}) //nolint:errcheck
	}
	_, err := conn.Write(token)
	return err
}

// ChallengeVerifier sends a random challenge and verifies the HMAC response.
// The token is never transmitted on the wire.
type ChallengeVerifier struct {
	token   [TokenLen]byte
	timeout time.Duration
}

// NewChallengeVerifier creates a verifier that uses HMAC challenge-response.
func NewChallengeVerifier(token []byte) (*ChallengeVerifier, error) {
	if len(token) != TokenLen {
		return nil, fmt.Errorf("auth token must be %d bytes, got %d", TokenLen, len(token))
	}
	v := &ChallengeVerifier{timeout: 10 * time.Second}
	copy(v.token[:], token)
	return v, nil
}

// Verify sends a random challenge, reads the HMAC response, and verifies it.
func (v *ChallengeVerifier) Verify(conn net.Conn) error {
	_, err := v.VerifyBinding(conn)
	return err
}

// VerifyBinding verifies the response and returns the authenticated transcript.
func (v *ChallengeVerifier) VerifyBinding(conn net.Conn) (*SessionBinding, error) {
	if v.timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(v.timeout))
		defer conn.SetDeadline(time.Time{}) //nolint:errcheck
	}
	challenge := make([]byte, ChallengeLen)
	if _, err := rand.Read(challenge); err != nil {
		return nil, fmt.Errorf("%w: generate challenge: %v", ErrAuthFailed, err)
	}
	if _, err := conn.Write(challenge); err != nil {
		return nil, fmt.Errorf("%w: send challenge: %v", ErrAuthFailed, err)
	}
	resp := make([]byte, HMACLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, fmt.Errorf("%w: read response: %v", ErrAuthFailed, err)
	}
	expected := hmacSHA256(v.token[:], challenge)
	if !hmac.Equal(resp, expected) {
		return nil, fmt.Errorf("%w: challenge-response mismatch", ErrAuthFailed)
	}
	return NewSessionBinding(v.token[:], challenge, resp)
}

// TokenHash returns the SHA256 hex digest of the stored token.
func (v *ChallengeVerifier) TokenHash() string {
	h := sha256.Sum256(v.token[:])
	return hex.EncodeToString(h[:])
}

// Response computes HMAC-SHA256(token, challenge) for the agent/stager side.
func Response(token []byte, challenge []byte) []byte {
	return hmacSHA256(token, challenge)
}

// hmacSHA256 computes HMAC-SHA256.
func hmacSHA256(key []byte, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

// GenerateToken creates a cryptographically random 32-byte token.
func GenerateToken() ([TokenLen]byte, error) {
	var t [TokenLen]byte
	_, err := rand.Read(t[:])
	return t, err
}

// LoadOrGenerateToken loads a token from path or generates a new one and saves it.
// The file format is [32 bytes token][8 bytes unix expiry as uint64 LE].
// For backward compatibility, a bare 32-byte file is accepted and upgraded in place.
func LoadOrGenerateToken(path string) ([TokenLen]byte, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		now := time.Now()
		// Rotated format: [old_token][old_expiry][new_token][new_expiry]
		if len(data) == TokenRecordLen*2 {
			// Prefer the newest record (index 1), falling back to record 0 if only it is valid.
			for _, offset := range []int{TokenRecordLen, 0} {
				expiry := binary.LittleEndian.Uint64(data[offset+TokenLen : offset+TokenRecordLen])
				if time.Unix(int64(expiry), 0).After(now) {
					var t [TokenLen]byte
					copy(t[:], data[offset:offset+TokenLen])
					return t, nil
				}
			}
			// Both rotated tokens expired — will regenerate below
		} else if len(data) == TokenRecordLen {
			var t [TokenLen]byte
			copy(t[:], data[:TokenLen])
			expiry := binary.LittleEndian.Uint64(data[TokenLen:])
			if time.Unix(int64(expiry), 0).After(now) {
				return t, nil
			}
			// Token expired — will regenerate below
		} else if len(data) == TokenLen {
			// Legacy format: bare 32-byte token, no expiry. Upgrade in place.
			var t [TokenLen]byte
			copy(t[:], data)
			// Write new format with default expiry
			newData := make([]byte, TokenRecordLen)
			copy(newData, t[:])
			binary.LittleEndian.PutUint64(newData[TokenLen:], uint64(now.Add(DefaultTokenExpiry).Unix()))
			_ = os.WriteFile(path, newData, 0600)
			return t, nil
		}
	}
	// Generate new token
	t, err := GenerateToken()
	if err != nil {
		return t, fmt.Errorf("generate token: %w", err)
	}
	record := make([]byte, TokenRecordLen)
	copy(record, t[:])
	binary.LittleEndian.PutUint64(record[TokenLen:], uint64(time.Now().Add(DefaultTokenExpiry).Unix()))
	if err := os.WriteFile(path, record, 0600); err != nil {
		return t, fmt.Errorf("save token: %w", err)
	}
	return t, nil
}

// RotateToken generates a new token while keeping the old one valid for gracePeriod.
// The file will contain two records: [old_token][old_expiry][new_token][new_expiry].
// Returns the new token. Callers should create new verifiers from the new token.
func RotateToken(path string, gracePeriod time.Duration) ([TokenLen]byte, error) {
	if gracePeriod <= 0 {
		gracePeriod = DefaultRotationGrace
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return [TokenLen]byte{}, fmt.Errorf("read token: %w", err)
	}

	// Parse existing token(s)
	var oldToken [TokenLen]byte
	var oldExpiry uint64

	if len(data) == TokenRecordLen {
		// Single record
		copy(oldToken[:], data[:TokenLen])
		oldExpiry = binary.LittleEndian.Uint64(data[TokenLen:])
	} else if len(data) == TokenRecordLen*2 {
		// Two records — take the newer one (second record)
		copy(oldToken[:], data[TokenRecordLen:TokenRecordLen*2])
		oldExpiry = binary.LittleEndian.Uint64(data[TokenRecordLen+TokenLen:])
	} else {
		return [TokenLen]byte{}, fmt.Errorf("invalid token file size: %d", len(data))
	}

	// Keep old token valid only for gracePeriod from now (not oldExpiry + gracePeriod).
	_ = oldExpiry
	newOldExpiry := uint64(time.Now().Add(gracePeriod).Unix())

	// Generate new token
	newToken, err := GenerateToken()
	if err != nil {
		return newToken, fmt.Errorf("generate new token: %w", err)
	}
	newExpiry := uint64(time.Now().Add(DefaultTokenExpiry).Unix())

	// Write both records: [old_token][old_expiry_extended][new_token][new_expiry]
	record := make([]byte, TokenRecordLen*2)
	copy(record[:TokenLen], oldToken[:])
	binary.LittleEndian.PutUint64(record[TokenLen:], newOldExpiry)
	copy(record[TokenRecordLen:TokenRecordLen*2], newToken[:])
	binary.LittleEndian.PutUint64(record[TokenRecordLen+TokenLen:], newExpiry)

	if err := os.WriteFile(path, record, 0600); err != nil {
		return newToken, fmt.Errorf("save rotated token: %w", err)
	}

	return newToken, nil
}

// LoadTokens loads all valid tokens from path. Returns up to 2 tokens (current + rotating old).
// Backward compatible with legacy 32-byte format.
func LoadTokens(path string) ([][TokenLen]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	var tokens [][TokenLen]byte

	// Try new format first
	if len(data) >= TokenRecordLen {
		numRecords := len(data) / TokenRecordLen
		for i := 0; i < numRecords; i++ {
			offset := i * TokenRecordLen
			var t [TokenLen]byte
			copy(t[:], data[offset:offset+TokenLen])
			expiry := binary.LittleEndian.Uint64(data[offset+TokenLen : offset+TokenRecordLen])
			if time.Unix(int64(expiry), 0).After(now) {
				tokens = append(tokens, t)
			}
		}
		if len(tokens) > 0 {
			return tokens, nil
		}
	}

	// Legacy format: bare 32-byte token
	if len(data) == TokenLen {
		var t [TokenLen]byte
		copy(t[:], data)
		return [][TokenLen]byte{t}, nil
	}

	return nil, fmt.Errorf("no valid tokens found in %s", path)
}

// MultiTokenVerifier accepts any of the configured tokens.
// Used during token rotation to accept both old and new tokens.
type MultiTokenVerifier struct {
	tokens  [][TokenLen]byte
	timeout time.Duration
}

// NewMultiTokenVerifier creates a verifier that accepts any of the provided tokens.
func NewMultiTokenVerifier(tokens [][TokenLen]byte) (*MultiTokenVerifier, error) {
	if len(tokens) == 0 {
		return nil, fmt.Errorf("no tokens provided")
	}
	v := &MultiTokenVerifier{timeout: 10 * time.Second}
	v.tokens = make([][TokenLen]byte, len(tokens))
	copy(v.tokens, tokens)
	return v, nil
}

// Verify reads the auth token from conn and returns ErrAuthFailed if it does not match any stored token.
func (v *MultiTokenVerifier) Verify(conn net.Conn) error {
	if v.timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(v.timeout))
		defer conn.SetDeadline(time.Time{}) //nolint:errcheck
	}
	buf := make([]byte, TokenLen)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return fmt.Errorf("%w: read token: %v", ErrAuthFailed, err)
	}
	for i := range v.tokens {
		if hmac.Equal(buf, v.tokens[i][:]) {
			return nil
		}
	}
	return fmt.Errorf("%w: token mismatch", ErrAuthFailed)
}

// TokenHash returns the SHA256 hex digest of the newest (active) token.
func (v *MultiTokenVerifier) TokenHash() string {
	h := sha256.Sum256(v.tokens[len(v.tokens)-1][:])
	return hex.EncodeToString(h[:])
}

// MultiChallengeVerifier sends a random challenge and verifies the HMAC against any stored token.
type MultiChallengeVerifier struct {
	tokens  [][TokenLen]byte
	timeout time.Duration
}

// NewMultiChallengeVerifier creates a verifier that uses HMAC challenge-response against any token.
func NewMultiChallengeVerifier(tokens [][TokenLen]byte) (*MultiChallengeVerifier, error) {
	if len(tokens) == 0 {
		return nil, fmt.Errorf("no tokens provided")
	}
	v := &MultiChallengeVerifier{timeout: 10 * time.Second}
	v.tokens = make([][TokenLen]byte, len(tokens))
	copy(v.tokens, tokens)
	return v, nil
}

// Verify sends a random challenge, reads the HMAC response, and verifies it against any stored token.
func (v *MultiChallengeVerifier) Verify(conn net.Conn) error {
	_, err := v.VerifyBinding(conn)
	return err
}

// VerifyBinding verifies the response and returns the matching token and transcript.
func (v *MultiChallengeVerifier) VerifyBinding(conn net.Conn) (*SessionBinding, error) {
	if v.timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(v.timeout))
		defer conn.SetDeadline(time.Time{}) //nolint:errcheck
	}
	challenge := make([]byte, ChallengeLen)
	if _, err := rand.Read(challenge); err != nil {
		return nil, fmt.Errorf("%w: generate challenge: %v", ErrAuthFailed, err)
	}
	if _, err := conn.Write(challenge); err != nil {
		return nil, fmt.Errorf("%w: send challenge: %v", ErrAuthFailed, err)
	}
	resp := make([]byte, HMACLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, fmt.Errorf("%w: read response: %v", ErrAuthFailed, err)
	}
	for i := range v.tokens {
		expected := hmacSHA256(v.tokens[i][:], challenge)
		if hmac.Equal(resp, expected) {
			return NewSessionBinding(v.tokens[i][:], challenge, resp)
		}
	}
	return nil, fmt.Errorf("%w: challenge-response mismatch", ErrAuthFailed)
}

// TokenHash returns the SHA256 hex digest of the newest (active) token.
func (v *MultiChallengeVerifier) TokenHash() string {
	h := sha256.Sum256(v.tokens[len(v.tokens)-1][:])
	return hex.EncodeToString(h[:])
}
