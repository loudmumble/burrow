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
	"path/filepath"
	"sync"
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

// tokenFileMu serializes read-modify-write operations on auth token files
// within this process so concurrent payload generation and rotation cannot
// overwrite each other's updates.
var tokenFileMu sync.Mutex

// TokenRecord pairs a 32-byte auth token with its expiration timestamp.
// A zero ExpiresAt indicates no expiry (legacy or direct callers).
type TokenRecord struct {
	Token     [TokenLen]byte
	ExpiresAt time.Time
}

func (r TokenRecord) isValidAt(now time.Time) bool {
	return r.ExpiresAt.IsZero() || r.ExpiresAt.After(now)
}

func decodeTokenRecord(b []byte) TokenRecord {
	var rec TokenRecord
	copy(rec.Token[:], b[:TokenLen])
	if expiry := binary.LittleEndian.Uint64(b[TokenLen:TokenRecordLen]); expiry != 0 {
		rec.ExpiresAt = time.Unix(int64(expiry), 0)
	}
	return rec
}

func encodeTokenRecords(records []TokenRecord) []byte {
	buf := make([]byte, len(records)*TokenRecordLen)
	for i, rec := range records {
		offset := i * TokenRecordLen
		copy(buf[offset:offset+TokenLen], rec.Token[:])
		var unixExp uint64
		if !rec.ExpiresAt.IsZero() {
			unixExp = uint64(rec.ExpiresAt.Unix())
		}
		binary.LittleEndian.PutUint64(buf[offset+TokenLen:offset+TokenRecordLen], unixExp)
	}
	return buf
}

// writeFileAtomic writes data to a temporary file in the same directory with
// perm (0600), syncs it, and renames it into place so readers never see a
// partially written credential file.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".auth-token-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// WriteTokenRecordsAtomic atomically writes token records to path with mode 0600.
func WriteTokenRecordsAtomic(path string, records []TokenRecord) error {
	if len(records) == 0 {
		return fmt.Errorf("no token records to write")
	}
	return writeFileAtomic(path, encodeTokenRecords(records), 0600)
}

// LoadOrGenerateToken loads a token from path or generates a new one and saves it.
// The file format is [32 bytes token][8 bytes unix expiry as uint64 LE].
// For backward compatibility, a bare 32-byte file is accepted and upgraded in place.
func LoadOrGenerateToken(path string) ([TokenLen]byte, error) {
	records, err := LoadOrGenerateTokenRecords(path)
	if err != nil {
		return [TokenLen]byte{}, err
	}
	return records[len(records)-1].Token, nil
}

// LoadOrGenerateTokenRecords returns all currently valid token records from path
// (oldest to newest), generating and persisting a fresh token if the file is
// missing or all stored tokens have expired. Legacy bare 32-byte files are
// upgraded in place.
func LoadOrGenerateTokenRecords(path string) ([]TokenRecord, error) {
	tokenFileMu.Lock()
	defer tokenFileMu.Unlock()

	data, err := os.ReadFile(path)
	if err == nil {
		now := time.Now()
		if len(data) == TokenRecordLen*2 || len(data) == TokenRecordLen {
			var valid []TokenRecord
			numRecords := len(data) / TokenRecordLen
			for i := 0; i < numRecords; i++ {
				offset := i * TokenRecordLen
				rec := decodeTokenRecord(data[offset : offset+TokenRecordLen])
				if rec.isValidAt(now) {
					valid = append(valid, rec)
				}
			}
			if len(valid) > 0 {
				return valid, nil
			}
			// All stored tokens expired — will regenerate below.
		} else if len(data) == TokenLen {
			// Legacy format: bare 32-byte token, no expiry. Upgrade in place.
			rec := TokenRecord{
				ExpiresAt: now.Add(DefaultTokenExpiry),
			}
			copy(rec.Token[:], data)
			if err := WriteTokenRecordsAtomic(path, []TokenRecord{rec}); err != nil {
				return nil, fmt.Errorf("upgrade legacy token: %w", err)
			}
			return []TokenRecord{rec}, nil
		}
	}

	// Generate new token
	t, err := GenerateToken()
	if err != nil {
		return nil, fmt.Errorf("generate token: %w", err)
	}
	rec := TokenRecord{
		Token:     t,
		ExpiresAt: time.Now().Add(DefaultTokenExpiry),
	}
	if err := WriteTokenRecordsAtomic(path, []TokenRecord{rec}); err != nil {
		return nil, fmt.Errorf("save token: %w", err)
	}
	return []TokenRecord{rec}, nil
}

// PrepareTokenRotation reads the active token from path and prepares the
// rotated record set in memory without modifying path. If the previous newest
// token is still valid, it is retained with a grace deadline (never extending
// past its existing expiry); if it has already expired, only the new token is
// returned so rotation never revives an expired credential.
func PrepareTokenRotation(path string, gracePeriod time.Duration) ([]TokenRecord, error) {
	if gracePeriod <= 0 {
		gracePeriod = DefaultRotationGrace
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read token: %w", err)
	}

	var oldRec TokenRecord
	if len(data) == TokenRecordLen {
		oldRec = decodeTokenRecord(data[:TokenRecordLen])
	} else if len(data) == TokenRecordLen*2 {
		// Two records — rotate from the newer (second) record.
		oldRec = decodeTokenRecord(data[TokenRecordLen : TokenRecordLen*2])
	} else {
		return nil, fmt.Errorf("invalid token file size: %d", len(data))
	}

	newToken, err := GenerateToken()
	if err != nil {
		return nil, fmt.Errorf("generate new token: %w", err)
	}

	now := time.Now()
	newRec := TokenRecord{
		Token:     newToken,
		ExpiresAt: now.Add(DefaultTokenExpiry),
	}
	if !oldRec.isValidAt(now) {
		// Previous token is already expired — do not revive it with a new grace window.
		return []TokenRecord{newRec}, nil
	}

	graceExp := now.Add(gracePeriod)
	if !oldRec.ExpiresAt.IsZero() && oldRec.ExpiresAt.Before(graceExp) {
		graceExp = oldRec.ExpiresAt
	}
	oldRec.ExpiresAt = graceExp
	return []TokenRecord{oldRec, newRec}, nil
}

// RotateTokenWithCommit serializes token rotation against LoadOrGenerateTokenRecords,
// runs build before modifying disk so callers can construct live verifiers first,
// and atomically writes the resulting records to path.
func RotateTokenWithCommit(path string, gracePeriod time.Duration, build func([]TokenRecord) error) ([]TokenRecord, error) {
	tokenFileMu.Lock()
	defer tokenFileMu.Unlock()

	records, err := PrepareTokenRotation(path, gracePeriod)
	if err != nil {
		return nil, err
	}
	if build != nil {
		if err := build(records); err != nil {
			return nil, err
		}
	}
	if err := WriteTokenRecordsAtomic(path, records); err != nil {
		return nil, fmt.Errorf("save rotated token: %w", err)
	}
	return records, nil
}

// RotateToken generates a new token while keeping a valid old one for gracePeriod.
// The file will contain two records when the previous token is still valid, or
// one record if the previous token had already expired.
func RotateToken(path string, gracePeriod time.Duration) ([TokenLen]byte, error) {
	records, err := RotateTokenWithCommit(path, gracePeriod, nil)
	if err != nil {
		return [TokenLen]byte{}, err
	}
	return records[len(records)-1].Token, nil
}

// LoadTokenRecords loads all currently valid token records (with expiry) from path.
// Backward compatible with legacy 32-byte format.
func LoadTokenRecords(path string) ([]TokenRecord, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	var records []TokenRecord

	// Try new format first
	if len(data) >= TokenRecordLen {
		numRecords := len(data) / TokenRecordLen
		for i := 0; i < numRecords; i++ {
			offset := i * TokenRecordLen
			rec := decodeTokenRecord(data[offset : offset+TokenRecordLen])
			if rec.isValidAt(now) {
				records = append(records, rec)
			}
		}
		if len(records) > 0 {
			return records, nil
		}
	}

	// Legacy format: bare 32-byte token
	if len(data) == TokenLen {
		var rec TokenRecord
		copy(rec.Token[:], data)
		return []TokenRecord{rec}, nil
	}

	return nil, fmt.Errorf("no valid tokens found in %s", path)
}

// LoadTokens loads all valid tokens from path. Returns up to 2 tokens (current + rotating old).
// Backward compatible with legacy 32-byte format.
func LoadTokens(path string) ([][TokenLen]byte, error) {
	records, err := LoadTokenRecords(path)
	if err != nil {
		return nil, err
	}
	tokens := make([][TokenLen]byte, len(records))
	for i, rec := range records {
		tokens[i] = rec.Token
	}
	return tokens, nil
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

// MultiChallengeVerifier sends a random challenge and verifies the HMAC against
// any unexpired stored token record.
type MultiChallengeVerifier struct {
	records []TokenRecord
	timeout time.Duration
	nowFunc func() time.Time
}

func (v *MultiChallengeVerifier) now() time.Time {
	if v.nowFunc != nil {
		return v.nowFunc()
	}
	return time.Now()
}

// NewMultiChallengeVerifier creates a verifier that uses HMAC challenge-response against any token.
func NewMultiChallengeVerifier(tokens [][TokenLen]byte) (*MultiChallengeVerifier, error) {
	if len(tokens) == 0 {
		return nil, fmt.Errorf("no tokens provided")
	}
	records := make([]TokenRecord, len(tokens))
	for i, tok := range tokens {
		records[i] = TokenRecord{Token: tok}
	}
	return NewExpiringMultiChallengeVerifier(records)
}

// NewExpiringMultiChallengeVerifier creates a challenge-response verifier that
// enforces each TokenRecord's ExpiresAt deadline on every new handshake.
func NewExpiringMultiChallengeVerifier(records []TokenRecord) (*MultiChallengeVerifier, error) {
	if len(records) == 0 {
		return nil, fmt.Errorf("no tokens provided")
	}
	v := &MultiChallengeVerifier{timeout: 10 * time.Second}
	v.records = make([]TokenRecord, len(records))
	copy(v.records, records)
	return v, nil
}

// Verify sends a random challenge, reads the HMAC response, and verifies it against any unexpired stored token.
func (v *MultiChallengeVerifier) Verify(conn net.Conn) error {
	_, err := v.VerifyBinding(conn)
	return err
}

// VerifyBinding verifies the response against unexpired tokens and returns the matching token and transcript.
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
	now := v.now()
	for i := range v.records {
		if !v.records[i].isValidAt(now) {
			continue
		}
		expected := hmacSHA256(v.records[i].Token[:], challenge)
		if hmac.Equal(resp, expected) {
			return NewSessionBinding(v.records[i].Token[:], challenge, resp)
		}
	}
	return nil, fmt.Errorf("%w: challenge-response mismatch", ErrAuthFailed)
}

// TokenHash returns the SHA256 hex digest of the newest unexpired token (or the newest stored token).
func (v *MultiChallengeVerifier) TokenHash() string {
	now := v.now()
	for i := len(v.records) - 1; i >= 0; i-- {
		if v.records[i].isValidAt(now) {
			h := sha256.Sum256(v.records[i].Token[:])
			return hex.EncodeToString(h[:])
		}
	}
	h := sha256.Sum256(v.records[len(v.records)-1].Token[:])
	return hex.EncodeToString(h[:])
}
