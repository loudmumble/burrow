package auth

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// mockConn implements net.Conn for testing
type mockConn struct {
	readBuf  *bytes.Buffer
	writeBuf *bytes.Buffer
}

func newMockConn() *mockConn {
	return &mockConn{
		readBuf:  new(bytes.Buffer),
		writeBuf: new(bytes.Buffer),
	}
}

func (m *mockConn) Read(b []byte) (n int, err error)   { return m.readBuf.Read(b) }
func (m *mockConn) Write(b []byte) (n int, err error)  { return m.writeBuf.Write(b) }
func (m *mockConn) Close() error                       { return nil }
func (m *mockConn) LocalAddr() net.Addr                { return nil }
func (m *mockConn) RemoteAddr() net.Addr               { return nil }
func (m *mockConn) SetDeadline(t time.Time) error      { return nil }
func (m *mockConn) SetReadDeadline(t time.Time) error  { return nil }
func (m *mockConn) SetWriteDeadline(t time.Time) error { return nil }

func TestLoadOrGenerateToken(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token.bin")

	// Generate new
	t1, err := LoadOrGenerateToken(path)
	if err != nil {
		t.Fatalf("failed to generate token: %v", err)
	}

	// Load existing
	t2, err := LoadOrGenerateToken(path)
	if err != nil {
		t.Fatalf("failed to load token: %v", err)
	}

	if !hmac.Equal(t1[:], t2[:]) {
		t.Fatalf("loaded token does not match generated token")
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read file: %v", err)
	}
	if len(data) != TokenRecordLen {
		t.Fatalf("expected record len %d, got %d", TokenRecordLen, len(data))
	}
}

func TestRotateToken(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token.bin")

	t1, err := LoadOrGenerateToken(path)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}

	t2, err := RotateToken(path, time.Hour)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}

	if hmac.Equal(t1[:], t2[:]) {
		t.Fatalf("rotated token is same as old token")
	}

	tokens, err := LoadTokens(path)
	if err != nil {
		t.Fatalf("load rotated tokens: %v", err)
	}

	if len(tokens) != 2 {
		t.Fatalf("expected 2 valid tokens, got %d", len(tokens))
	}

	if !hmac.Equal(tokens[0][:], t1[:]) {
		t.Errorf("expected first token to be old token")
	}
	if !hmac.Equal(tokens[1][:], t2[:]) {
		t.Errorf("expected second token to be new token")
	}
}

func TestRotateTokenGraceExpiry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token.bin")

	t1, err := LoadOrGenerateToken(path)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}

	// Rotate with a short grace period (1 second); previously this added
	// gracePeriod to the 10-year old expiry instead of time.Now().
	t2, err := RotateToken(path, 1*time.Second)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}

	// Immediately after rotation, both tokens must be valid.
	tokens, err := LoadTokens(path)
	if err != nil {
		t.Fatalf("load rotated tokens: %v", err)
	}
	if len(tokens) != 2 {
		t.Fatalf("expected 2 valid tokens immediately after rotation, got %d", len(tokens))
	}

	// After grace period elapses, only the new token should remain valid.
	time.Sleep(1200 * time.Millisecond)
	tokens, err = LoadTokens(path)
	if err != nil {
		t.Fatalf("load tokens after grace: %v", err)
	}
	if len(tokens) != 1 {
		t.Fatalf("expected 1 valid token after grace expiry, got %d", len(tokens))
	}
	if !hmac.Equal(tokens[0][:], t2[:]) || hmac.Equal(tokens[0][:], t1[:]) {
		t.Errorf("expected only the rotated token to remain valid")
	}
}

func TestTokenVerifier(t *testing.T) {
	tok, _ := GenerateToken()
	v, err := NewTokenVerifier(tok[:])
	if err != nil {
		t.Fatalf("NewTokenVerifier: %v", err)
	}

	conn := newMockConn()
	conn.readBuf.Write(tok[:])

	if err := v.Verify(conn); err != nil {
		t.Errorf("Verify failed with valid token: %v", err)
	}

	// Test invalid
	badTok, _ := GenerateToken()
	conn2 := newMockConn()
	conn2.readBuf.Write(badTok[:])
	if err := v.Verify(conn2); err == nil {
		t.Errorf("Verify succeeded with invalid token")
	}

	expectedHash := hex.EncodeToString(func(b []byte) []byte {
		h := sha256.Sum256(b)
		return h[:]
	}(tok[:]))
	if v.TokenHash() != expectedHash {
		t.Errorf("hash mismatch")
	}
}

func TestChallengeVerifier(t *testing.T) {
	tok, _ := GenerateToken()
	v, err := NewChallengeVerifier(tok[:])
	if err != nil {
		t.Fatalf("NewChallengeVerifier: %v", err)
	}

	client, server := net.Pipe()

	errCh := make(chan error)
	go func() {
		errCh <- v.Verify(server)
	}()

	// Read the challenge the verifier wrote
	challenge := make([]byte, ChallengeLen)
	if _, err := io.ReadFull(client, challenge); err != nil {
		t.Fatalf("failed to read challenge from conn: %v", err)
	}

	// Write the valid response back
	resp := Response(tok[:], challenge)
	client.Write(resp)

	if err := <-errCh; err != nil {
		t.Errorf("Verify failed with valid response: %v", err)
	}
	client.Close()
	server.Close()
}

func TestChallengeVerifierBinding(t *testing.T) {
	tok, _ := GenerateToken()
	v, err := NewChallengeVerifier(tok[:])
	if err != nil {
		t.Fatalf("NewChallengeVerifier: %v", err)
	}

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	type result struct {
		binding *SessionBinding
		err     error
	}
	resultCh := make(chan result, 1)
	go func() {
		binding, err := v.VerifyBinding(server)
		resultCh <- result{binding: binding, err: err}
	}()

	challenge := make([]byte, ChallengeLen)
	if _, err := io.ReadFull(client, challenge); err != nil {
		t.Fatalf("read challenge: %v", err)
	}
	response := Response(tok[:], challenge)
	if _, err := client.Write(response); err != nil {
		t.Fatalf("write response: %v", err)
	}

	res := <-resultCh
	if res.err != nil {
		t.Fatalf("VerifyBinding: %v", res.err)
	}
	if !bytes.Equal(res.binding.PSK(), tok[:]) {
		t.Fatal("binding did not retain the verified token")
	}
	wantTranscript := append(append([]byte(nil), challenge...), response...)
	if !bytes.Equal(res.binding.Transcript(), wantTranscript) {
		t.Fatal("binding did not retain the verified challenge-response transcript")
	}
}

func TestMultiChallengeVerifierBindingSelectsMatchingToken(t *testing.T) {
	tok1, _ := GenerateToken()
	tok2, _ := GenerateToken()
	v, err := NewMultiChallengeVerifier([][TokenLen]byte{tok1, tok2})
	if err != nil {
		t.Fatalf("NewMultiChallengeVerifier: %v", err)
	}

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	type result struct {
		binding *SessionBinding
		err     error
	}
	resultCh := make(chan result, 1)
	go func() {
		binding, err := v.VerifyBinding(server)
		resultCh <- result{binding: binding, err: err}
	}()

	challenge := make([]byte, ChallengeLen)
	if _, err := io.ReadFull(client, challenge); err != nil {
		t.Fatalf("read challenge: %v", err)
	}
	if _, err := client.Write(Response(tok1[:], challenge)); err != nil {
		t.Fatalf("write response: %v", err)
	}

	res := <-resultCh
	if res.err != nil {
		t.Fatalf("VerifyBinding: %v", res.err)
	}
	if !bytes.Equal(res.binding.PSK(), tok1[:]) {
		t.Fatal("binding did not select the token that authenticated the response")
	}
}

func TestMultiTokenVerifier(t *testing.T) {
	tok1, _ := GenerateToken()
	tok2, _ := GenerateToken()

	v, err := NewMultiTokenVerifier([][TokenLen]byte{tok1, tok2})
	if err != nil {
		t.Fatalf("NewMultiTokenVerifier: %v", err)
	}

	// Test with tok1
	c1 := newMockConn()
	c1.readBuf.Write(tok1[:])
	if err := v.Verify(c1); err != nil {
		t.Errorf("Verify failed with tok1: %v", err)
	}

	// Test with tok2
	c2 := newMockConn()
	c2.readBuf.Write(tok2[:])
	if err := v.Verify(c2); err != nil {
		t.Errorf("Verify failed with tok2: %v", err)
	}

	// Test with bad tok
	badTok, _ := GenerateToken()
	c3 := newMockConn()
	c3.readBuf.Write(badTok[:])
	if err := v.Verify(c3); err == nil {
		t.Errorf("Verify succeeded with invalid token")
	}
}

func TestExpiringMultiChallengeVerifierEnforcesExpiry(t *testing.T) {
	oldTok, _ := GenerateToken()
	newTok, _ := GenerateToken()

	baseNow := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	currentTime := baseNow

	v, err := NewExpiringMultiChallengeVerifier([]TokenRecord{
		{Token: oldTok, ExpiresAt: baseNow.Add(time.Minute)},
		{Token: newTok, ExpiresAt: baseNow.Add(time.Hour)},
	})
	if err != nil {
		t.Fatalf("NewExpiringMultiChallengeVerifier: %v", err)
	}
	v.nowFunc = func() time.Time { return currentTime }

	tryAuth := func(tok [TokenLen]byte) error {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		errCh := make(chan error, 1)
		go func() {
			_, err := v.VerifyBinding(server)
			errCh <- err
		}()
		challenge := make([]byte, ChallengeLen)
		if _, err := io.ReadFull(client, challenge); err != nil {
			return err
		}
		if _, err := client.Write(Response(tok[:], challenge)); err != nil {
			return err
		}
		return <-errCh
	}

	if err := tryAuth(oldTok); err != nil {
		t.Fatalf("old token should succeed before grace expiry: %v", err)
	}
	if err := tryAuth(newTok); err != nil {
		t.Fatalf("new token should succeed: %v", err)
	}

	// Advance clock to exact expiry boundary (isValidAt requires strictly After).
	currentTime = baseNow.Add(time.Minute)

	if err := tryAuth(oldTok); err == nil {
		t.Fatal("expired old token was accepted by live verifier at grace deadline")
	}
	if err := tryAuth(newTok); err != nil {
		t.Fatalf("new token should still succeed after old token expiry: %v", err)
	}
}

func TestTokenRecordRoundTripZeroAndExpiring(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth-token.bin")
	nonExpTok, _ := GenerateToken()
	expTok, _ := GenerateToken()
	expTime := time.Now().Add(2 * time.Hour).Truncate(time.Second)

	want := []TokenRecord{
		{Token: nonExpTok, ExpiresAt: time.Time{}},
		{Token: expTok, ExpiresAt: expTime},
	}
	if err := WriteTokenRecordsAtomic(path, want); err != nil {
		t.Fatalf("WriteTokenRecordsAtomic: %v", err)
	}

	for _, tc := range []struct {
		name string
		load func(string) ([]TokenRecord, error)
	}{
		{name: "LoadTokenRecords", load: LoadTokenRecords},
		{name: "LoadOrGenerateTokenRecords", load: LoadOrGenerateTokenRecords},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.load(path)
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			if len(got) != 2 {
				t.Fatalf("got %d records, want 2", len(got))
			}
			if !bytes.Equal(got[0].Token[:], nonExpTok[:]) || !got[0].ExpiresAt.IsZero() {
				t.Fatalf("record 0 mismatch: got expiresAt=%v, want zero", got[0].ExpiresAt)
			}
			if !bytes.Equal(got[1].Token[:], expTok[:]) || !got[1].ExpiresAt.Equal(expTime) {
				t.Fatalf("record 1 mismatch: got expiresAt=%v, want %v", got[1].ExpiresAt, expTime)
			}
		})
	}
}

func TestRotateTokenDoesNotReviveExpiredToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth-token.bin")
	expiredTok, _ := GenerateToken()
	if err := WriteTokenRecordsAtomic(path, []TokenRecord{
		{Token: expiredTok, ExpiresAt: time.Now().Add(-time.Hour)},
	}); err != nil {
		t.Fatalf("WriteTokenRecordsAtomic: %v", err)
	}

	newTok, err := RotateToken(path, time.Hour)
	if err != nil {
		t.Fatalf("RotateToken: %v", err)
	}
	records, err := LoadTokenRecords(path)
	if err != nil {
		t.Fatalf("LoadTokenRecords: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("expected only 1 active record (expired token must not be revived), got %d", len(records))
	}
	if !bytes.Equal(records[0].Token[:], newTok[:]) {
		t.Fatal("remaining record does not match newly rotated token")
	}
	if bytes.Equal(records[0].Token[:], expiredTok[:]) {
		t.Fatal("expired token was revived by rotation")
	}
}

func TestLoadOrGenerateTokenRecordsPreservesRotatingPair(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth-token.bin")
	t1, err := LoadOrGenerateToken(path)
	if err != nil {
		t.Fatalf("LoadOrGenerateToken: %v", err)
	}
	t2, err := RotateToken(path, time.Hour)
	if err != nil {
		t.Fatalf("RotateToken: %v", err)
	}

	records, err := LoadOrGenerateTokenRecords(path)
	if err != nil {
		t.Fatalf("LoadOrGenerateTokenRecords: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("expected 2 valid records during grace period, got %d", len(records))
	}
	if !bytes.Equal(records[0].Token[:], t1[:]) || !bytes.Equal(records[1].Token[:], t2[:]) {
		t.Fatal("records did not preserve [old, new] rotating pair")
	}
	if records[0].ExpiresAt.IsZero() || records[1].ExpiresAt.IsZero() {
		t.Fatal("expected non-zero ExpiresAt timestamps on loaded records")
	}
}

func TestLoadOrGenerateTokenRecordsFailsClosedOnUnwritableLegacyFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("skipping permission test when running as root")
	}
	dir := filepath.Join(t.TempDir(), "ro-dir")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	tok, _ := GenerateToken()
	path := filepath.Join(dir, "auth-token.bin")
	if err := os.WriteFile(path, tok[:], 0600); err != nil {
		t.Fatalf("WriteFile legacy token: %v", err)
	}
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatalf("Chmod dir read-only: %v", err)
	}
	defer os.Chmod(dir, 0700)

	if _, err := LoadOrGenerateTokenRecords(path); err == nil {
		t.Fatal("expected error when legacy 32-byte token cannot be atomically migrated")
	}
}


