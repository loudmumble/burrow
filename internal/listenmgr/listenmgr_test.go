package listenmgr

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/loudmumble/burrow/internal/auth"
	"github.com/loudmumble/burrow/internal/certgen"
	"github.com/loudmumble/burrow/internal/transport"
	_ "github.com/loudmumble/burrow/internal/transport/dns"
	_ "github.com/loudmumble/burrow/internal/transport/raw"
)

func TestManagerAddListAcceptRemove(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	accepted := make(chan string, 1)
	mgr := New(ctx, nil, func(conn net.Conn, transportName string) {
		_ = conn.Close()
		accepted <- transportName
	})
	defer mgr.CloseAll()

	// Unknown transport must fail.
	if _, err := mgr.AddListener("nonexistent", "127.0.0.1:0", false, false); err == nil {
		t.Fatal("expected error for unknown transport")
	}

	// Requesting TLS on a --no-tls manager must fail loudly.
	if _, err := mgr.AddListener("raw", "127.0.0.1:0", true, false); err == nil {
		t.Fatal("expected error when useTLS=true on nil tlsCfg manager")
	}

	// Plaintext raw listener should succeed and accept connections.
	info, err := mgr.AddListener("raw", "127.0.0.1:0", false, false)
	if err != nil {
		t.Fatalf("AddListener raw: %v", err)
	}
	if info.Transport != "raw" || info.TLS || info.MTLS {
		t.Fatalf("unexpected listener info: %+v", info)
	}

	if got := mgr.ListListeners(); len(got) != 1 || got[0].ID != info.ID {
		t.Fatalf("ListListeners = %+v, want 1 listener %s", got, info.ID)
	}

	conn, err := net.DialTimeout("tcp", info.Addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial listener: %v", err)
	}
	_ = conn.Close()

	select {
	case tr := <-accepted:
		if tr != "raw" {
			t.Fatalf("accepted transport = %q, want raw", tr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for onConn callback")
	}

	if err := mgr.RemoveListener(info.ID); err != nil {
		t.Fatalf("RemoveListener: %v", err)
	}
	if got := mgr.ListListeners(); len(got) != 0 {
		t.Fatalf("expected 0 listeners after remove, got %d", len(got))
	}
	if err := mgr.RemoveListener("lis-missing"); err == nil {
		t.Fatal("expected error removing unknown listener")
	}
}

func TestManagerMTLSRefreshAndTokenRotation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cert, err := certgen.GenerateSelfSigned("burrow-test", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateSelfSigned: %v", err)
	}
	baseTLS := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}

	mgr := New(ctx, baseTLS, func(conn net.Conn, _ string) { _ = conn.Close() })
	defer mgr.CloseAll()

	mgr.SetProfile(transport.Profile{HTTPPath: "/custom"})

	info, err := mgr.AddListener("raw", "127.0.0.1:0", true, false)
	if err != nil {
		t.Fatalf("AddListener tls: %v", err)
	}
	if !info.TLS || info.MTLS {
		t.Fatalf("expected plain TLS before EnableMTLS, got %+v", info)
	}

	ca, err := certgen.GenerateCA("burrow-test-ca", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	tokenPath := filepath.Join(t.TempDir(), "auth-token.bin")
	tok, err := auth.LoadOrGenerateToken(tokenPath)
	if err != nil {
		t.Fatalf("LoadOrGenerateToken: %v", err)
	}
	cv, err := auth.NewChallengeVerifier(tok[:])
	if err != nil {
		t.Fatalf("NewChallengeVerifier: %v", err)
	}

	mgr.EnableMTLS(ca, cv, tokenPath)

	if cfg := mgr.ServerTLSConfig(); cfg == nil || cfg.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("expected mTLS ServerTLSConfig, got %+v", cfg)
	}

	// RefreshListeners should upgrade existing plain-TLS listeners to mTLS.
	if err := mgr.RefreshListeners(); err != nil {
		t.Fatalf("RefreshListeners: %v", err)
	}
	listeners := mgr.ListListeners()
	if len(listeners) != 1 || !listeners[0].TLS || !listeners[0].MTLS {
		t.Fatalf("expected listener upgraded to mTLS, got %+v", listeners)
	}

	// Verify DNS/DoH/ICMP return active verifier while TLS transports return NullVerifier.
	if _, isNull := mgr.GetVerifier("raw").(auth.NullVerifier); !isNull {
		t.Fatal("expected NullVerifier for TLS transport raw")
	}
	if _, isNull := mgr.GetVerifier("dns").(auth.NullVerifier); isNull {
		t.Fatal("expected non-null verifier for dns after EnableMTLS")
	}
	if _, isNull := mgr.GetVerifier("doh").(auth.NullVerifier); isNull {
		t.Fatal("expected non-null verifier for doh after EnableMTLS")
	}

	// RotateToken multiple times and verify verifiers slice remains capped at 2.
	for i := 0; i < 4; i++ {
		if err := mgr.RotateToken(time.Minute); err != nil {
			t.Fatalf("RotateToken iteration %d: %v", i, err)
		}
	}
	mgr.cfgMu.RLock()
	vLen := len(mgr.verifiers)
	mgr.cfgMu.RUnlock()
	if vLen != 2 {
		t.Fatalf("verifiers length = %d, want capped at 2", vLen)
	}
}

func TestManagerDeterministicListOrder(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mgr := New(ctx, nil, func(conn net.Conn, _ string) { _ = conn.Close() })
	defer mgr.CloseAll()

	var ids []string
	for i := 0; i < 6; i++ {
		info, err := mgr.AddListener("raw", "127.0.0.1:0", false, false)
		if err != nil {
			t.Fatalf("AddListener %d: %v", i, err)
		}
		ids = append(ids, info.ID)
	}

	first := mgr.ListListeners()
	if len(first) != len(ids) {
		t.Fatalf("got %d listeners, want %d", len(first), len(ids))
	}
	for round := 0; round < 20; round++ {
		got := mgr.ListListeners()
		for i := range first {
			if got[i].ID != first[i].ID {
				t.Fatalf("round %d: ListListeners order shuffled at index %d (%s != %s)", round, i, got[i].ID, first[i].ID)
			}
		}
	}
}

func TestManagerSetTokenVerifier(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cert, err := certgen.GenerateSelfSigned("burrow-test", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateSelfSigned: %v", err)
	}
	baseTLS := &tls.Config{Certificates: []tls.Certificate{cert}}

	mgr := New(ctx, baseTLS, func(conn net.Conn, _ string) { _ = conn.Close() })
	defer mgr.CloseAll()

	tokenPath := filepath.Join(t.TempDir(), "auth-token.bin")
	tok, err := auth.LoadOrGenerateToken(tokenPath)
	if err != nil {
		t.Fatalf("LoadOrGenerateToken: %v", err)
	}
	cv, err := auth.NewChallengeVerifier(tok[:])
	if err != nil {
		t.Fatalf("NewChallengeVerifier: %v", err)
	}

	mgr.SetTokenVerifier(cv, tokenPath)

	// Base TLS config should remain plain TLS (not forced to mTLS).
	if cfg := mgr.ServerTLSConfig(); cfg == nil || cfg.ClientAuth != tls.NoClientCert {
		t.Fatalf("expected plain TLS config after SetTokenVerifier, got %+v", cfg)
	}
	// Cleartext transports should receive a BindingVerifier; TLS transports stay NullVerifier.
	for _, name := range []string{"dns", "doh", "icmp"} {
		if _, ok := mgr.GetVerifier(name).(auth.BindingVerifier); !ok {
			t.Fatalf("expected BindingVerifier for %s after SetTokenVerifier", name)
		}
	}
	if _, isNull := mgr.GetVerifier("raw").(auth.NullVerifier); !isNull {
		t.Fatal("expected NullVerifier for raw transport")
	}
}

func TestManagerRotationGracePreservedAndEnforcesExpiry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cert, err := certgen.GenerateSelfSigned("burrow-test", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateSelfSigned: %v", err)
	}
	baseTLS := &tls.Config{Certificates: []tls.Certificate{cert}}
	ca, err := certgen.GenerateCA("burrow-test-ca", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	verifyWith := func(v auth.Verifier, tok [auth.TokenLen]byte) error {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		errCh := make(chan error, 1)
		go func() {
			errCh <- v.Verify(server)
		}()
		challenge := make([]byte, auth.ChallengeLen)
		if _, err := io.ReadFull(client, challenge); err != nil {
			return err
		}
		if _, err := client.Write(auth.Response(tok[:], challenge)); err != nil {
			return err
		}
		return <-errCh
	}

	tokenPath := filepath.Join(t.TempDir(), "auth-token.bin")
	t1, err := auth.LoadOrGenerateToken(tokenPath)
	if err != nil {
		t.Fatalf("LoadOrGenerateToken: %v", err)
	}
	staleSingleVerifier, err := auth.NewChallengeVerifier(t1[:])
	if err != nil {
		t.Fatalf("NewChallengeVerifier: %v", err)
	}

	mgr := New(ctx, baseTLS, func(conn net.Conn, _ string) { _ = conn.Close() })
	defer mgr.CloseAll()
	mgr.SetTokenVerifier(staleSingleVerifier, tokenPath)

	// Rotate with a generous grace period so positive assertions for both t1 and t2
	// have no tight timing dependency under load or -race.
	if err := mgr.RotateToken(10 * time.Second); err != nil {
		t.Fatalf("RotateToken: %v", err)
	}
	records, err := auth.LoadTokenRecords(tokenPath)
	if err != nil || len(records) != 2 {
		t.Fatalf("LoadTokenRecords after rotate: records=%d err=%v", len(records), err)
	}
	t2 := records[1].Token

	// Overlapping EnableMTLS passing a stale single-token verifier must not
	// drop t1 (grace period) or regress t2 (newly rotated token).
	mgr.EnableMTLS(ca, staleSingleVerifier, tokenPath)
	v := mgr.GetVerifier("dns")
	if err := verifyWith(v, t1); err != nil {
		t.Fatalf("EnableMTLS dropped previous token during grace period: %v", err)
	}
	if err := verifyWith(v, t2); err != nil {
		t.Fatalf("EnableMTLS overwrote newly rotated token with stale verifier: %v", err)
	}

	// Simulated server restart loading from tokenPath must also preserve both tokens.
	restarted := New(ctx, baseTLS, func(conn net.Conn, _ string) { _ = conn.Close() })
	defer restarted.CloseAll()
	restartRecords, err := auth.LoadOrGenerateTokenRecords(tokenPath)
	if err != nil {
		t.Fatalf("LoadOrGenerateTokenRecords on restart: %v", err)
	}
	restartCV, err := auth.NewExpiringMultiChallengeVerifier(restartRecords)
	if err != nil {
		t.Fatalf("NewExpiringMultiChallengeVerifier on restart: %v", err)
	}
	restarted.SetTokenVerifier(restartCV, tokenPath)
	rv := restarted.GetVerifier("dns")
	if err := verifyWith(rv, t1); err != nil {
		t.Fatalf("restarted manager dropped previous token during grace period: %v", err)
	}
	if err := verifyWith(rv, t2); err != nil {
		t.Fatalf("restarted manager rejected active token: %v", err)
	}

	// Live admission must enforce grace expiry without any reload or restart.
	if err := mgr.RotateToken(25 * time.Millisecond); err != nil {
		t.Fatalf("RotateToken short grace: %v", err)
	}
	shortRecords, err := auth.LoadTokenRecords(tokenPath)
	if err != nil || len(shortRecords) == 0 {
		t.Fatalf("LoadTokenRecords short grace: %v", err)
	}
	t3 := shortRecords[len(shortRecords)-1].Token
	liveV := mgr.GetVerifier("dns")
	time.Sleep(60 * time.Millisecond)
	if err := verifyWith(liveV, t2); err == nil {
		t.Fatal("previous token remained accepted after grace period elapsed")
	}
	if err := verifyWith(liveV, t3); err != nil {
		t.Fatalf("newest token rejected after old token expired: %v", err)
	}
}

func TestManagerLazyCleartextTokenInitOnDNSAdd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cert, err := certgen.GenerateSelfSigned("burrow-test", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateSelfSigned: %v", err)
	}
	baseTLS := &tls.Config{Certificates: []tls.Certificate{cert}}

	certDir := filepath.Join(t.TempDir(), "burrow-state")
	tokenPath := filepath.Join(certDir, "auth-token.bin")

	mgr := New(ctx, baseTLS, func(conn net.Conn, _ string) { _ = conn.Close() })
	defer mgr.CloseAll()
	mgr.SetCertDir(certDir)

	// Starting a raw TLS listener must not touch certDir or auth-token.bin.
	if _, err := mgr.AddListener("raw", "127.0.0.1:0", true, false); err != nil {
		t.Fatalf("AddListener(raw): %v", err)
	}
	if _, err := os.Stat(tokenPath); !os.IsNotExist(err) {
		t.Fatalf("TLS-only raw listener should not create auth-token.bin, stat err=%v", err)
	}
	if _, isNull := mgr.GetVerifier("dns").(auth.NullVerifier); !isNull {
		t.Fatal("expected NullVerifier before any cleartext listener is added")
	}

	// Adding a DNS listener later must lazily initialize auth-token.bin and a BindingVerifier.
	if _, err := mgr.AddListener("dns", "127.0.0.1:0", false, false); err != nil {
		t.Fatalf("AddListener(dns): %v", err)
	}
	if _, err := os.Stat(tokenPath); err != nil {
		t.Fatalf("expected auth-token.bin to be created for DNS listener: %v", err)
	}
	if _, ok := mgr.GetVerifier("dns").(auth.BindingVerifier); !ok {
		t.Fatalf("expected BindingVerifier for dns after AddListener, got %T", mgr.GetVerifier("dns"))
	}
}




