package listenmgr

import (
	"context"
	"crypto/tls"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/loudmumble/burrow/internal/auth"
	"github.com/loudmumble/burrow/internal/certgen"
	"github.com/loudmumble/burrow/internal/transport"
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


