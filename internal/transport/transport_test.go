package transport

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net"
	"testing"
	"time"
)

func TestVerifiedClientIdentityRequiresVerifiedChain(t *testing.T) {
	cert := &x509.Certificate{Raw: []byte("unique agent certificate")}
	state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	if got := VerifiedClientIdentity(state); got != "" {
		t.Fatalf("unverified peer certificate produced identity %q", got)
	}

	state.VerifiedChains = [][]*x509.Certificate{{cert}}
	sum := sha256.Sum256(cert.Raw)
	want := verifiedClientIdentityPrefix + hex.EncodeToString(sum[:])
	if got := VerifiedClientIdentity(state); got != want {
		t.Fatalf("VerifiedClientIdentity() = %q, want %q", got, want)
	}
}

func TestVirtualTransportPreservesIdentity(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	wrapped := WithAuthenticatedIdentity(server, "mtls-sha256:agent-one")
	got, err := PeerIdentity(wrapped)
	if err != nil {
		t.Fatalf("PeerIdentity: %v", err)
	}
	if got != "mtls-sha256:agent-one" {
		t.Fatalf("PeerIdentity() = %q, want credential identity", got)
	}
}

func TestBackoff(t *testing.T) {
	// Backoff(base, attempt) = base * 2^attempt ± 10% jitter, capped at 15min.

	// base=1s, attempt=0 → ~1s
	d0 := Backoff(time.Second, 0)
	if d0 < 900*time.Millisecond || d0 > 1100*time.Millisecond {
		t.Errorf("attempt 0 delay = %v, want ~1s", d0)
	}

	// base=1s, attempt=3 → ~8s
	d3 := Backoff(time.Second, 3)
	if d3 < 7*time.Second || d3 > 9*time.Second {
		t.Errorf("attempt 3 delay = %v, want ~8s", d3)
	}

	// base=30s, attempt=0 → ~30s (transport DialWithRetry callers)
	d30 := Backoff(30*time.Second, 0)
	if d30 < 27*time.Second || d30 > 33*time.Second {
		t.Errorf("30s base attempt 0 delay = %v, want ~30s", d30)
	}

	// cap at 15min regardless of base or attempt
	d100 := Backoff(time.Second, 100)
	if d100 > 16*time.Minute {
		t.Errorf("attempt 100 delay = %v, should be capped at ~15min ± jitter", d100)
	}
}

func TestRegistry(t *testing.T) {
	if Registry == nil {
		t.Fatal("Registry is nil")
	}
}

func TestNetworkForAddr(t *testing.T) {
	cases := []struct {
		addr  string
		proto string
		want  string
	}{
		{"127.0.0.1:443", "tcp", "tcp4"},
		{"0.0.0.0:53", "udp", "udp4"},
		{"example.com:443", "tcp", "tcp4"},
		{"[::1]:443", "tcp", "tcp6"},
		{"[2001:db8::1]:53", "udp", "udp6"},
		{"[fe80::1%eth0]:443", "tcp", "tcp6"},
		{"[::ffff:127.0.0.1]:443", "tcp", "tcp4"},
		{"[::ffff:10.0.0.1]:53", "udp", "udp4"},
		{"[::1]", "tcp", "tcp6"},
		{"::1", "udp", "udp6"},
	}
	for _, tc := range cases {
		if got := NetworkForAddr(tc.addr, tc.proto); got != tc.want {
			t.Errorf("NetworkForAddr(%q, %q) = %q, want %q", tc.addr, tc.proto, got, tc.want)
		}
	}
}
