package doh

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	dnstransport "github.com/loudmumble/burrow/internal/transport/dns"
)

func TestChunkString(t *testing.T) {
	tests := []struct {
		input string
		size  int
		want  int
	}{
		{"", 10, 0},
		{"abc", 10, 1},
		{"abcdef", 3, 2},
		{"abcdefg", 3, 3},
		{"a", 1, 1},
	}
	for _, tt := range tests {
		chunks := chunkString(tt.input, tt.size)
		if len(chunks) != tt.want {
			t.Errorf("chunkString(%q, %d) = %d chunks, want %d", tt.input, tt.size, len(chunks), tt.want)
		}
		// Verify roundtrip.
		joined := ""
		for _, c := range chunks {
			joined += c
		}
		if joined != tt.input {
			t.Errorf("roundtrip: got %q, want %q", joined, tt.input)
		}
	}
}

func TestParseTXTData(t *testing.T) {
	if got := parseTXTData(`"SGVsbG8="`); got != "SGVsbG8=" {
		t.Fatalf("quoted TXT: got %q", got)
	}
	if got := parseTXTData(`"SGVs" "bG8="`); got != "SGVsbG8=" {
		t.Fatalf("multi-chunk TXT: got %q", got)
	}
	if got := parseTXTData(`SGVsbG8=`); got != "SGVsbG8=" {
		t.Fatalf("unquoted TXT: got %q", got)
	}
}

func TestTransportName(t *testing.T) {
	tr := New()
	if tr.Name() != "doh" {
		t.Errorf("name = %q, want %q", tr.Name(), "doh")
	}
}

func TestListenNotSupported(t *testing.T) {
	tr := New()
	if err := tr.Listen(nil, "127.0.0.1:0", nil); err == nil {
		t.Error("Listen should return error for DoH")
	}
}

func TestAcceptNotSupported(t *testing.T) {
	tr := New()
	if _, err := tr.Accept(); err == nil {
		t.Error("Accept should return error for DoH")
	}
}

// TestDoHToDNSEndToEnd verifies that doh.Transport and dns.DNSTransport speak the
// exact same wire protocol and exchange bidirectional data through a DoH JSON gateway,
// even when the caller passes a C2 TLSConfig with a rejecting VerifyPeerCertificate.
func TestDoHToDNSEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	dnsSrv := dnstransport.NewDNSTransport()
	if err := dnsSrv.Listen(ctx, "127.0.0.1:0", nil); err != nil {
		t.Fatalf("dns listen: %v", err)
	}
	defer dnsSrv.Close()

	// Local DoH JSON gateway forwarding TXT queries to the Burrow DNS server.
	dnsClient := &mdns.Client{Net: "udp4", Timeout: 2 * time.Second}
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		qname := r.URL.Query().Get("name")
		if qname == "" {
			http.Error(w, "missing name", http.StatusBadRequest)
			return
		}
		msg := new(mdns.Msg)
		msg.SetQuestion(mdns.Fqdn(qname), mdns.TypeTXT)
		resp, _, err := dnsClient.Exchange(msg, dnsSrv.Addr())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		var out dohJSONResponse
		out.Status = resp.Rcode
		for _, rr := range resp.Answer {
			if txt, ok := rr.(*mdns.TXT); ok {
				var quoted []string
				for _, s := range txt.Txt {
					quoted = append(quoted, `"`+s+`"`)
				}
				out.Answer = append(out.Answer, struct {
					Type int    `json:"type"`
					Data string `json:"data"`
				}{
					Type: 16,
					Data: strings.Join(quoted, " "),
				})
			}
		}
		w.Header().Set("Content-Type", "application/dns-json")
		_ = json.NewEncoder(w).Encode(out)
	}))
	defer gw.Close()

	dohTr := NewWithResolvers([]string{gw.URL}, gw.Client())

	// Pass a C2 tlsCfg that always fails verification to prove DoH decouples resolver TLS.
	c2TLSCfg := &tls.Config{
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error {
			return errors.New("c2 fingerprint mismatch should not affect DoH resolver")
		},
	}

	clientConn, err := dohTr.Dial(ctx, "c2.example.com", c2TLSCfg)
	if err != nil {
		t.Fatalf("doh dial: %v", err)
	}
	defer clientConn.Close()

	// Accept on the DNS server concurrently.
	srvConnCh := make(chan io.ReadWriteCloser, 1)
	go func() {
		sc, err := dnsSrv.Accept()
		if err == nil {
			srvConnCh <- sc
		}
	}()

	// Client -> Server
	wantUp := "hello from DoH client over delegated domain"
	if _, err := clientConn.Write([]byte(wantUp)); err != nil {
		t.Fatalf("client write: %v", err)
	}

	var srvConn io.ReadWriteCloser
	select {
	case srvConn = <-srvConnCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for DNS server to accept DoH session")
	}
	defer srvConn.Close()

	upBuf := make([]byte, len(wantUp))
	if _, err := io.ReadFull(srvConn, upBuf); err != nil {
		t.Fatalf("server read: %v", err)
	}
	if string(upBuf) != wantUp {
		t.Fatalf("upstream mismatch: got %q, want %q", string(upBuf), wantUp)
	}

	// Server -> Client
	wantDown := "hello back from DNS server via TXT record"
	if _, err := srvConn.Write([]byte(wantDown)); err != nil {
		t.Fatalf("server write: %v", err)
	}

	_ = clientConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	downBuf := make([]byte, len(wantDown))
	if _, err := io.ReadFull(clientConn, downBuf); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(downBuf) != wantDown {
		t.Fatalf("downstream mismatch: got %q, want %q", string(downBuf), wantDown)
	}
}
