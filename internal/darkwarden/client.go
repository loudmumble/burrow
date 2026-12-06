// Package client is the agent-side helper for darkwarden: enroll with a join
// token, persist the resulting SVID, and auto-renew it before expiry. Fleet
// services import this to obtain and rotate their identity from the authority.
package darkwarden

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// SVID is an identity document held by an agent (cert + private key + the CA that
// signed it).
type SVID struct {
	Name    string
	URI     string
	CertPEM []byte
	KeyPEM  []byte
	CAPEM   []byte
}

type svidResponse struct {
	Name string `json:"name"`
	URI  string `json:"uri"`
	Cert string `json:"cert"`
	Key  string `json:"key"`
	CA   string `json:"ca"`
}

// Enroll exchanges a single-use join token for the first SVID. trustCA verifies
// darkwarden's server certificate (distributed out-of-band with the join token);
// the agent has no client cert yet, so this is a server-authenticated TLS call.
func Enroll(ctx context.Context, serverURL, joinToken string, trustCA []byte) (*SVID, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(trustCA) {
		return nil, errors.New("client: invalid trust CA PEM")
	}
	hc := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
	}}
	body, _ := json.Marshal(map[string]string{"join_token": joinToken})
	return postSVID(ctx, hc, serverURL+"/enroll", body)
}

// Renew presents the current SVID (mutual TLS) and returns a fresh one.
func Renew(ctx context.Context, serverURL string, cur *SVID) (*SVID, error) {
	cert, err := tls.X509KeyPair(cur.CertPEM, cur.KeyPEM)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(cur.CAPEM) {
		return nil, errors.New("client: invalid CA PEM")
	}
	hc := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			RootCAs:      pool,
			MinVersion:   tls.VersionTLS13,
		},
	}}
	return postSVID(ctx, hc, serverURL+"/renew", nil)
}

func postSVID(ctx context.Context, hc *http.Client, url string, body []byte) (*SVID, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("darkwarden %s: %s: %s", url, resp.Status, string(data))
	}
	var sr svidResponse
	if err := json.Unmarshal(data, &sr); err != nil {
		return nil, err
	}
	return &SVID{
		Name: sr.Name, URI: sr.URI,
		CertPEM: []byte(sr.Cert), KeyPEM: []byte(sr.Key), CAPEM: []byte(sr.CA),
	}, nil
}

// Denylist fetches the current revocation set (identity names) from darkwarden,
// authenticating with the caller's SVID (mutual TLS). Used by the per-host
// supervisor to drive the kill-switch.
func Denylist(ctx context.Context, serverURL string, svid *SVID) ([]string, error) {
	cert, err := tls.X509KeyPair(svid.CertPEM, svid.KeyPEM)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(svid.CAPEM) {
		return nil, errors.New("client: invalid CA PEM")
	}
	hc := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			RootCAs:      pool,
			MinVersion:   tls.VersionTLS13,
		},
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, serverURL+"/denylist", nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("darkwarden /denylist: %s: %s", resp.Status, string(data))
	}
	var out struct {
		Denylist []struct {
			Name string `json:"name"`
		} `json:"denylist"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(out.Denylist))
	for _, e := range out.Denylist {
		names = append(names, e.Name)
	}
	return names, nil
}

// Save writes the SVID to dir as cert.pem (0644), key.pem (0600), ca.pem (0644).
func (s *SVID) Save(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), s.CertPEM, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), s.KeyPEM, 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "ca.pem"), s.CAPEM, 0o644)
}

// Load reads an SVID previously saved to dir, deriving Name/URI from the cert.
func Load(dir string) (*SVID, error) {
	cert, err := os.ReadFile(filepath.Join(dir, "cert.pem"))
	if err != nil {
		return nil, err
	}
	key, err := os.ReadFile(filepath.Join(dir, "key.pem"))
	if err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		return nil, err
	}
	s := &SVID{CertPEM: cert, KeyPEM: key, CAPEM: ca}
	x, err := s.leaf()
	if err != nil {
		return nil, err
	}
	s.Name = x.Subject.CommonName
	if len(x.URIs) > 0 {
		s.URI = x.URIs[0].String()
	}
	return s, nil
}

func (s *SVID) leaf() (*x509.Certificate, error) {
	blk, _ := pem.Decode(s.CertPEM)
	if blk == nil {
		return nil, errors.New("client: invalid certificate PEM")
	}
	return x509.ParseCertificate(blk.Bytes)
}

// NotAfter returns the SVID's expiry.
func (s *SVID) NotAfter() (time.Time, error) {
	x, err := s.leaf()
	if err != nil {
		return time.Time{}, err
	}
	return x.NotAfter, nil
}

// AutoRenew blocks, renewing the SVID at ~50% of its remaining lifetime, saving
// each fresh SVID to dir and invoking onRenew (if non-nil), until ctx is done.
// Renewal failures retry after retryAfter rather than aborting.
func AutoRenew(ctx context.Context, serverURL, dir string, svid *SVID, retryAfter time.Duration, onRenew func(*SVID)) error {
	if retryAfter <= 0 {
		retryAfter = 30 * time.Second
	}
	for {
		na, err := svid.NotAfter()
		if err != nil {
			return err
		}
		wait := time.Until(na) / 2
		if wait < 0 {
			wait = 0
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		fresh, err := Renew(ctx, serverURL, svid)
		if err != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(retryAfter):
			}
			continue
		}
		if err := fresh.Save(dir); err != nil {
			return err
		}
		svid = fresh
		if onRenew != nil {
			onRenew(fresh)
		}
	}
}

// TLSConfigAutoRenew returns a *tls.Config whose certificate is kept fresh by a
// background AutoRenew loop — an agent calls this once and never restarts on renewal.
//
// If dir already holds an SVID it is loaded; otherwise (joinToken != "") it enrolls and
// saves first. The config requires + verifies client certs (channel-bound mTLS) and
// serves the current SVID via GetCertificate, so a renewed cert is picked up live.
func TLSConfigAutoRenew(ctx context.Context, serverURL, dir, joinToken string, trustCA []byte) (*tls.Config, error) {
	svid, err := Load(dir)
	if err != nil {
		if joinToken == "" {
			return nil, fmt.Errorf("client: no SVID at %s and no join token to enroll: %w", dir, err)
		}
		if svid, err = Enroll(ctx, serverURL, joinToken, trustCA); err != nil {
			return nil, fmt.Errorf("client: enroll: %w", err)
		}
		if err = svid.Save(dir); err != nil {
			return nil, fmt.Errorf("client: save SVID: %w", err)
		}
	}
	kp, err := tls.X509KeyPair(svid.CertPEM, svid.KeyPEM)
	if err != nil {
		return nil, fmt.Errorf("client: load keypair: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(svid.CAPEM) {
		return nil, errors.New("client: invalid CA PEM in SVID")
	}
	var mu sync.RWMutex
	cur := kp
	go func() {
		_ = AutoRenew(ctx, serverURL, dir, svid, 30*time.Second, func(fresh *SVID) {
			nkp, e := tls.X509KeyPair(fresh.CertPEM, fresh.KeyPEM)
			if e != nil {
				return
			}
			mu.Lock()
			cur = nkp
			mu.Unlock()
		})
	}()
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  pool,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			mu.RLock()
			defer mu.RUnlock()
			c := cur
			return &c, nil
		},
	}, nil
}
