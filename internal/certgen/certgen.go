// Package certgen provides self-signed TLS certificate generation and
// fingerprint verification for Burrow tunnel authentication.
//
// All cryptographic operations use Go stdlib only — no external dependencies.
package certgen

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var (
	// ErrNoCertificate is returned when the TLS certificate has no leaf.
	ErrNoCertificate = errors.New("tls certificate contains no leaf certificate")
	// ErrFingerprintMismatch is returned when peer fingerprint doesn't match expected.
	ErrFingerprintMismatch = errors.New("peer certificate fingerprint mismatch")
)

// GenerateSelfSigned creates a self-signed X.509 certificate with an Ed25519
// key pair. The certificate is valid for the given duration from now and
// includes localhost SANs. Returns a tls.Certificate ready for tls.Config.
func GenerateSelfSigned(org string, validity time.Duration) (tls.Certificate, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate ed25519 key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate serial: %w", err)
	}

	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{org},
		},
		NotBefore:             now,
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("create certificate: %w", err)
	}

	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("marshal private key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("create tls keypair: %w", err)
	}

	// Parse leaf so it's available without re-parsing later.
	leaf, err := x509.ParseCertificate(certDER)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("parse leaf certificate: %w", err)
	}
	tlsCert.Leaf = leaf

	return tlsCert, nil
}

// GenerateSelfSignedECDSA creates a self-signed X.509 certificate with an
// ECDSA P-256 key pair. Browser-compatible (unlike Ed25519). Used for the
// WebUI HTTPS server.
func GenerateSelfSignedECDSA(org string, validity time.Duration) (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate ecdsa key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate serial: %w", err)
	}

	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{org},
		},
		NotBefore:             now,
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("create certificate: %w", err)
	}

	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("marshal private key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("create tls keypair: %w", err)
	}

	leaf, err := x509.ParseCertificate(certDER)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("parse leaf certificate: %w", err)
	}
	tlsCert.Leaf = leaf

	return tlsCert, nil
}

// Fingerprint computes the SHA-256 fingerprint of a DER-encoded X.509
// certificate and returns it as uppercase hex colon-separated octets
// (e.g. "AB:CD:EF:01:...").
func Fingerprint(cert *x509.Certificate) string {
	hash := sha256.Sum256(cert.Raw)
	hexStr := hex.EncodeToString(hash[:])
	upper := strings.ToUpper(hexStr)

	parts := make([]string, sha256.Size)
	for i := 0; i < sha256.Size; i++ {
		parts[i] = upper[i*2 : i*2+2]
	}
	return strings.Join(parts, ":")
}

// FingerprintFromTLSCert extracts the leaf certificate from a tls.Certificate
// and returns its SHA-256 fingerprint.
func FingerprintFromTLSCert(tlsCert tls.Certificate) (string, error) {
	if tlsCert.Leaf != nil {
		return Fingerprint(tlsCert.Leaf), nil
	}
	if len(tlsCert.Certificate) == 0 {
		return "", ErrNoCertificate
	}
	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		return "", fmt.Errorf("parse leaf certificate: %w", err)
	}
	return Fingerprint(leaf), nil
}

// ShortFingerprint returns the first 4 colon-separated bytes of a SHA-256
// fingerprint (e.g. "AB:CD:EF:01", 11 characters) for concise display and
// copy/paste while keeping full SHA-256 verification intact.
func ShortFingerprint(fp string) string {
	if len(fp) > 11 {
		return fp[:11]
	}
	return fp
}

// EncodePEM returns PEM-encoded certificate and private key from a tls.Certificate.
func EncodePEM(tlsCert tls.Certificate) (certPEM, keyPEM []byte, err error) {
	if len(tlsCert.Certificate) == 0 {
		return nil, nil, ErrNoCertificate
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsCert.Certificate[0]})

	privDER, err := x509.MarshalPKCS8PrivateKey(tlsCert.PrivateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal private key: %w", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	return certPEM, keyPEM, nil
}

// SavePEM writes PEM-encoded certificate and key data to disk with
// restrictive permissions (0644 for cert, 0600 for key).
func SavePEM(certPEM, keyPEM []byte, certPath, keyPath string) error {
	if err := os.WriteFile(certPath, certPEM, 0644); err != nil {
		return fmt.Errorf("write certificate: %w", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return fmt.Errorf("write key: %w", err)
	}
	return nil
}

// LoadPEM reads PEM-encoded certificate and key files from disk and returns
// a tls.Certificate with the leaf pre-parsed.
func LoadPEM(certPath, keyPath string) (tls.Certificate, error) {
	tlsCert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("load keypair: %w", err)
	}
	if len(tlsCert.Certificate) > 0 {
		leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("parse leaf: %w", err)
		}
		tlsCert.Leaf = leaf
	}
	return tlsCert, nil
}

// CABundle holds a CA certificate and private key with their PEM encodings.
// Generated once per server deployment and used to sign short-lived agent certs.
type CABundle struct {
	Cert    *x509.Certificate
	Key     *ecdsa.PrivateKey
	CertPEM []byte
	KeyPEM  []byte
}

// Pool returns an *x509.CertPool containing only this CA certificate.
func (ca *CABundle) Pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	return pool
}

// GenerateCA creates a new ECDSA P-256 self-signed CA certificate.
func GenerateCA(org string, validity time.Duration) (*CABundle, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ca key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}

	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{Organization: []string{org}, CommonName: org + " CA"},
		NotBefore:             now,
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("create ca certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("parse ca certificate: %w", err)
	}

	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal ca key: %w", err)
	}

	return &CABundle{
		Cert:    cert,
		Key:     priv,
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}),
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}),
	}, nil
}

// LoadOrGenerateCA loads a CA bundle from certPath+keyPath if both exist,
// otherwise generates a new one, saves it, and returns it.
func LoadOrGenerateCA(certPath, keyPath string, validity time.Duration) (*CABundle, error) {
	_, certErr := os.Stat(certPath)
	_, keyErr := os.Stat(keyPath)
	if certErr == nil && keyErr == nil {
		tlsCert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("load ca keypair: %w", err)
		}
		cert, err := x509.ParseCertificate(tlsCert.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("parse ca cert: %w", err)
		}
		ecKey, ok := tlsCert.PrivateKey.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("ca key is not ECDSA")
		}
		certPEM, err := os.ReadFile(certPath)
		if err != nil {
			return nil, fmt.Errorf("read ca cert pem: %w", err)
		}
		keyPEM, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, fmt.Errorf("read ca key pem: %w", err)
		}
		return &CABundle{Cert: cert, Key: ecKey, CertPEM: certPEM, KeyPEM: keyPEM}, nil
	}

	ca, err := GenerateCA("Burrow CA", validity)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(certPath), 0700); err != nil {
		return nil, fmt.Errorf("create ca dir: %w", err)
	}
	if err := SavePEM(ca.CertPEM, ca.KeyPEM, certPath, keyPath); err != nil {
		return nil, fmt.Errorf("save ca: %w", err)
	}
	return ca, nil
}

// DecodePEMPublicKey extracts the raw Ed25519 public key bytes from PEM-encoded data.
// Returns nil if the PEM block is not an ED25519 PUBLIC KEY or the size is wrong.
func DecodePEMPublicKey(data []byte) []byte {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "ED25519 PUBLIC KEY" {
		return nil
	}
	if len(block.Bytes) != ed25519.PublicKeySize {
		return nil
	}
	return block.Bytes
}

// SignAgentCert issues a new ECDSA P-256 leaf certificate signed by the CA.
// Returns the tls.Certificate plus PEM-encoded cert and key bytes for embedding.
func SignAgentCert(ca *CABundle, expiry time.Duration) (tls.Certificate, []byte, []byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf("generate agent key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf("generate serial: %w", err)
	}

	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{Organization: []string{"Burrow Agent"}},
		NotBefore:    now.Add(-5 * time.Minute), // clock skew tolerance
		NotAfter:     now.Add(expiry),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, ca.Cert, &priv.PublicKey, ca.Key)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf("sign agent cert: %w", err)
	}

	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf("marshal agent key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf("create agent tls cert: %w", err)
	}
	leaf, err := x509.ParseCertificate(certDER)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf("parse agent cert: %w", err)
	}
	tlsCert.Leaf = leaf
	return tlsCert, certPEM, keyPEM, nil
}

// TLSConfig creates a *tls.Config using the provided certificate. If
// verifyFingerprint is non-empty, the config enables InsecureSkipVerify
// and installs a custom VerifyPeerCertificate callback that checks the
// peer's SHA-256 fingerprint against the expected value.
func TLSConfig(cert tls.Certificate, verifyFingerprint string) *tls.Config {
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}

	if verifyFingerprint != "" {
		expected := strings.ToUpper(strings.TrimSpace(verifyFingerprint))
		cfg.InsecureSkipVerify = true
		cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("no peer certificates presented")
			}
			peerCert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("parse peer certificate: %w", err)
			}
			actual := Fingerprint(peerCert)
			if actual != expected {
				return fmt.Errorf("%w: expected %s, got %s", ErrFingerprintMismatch, expected, actual)
			}
			return nil
		}
	}

	return cfg
}
