package egress

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// CA manages an install-scoped root certificate authority for opt-in Level 2
// TLS inspection and mints per-host leaf certificates cached in memory.
type CA struct {
	rootCert *x509.Certificate
	rootKey  *ecdsa.PrivateKey
	certPEM  []byte
	mu       sync.RWMutex
	cache    map[string]tls.Certificate
}

// DefaultCADir returns ~/.gbrl/ca (or temp fallback if HOME is unset).
func DefaultCADir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = os.TempDir()
	}
	return filepath.Join(home, ".gbrl", "ca")
}

// LoadOrCreateCA loads the root CA from dir (or DefaultCADir when empty), or
// generates and persists a new ECDSA P-256 root CA with 0600 key permissions.
func LoadOrCreateCA(dir string) (*CA, error) {
	if dir == "" {
		dir = DefaultCADir()
	}
	crtPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")

	crtBytes, crtErr := os.ReadFile(crtPath)
	keyBytes, keyErr := os.ReadFile(keyPath)
	if crtErr == nil && keyErr == nil {
		ca, err := parseCA(crtBytes, keyBytes)
		if err == nil {
			return ca, nil
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ca: generate root key: %w", err)
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "gbrl Local Inspection CA",
			Organization: []string{"gbrl"},
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("ca: create root cert: %w", err)
	}
	rootCert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("ca: parse root cert: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("ca: marshal root key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("ca: mkdir %q: %w", dir, err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("ca: write key: %w", err)
	}
	if err := os.WriteFile(crtPath, certPEM, 0o644); err != nil {
		return nil, fmt.Errorf("ca: write cert: %w", err)
	}

	return &CA{
		rootCert: rootCert,
		rootKey:  priv,
		certPEM:  certPEM,
		cache:    make(map[string]tls.Certificate),
	}, nil
}

// PurgeCA removes the local CA directory (ca.crt and ca.key).
func PurgeCA(dir string) error {
	if dir == "" {
		dir = DefaultCADir()
	}
	return os.RemoveAll(dir)
}

// CertPEM returns the PEM-encoded root CA certificate.
func (c *CA) CertPEM() []byte {
	if c == nil {
		return nil
	}
	out := make([]byte, len(c.certPEM))
	copy(out, c.certPEM)
	return out
}

// MintCert returns a cached or newly signed leaf TLS certificate for host.
func (c *CA) MintCert(host string) (tls.Certificate, error) {
	c.mu.RLock()
	if cached, ok := c.cache[host]; ok {
		c.mu.RUnlock()
		return cached, nil
	}
	c.mu.RUnlock()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("ca: generate leaf key: %w", err)
	}
	serial, err := randSerial()
	if err != nil {
		return tls.Certificate{}, err
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: host,
		},
		NotBefore:   now.Add(-time.Hour),
		NotAfter:    now.Add(7 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.rootCert, &priv.PublicKey, c.rootKey)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("ca: sign leaf cert for %q: %w", host, err)
	}

	tlsCert := tls.Certificate{
		Certificate: [][]byte{der, c.rootCert.Raw},
		PrivateKey:  priv,
	}

	c.mu.Lock()
	c.cache[host] = tlsCert
	c.mu.Unlock()
	return tlsCert, nil
}

// CATrustEnv returns environment variables directing common runtimes (Node,
// OpenSSL, Python requests, curl, git) to trust the sandboxed Level 2 CA file.
func CATrustEnv(certPath string) map[string]string {
	return map[string]string{
		"NODE_EXTRA_CA_CERTS": certPath,
		"SSL_CERT_FILE":       certPath,
		"REQUESTS_CA_BUNDLE":  certPath,
		"CURL_CA_BUNDLE":      certPath,
		"GIT_SSL_CAINFO":      certPath,
	}
}

func parseCA(crtPEM, keyPEM []byte) (*CA, error) {
	cBlock, _ := pem.Decode(crtPEM)
	if cBlock == nil {
		return nil, fmt.Errorf("ca: invalid cert PEM")
	}
	cert, err := x509.ParseCertificate(cBlock.Bytes)
	if err != nil {
		return nil, err
	}
	kBlock, _ := pem.Decode(keyPEM)
	if kBlock == nil {
		return nil, fmt.Errorf("ca: invalid key PEM")
	}
	key, err := x509.ParseECPrivateKey(kBlock.Bytes)
	if err != nil {
		return nil, err
	}
	return &CA{
		rootCert: cert,
		rootKey:  key,
		certPEM:  crtPEM,
		cache:    make(map[string]tls.Certificate),
	}, nil
}

func randSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("ca: generate serial: %w", err)
	}
	return n, nil
}
