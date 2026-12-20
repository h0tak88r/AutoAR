package recproxy

// Operator-local certificate authority for the recording proxy's HTTPS MITM.
//
// To record HTTPS exchanges the proxy terminates TLS with a leaf certificate it
// signs on the fly, so the operator must install this CA as trusted on the
// machine whose testing traffic is routed through the proxy. The CA is the
// operator's own, generated and stored locally; it is never AutoAR's and is
// never shared. See LoadOrCreateCA — this is operator-local setup, documented
// in the PR, not a hosted service.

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
	"sync"
	"time"
)

// CA signs per-host leaf certificates for the MITM proxy.
type CA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	leafKey *ecdsa.PrivateKey // one key reused across every signed leaf

	mu    sync.Mutex
	cache map[string]*tls.Certificate
}

// GenerateCA creates a fresh operator-local CA and returns it alongside its
// PEM-encoded certificate and private key, for the operator to persist and
// install as trusted.
func GenerateCA() (ca *CA, certPEM []byte, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "AutoAR Recording Proxy CA (operator-local)",
			Organization: []string{"AutoAR Recording Proxy"},
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	ca, err = newCA(cert, key)
	if err != nil {
		return nil, nil, nil, err
	}
	return ca, certPEM, keyPEM, nil
}

// LoadOrCreateCA loads the operator's CA from certPath/keyPath, creating and
// persisting a fresh one (0600 key) if either file is missing. Returns the CA
// and whether it was newly created, so the caller can tell the operator to
// install the new certificate as trusted.
func LoadOrCreateCA(certPath, keyPath string) (ca *CA, created bool, err error) {
	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)
	if certErr == nil && keyErr == nil {
		ca, err = loadCA(certPEM, keyPEM)
		return ca, false, err
	}
	if certErr != nil && !os.IsNotExist(certErr) {
		return nil, false, certErr
	}
	if keyErr != nil && !os.IsNotExist(keyErr) {
		return nil, false, keyErr
	}
	ca, newCert, newKey, err := GenerateCA()
	if err != nil {
		return nil, false, err
	}
	if err := os.WriteFile(certPath, newCert, 0o644); err != nil {
		return nil, false, err
	}
	if err := os.WriteFile(keyPath, newKey, 0o600); err != nil {
		return nil, false, err
	}
	return ca, true, nil
}

func loadCA(certPEM, keyPEM []byte) (*CA, error) {
	cb, _ := pem.Decode(certPEM)
	if cb == nil || cb.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("CA certificate PEM is invalid")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, fmt.Errorf("CA key PEM is invalid")
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	return newCA(cert, key)
}

func newCA(cert *x509.Certificate, key *ecdsa.PrivateKey) (*CA, error) {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &CA{cert: cert, key: key, leafKey: leafKey, cache: map[string]*tls.Certificate{}}, nil
}

// CertPEM returns the CA certificate in PEM form, for the operator to install.
func (ca *CA) CertPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})
}

// LeafFor returns a TLS certificate for host, signed by the CA and cached.
func (ca *CA) LeafFor(host string) (*tls.Certificate, error) {
	ca.mu.Lock()
	if c, ok := ca.cache[host]; ok {
		ca.mu.Unlock()
		return c, nil
	}
	ca.mu.Unlock()

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(825 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &ca.leafKey.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	leaf := &tls.Certificate{
		Certificate: [][]byte{der, ca.cert.Raw},
		PrivateKey:  ca.leafKey,
	}
	ca.mu.Lock()
	ca.cache[host] = leaf
	ca.mu.Unlock()
	return leaf, nil
}
