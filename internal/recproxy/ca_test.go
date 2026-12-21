package recproxy

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadOrCreateCAPersists(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")

	ca1, created, err := LoadOrCreateCA(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("first call should have created the CA")
	}
	// The key file is operator-secret: 0600.
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("key perm = %v, want 0600", info.Mode().Perm())
	}

	ca2, created, err := LoadOrCreateCA(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if created {
		t.Fatal("second call must reuse the stored CA, not recreate it")
	}
	if string(ca1.CertPEM()) != string(ca2.CertPEM()) {
		t.Error("reloaded CA certificate differs from the stored one")
	}
}

func TestLeafForMatchesHost(t *testing.T) {
	ca, _, _, err := GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.LeafFor("app.target.test")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(mustParse(t, ca.CertPEM()))
	if _, err := cert.Verify(x509.VerifyOptions{DNSName: "app.target.test", Roots: roots}); err != nil {
		t.Fatalf("leaf does not verify against the CA for its host: %v", err)
	}
}
