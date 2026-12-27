package sandbox

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

func newTestCA(t *testing.T, cn string) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{cert: cert, key: key, pem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
}

func (ca testCA) leafTLS(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return tlsCert
}

// The wget config written beside the capture CA makes wget trust the recording
// CA and nothing else: the exact wgetrc options are exercised with a real wget
// where one is installed. This is the GNU wget path that ignores
// SSL_CERT_FILE / CURL_CA_BUNDLE and only reads WGETRC.
func TestCaptureWgetRCTrustsRecordingCAOnly(t *testing.T) {
	wget, err := exec.LookPath("wget")
	if err != nil {
		t.Skip("wget not installed")
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	ca := newTestCA(t, "artex test recording CA")
	trusted := httptest.NewUnstartedServer(handler)
	trusted.TLS = &tls.Config{Certificates: []tls.Certificate{ca.leafTLS(t)}}
	trusted.StartTLS()
	defer trusted.Close()
	otherCA := newTestCA(t, "unrelated CA")
	untrusted := httptest.NewUnstartedServer(handler)
	untrusted.TLS = &tls.Config{Certificates: []tls.Certificate{otherCA.leafTLS(t)}}
	untrusted.StartTLS()
	defer untrusted.Close()

	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, []byte(ca.pem), 0o644); err != nil {
		t.Fatal(err)
	}
	// Substitute only the CA path into the production wgetrc content, so the
	// test fails if the options themselves change.
	rc := strings.Replace(captureWgetRCContent, WorkerCaptureDir+"/"+captureCAFile, caPath, 1)
	rcPath := filepath.Join(dir, "wgetrc")
	if err := os.WriteFile(rcPath, []byte(rc), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	run := func(url string) (int, string) {
		cmd := exec.Command(wget, "-q", "-O", out, url)
		// Clean env: no proxy variables, no user wgetrc, our WGETRC only.
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "WGETRC=" + rcPath}
		combined, err := cmd.CombinedOutput()
		if err == nil {
			return 0, string(combined)
		}
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), string(combined)
		}
		t.Fatalf("run wget: %v", err)
		return -1, ""
	}
	if code, output := run(trusted.URL); code != 0 {
		t.Fatalf("wget through the recording CA failed (exit %d): %s", code, output)
	}
	if body, err := os.ReadFile(out); err != nil || string(body) != "ok" {
		t.Fatalf("response body = %q, %v", body, err)
	}
	if code, _ := run(untrusted.URL); code == 0 {
		t.Fatal("wget accepted a certificate from an untrusted CA with the capture wgetrc")
	}
}
