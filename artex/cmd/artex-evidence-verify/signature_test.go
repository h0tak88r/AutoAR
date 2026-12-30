package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeSignatureFixture(t *testing.T, digest string) (keyPath, sigPath string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath = filepath.Join(dir, "signer.pem")
	sigPath = filepath.Join(dir, "archive.sig")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	// Sign the documented payload independently of the verifier implementation.
	message := []byte("ARTEX evidence export SHA256 v1\n" + digest + "\n")
	if err := os.WriteFile(sigPath, ed25519.Sign(private, message), 0o600); err != nil {
		t.Fatal(err)
	}
	return keyPath, sigPath
}

func TestDetachedSignatureCLI(t *testing.T) {
	path, digest := reportOnlyZip(t)
	key, sig := makeSignatureFixture(t, digest)
	otherKey, _ := makeSignatureFixture(t, digest)
	wrongDigestKey, wrongDigestSig := makeSignatureFixture(t, strings.Repeat("0", 64))
	badSig := filepath.Join(t.TempDir(), "oversized.sig")
	if err := os.WriteFile(badSig, make([]byte, ed25519.SignatureSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		args    []string
		code    int
		status  string
		outcome string
	}{
		{"signature absent", []string{path}, 0, "", "no-bound-traffic"},
		{"verified without pin", []string{"-public-key", key, "-signature", sig, path}, 0, "verified", "no-bound-traffic"},
		{"wrong public key", []string{"-public-key", otherKey, "-signature", sig, path}, 1, "failed", "fail"},
		{"wrong digest", []string{"-public-key", wrongDigestKey, "-signature", wrongDigestSig, path}, 1, "failed", "fail"},
		{"oversized signature", []string{"-public-key", key, "-signature", badSig, path}, 1, "failed", "fail"},
		{"pin still required to match", []string{"-sha256", strings.Repeat("0", 64), "-public-key", key, "-signature", sig, path}, 1, "verified", "fail"},
		{"bindings required", []string{"-require-bindings", "-public-key", key, "-signature", sig, path}, 3, "verified", "no-bound-traffic"},
		{"missing public key", []string{"-signature", sig, path}, 2, "", ""},
		{"missing signature", []string{"-public-key", key, path}, 2, "", ""},
		{"explicitly empty signature", []string{"-signature", "", path}, 2, "", ""},
		{"explicitly empty key", []string{"-public-key", "", path}, 2, "", ""},
		{"both flags explicitly empty", []string{"-public-key", "", "-signature", "", path}, 2, "", ""},
		{"refused archive", []string{"-max-archive-bytes", "10", "-public-key", key, "-signature", sig, path}, 1, "unverified", "refused"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			args := append([]string{"-json"}, tc.args...)
			if code := run(args, &stdout, &stderr); code != tc.code {
				t.Fatalf("exit %d, want %d: %s %s", code, tc.code, &stdout, &stderr)
			}
			if tc.code == 2 {
				if stdout.Len() != 0 || !strings.Contains(stderr.String(), "must be supplied together") {
					t.Fatalf("expected paired flag usage error: %s %s", &stdout, &stderr)
				}
				return
			}
			var result verificationOutput
			if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if result.Signature != tc.status || string(result.Outcome) != tc.outcome {
				t.Fatalf("unexpected result: %s", &stdout)
			}
			if tc.status == "failed" && result.SignatureError == "" {
				t.Fatal("signature failure lacked a reason")
			}
		})
	}
	var out, stderr bytes.Buffer
	if code := run([]string{"-public-key", key, "-signature", sig, path}, &out, &stderr); code != 0 ||
		!strings.Contains(out.String(), "detached signature: verified against supplied public key") ||
		strings.Contains(out.String(), "nothing ties this file to the sender's copy") {
		t.Fatalf("unexpected text result: %s %s", &out, &stderr)
	}
}
