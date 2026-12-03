package api

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/scanner/nuclei"
)

// The normalized AI template (re-marshalled YAML, identity rewritten) must
// still compile in the real nuclei engine — and a broken one must not.
func TestAITemplateCompilesInNuclei(t *testing.T) {
	if testing.Short() {
		t.Skip("nuclei engine init is slow")
	}
	out, err := pocdayNormalizeAITemplate(goodAITemplate, "CVE-2026-4242", "high")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	good := filepath.Join(dir, "good.yaml")
	if err := os.WriteFile(good, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := nuclei.ValidateTemplateFile(ctx, good); err != nil {
		t.Fatalf("normalized template does not compile: %v\n%s", err, out)
	}
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("id: broken\ninfo:\n  name: x\n  severity: high\nhttp:\n  - method: GET\n    path: [\"{{BaseURL}}\"]\n    matchers:\n      - type: nonsense\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := nuclei.ValidateTemplateFile(ctx, bad); err == nil {
		t.Fatal("a broken template compiled")
	}
}
