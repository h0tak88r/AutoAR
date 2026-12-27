package api

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// writeTestFile writes text to path below the working folder, with its folders.
func writeTestFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A template a person names comes from the template folders, whichever way it is
// started, and the scan page shows no other file of the server.
func TestTemplateNamesStayInTheTemplateFolders(t *testing.T) {
	env := newMemberPagesEnv(t)
	t.Setenv("HOME", t.TempDir())
	const known = "nuclei-templates/http/cves/2026/CVE-2026-0001.yaml"
	writeTestFile(t, known, strings.NewReplacer("id: whatever", "id: acme-portal-rce", "acme,lfi", "cve,acmeportal").Replace(goodAITemplate))
	writeTestFile(t, "nuclei_templates/own.yaml", "id: own-check\n")
	writeTestFile(t, "nuclei-templates-old/x.yaml", "id: private-marker\ninfo:\n  tags: private-marker\n")
	const private = "new-results/scan-private/findings.json"
	writeTestFile(t, private, "{\"title\":\"private-marker\"}\ntags: private-marker\n")
	writeTestFile(t, "new-results/scan-private/hits.yaml", "id: private-marker\ninfo:\n  tags: private-marker\n")
	const saved = "new-results/global-subdomains/templates"
	writeTestFile(t, saved+"/scan-private.yaml", "id: private-marker\ninfo:\n  tags: private-marker\n")
	cwd, err := realPath(".")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(cwd, private), "nuclei_templates/link.yaml"); err != nil {
		t.Fatal(err)
	}

	r := SetupAPI()
	for _, name := range []string{
		private, "../" + private, filepath.Join(cwd, private), "http/../../" + private, "new-results/scan-private", filepath.Join(cwd, "new-results"),
		saved, saved + "/scan-private.yaml", "link.yaml", "../nuclei-templates-old/x.yaml", "/etc/hosts", "https://example.com/x.yaml",
		"new-results/*/findings.json", "no-such-id",
	} {
		answers := map[string]string{}
		for who, token := range map[string]string{"member": env.member, "admin": env.admin} {
			w := req(t, r, http.MethodPost, "/api/subdomains/nuclei/run", token, map[string]any{"template": name, "targeted": true})
			answers[who+" run"] = w.Body.String()
			w = req(t, r, http.MethodPost, "/api/pipeline/root-scan", token, map[string]any{"template": name})
			answers[who+" pipeline"] = w.Body.String()
		}
		res := mcpCallToolRole(mcpRoleMember, "run_scan", map[string]any{"type": "nuclei", "template": name, "targeted": true})
		answers["run_scan"] = res["content"].([]map[string]any)[0]["text"].(string)
		for where, text := range answers {
			if !strings.Contains(text, "no template") || strings.Contains(text, "private-marker") {
				t.Fatalf("%s with %q: %s", where, name, text)
			}
		}
	}

	// By its path in the library, by its id, by the whole path, and a folder.
	for name, want := range map[string]string{
		"http/cves/2026/CVE-2026-0001.yaml": known, known: known, filepath.Join(cwd, known): known, "acme-portal-rce": known,
		"http/cves": "nuclei-templates/http/cves", "own.yaml": "nuclei_templates/own.yaml", "own-check": "nuclei_templates/own.yaml",
	} {
		if p, err := nucleiTemplatePath(name); err != nil || p != filepath.Join(cwd, want) {
			t.Errorf("template %q = %q, %v; want %s", name, p, err, want)
		}
	}
	if _, _, err := launchGlobalNuclei("acme-portal-rce", "", "mbr", true, ""); err == nil || !strings.Contains(err.Error(), "fingerprinted as acmeportal") {
		t.Errorf("a template of the library is not read: %v", err)
	}

	// The commands of scans from before this rule: neither shown nor run again.
	for i, name := range []string{private, "../" + private, filepath.Join(cwd, private), filepath.Join(cwd, "new-results"), saved, "link.yaml"} {
		id := fmt.Sprintf("scan-old-%d", i)
		if err := db.CreateScan(&db.ScanRecord{ScanID: id, ScanType: "nuclei", Target: "global-subdomains", Status: "completed",
			Command: "inprocess:nuclei target=global-subdomains template=" + name, StartedAt: time.Now(), LastUpdate: time.Now()}); err != nil {
			t.Fatal(err)
		}
		w := req(t, r, http.MethodGet, "/api/scans/"+id+"/template", env.member, nil)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"files":[]`) || strings.Contains(w.Body.String(), "private-marker") {
			t.Errorf("the template of a scan of %q = %d %s", name, w.Code, w.Body.String())
		}
		if p, err := scanTemplatePath(name); err == nil {
			t.Errorf("a rescan of %q runs %s", name, p)
		}
	}
	// What AutoAR saved for a run is still both.
	if p, err := scanTemplatePath(saved + "/scan-private.yaml"); err != nil || p != filepath.Join(cwd, saved, "scan-private.yaml") {
		t.Errorf("a saved template = %q, %v", p, err)
	}
}

// The other places where a member's text names a file: the resolvers of an ASR scan,
// and the scan id of the MCP result tool, which is a folder name.
func TestMemberNamesNoOtherServerFile(t *testing.T) {
	env := newMemberPagesEnv(t)
	writeTestFile(t, "Wordlists/dns/resolvers.txt", "192.0.2.1\n")
	writeTestFile(t, "new-results/scan-private/live.txt", "192.0.2.2\n")
	writeTestFile(t, "hits.jsonl", `{"host":"private-marker.example.com","matched-at":"https://private-marker.example.com/","template-id":"x"}`+"\n")
	if !inWordlists("Wordlists/dns/resolvers.txt") {
		t.Error("a list of the Wordlists folder is refused")
	}
	r := SetupAPI()
	for _, name := range []string{"new-results/scan-private/live.txt", "Wordlists/../new-results/scan-private/live.txt", "/etc/hosts", "missing.txt"} {
		w := req(t, r, http.MethodPost, "/scan/asr", env.member, map[string]any{"domain": "acme.invalid", "resolvers": name})
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Wordlists") {
			t.Fatalf("resolvers %q = %d %s", name, w.Code, w.Body.String())
		}
	}
	for _, id := range []string{"..", "."} {
		res := mcpCallToolRole(mcpRoleMember, "scan_results", map[string]any{"scan_id": id})
		if text := res["content"].([]map[string]any)[0]["text"].(string); strings.Contains(text, "private-marker") {
			t.Errorf("scan_results of %q: %s", id, text)
		}
	}
}
