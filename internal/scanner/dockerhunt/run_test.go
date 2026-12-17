package dockerhunt

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// fakeHub serves the Docker Hub endpoints the scan reads for a target
// "example.com": namespace "exampleco" (profile links example.com) with one
// image whose old tag copied an SSH key, "example" (exists, no repos), a
// search hit in a namespace containing the brand and one in an unrelated
// namespace.
func fakeHub(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v2/users/", func(w http.ResponseWriter, r *http.Request) {
		ns := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v2/users/"), "/")
		switch ns {
		case "exampleco":
			json.NewEncoder(w).Encode(map[string]any{"username": "exampleco", "type": "Organization", "company": "Example", "profile_url": "https://www.example.com"})
		case "example", "someoneelse", "examplefan":
			json.NewEncoder(w).Encode(map[string]any{"username": ns, "type": "User"})
		default:
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"message":"User not found"}`))
		}
	})
	mux.HandleFunc("/v2/namespaces/", func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/v2/namespaces/")
		w.Header().Set("X-Ratelimit-Remaining", "170")
		w.Header().Set("X-Ratelimit-Reset", "0")
		switch {
		case p == "exampleco/repositories":
			json.NewEncoder(w).Encode(map[string]any{"count": 1, "results": []map[string]any{{"name": "cache-svc", "namespace": "exampleco", "pull_count": 120}}})
		case p == "someoneelse/repositories":
			json.NewEncoder(w).Encode(map[string]any{"count": 1, "results": []map[string]any{{"name": "example-tools", "namespace": "someoneelse"}}})
		case p == "examplefan/repositories":
			json.NewEncoder(w).Encode(map[string]any{"count": 1, "results": []map[string]any{{"name": "tools", "namespace": "examplefan"}}})
		case p == "exampleco/repositories/cache-svc/tags":
			json.NewEncoder(w).Encode(map[string]any{"count": 2, "results": []map[string]any{
				{"name": "latest", "digest": "sha256:aaa", "full_size": 1000, "last_updated": "2026-01-02T00:00:00Z"},
				{"name": "1.4.2", "digest": "sha256:bbb", "full_size": 1000, "last_updated": "2025-01-02T00:00:00Z"},
			}})
		case strings.HasSuffix(p, "/repositories"):
			json.NewEncoder(w).Encode(map[string]any{"count": 0, "results": []any{}})
		default:
			http.NotFound(w, r)
		}
	})
	mux.HandleFunc("/v2/repositories/exampleco/cache-svc/tags/", func(w http.ResponseWriter, r *http.Request) {
		tag := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v2/repositories/exampleco/cache-svc/tags/"), "/images")
		layers := []map[string]any{{"instruction": "FROM ruby:3.2", "size": 1}}
		if tag == "1.4.2" {
			layers = append(layers,
				map[string]any{"instruction": "RUN COPY deploy_rsa /root/.ssh/id_rsa # buildkit", "size": 1},
				map[string]any{"instruction": "ENV AWS_SECRET_ACCESS_KEY=" + fakeSecret("", 40), "size": 1})
		}
		json.NewEncoder(w).Encode([]map[string]any{
			{"architecture": "arm64", "os": "linux", "digest": "sha256:arm", "layers": []any{}},
			{"architecture": "amd64", "os": "linux", "digest": "sha256:amd", "layers": layers},
		})
	})
	mux.HandleFunc("/v2/search/repositories/", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"count": 2, "results": []map[string]any{
			{"repo_name": "someoneelse/example-tools", "short_description": "tools"},
			{"repo_name": "examplefan/tools", "short_description": "tools"},
			{"repo_name": "nginx", "is_official": true},
		}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// pointRegistriesAt sends every registry and API call of a test to url, so no
// test reaches the real Docker Hub, GitHub, GHCR or Quay.
func pointRegistriesAt(t *testing.T, url string) {
	t.Helper()
	oldHub, oldGH, oldGHCR, oldQuay := hubBase, githubAPI, ghcrBase, quayBase
	hubBase, githubAPI, ghcrBase, quayBase = url, url, url, url
	t.Cleanup(func() { hubBase, githubAPI, ghcrBase, quayBase = oldHub, oldGH, oldGHCR, oldQuay })
}

func TestRunFindsLinkedNamespaceAndRiskyHistory(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("AUTOAR_RESULTS_DIR", "")
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(dir, "docker.db"))
	t.Setenv("AUTOAR_SILENT", "true")
	db.SetDB(nil)
	t.Cleanup(func() { db.SetDB(nil) })
	srv := fakeHub(t)
	pointRegistriesAt(t, srv.URL)

	utils.SetGoroutineScanID("docker-test")
	defer utils.ClearGoroutineScanID()

	res, err := Run(context.Background(), Options{Target: "example.com", SkipDeep: true, SkipInfra: true})
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]*Namespace{}
	for _, ns := range res.Namespaces {
		byName[ns.Name] = ns
	}
	if ns := byName["exampleco"]; ns == nil || ns.Confidence != ConfHigh {
		t.Fatalf("exampleco should be linked with high confidence: %+v", ns)
	}
	if byName["example"] != nil {
		t.Error("a namespace with no repos should be dropped")
	}
	if ns := byName["examplefan"]; ns == nil || ns.Confidence != ConfLow {
		t.Errorf("search hit containing the brand should stay low: %+v", ns)
	}
	if byName["someoneelse"] != nil {
		t.Error("a search hit unrelated to the brand should be dropped")
	}
	if len(byName["exampleco"].Repos[0].Tags) != 2 {
		t.Fatalf("tags not read: %+v", byName["exampleco"].Repos)
	}

	rules := map[string]bool{}
	for _, h := range res.HistoryHits {
		rules[h.Rule] = true
		if h.Image != "exampleco/cache-svc:1.4.2" {
			t.Errorf("hit on wrong image %s", h.Image)
		}
		if strings.Contains(h.Instruction, fakeSecret("", 40)) {
			t.Errorf("secret written unmasked: %s", h.Instruction)
		}
	}
	if !rules["ssh-private-key-copied"] || !rules["secret-in-env-or-arg"] {
		t.Fatalf("history rules = %v", rules)
	}

	// Deep-scan selection: the flagged old tag first, then the newest tag.
	picks := pickDeepImages(res)
	if len(picks) != 2 || picks[0].ref != "exampleco/cache-svc:1.4.2" || picks[1].ref != "exampleco/cache-svc:latest" {
		t.Fatalf("picks = %+v", picks)
	}

	scanDir := filepath.Join("new-results", "docker-test")
	for _, f := range []string{fileInventory, fileHistory} {
		if _, err := os.Stat(filepath.Join(scanDir, f)); err != nil {
			t.Errorf("%s not written: %v", f, err)
		}
	}
	raw, _ := os.ReadFile(filepath.Join(scanDir, fileHistory))
	if strings.Contains(string(raw), fakeSecret("", 40)) {
		t.Fatal("history findings file holds the plaintext secret")
	}
}

func TestParsePullBudget(t *testing.T) {
	h := http.Header{}
	h.Set("Ratelimit-Limit", "100;w=3600")
	h.Set("Ratelimit-Remaining", "37;w=3600")
	h.Set("Docker-Ratelimit-Source", "203.0.113.9")
	b := parsePullBudget(h)
	if !b.Known || b.Limit != 100 || b.Remaining != 37 || b.Source != "203.0.113.9" {
		t.Fatalf("budget = %+v", b)
	}
	if parsePullBudget(http.Header{}).Known {
		t.Fatal("no headers should be unknown")
	}
}

func TestSanitizeFindingDropsPlaintext(t *testing.T) {
	keyID := fakeSecret("AK"+"IA", 16)
	line := `{"DetectorName":"AWS","Raw":"` + keyID + `","RawV2":"` + keyID + `:secret","Redacted":"","SourceMetadata":{"Data":{"Docker":{"image":"exampleco/cache-svc","tag":"1.4.2","file":"/root/.aws/credentials"}}}}`
	got, ok := sanitizeFinding(line)
	if !ok || strings.Contains(got, keyID+`"`) || strings.Contains(got, `secret"`) {
		t.Fatalf("sanitize: ok=%v %s", ok, got)
	}
	if !strings.Contains(got, `"Redacted":"AKIA`) {
		t.Fatalf("masked stand-in missing: %s", got)
	}
	if _, ok := sanitizeFinding(`{"level":"info"}`); ok {
		t.Fatal("log line kept")
	}
}
