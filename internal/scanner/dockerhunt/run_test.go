package dockerhunt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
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
	dbtest.Open(t)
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
	picks := pickDeepImages(res, false)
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

// A sweep reports only images that are clearly the target's, and only asks hosts it may.
func TestStrict(t *testing.T) {
	ns := func(name, conf string) *Namespace {
		return &Namespace{Registry: RegDockerHub, Name: name, Confidence: conf, Repos: []RepoInfo{{Repo: Repo{Namespace: name, Name: "app"}, Tags: []Tag{{Name: "1"}}}}}
	}
	res := &Result{Namespaces: []*Namespace{ns("acme", ConfHigh), ns("acmeco", ConfMedium)},
		HistoryHits: []HistoryHit{{Image: "acme/app:1"}, {Image: "acmeco/app:1"}}}
	if n := len(pickDeepImages(res, false)); n != 2 {
		t.Errorf("%d images for one domain, want 2", n)
	}
	if picks := pickDeepImages(res, true); len(picks) != 1 || picks[0].ref != "acme/app:1" {
		t.Errorf("strict: %+v", picks)
	}
	if keepClearHits(res); len(res.HistoryHits) != 1 || res.HistoryHits[0].Image != "acme/app:1" {
		t.Errorf("hits: %+v", res.HistoryHits)
	}
}

// A repo of somebody else that mentions the domain says nothing about whose it is.
func TestMentionIsNoOwner(t *testing.T) {
	for _, c := range []struct{ ns, brand, want string }{
		{"jdoe", "example", ConfLow}, {"jdoe", "jwt", ConfLow}, {"jwt", "jwt", ConfHigh}, {"jwtio", "jwt", ConfHigh},
		{"exampleco", "example", ConfHigh}, {"example0blog", "example", ConfHigh},
	} {
		if got := mentionConf(c.ns, c.brand); got != c.want {
			t.Errorf("%s for %s: %s, want %s", c.ns, c.brand, got, c.want)
		}
	}
}

// A company with country domains goes by each of them, and a search that Docker Hub cuts
// short keeps what it gave.
func TestAliasesAndCutOffSearch(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Query().Get("page") == "2":
			http.Error(w, `{"message":"pagination too large for anonymous requests"}`, http.StatusForbidden)
		case strings.HasPrefix(r.URL.Path, "/v2/search/"):
			json.NewEncoder(w).Encode(map[string]any{"count": 300, "next": srv.URL + "/v2/search/repositories/?page=2", "results": []map[string]any{
				{"repo_name": "examplestore/app", "short_description": "the app of www.example.ro"}}})
		case r.URL.Path == "/v2/users/examplestore/":
			json.NewEncoder(w).Encode(map[string]any{"username": "examplestore"})
		case r.URL.Path == "/v2/users/example/":
			json.NewEncoder(w).Encode(map[string]any{"username": "example", "profile_url": "https://example.ro"})
		case strings.HasSuffix(r.URL.Path, "/repositories"):
			json.NewEncoder(w).Encode(map[string]any{"count": 1, "results": []map[string]any{{"name": "app", "namespace": "x"}}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	pointRegistriesAt(t, srv.URL)
	opts := Options{Strict: true}
	opts.defaults()
	for _, c := range []struct {
		domains []string
		want    string
	}{{[]string{"example.bg", "example.ro"}, ConfHigh}, {[]string{"example.bg"}, ""}} {
		got := map[string]string{}
		for _, ns := range discoverNamespaces(context.Background(), newHubClient("", ""), c.domains, "example", opts) {
			got[ns.Name] = ns.Confidence
		}
		if c.want == ConfHigh && (got["example"] != ConfHigh || got["examplestore"] != ConfHigh) || c.want == "" && (got["example"] != ConfMedium || got["examplestore"] != ConfLow) {
			t.Errorf("%v: %v", c.domains, got)
		}
	}
}

// Files of installed packages hold no keys of the company, unless one works.
func TestPackageNoise(t *testing.T) {
	line := func(file string, verified bool) string {
		return fmt.Sprintf(`{"DetectorName":"Box","Verified":%v,"SourceMetadata":{"Data":{"Docker":{"image":"a/b","file":%q}}}}`, verified, file)
	}
	for file, noise := range map[string]bool{
		"/var/lib/dpkg/info/libc6:amd64.md5sums": true, "/usr/lib/x86_64-linux-gnu/libgnutls.so.30": true, "/./usr/lib64/python2.7/x.py": true,
		"/usr/local/lib/python3.9/site-packages/x/test.pem": true, "/app/node_modules/public-encrypt/test/key.pem": true, "/root/.npm/_cacache/index": true,
		"/usr/share/doc/x/README": true, "/var/cache/apt/pkgcache.bin": true, "/opt/yarn-v1.22.22/README.md": true, "usr/share/perl/5.28/x.pm": true,
		"/opt/app/.env": false, "/usr/src/app/config.json": false, "/root/.ssh/id_rsa": false, "/etc/ssl/private/a.key": false,
		"/usr/share/nginx/html/app.js": false, "/library/app.env": false, "/root/.aws/credentials": false, "": false,
	} {
		if got := packageNoise(line(file, false)); got != noise {
			t.Errorf("%s: %v, want %v", file, got, noise)
		}
		if packageNoise(line(file, true)) {
			t.Errorf("%s: a key that works always counts", file)
		}
	}
}

// Of one domain, too, only confirmed keys are findings.
func TestUnconfirmedKeysAreNoFindings(t *testing.T) {
	yes, no := secretRows(&Result{RootDomain: "example.com", Secrets: []string{`{"DetectorName":"AWS","Verified":true}`, `{"DetectorName":"Box","Verified":false}`, `{"DetectorName":"URI"}`}})
	if len(yes) != 1 || len(no) != 2 || yes[0]["DetectorName"] != "AWS" || yes[0][TargetKey] != "example.com" {
		t.Errorf("confirmed %v, others %v", yes, no)
	}
}

// A sweep leaves a part of GitHub's hourly limit to the rest of AutoAR.
func TestGitHubClientWaits(t *testing.T) {
	left := "4000"
	reset := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", left)
		w.Header().Set("X-RateLimit-Reset", reset)
		w.Write([]byte(`{"login":"acme"}`))
	}))
	t.Cleanup(srv.Close)
	pointRegistriesAt(t, srv.URL)
	ask := func(c *githubClient) error {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		_, _, err := c.profile(ctx, "acme")
		return err
	}
	sweep, one := NewClients("", "", "token").gh, newGitHubClient("token")
	for range 2 {
		if err := ask(sweep); err != nil {
			t.Fatal(err)
		}
	}
	left = "100"
	if err := errors.Join(ask(sweep), ask(one), ask(one)); err != nil {
		t.Fatalf("the answer that says so still counts, and a single scan does not wait: %v", err)
	}
	if err := ask(sweep); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the sweep must wait for the next hour: %v", err)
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
