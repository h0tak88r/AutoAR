package dockerhunt

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// fakeOCI serves GitHub, GHCR and Quay for target example.com:
//   - GitHub org "exampleco" (website example.com) with repos api, docs and a
//     fork; GHCR has a public image only for api;
//   - ghcr.io/exampleco/api tags v1.0.0 (copies an SSH key), latest (multi-
//     platform index; ENV with a token), v1.1.0, and a cosign .sig tag;
//   - quay.io/exampleco/worker (description names example.com), tag 2.0
//     copies an .npmrc.
func fakeOCI(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var auths []string
	js := func(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }
	manifest := func(cfg string) map[string]any {
		return map[string]any{"mediaType": "application/vnd.oci.image.manifest.v1+json",
			"config": map[string]any{"digest": cfg}, "layers": []any{map[string]any{"size": 1000}, map[string]any{"size": 500}}}
	}
	config := func(created string, steps ...string) map[string]any {
		var h []any
		for _, s := range steps {
			h = append(h, map[string]any{"created_by": s})
		}
		return map[string]any{"created": created, "history": h}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auths = append(auths, r.Header.Get("Authorization"))
		mu.Unlock()
		p := r.URL.Path
		switch {
		// GitHub
		case p == "/users/exampleco":
			js(w, map[string]any{"login": "ExampleCo", "type": "Organization", "blog": "https://www.example.com"})
		case p == "/users/exampleco/repos":
			js(w, []map[string]any{{"name": "API", "pushed_at": "2026-05-01T00:00:00Z"}, {"name": "docs"}, {"name": "forked", "fork": true}})
		// GHCR
		case p == "/token":
			if strings.Contains(r.URL.RawQuery, "repository:exampleco/api:pull") {
				js(w, map[string]any{"token": "ghcr-anon"})
				return
			}
			w.WriteHeader(http.StatusForbidden)
		case p == "/v2/exampleco/api/tags/list":
			js(w, map[string]any{"tags": []string{"v1.0.0", "latest", "v1.1.0", "1.1", "sha256-abc.sig"}})
		case p == "/v2/exampleco/api/manifests/latest":
			js(w, map[string]any{"mediaType": "application/vnd.oci.image.index.v1+json", "manifests": []any{
				map[string]any{"digest": "sha256:att", "platform": map[string]any{"os": "unknown", "architecture": "unknown"}},
				map[string]any{"digest": "sha256:arm", "platform": map[string]any{"os": "linux", "architecture": "arm64"}},
				map[string]any{"digest": "sha256:amd", "platform": map[string]any{"os": "linux", "architecture": "amd64"}},
			}})
		case p == "/v2/exampleco/api/manifests/sha256:amd":
			js(w, manifest("sha256:cfglatest"))
		case p == "/v2/exampleco/api/manifests/v1.1.0" || p == "/v2/exampleco/api/manifests/1.1":
			w.Header().Set("Docker-Content-Digest", "sha256:m110")
			js(w, manifest("sha256:cfg110"))
		case p == "/v2/exampleco/api/manifests/v1.0.0":
			w.Header().Set("Docker-Content-Digest", "sha256:m100")
			js(w, manifest("sha256:cfg100"))
		case p == "/v2/exampleco/api/blobs/sha256:cfglatest":
			js(w, config("2026-06-01T00:00:00Z", "/bin/sh -c #(nop) ADD file:abc in / ", "ENV API_TOKEN="+fakeSecret("", 24)))
		case p == "/v2/exampleco/api/blobs/sha256:cfg110":
			js(w, config("2026-04-01T00:00:00Z", "/bin/sh -c apt-get update"))
		case p == "/v2/exampleco/api/blobs/sha256:cfg100":
			js(w, config("2025-01-01T00:00:00Z", "COPY deploy_rsa /root/.ssh/id_rsa # buildkit"))
		// Quay
		case p == "/api/v1/repository" && r.URL.Query().Get("namespace") == "exampleco":
			js(w, map[string]any{"repositories": []any{map[string]any{"namespace": "exampleco", "name": "worker", "is_public": true, "kind": "image", "description": "Background worker for example.com"}}})
		case p == "/api/v1/repository":
			js(w, map[string]any{"repositories": []any{}})
		case p == "/api/v1/find/repositories":
			js(w, map[string]any{"results": []any{}})
		case p == "/api/v1/repository/exampleco/worker/tag/":
			js(w, map[string]any{"tags": []any{
				map[string]any{"name": "2.0.sig", "manifest_digest": "sha256:sig", "last_modified": "Thu, 10 Dec 2026 08:53:04 -0000"},
				map[string]any{"name": "2.0", "manifest_digest": "sha256:q20", "last_modified": "Thu, 10 Dec 2026 08:52:46 -0000"},
			}})
		case p == "/v2/auth":
			js(w, map[string]any{"token": "quay-anon"})
		case p == "/v2/exampleco/worker/manifests/2.0":
			js(w, manifest("sha256:qcfg"))
		case p == "/v2/exampleco/worker/blobs/sha256:qcfg":
			js(w, config("2026-12-10T08:52:46Z", "COPY .npmrc /root/.npmrc # buildkit"))
		default:
			http.NotFound(w, r)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), auths...) }
}

func TestRunFindsGHCRAndQuayImages(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("AUTOAR_RESULTS_DIR", "")
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(dir, "oci.db"))
	t.Setenv("AUTOAR_SILENT", "true")
	db.SetDB(nil)
	t.Cleanup(func() { db.SetDB(nil) })
	srv, auths := fakeOCI(t)
	pointRegistriesAt(t, srv.URL)
	utils.SetGoroutineScanID("oci-test")
	defer utils.ClearGoroutineScanID()

	res, err := Run(context.Background(), Options{Target: "example.com", SkipDeep: true, SkipInfra: true})
	if err != nil {
		t.Fatal(err)
	}
	var ghcr, quay *Namespace
	for _, ns := range res.Namespaces {
		switch ns.Registry + "/" + ns.Name {
		case "ghcr.io/exampleco":
			ghcr = ns
		case "quay.io/exampleco":
			quay = ns
		}
	}
	if ghcr == nil || ghcr.Confidence != ConfHigh {
		t.Fatalf("GHCR owner exampleco should be linked high (website example.com): %+v", ghcr)
	}
	if len(ghcr.Repos) != 1 || ghcr.Repos[0].Ref() != "ghcr.io/exampleco/api" {
		t.Fatalf("GHCR images = %+v (docs has no public image, forks are skipped)", ghcr.Repos)
	}
	var tags []string
	for _, tg := range ghcr.Repos[0].Tags {
		tags = append(tags, tg.Name)
	}
	if strings.Join(tags, ",") != "latest,1.1,v1.0.0" {
		t.Fatalf("GHCR tags read (newest first, one name per image, .sig skipped) = %v", tags)
	}
	if ghcr.Repos[0].Tags[0].Digest != "sha256:amd" || ghcr.Repos[0].Tags[0].FullSize != 1500 {
		t.Fatalf("latest should resolve to the linux/amd64 image: %+v", ghcr.Repos[0].Tags[0])
	}
	if quay == nil || quay.Confidence != ConfHigh || len(quay.Repos) != 1 {
		t.Fatalf("Quay namespace exampleco should be linked high: %+v", quay)
	}
	if got := quay.Repos[0].Tags; len(got) != 1 || got[0].Name != "2.0" || got[0].LastUpdated != "2026-12-10T08:52:46Z" {
		t.Fatalf("Quay tags = %+v", got)
	}

	hits := map[string]string{}
	for _, h := range res.HistoryHits {
		hits[h.Image+" "+h.Rule] = h.Instruction
		if strings.Contains(h.Instruction, fakeSecret("", 24)) {
			t.Errorf("secret written unmasked: %s", h.Instruction)
		}
	}
	for _, want := range []string{
		"ghcr.io/exampleco/api:v1.0.0 ssh-private-key-copied",
		"ghcr.io/exampleco/api:latest secret-in-env-or-arg",
		"quay.io/exampleco/worker:2.0 package-registry-token-copied",
	} {
		if _, ok := hits[want]; !ok {
			t.Errorf("missing history hit %q; got %v", want, hits)
		}
	}

	picks := pickDeepImages(res)
	refs := map[string]string{}
	for _, p := range picks {
		refs[p.ref] = p.registry
	}
	if refs["ghcr.io/exampleco/api:v1.0.0"] != RegGHCR || refs["ghcr.io/exampleco/api:latest"] != RegGHCR || refs["quay.io/exampleco/worker:2.0"] != RegQuay {
		t.Fatalf("layer-scan picks = %v", refs)
	}

	// Registry tokens go only with registry calls; GitHub calls carry none
	// (no token configured).
	for _, a := range auths() {
		if a != "" && a != "Bearer ghcr-anon" && a != "Bearer quay-anon" {
			t.Errorf("unexpected Authorization header %q", a)
		}
	}
}

func TestGitHubRateLimitStopsGHCRDiscovery(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	pointRegistriesAt(t, srv.URL)
	opts := Options{}
	opts.defaults()
	out := discoverGHCR(context.Background(), newGitHubClient(""), newGHCRClient(), "example.com", "example", nil, opts)
	if len(out) != 0 || calls != 1 {
		t.Fatalf("after the limit: %d namespaces, %d calls (want 0, 1)", len(out), calls)
	}
}

func TestImageURL(t *testing.T) {
	for in, want := range map[string]string{
		"acme/app:1.2":                 "https://hub.docker.com/r/acme/app/tags?name=1.2",
		"docker.io/acme/app":           "https://hub.docker.com/r/acme/app/tags?name=latest",
		"ghcr.io/acme/app:v1":          "https://github.com/users/acme/packages/container/package/app",
		"ghcr.io/acme/tools/cli:v1":    "https://github.com/users/acme/packages/container/package/tools%2Fcli",
		"quay.io/acme/worker:2.0":      "https://quay.io/repository/acme/worker?tab=tags&tag=2.0",
		"quay.io/acme/worker@sha256:1": "https://quay.io/repository/acme/worker?tab=tags&tag=latest",
	} {
		if got := ImageURL(in); got != want {
			t.Errorf("ImageURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNormalizeCreatedBy(t *testing.T) {
	for in, want := range map[string]string{
		"/bin/sh -c #(nop)  ENV A=1":                     "ENV A=1",
		"/bin/sh -c #(nop) COPY file:ab in /root/.ssh/x": "COPY file:ab in /root/.ssh/x",
		"/bin/sh -c apt-get update":                      "RUN apt-get update",
		"|1 TOKEN=x /bin/sh -c make":                     "RUN |1 TOKEN=x make",
		"COPY a b # buildkit":                            "COPY a b # buildkit",
	} {
		if got := normalizeCreatedBy(in); got != want {
			t.Errorf("normalizeCreatedBy(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPickOCITagsAndSplit(t *testing.T) {
	got := pickOCITags([]string{"v1", "v2", "sha256-x.sig", "latest", "v3", "v3.att"}, 3)
	if strings.Join(got, ",") != "latest,v3,v2" {
		t.Fatalf("pickOCITags = %v", got)
	}
	for in, want := range map[string]string{"ghcr.io/Acme": "ghcr.io acme", "quay.io/acme": "quay.io acme", "acme": "docker.io acme", "docker.io/acme": "docker.io acme"} {
		r, n := splitRegistryName(in)
		if r+" "+n != want {
			t.Errorf("splitRegistryName(%q) = %s %s", in, r, n)
		}
	}
	if got := nextLink("https://ghcr.io", `</v2/a/b/tags/list?last=x&n=1000>; rel="next"`); got != "https://ghcr.io/v2/a/b/tags/list?last=x&n=1000" {
		t.Errorf("nextLink relative = %q", got)
	}
	if got := nextLink("https://ghcr.io", `<https://evil.example/x>; rel="next"`); got != "" {
		t.Errorf("nextLink must not leave the registry host: %q", got)
	}
}
