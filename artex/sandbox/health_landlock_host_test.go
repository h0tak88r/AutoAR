package sandbox

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestRunnerHealthLandlockHost(t *testing.T) {
	rs := &RunnerServer{backend: &stubTaskIDBackend{}}
	rec := httptest.NewRecorder()
	rs.handleHealth(rec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("health status = %d", rec.Code)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	if v, ok := raw["landlock_enforcement"]; ok {
		t.Errorf("unexpected worker enforcement claim %s", v)
	}
	var abi *int
	if err := json.Unmarshal(raw["landlock_abi"], &abi); err != nil || abi == nil || *abi < 0 {
		t.Errorf("invalid host ABI %s", raw["landlock_abi"])
	}

	if os.Getenv("ARTEX_LANDLOCK_TEST") == "1" && *abi == 0 {
		t.Fatal("expected a positive runner ABI on a required Landlock test host")
	}

	// The cache inherits execute from /usr, regardless of mount options.
	var paths []map[string]string
	if err := json.Unmarshal(raw["landlock_paths"], &paths); err != nil {
		t.Fatal(err)
	}
	want := map[string][2]string{
		"/workspace":                   {"read+write+execute", "read+write+execute"},
		"/usr/local/lib/artex-pycache": {"read+write", "read+write+execute"},
	}
	for _, p := range paths {
		if rights, ok := want[p["path"]]; ok {
			if p["explicit"] != rights[0] || p["effective"] != rights[1] {
				t.Errorf("unexpected manifest entry %v", p)
			}
			delete(want, p["path"])
		}
	}
	if len(want) != 0 {
		t.Errorf("missing manifest entries %v", want)
	}
}

func TestRunnerHealthUnavailable(t *testing.T) {
	rs := &RunnerServer{}
	rec := httptest.NewRecorder()
	rs.handleHealth(rec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
	// Older panels include the entire 409 body in their error message.
	var summary map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &summary); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusConflict || string(summary["ok"]) != "false" ||
		summary["landlock_abi"] == nil || summary["landlock_paths"] != nil {
		t.Errorf("expected compact 409 with ABI, got status %d (%d bytes)", rec.Code, rec.Body.Len())
	}

	rec = httptest.NewRecorder()
	rs.handleHealth(rec, httptest.NewRequest(http.MethodGet, "/v1/health?details=1", nil))
	var report struct {
		Paths []json.RawMessage `json:"landlock_paths"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusConflict || len(report.Paths) == 0 {
		t.Fatalf("health status = %d, paths = %d", rec.Code, len(report.Paths))
	}

	srv := httptest.NewServer(http.HandlerFunc(rs.handleHealth))
	defer srv.Close()
	_, err := NewClient(srv.URL, "").Health(t.Context())
	if !errors.Is(err, ErrDockerUnavailable) || err.Error() != ErrDockerUnavailable.Error() {
		t.Fatalf("expected a concise Docker error, got %v", err)
	}
}
