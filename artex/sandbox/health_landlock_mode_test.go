package sandbox

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

type landlockModeBackend struct {
	stubTaskIDBackend
	mode string
}

func (s *landlockModeBackend) LandlockMode() string { return s.mode }

func TestRunnerHealthLandlockMode(t *testing.T) {
	for _, tc := range []struct {
		name    string
		backend Backend
		want    string
	}{
		{"no mode reporter", &stubTaskIDBackend{}, `""`},
		{"off", &landlockModeBackend{mode: "off"}, `"off"`},
		{"enforce", &landlockModeBackend{mode: "enforce"}, `"enforce"`},
		{"required", &landlockModeBackend{mode: "required"}, `"required"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rs := &RunnerServer{backend: tc.backend}
			rec := httptest.NewRecorder()
			rs.handleHealth(rec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("health status = %d", rec.Code)
			}
			var raw map[string]json.RawMessage
			if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
				t.Fatal(err)
			}
			if got := string(raw["landlock_mode"]); got != tc.want {
				t.Errorf("mode = %s, want %s", got, tc.want)
			}
			if v, ok := raw["landlock_enforcement"]; ok {
				t.Errorf("unexpected worker enforcement claim %s", v)
			}
		})
	}
}
