package server

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/golang-jwt/jwt/v5"
)

func postureGET(s *Server, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/target-gate/posture", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

// The route must use the real mux and JWT middleware; anonymous and expired
// sessions cannot receive either count or the time of the security observation.
func TestTargetGatePostureRequiresCurrentSession(t *testing.T) {
	t.Parallel()
	key := []byte("0123456789abcdef0123456789abcdef")
	s := &Server{m: &Manager{}, jwtKey: key}
	claims := testJWTClaims(jwtIssuer, []string{jwtAudience}, 0)
	claims.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Minute))
	expired := signTestJWT(t, jwt.SigningMethodHS256, key, claims)
	for _, tc := range []struct{ name, token string }{
		{"missing", ""},
		{"expired", expired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := postureGET(s, tc.token)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401: %s", rec.Code, rec.Body.String())
			}
			if rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", rec.Header().Get("Cache-Control"))
			}
			if strings.Contains(rec.Body.String(), "ungated_unfinished_tasks") ||
				strings.Contains(rec.Body.String(), "explicit_opt_out_tasks") ||
				strings.Contains(rec.Body.String(), "observed_at") {
				t.Fatalf("unauthorized response leaks posture: %s", rec.Body.String())
			}
		})
	}
}

// A failed PostgreSQL query must be an unavailable response, never an apparent
// zero. A closed handle provides a real database/sql error without a network.
func TestTargetGatePostureDatabaseFailureIsUnavailable(t *testing.T) {
	sqlDB, err := sql.Open("pgx", "postgres://localhost/postgres")
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatal(err)
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	s := &Server{m: &Manager{pg: &db.DB{DB: sqlDB}}, jwtKey: key}
	token, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	var rec *httptest.ResponseRecorder
	logged := captureLog(t, func() { rec = postureGET(s, token) })
	if !strings.Contains(logged, "[target-gate] posture query failed") {
		t.Fatalf("database error was not logged: %q", logged)
	}
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", rec.Header().Get("Cache-Control"))
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if _, ok := body["error"]; !ok {
		t.Fatalf("missing unavailable error: %v", body)
	}
	for _, key := range []string{"ungated_unfinished_tasks", "explicit_opt_out_tasks", "observed_at"} {
		if _, ok := body[key]; ok {
			t.Fatalf("database error exposed %s: %v", key, body)
		}
	}
	if strings.Contains(rec.Body.String(), "database is closed") {
		t.Fatalf("database detail leaked: %s", rec.Body.String())
	}
}

// The returned view is global and is read after every committed gate change.
func TestTargetGatePostureRouteFollowsGatePatch(t *testing.T) {
	g := newGateServer(t)
	baseline, err := g.m.pg.GetTargetGatePosture(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	task := g.newTask(t, db.TaskCreateOptions{})
	check := func(label string, ungated, optedOut int) {
		t.Helper()
		rec := postureGET(g.s, g.token)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status = %d: %s", label, rec.Code, rec.Body.String())
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: Cache-Control = %q", label, rec.Header().Get("Cache-Control"))
		}
		var got db.TargetGatePosture
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.UngatedUnfinishedTasks != ungated || got.ExplicitOptOutTasks != optedOut || got.ObservedAt.IsZero() {
			t.Fatalf("%s: posture = %+v, want counts (%d, %d) and observation time", label, got, ungated, optedOut)
		}
	}
	check("new implicit-off task", baseline.UngatedUnfinishedTasks+1, baseline.ExplicitOptOutTasks)
	if code, body := g.do(t, http.MethodPatch, "/api/tasks/"+task.ID, `{"target_gate":true}`); code != http.StatusOK {
		t.Fatalf("enable gate: %d %v", code, body)
	}
	check("gate on", baseline.UngatedUnfinishedTasks, baseline.ExplicitOptOutTasks)
	if code, body := g.do(t, http.MethodPatch, "/api/tasks/"+task.ID, `{"target_gate":false}`); code != http.StatusOK {
		t.Fatalf("disable gate: %d %v", code, body)
	}
	check("explicit off", baseline.UngatedUnfinishedTasks+1, baseline.ExplicitOptOutTasks+1)
}
