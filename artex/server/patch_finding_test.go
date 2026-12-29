package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// PATCH /api/exploration/findings/{id} must reject an invalid field before it
// writes any field: a 400 that has already committed the status (and queued
// its status-change notification) leaves the caller believing nothing changed.
// The Manager has no database here, so any write panics; a request whose
// severity or report_state is invalid must be answered 400 without reaching it.
func TestPatchFindingValidatesEveryFieldBeforeWriting(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		body string
	}{
		{"valid status, bad severity", `{"status":"confirmed","severity":"bogus"}`},
		{"valid status, bad report_state", `{"status":"confirmed","report_state":"bogus"}`},
		{"valid report_state, bad severity", `{"report_state":"submitted","severity":"bogus"}`},
		{"valid status, NUL in name", `{"status":"confirmed","name":"a\u0000b"}`},
		{"valid severity, NUL in vulnclass", `{"severity":"high","vulnclass":"xss\u0000"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{m: &Manager{}}
			req := httptest.NewRequest(http.MethodPatch, "/api/exploration/findings/7", strings.NewReader(tc.body))
			req.SetPathValue("id", "7")
			rec := httptest.NewRecorder()
			wrote := func() (wrote any) {
				defer func() { wrote = recover() }()
				s.patchFinding(rec, req)
				return nil
			}()
			if wrote != nil {
				t.Fatalf("handler wrote to the database before rejecting the invalid field: %v", fmt.Sprint(wrote))
			}
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status %d, want 400: %s", rec.Code, rec.Body.String())
			}
		})
	}
}

// Malformed requests and single invalid fields stay client errors without
// touching the database.
func TestPatchFindingRequestValidation(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		body string
		want int
	}{
		{"bad json", `{`, http.StatusBadRequest},
		{"nothing to update", `{}`, http.StatusBadRequest},
		{"unknown status", `{"status":"nope"}`, http.StatusBadRequest},
		{"unknown status with valid severity", `{"status":"nope","severity":"high"}`, http.StatusBadRequest},
		{"unknown report_state", `{"report_state":"confirmed"}`, http.StatusBadRequest},
		{"unknown severity", `{"severity":"bogus"}`, http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{m: &Manager{}}
			req := httptest.NewRequest(http.MethodPatch, "/api/exploration/findings/7", strings.NewReader(tc.body))
			req.SetPathValue("id", "7")
			rec := httptest.NewRecorder()
			s.patchFinding(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}

// With a database: a request combining a valid status with an invalid
// severity is rejected without changing the stored status.
func TestPatchFindingBadSeverityLeavesStatusUnchanged(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	var id int64
	if err := m.pg.QueryRow(`INSERT INTO findings(vulnclass,name,severity,status) VALUES ('xss','patch-partial','high','pending') RETURNING id`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.pg.Exec(`DELETE FROM findings WHERE id=$1`, id) }()

	s := &Server{m: m}
	req := httptest.NewRequest(http.MethodPatch, "/api/exploration/findings/x", strings.NewReader(`{"status":"confirmed","severity":"bogus"}`))
	req.SetPathValue("id", strconv.FormatInt(id, 10))
	rec := httptest.NewRecorder()
	s.patchFinding(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400: %s", rec.Code, rec.Body.String())
	}
	f, err := m.pg.GetFinding(id)
	if err != nil || f == nil {
		t.Fatalf("GetFinding: %v %v", f, err)
	}
	if f.Status != "pending" {
		t.Fatalf("request answered 400, but status was changed to %q (want it left at pending)", f.Status)
	}
}
