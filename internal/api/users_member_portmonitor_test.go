package api

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/scanner/portmonitor"
)

// The port monitor is a Monitor feature, so members use all of it like the
// admin. This runs through the real router and auth middleware (and, like
// users_member_pages_test.go, sorts after triage_api_test.go because SetupAPI
// starts the process-wide triage worker).
func TestMemberUsesThePortMonitor(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := SetupAPI()

	w := req(t, r, http.MethodPost, "/api/monitor/port-targets", env.member, map[string]any{"target": "example.com", "interval_seconds": 21600})
	if w.Code != http.StatusOK {
		t.Fatalf("member add = %d %s", w.Code, w.Body.String())
	}
	var added struct {
		Target struct {
			ID        int64  `json:"id"`
			CreatedBy string `json:"created_by"`
		} `json:"target"`
	}
	decodeJSON(t, w.Body.Bytes(), &added)
	if added.Target.ID == 0 || added.Target.CreatedBy != "mbr" {
		t.Fatalf("added = %+v", added)
	}
	base := fmt.Sprintf("/api/monitor/port-targets/%d", added.Target.ID)
	t.Cleanup(func() { portmonitor.Forget(added.Target.ID) })

	for _, rt := range []struct{ method, path string }{
		{http.MethodGet, "/api/monitor/port-targets"},
		{http.MethodGet, base + "/ports"},
		{http.MethodPost, base + "/pause"},
		{http.MethodPost, base + "/resume"},
		{http.MethodPost, base + "/scan"},
		{http.MethodDelete, base},
	} {
		if w := req(t, r, rt.method, rt.path, env.member, nil); w.Code != http.StatusOK {
			t.Errorf("member %s %s = %d %s", rt.method, rt.path, w.Code, w.Body.String())
		}
	}
	if w := req(t, r, http.MethodGet, "/api/monitor/port-targets", "", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("anonymous list = %d, want 401", w.Code)
	}
}
