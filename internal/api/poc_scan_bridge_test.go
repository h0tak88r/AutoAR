package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestPdcpTemplateMentionsCVE(t *testing.T) {
	base := pdcpTemplate{ID: "x", Name: "Nothing here"}
	if pdcpTemplateMentionsCVE(base, "CVE-2026-106610") {
		t.Error("no reference must not match")
	}
	byID := base
	byID.ID = "CVE-2026-106610"
	if !pdcpTemplateMentionsCVE(byID, "CVE-2026-106610") {
		t.Error("id match failed")
	}
	byDraftID := base
	byDraftID.TemplateID = "cve-2026-106610-draft"
	if !pdcpTemplateMentionsCVE(byDraftID, "CVE-2026-106610") {
		t.Error("template_id -draft match failed")
	}
	byName := base
	byName.Name = "miniOrange OTP < 5.5.7 - ATO (CVE-2026-106610)"
	if !pdcpTemplateMentionsCVE(byName, "CVE-2026-106610") {
		t.Error("name substring match failed")
	}
	byTag := base
	byTag.Tags = []string{"cve", "cve-2026-106610", "wordpress"}
	if !pdcpTemplateMentionsCVE(byTag, "CVE-2026-106610") {
		t.Error("tag match failed")
	}
	byClass := base
	byClass.Class.CVEs = []string{"CVE-2026-106610"}
	if !pdcpTemplateMentionsCVE(byClass, "CVE-2026-106610") {
		t.Error("classification match failed")
	}
	// The classic false-positive shape: a different CVE id sharing the prefix.
	near := base
	near.Name = "CVE-2026-10661 unrelated"
	if pdcpTemplateMentionsCVE(near, "CVE-2026-106610") {
		t.Error("shorter cve id must not substring-match a longer one")
	}
}

func TestPdcpSearchByCVEClientFilter(t *testing.T) {
	mk := func(i int, id string) map[string]any {
		return map[string]any{
			"id":         id,
			"name":       "name " + id,
			"created_at": time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC).Add(-time.Duration(i) * time.Hour).Format(time.RFC3339),
		}
	}
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		off := 0
		fmt.Sscanf(r.URL.Query().Get("offset"), "%d", &off)
		calls++
		var res []map[string]any
		for i := off; i < off+nucleiWatchPageSize; i++ {
			if i == off+1 {
				res = append(res, mk(i, "CVE-2026-106610")) // the match, one page in
			} else {
				res = append(res, mk(i, fmt.Sprintf("other-%d", i)))
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": res})
	}))
	defer srv.Close()
	saved := nucleiWatchSearchEndpoint
	nucleiWatchSearchEndpoint = srv.URL
	defer func() { nucleiWatchSearchEndpoint = saved }()

	got, err := pdcpSearchByCVE("CVE-2026-106610", false)
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if len(got) != 1 || got[0].ID != "CVE-2026-106610" {
		t.Fatalf("client filter returned %v; want exactly the CVE template", got)
	}
	if calls != pocScanSearchWindowPages {
		t.Fatalf("paged %d calls; want the full %d-page window", calls, pocScanSearchWindowPages)
	}

	// Window exhausted with no hit: empty result, no error — and the window
	// fetched a moment ago is reused, not paged again.
	calls = 0
	got, err = pdcpSearchByCVE("CVE-2026-999999", false)
	if err != nil || len(got) != 0 {
		t.Fatalf("no-match search = (%v, %v); want empty, nil", got, err)
	}
	if calls != 0 {
		t.Fatalf("second lookup paged PDCP %d times; the 10-minute window cache should serve it", calls)
	}
	// A request for raw bodies is not served from a body-less window.
	if _, err := pdcpSearchByCVE("CVE-2026-106610", true); err != nil || calls != pocScanSearchWindowPages {
		t.Fatalf("withRaw after a body-less window: calls=%d err=%v", calls, err)
	}
}
