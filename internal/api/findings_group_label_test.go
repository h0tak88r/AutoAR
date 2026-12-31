package api

import (
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func TestFindingLabelLikeSettlesGroup(t *testing.T) {
	withTestDB(t)
	mk := func(title, host, tpl, scanID, fkey, matched, status, ref string) *db.Finding {
		f := &db.Finding{
			Title: title, Host: host, Severity: "medium", Source: "scan:" + scanID,
			Status: status, ReportRef: ref, FKey: fkey, ScanID: scanID,
			Module: "nuclei", TemplateID: tpl, MatchedAt: matched,
		}
		if err := db.CreateFinding(f); err != nil {
			t.Fatal(err)
		}
		return f
	}
	seed := mk("Exposed .git config", "app.acme.test", "git-config", "scan-9", "k-seed", "https://app.acme.test/.git/config", "discovered", "")
	if err := db.UpdateFindingStatus(seed.ID, "rejected", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := db.SetFindingVerdict(seed, "false_positive"); err != nil {
		t.Fatal(err)
	}
	hits := []*db.Finding{
		mk("Exposed .git config", "app.acme.test", "git-config", "scan-9", "k-hit-1", "https://app.acme.test/.git/config?x=1", "discovered", ""),
		mk("Exposed .git config", "APP.ACME.TEST", "GIT-CONFIG", "scan-9", "k-hit-2", "https://app.acme.test/.git/HEAD", "discovered", ""),
		mk("Exposed .git config", "app.acme.test", "git-config", "scan-9", "k-hit-3", "https://app.acme.test/.git/index", "discovered", ""),
	}
	otherHost := mk("Exposed .git config", "other.acme.test", "git-config", "scan-9", "k-other-host", "https://other.acme.test/.git/config", "discovered", "")
	otherTpl := mk("Exposed .git config", "app.acme.test", "exposed-env", "scan-9", "k-other-tpl", "https://app.acme.test/.env", "discovered", "")
	reported := mk("Exposed .git config", "app.acme.test", "git-config", "scan-9", "k-reported", "https://app.acme.test/.git/config#r", "submitted", "H1-42")
	judged := mk("Exposed .git config", "app.acme.test", "git-config", "scan-9", "k-judged", "https://app.acme.test/.git/config#j", "discovered", "")
	if err := db.SetFindingVerdict(judged, "true_positive"); err != nil {
		t.Fatal(err)
	}

	msg := mcpOK(t, mcpCallTool("set_finding_label", map[string]any{"like": float64(seed.ID), "label": "not_reportable"}))
	if !strings.Contains(msg, "3 finding(s) set to not_reportable") {
		t.Fatalf("message = %q", msg)
	}
	for _, f := range hits {
		g, err := db.GetFinding(f.ID)
		if err != nil {
			t.Fatal(err)
		}
		if g.Status != "rejected" || g.AI == nil || g.AI.HumanVerdict != "false_positive" {
			t.Fatalf("finding %d: status=%s ai=%+v", f.ID, g.Status, g.AI)
		}
	}
	for _, f := range []*db.Finding{otherHost, otherTpl, reported} {
		g, err := db.GetFinding(f.ID)
		if err != nil {
			t.Fatal(err)
		}
		if g.Status != f.Status {
			t.Fatalf("finding %d changed: %s -> %s", f.ID, f.Status, g.Status)
		}
	}
	g, err := db.GetFinding(judged.ID)
	if err != nil {
		t.Fatal(err)
	}
	if g.Status != "discovered" || g.AI == nil || g.AI.HumanVerdict != "true_positive" {
		t.Fatalf("judged finding changed: status=%s ai=%+v", g.Status, g.AI)
	}
	msg = mcpOK(t, mcpCallTool("set_finding_label", map[string]any{"like": float64(seed.ID), "label": "not_reportable"}))
	if !strings.Contains(msg, "0 finding(s) set to not_reportable") {
		t.Fatalf("second message = %q", msg)
	}
}

func TestFindingLabelLikeRespectsPrivateScans(t *testing.T) {
	setupUsersTestDB(t)
	mk := func(scanID, fkey, matched string) *db.Finding {
		f := &db.Finding{
			Title: "Exposed .git config", Host: "app.acme.test", Severity: "medium",
			Source: "scan:" + scanID, Status: "discovered", FKey: fkey,
			ScanID: scanID, Module: "nuclei", TemplateID: "git-config", MatchedAt: matched,
		}
		if err := db.CreateFinding(f); err != nil {
			t.Fatal(err)
		}
		return f
	}
	sh1 := mk("scan-shared", "k-shared-1", "https://app.acme.test/.git/config")
	sh2 := mk("scan-shared", "k-shared-2", "https://app.acme.test/.git/HEAD")
	priv := mk("scan-private", "k-private", "https://app.acme.test/.git/index")
	if err := db.SetScanPrivate("scan-private", "adm", true); err != nil {
		t.Fatal(err)
	}
	res := mcpCallToolRole(mcpRoleMember, "set_finding_label", map[string]any{"like": float64(priv.ID), "label": "not_reportable"})
	if res["isError"] != true {
		t.Fatalf("member like private: %v", res)
	}
	msg := mcpOK(t, mcpCallToolRole(mcpRoleMember, "set_finding_label", map[string]any{"like": float64(sh1.ID), "label": "not_reportable"}))
	if !strings.Contains(msg, "2 finding(s) set to not_reportable") {
		t.Fatalf("message = %q", msg)
	}
	for _, f := range []*db.Finding{sh1, sh2} {
		g, err := db.GetFinding(f.ID)
		if err != nil {
			t.Fatal(err)
		}
		if g.Status != "rejected" {
			t.Fatalf("shared finding %d: status=%s", f.ID, g.Status)
		}
	}
	g, err := db.GetFinding(priv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if g.Status != "discovered" || (g.AI != nil && g.AI.HumanVerdict != "") {
		t.Fatalf("private finding changed: status=%s ai=%+v", g.Status, g.AI)
	}
}

func TestScanHitInheritsGroupFalsePositive(t *testing.T) {
	withTestDB(t)
	mk := func(scanID, host, tpl, fkey, matched string) *db.Finding {
		return &db.Finding{
			Title: "Exposed .git config", Host: host, Severity: "medium",
			Source: "scan:" + scanID, Status: "discovered", FKey: fkey,
			ScanID: scanID, Module: "nuclei", TemplateID: tpl, MatchedAt: matched,
		}
	}
	reject := func(path string) {
		t.Helper()
		f := mk("scan-7", "app.acme.test", "git-config", "k-"+path, "https://app.acme.test/"+path)
		if created, err := db.RecordScanFinding(f); err != nil || !created {
			t.Fatalf("%s: created=%v err=%v", path, created, err)
		}
		if g, err := db.GetFinding(f.ID); err != nil || g.Status != "discovered" {
			t.Fatalf("%s was rejected by itself: %+v %v", path, g, err)
		}
		if err := db.UpdateFindingStatus(f.ID, "rejected", "", ""); err != nil {
			t.Fatal(err)
		}
		if err := db.SetFindingVerdict(f, "false_positive"); err != nil {
			t.Fatal(err)
		}
	}
	// One false positive says nothing about the next path, five of them do.
	for _, path := range []string{"a", "b", "c", "d", "e"} {
		reject(path)
	}

	later := mk("scan-7", "app.acme.test", "git-config", "k-later", "https://app.acme.test/.git/HEAD")
	created, err := db.RecordScanFinding(later)
	if err != nil || !created || later.ID == 0 {
		t.Fatalf("later hit: created=%v id=%d err=%v", created, later.ID, err)
	}
	g, err := db.GetFinding(later.ID)
	if err != nil {
		t.Fatal(err)
	}
	if g.Status != "rejected" || g.AI == nil || g.AI.HumanVerdict != "false_positive" {
		t.Fatalf("later hit: status=%s ai=%+v", g.Status, g.AI)
	}

	otherHost := mk("scan-7", "other.acme.test", "git-config", "k-other-host", "https://other.acme.test/.git/config")
	created, err = db.RecordScanFinding(otherHost)
	if err != nil || !created {
		t.Fatalf("other host: created=%v err=%v", created, err)
	}
	g, err = db.GetFinding(otherHost.ID)
	if err != nil {
		t.Fatal(err)
	}
	if g.Status != "discovered" || (g.AI != nil && g.AI.HumanVerdict != "") {
		t.Fatalf("other host changed: status=%s ai=%+v", g.Status, g.AI)
	}

	otherScan := mk("scan-8", "app.acme.test", "git-config", "k-other-scan", "https://app.acme.test/.git/config")
	created, err = db.RecordScanFinding(otherScan)
	if err != nil || !created {
		t.Fatalf("other scan: created=%v err=%v", created, err)
	}
	g, err = db.GetFinding(otherScan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if g.Status != "discovered" || (g.AI != nil && g.AI.HumanVerdict != "") {
		t.Fatalf("other scan changed: status=%s ai=%+v", g.Status, g.AI)
	}

	// One hit of the group that is a bug keeps the next ones in the list.
	for _, k := range []string{"1", "2", "3", "4", "5", "6"} {
		f := mk("scan-9", "shop.acme.test", "git-config", "k-shop-"+k, "https://shop.acme.test/"+k)
		if _, err := db.RecordScanFinding(f); err != nil {
			t.Fatal(err)
		}
		verdict := "false_positive"
		if k == "1" {
			verdict = "true_positive"
		}
		if err := db.SetFindingVerdict(f, verdict); err != nil {
			t.Fatal(err)
		}
	}
	next := mk("scan-9", "shop.acme.test", "git-config", "k-shop-next", "https://shop.acme.test/next")
	if _, err := db.RecordScanFinding(next); err != nil {
		t.Fatal(err)
	}
	if g, err := db.GetFinding(next.ID); err != nil || g.Status != "discovered" {
		t.Fatalf("next to a bug: %+v %v", g, err)
	}
}
