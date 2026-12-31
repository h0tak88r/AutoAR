package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

// The task report summarises the task's own assets, not every asset in the
// shared library.
func TestReportCountsOnlyTheTaskAssets(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	mine, err := m.CreateTask("report mine", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	other, err := m.CreateTask("report other", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	mineID, _ := strconv.ParseInt(mine.ID, 10, 64)
	otherID, _ := strconv.ParseInt(other.ID, 10, 64)
	defer func() {
		_ = m.pg.DeleteTask(mineID)
		_ = m.pg.DeleteTask(otherID)
	}()

	stamp := time.Now().UnixNano()
	var ids []int64
	for i, taskID := range []int64{mineID, otherID, otherID} {
		root := fmt.Sprintf("r%d-%d.invalid", stamp, i)
		var id int64
		if err := m.pg.QueryRow(`INSERT INTO assets(type,domain,root_domain,task_ids)
			VALUES ('subdomain',$1,$2,ARRAY[$3]::bigint[]) RETURNING id`, "a."+root, root, taskID).Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	defer func() { _, _ = m.pg.Exec(`DELETE FROM assets WHERE id=ANY($1::bigint[])`, ids) }()

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopTestServer(t, s, cancel)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/report?task="+mine.ID, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("report status=%d body=%s", rec.Code, rec.Body.String())
	}
	var line string
	for l := range strings.SplitSeq(rec.Body.String(), "\n") {
		if strings.HasPrefix(l, "- Assets: ") {
			line = l
		}
	}
	if line != "- Assets: subdomain 1" {
		t.Fatalf("summary line %q, want %q", line, "- Assets: subdomain 1")
	}
}

// Verifies paged finding accumulation past 1,000 records keeps the full total and
// retains the oldest critical finding in the rendered Markdown report.
func TestReportMarkdownWithPagedThousandPlusFindings(t *testing.T) {
	t.Parallel()
	const total = 1001
	const pageSize = 1000
	nodes := make([]*db.Node, 0, total)
	for id := int64(total); id >= 1; id-- {
		severity := "low"
		name := fmt.Sprintf("low-%d", id)
		if id == 1 {
			severity = "critical"
			name = "oldest-critical-auth-bypass"
		}
		payload := fmt.Sprintf(`{"vulnclass":"cwe-287","name":%q,"severity":%q,"summary":"finding %d"}`, name, severity, id)
		nodes = append(nodes, &db.Node{ID: id, Kind: db.KindFinding, Payload: []byte(payload)})
	}

	findings, err := db.CollectKindPages(func(before int64) ([]*db.Node, bool, error) {
		var page []*db.Node
		for _, n := range nodes {
			if before <= 0 || n.ID < before {
				page = append(page, n)
				if len(page) == pageSize {
					return page, n.ID > 1, nil
				}
			}
		}
		return page, false, nil
	})
	if err != nil {
		t.Fatalf("CollectKindPages: %v", err)
	}
	md := report.Markdown(report.Input{
		Title:       "paged findings",
		Goal:        "goal",
		GeneratedAt: time.Unix(0, 0).UTC(),
		Findings:    findings,
		Quality:     map[int64]db.FindingQuality{},
	})
	if !strings.Contains(md, "- Confirmed findings: **1001**") {
		t.Fatalf("summary missing total 1001 in report")
	}
	if !strings.Contains(md, "### 1. [CRITICAL] oldest-critical-auth-bypass") {
		t.Fatalf("oldest critical finding missing from report")
	}
}

// Regression test for #745: /api/report must include every finding when a task has
// more than 1,000 findings, keeping both the full count and the oldest finding.
func TestReportIncludesMoreThanThousandFindings(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	task, err := m.CreateTask("many findings report", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()

	if _, err := task.Store.AddNode(db.KindFinding, map[string]any{
		"vulnclass": "cwe-287",
		"name":      "oldest-critical-finding",
		"severity":  "critical",
		"summary":   "oldest critical issue",
	}, 0, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	for i := range 1000 {
		if _, err := task.Store.AddNode(db.KindFinding, map[string]any{
			"vulnclass": "cwe-200",
			"name":      fmt.Sprintf("newer-low-%d", i),
			"severity":  "low",
			"summary":   "newer low issue",
		}, 0, "confirmed", "worker", nil); err != nil {
			t.Fatal(err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopTestServer(t, s, cancel)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/report?task="+task.ID, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("report status=%d body=%s", rec.Code, rec.Body.String())
	}
	md := rec.Body.String()
	if !strings.Contains(md, "- Confirmed findings: **1001**") {
		t.Fatalf("summary missing Confirmed findings: **1001**")
	}
	if !strings.Contains(md, "oldest-critical-finding") {
		t.Fatalf("oldest critical finding was dropped from report")
	}
}
