package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// useFakeRetestTarget points the retester at a fake server: it skips the SSRF
// guard (which would refuse loopback) and uses a plain client, so the full
// verdict path runs against a real httptest server.
func useFakeRetestTarget(t *testing.T) {
	t.Helper()
	origV, origC := retestValidateURL, retestClient
	retestValidateURL = func(string) error { return nil }
	retestClient = func() *http.Client { return http.DefaultClient }
	t.Cleanup(func() { retestValidateURL, retestClient = origV, origC })
}

// decideRetestVerdict is the pure core: reproduced>0 is reproducible, a clean
// run with a usable signal and zero reproductions is fixed, everything else is
// cannot_confirm.
func TestDecideRetestVerdict(t *testing.T) {
	sig := retestSignal{Needles: []string{"x"}}
	if v, m := decideRetestVerdict(sig, []retestAttempt{{Matched: true}, {Matched: true}, {}}); v != db.RetestReproducible || m != 2 {
		t.Fatalf("reproducible: %s %d", v, m)
	}
	if v, _ := decideRetestVerdict(sig, []retestAttempt{{}, {}, {}}); v != db.RetestFixed {
		t.Fatalf("fixed: %s", v)
	}
	// A failed replay (error) in the batch means we cannot claim fixed.
	if v, _ := decideRetestVerdict(sig, []retestAttempt{{}, {Error: "dial"}, {}}); v != db.RetestCannotConfirm {
		t.Fatalf("errored batch: %s", v)
	}
	// No usable signal: cannot confirm even on a clean run.
	if v, _ := decideRetestVerdict(retestSignal{}, []retestAttempt{{}, {}}); v != db.RetestCannotConfirm {
		t.Fatalf("no signal: %s", v)
	}
	// Nothing to replay.
	if v, _ := decideRetestVerdict(sig, nil); v != db.RetestCannotConfirm {
		t.Fatalf("no attempts: %s", v)
	}
}

func TestRetestFindingStillReproducible(t *testing.T) {
	withTestDB(t)
	useFakeRetestTarget(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("secret-token-ABC is still exposed"))
	}))
	defer srv.Close()

	ev := fmt.Sprintf(`{"request":"GET / HTTP/1.1","response":"HTTP/1.1 200 OK","extracted":["secret-token-ABC"],"matched_at":%q}`, srv.URL)
	f := &db.Finding{Title: "token leak", Severity: "high", Status: "validated", MatchedAt: srv.URL, Evidence: ev}
	if err := db.CreateFinding(f); err != nil {
		t.Fatal(err)
	}

	rec, out, err := retestFinding(f.ID, 3)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Verdict != db.RetestReproducible || rec.Attempts != 3 || rec.Reproduced != 3 {
		t.Fatalf("verdict=%s attempts=%d reproduced=%d", rec.Verdict, rec.Attempts, rec.Reproduced)
	}
	if out.ReproductionCount != 3 {
		t.Fatalf("reproduction_count = %d, want 3", out.ReproductionCount)
	}
	// Still live: status unchanged, original evidence preserved.
	cur, _ := db.GetFinding(f.ID)
	if cur.Status != "validated" {
		t.Fatalf("status changed on a reproducible finding: %s", cur.Status)
	}
	if cur.Evidence != ev {
		t.Fatalf("original evidence overwritten: %q", cur.Evidence)
	}
}

func TestRetestFindingFixedAutoMoves(t *testing.T) {
	withTestDB(t)
	useFakeRetestTarget(t)
	// The server no longer returns the matched token.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not found"))
	}))
	defer srv.Close()

	ev := fmt.Sprintf(`{"request":"GET / HTTP/1.1","response":"HTTP/1.1 200 OK","extracted":["secret-token-ABC"],"matched_at":%q}`, srv.URL)
	f := &db.Finding{Title: "token leak", Severity: "high", Status: "validated", MatchedAt: srv.URL, Evidence: ev}
	if err := db.CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	rec, out, err := retestFinding(f.ID, 3)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Verdict != db.RetestFixed || rec.Reproduced != 0 {
		t.Fatalf("verdict=%s reproduced=%d, want fixed/0", rec.Verdict, rec.Reproduced)
	}
	if out.Status != "fixed" {
		t.Fatalf("not auto-moved to fixed: status=%s", out.Status)
	}
	// Original evidence preserved; a retest record was appended.
	cur, _ := db.GetFinding(f.ID)
	if cur.Evidence != ev {
		t.Fatalf("original evidence overwritten: %q", cur.Evidence)
	}
	if rows, _ := db.ListFindingRetests(f.ID, 10); len(rows) != 1 {
		t.Fatalf("expected one retest record, got %d", len(rows))
	}
}

// A fixed verdict on an already-filed finding records the retest but does not
// rewrite its status.
func TestRetestFindingFixedKeepsFiledStatus(t *testing.T) {
	withTestDB(t)
	useFakeRetestTarget(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not found"))
	}))
	defer srv.Close()
	ev := fmt.Sprintf(`{"extracted":["gone-token"],"response":"HTTP/1.1 200 OK","matched_at":%q}`, srv.URL)
	f := &db.Finding{Title: "filed bug", Severity: "high", Status: "submitted", MatchedAt: srv.URL, Evidence: ev}
	if err := db.CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	rec, out, err := retestFinding(f.ID, 2)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Verdict != db.RetestFixed {
		t.Fatalf("verdict=%s, want fixed", rec.Verdict)
	}
	if out.Status != "submitted" {
		t.Fatalf("filed status must not change: got %s", out.Status)
	}
}

func TestRetestFindingCannotConfirm(t *testing.T) {
	withTestDB(t)
	useFakeRetestTarget(t)

	// No replayable request and no matched URL -> cannot confirm, no attempts.
	noPoC := &db.Finding{Title: "manual note", Severity: "low", Status: "discovered"}
	if err := db.CreateFinding(noPoC); err != nil {
		t.Fatal(err)
	}
	rec, _, err := retestFinding(noPoC.ID, 3)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Verdict != db.RetestCannotConfirm || rec.Attempts != 0 {
		t.Fatalf("not-replayable: verdict=%s attempts=%d", rec.Verdict, rec.Attempts)
	}

	// Replayable but no signal (no extracted tokens, no stored status) -> cannot
	// confirm even though the server answers.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello"))
	}))
	defer srv.Close()
	noSig := &db.Finding{Title: "no signal", Severity: "low", Status: "discovered",
		MatchedAt: srv.URL, Evidence: `{"request":"GET / HTTP/1.1"}`}
	if err := db.CreateFinding(noSig); err != nil {
		t.Fatal(err)
	}
	rec, _, err = retestFinding(noSig.ID, 2)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Verdict != db.RetestCannotConfirm || rec.Attempts != 2 {
		t.Fatalf("no-signal: verdict=%s attempts=%d", rec.Verdict, rec.Attempts)
	}
}

// The retester replays a POST captured as a curl, matching the stored status.
func TestRetestFindingReplaysCurl(t *testing.T) {
	withTestDB(t)
	useFakeRetestTarget(t)
	var gotMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		w.WriteHeader(201)
	}))
	defer srv.Close()
	curl := fmt.Sprintf("curl -X POST -H 'X-Test: 1' -d 'a=b' %s/do", srv.URL)
	ev := fmt.Sprintf(`{"curl":%q,"response":"HTTP/1.1 201 Created"}`, curl)
	f := &db.Finding{Title: "state change", Severity: "medium", Status: "discovered", MatchedAt: srv.URL + "/do", Evidence: ev}
	if err := db.CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	rec, _, err := retestFinding(f.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if gotMethod != http.MethodPost {
		t.Fatalf("curl method not replayed: server saw %s", gotMethod)
	}
	if rec.Verdict != db.RetestReproducible {
		t.Fatalf("status-signal reproduce: verdict=%s", rec.Verdict)
	}
}

// PoC-gated severity at the create/transition entry points: High/Critical or
// reportable without a PoC is refused; with evidence it is allowed.
func TestPoCGateThroughHandlers(t *testing.T) {
	withTestDB(t)

	// MCP create_finding, critical, no evidence -> blocked.
	if res := mcpCallTool("create_finding", map[string]any{"title": "theoretical crit", "severity": "critical", "host": "x.example.com"}); res["isError"] != true {
		t.Fatalf("critical without a PoC was allowed: %v", res)
	}
	// With captured traffic -> allowed.
	if res := mcpCallTool("create_finding", map[string]any{"title": "crit with poc", "severity": "critical", "host": "x.example.com",
		"request": "GET /x HTTP/1.1", "response": "HTTP/1.1 200 OK\n\nleak"}); res["isError"] == true {
		t.Fatalf("critical with evidence blocked: %v", res)
	}
	// Low with no evidence -> allowed (the gate only bites high/critical/reportable).
	if res := mcpCallTool("create_finding", map[string]any{"title": "low ok", "severity": "low", "host": "x.example.com"}); res["isError"] == true {
		t.Fatalf("low without evidence blocked: %v", res)
	}

	// Marking reportable (validated) without a PoC is refused; with one, allowed.
	noPoC := &db.Finding{Title: "needs poc", Severity: "medium", Status: "discovered"}
	if err := db.CreateFinding(noPoC); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateFindingStatus(noPoC.ID, "validated", "", ""); !errors.Is(err, db.ErrPoCRequired) {
		t.Fatalf("validated without a PoC: %v", err)
	}
	withPoC := &db.Finding{Title: "has poc", Severity: "medium", Status: "discovered", Evidence: `{"request":"GET /"}`}
	if err := db.CreateFinding(withPoC); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateFindingStatus(withPoC.ID, "validated", "", ""); err != nil {
		t.Fatalf("validated with a PoC blocked: %v", err)
	}
	// The blocked-reason is surfaced, not swallowed.
	err := db.UpdateFindingStatus(noPoC.ID, "approved", "", "")
	if err == nil || !strings.Contains(err.Error(), "PoC required") {
		t.Fatalf("reason not surfaced: %v", err)
	}
}

func TestCurlOfAScan(t *testing.T) {
	spec, ok := parseCurl("curl -X 'GET' -d '' -H 'Host: app.example.com' \\\n -H \"X-Test: a b\" 'https://app.example.com/users'")
	if !ok || spec.Method != "GET" || spec.Body != "" || spec.URL != "https://app.example.com/users" || spec.Header.Get("Host") != "app.example.com" || spec.Header.Get("X-Test") != "a b" {
		t.Errorf("%v %+v", ok, spec)
	}
}
