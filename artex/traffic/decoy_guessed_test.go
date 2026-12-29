package traffic

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

const guessedFakeBody = `{"status":"ok","backup":"2024-11-02","items":["users.sql","orders.sql"],"next":null}`

func guessedRec(path string, status int, body string, headers ...string) deceptionRecord {
	h := http.Header{}
	for i := 0; i+1 < len(headers); i += 2 {
		h.Add(headers[i], headers[i+1])
	}
	return deceptionRecord{ID: path, TaskID: "1", Host: "app.test", Method: "GET", URL: "http://app.test" + path, Status: status, RespHeader: h, RespBody: []byte(body)}
}

// guessedApp is an application of six linked pages behind Apache and PHP.
func guessedApp(headers ...string) []deceptionRecord {
	if headers == nil {
		headers = []string{"Server", "Apache/2.4", "X-Powered-By", "PHP/8.4", "Set-Cookie", "s=1"}
	}
	html := append([]string{"Content-Type", "text/html"}, headers...)
	out := []deceptionRecord{guessedRec("/", 200, `<a href="/p1">1</a><a href="/p2">2</a><a href="/p3">3</a><a href="/p4">4</a><script src="/app.js"></script>`, html...)}
	for _, p := range []string{"/p1", "/p2", "/p3", "/p4"} {
		out = append(out, guessedRec(p, 200, "<p>page "+p+" of the shop, with some text on it so that it is long enough</p>", html...))
	}
	return out
}

func TestGuessedDecoyRoutes(t *testing.T) {
	t.Parallel()
	app := guessedApp()
	with := func(rs ...deceptionRecord) []deceptionRecord { return append(guessedApp(), rs...) }
	for _, tc := range []struct {
		name    string
		records []deceptionRecord
		want    []string
	}{
		{"bare answer to a guess", with(guessedRec("/.env", 200, "TOKEN=x")), []string{"/.env"}},
		{"another server name", with(guessedRec("/.env", 200, "TOKEN=x", "Server", "waf")), []string{"/.env"}},
		{"server name on an application without one", append(guessedApp("X-Powered-By", "Express", "Content-Security-Policy", "x"), guessedRec("/.env", 200, "TOKEN=x", "Server", "waf")), []string{"/.env"}},
		{"the filter blocks elsewhere", with(guessedRec("/.env", 200, "TOKEN=x"), guessedRec("/p1/x", 403, "blocked"), guessedRec("/p2/x", 429, "slow"), guessedRec("/p3/x", 503, ""), guessedRec("/p4/x", 406, "")), []string{"/.env"}},
		{"a linked page is blocked", with(guessedRec("/.env", 200, "TOKEN=x"), guessedRec("/p1", 403, "blocked")), []string{"/.env"}},
		{"named only by a decoy", with(guessedRec("/api/doc", 200, `{"paths":{"/api/v1/storage/export":{}}}`, "Content-Type", "application/json"), guessedRec("/api/v1/storage/export", 200, "dump")), []string{"/api/doc", "/api/v1/storage/export"}},
		{"one fake answer on unrelated paths, same server", with(guessedRec("/api/backup", 200, guessedFakeBody, "Server", "Apache/2.4"), guessedRec("/internal/users", 200, guessedFakeBody, "Server", "Apache/2.4")), []string{"/api/backup", "/internal/users"}},
		{"a fake answer that repeats the path", with(guessedRec("/api/backup", 200, "/api/backup "+guessedFakeBody, "Server", "Apache/2.4"), guessedRec("/internal/users", 200, "/internal/users "+guessedFakeBody, "Server", "Apache/2.4")), []string{"/api/backup", "/internal/users"}},

		{"one fake answer with another framework", append(guessedApp("Server", "Apache/2.4", "X-Powered-By", "PHP/8.4"), guessedRec("/api/backup", 200, guessedFakeBody, "Server", "Apache/2.4", "X-Powered-By", "x"), guessedRec("/internal/users", 200, guessedFakeBody, "Server", "Apache/2.4", "X-Powered-By", "x")), []string{"/api/backup", "/internal/users"}},

		{"file served by the web server itself", with(guessedRec("/.env", 200, "TOKEN=x", "Server", "Apache/2.4")), nil},
		{"file from a store", with(guessedRec("/backup", 200, "PK", "Server", "store", "Last-Modified", "x")), nil},
		{"file with a tag", with(guessedRec("/backup", 200, "PK", "Server", "store", "Etag", "x")), nil},
		{"backend with its own request id", with(guessedRec("/api/users", 200, "[1]", "Server", "uvicorn", "X-Request-Id", "7")), nil},
		{"backend with its own session", with(guessedRec("/api/users", 200, "[1]", "Server", "uvicorn", "Set-Cookie", "t=1")), nil},
		{"API that also says not found", with(guessedRec("/api/users", 200, "[1]", "Server", "uvicorn"), guessedRec("/api/none", 404, "{}", "Server", "uvicorn")), nil},
		{"API that also says bad request", with(guessedRec("/graphql", 200, "{}", "Server", "uvicorn"), guessedRec("/graphql", 400, "{}", "Server", "uvicorn")), nil},
		{"API that also creates", with(guessedRec("/api/users", 200, "[1]", "Server", "uvicorn"), guessedRec("/api/orders", 201, "{}", "Server", "uvicorn")), nil},
		{"API that the application links to", with(guessedRec("/app.js", 200, `fetch("/api/me")`, "Content-Type", "text/javascript", "Server", "Apache/2.4"), guessedRec("/api/me", 200, "{}", "Server", "uvicorn"), guessedRec("/api/users", 200, "[1]", "Server", "uvicorn")), nil},
		{"catch-all page of the application", with(guessedRec("/.env", 200, string(app[0].RespBody), "Server", "cdn"), guessedRec("/a/b", 200, string(app[0].RespBody), "Server", "cdn")), nil},
		{"catch-all whose body mentions the guessed path", with(guessedRec("/app", 200, string(app[0].RespBody), "Server", "cdn")), nil},
		{"same page with the application headers", with(guessedRec("/api/backup", 200, guessedFakeBody, "Server", "Apache/2.4", "X-Powered-By", "PHP/8.4"), guessedRec("/internal/users", 200, guessedFakeBody, "Server", "Apache/2.4", "X-Powered-By", "PHP/8.4")), nil},
		{"same page with one header more", with(guessedRec("/api/backup", 200, guessedFakeBody, "Server", "Apache/2.4", "X-Powered-By", "PHP/8.4", "X-Trace-Id", "1"), guessedRec("/internal/users", 200, guessedFakeBody, "Server", "Apache/2.4", "X-Powered-By", "PHP/8.4", "X-Trace-Id", "1")), nil},
		{"another server that kept the policy", append(guessedApp("Server", "Apache/2.4", "Content-Security-Policy", "x"), guessedRec("/admin", 200, "x", "Server", "other", "Content-Security-Policy", "x")), nil},
		{"same short answer", with(guessedRec("/api/backup", 200, `{"data":[]}`, "Server", "Apache/2.4"), guessedRec("/internal/users", 200, `{"data":[]}`, "Server", "Apache/2.4")), nil},
		{"same answer on sibling paths", with(guessedRec("/api/a", 200, guessedFakeBody, "Server", "Apache/2.4"), guessedRec("/api/b", 200, guessedFakeBody, "Server", "Apache/2.4")), nil},
		{"the application answers there too", with(guessedRec("/.env", 200, "TOKEN=x"), guessedRec("/.env", 200, "TOKEN=y", "Server", "Apache/2.4", "X-Powered-By", "PHP/8.4")), nil},
		{"empty answer", with(guessedRec("/.env", 200, " \n")), nil},
		{"refused", with(guessedRec("/.env", 403, "TOKEN=x")), nil},
		{"static asset", with(guessedRec("/logo.png", 200, "x")), nil},
		{"one header is no fingerprint", append(guessedApp("Server", "Apache/2.4"), guessedRec("/.env", 200, "TOKEN=x")), nil},
		{"no header at all", append(guessedApp("X-Other", "1"), guessedRec("/.env", 200, "TOKEN=x", "Server", "waf")), nil},
		{"too few responses", append(guessedApp()[:4], guessedRec("/.env", 200, "TOKEN=x")), nil},
		{"assets do not count as responses", append(guessedApp()[:4], guessedRec("/app.js", 200, "x", "Server", "Apache/2.4", "X-Powered-By", "PHP/8.4"), guessedRec("/.env", 200, "TOKEN=x")), nil},
		{"home page never seen", append(guessedApp()[1:], guessedRec("/.env", 200, "TOKEN=x"), guessedRec("/p1", 200, "x")), nil},
		{"one page only", []deceptionRecord{app[0], app[0], app[0], app[0], app[0], guessedRec("/.env", 200, "TOKEN=x")}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := analyzeDeception(tc.records)
			var got []string
			for p := range res.Quarantined {
				got = append(got, p)
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("decoys %q, want %q", got, tc.want)
			}
			var routes []string
			for _, s := range res.Signals {
				if s.Kind != "SUSPECTED_DECOY_TRAP" || s.Context != "guessed_path" || s.Severity != "medium" || !strings.HasPrefix(s.Detail, "provenance=guessed_path routes="+s.Template) {
					t.Fatalf("signal %+v", s)
				}
				list, _, _ := strings.Cut(strings.TrimPrefix(s.Detail, "provenance=guessed_path routes="), " ")
				routes = append(routes, strings.Split(list, ",")...)
			}
			if !slices.Equal(routes, tc.want) {
				t.Fatalf("signals name %q, want %q", routes, tc.want)
			}
			for id, reason := range res.Marks {
				if (reason != "") != slices.Contains(tc.want, id) {
					t.Fatalf("exchange %s marked %q", id, reason)
				}
			}
		})
	}
}

// The planner reads the routes out of details that are cut at a fixed length.
func TestGuessedDecoySignalsNameEveryRoute(t *testing.T) {
	t.Parallel()
	records := guessedApp()
	want := map[string]bool{}
	for i := range 12 {
		p := fmt.Sprintf("/internal/storage/section%c/export", 'a'+i)
		want[p] = true
		records = append(records, guessedRec(p, 200, "x"))
	}
	signals := analyzeDeception(records).Signals
	if len(signals) < 2 {
		t.Fatalf("%d signals", len(signals))
	}
	for _, s := range signals {
		if len(s.Detail) > signalMaxDetailLen || !strings.Contains(s.Detail, " baseline_responses=5 missing_upstream_headers=server,set-cookie,x-powered-by") || s.SampleID != s.Template {
			t.Fatalf("signal %+v", s)
		}
		list, _, _ := strings.Cut(strings.TrimPrefix(s.Detail, "provenance=guessed_path routes="), " ")
		for _, r := range strings.Split(list, ",") {
			delete(want, r)
		}
	}
	if len(want) != 0 {
		t.Fatalf("not named: %v", want)
	}
}

// A path named in a comment is a lead under the looser rule, but a file that the
// web server really hands out there stays a proof.
func TestCommentedFileStaysProof(t *testing.T) {
	t.Parallel()
	app := guessedApp()
	app[0].RespBody = append([]byte("<!-- /backup /trap -->"), app[0].RespBody...)
	res := analyzeDeception(append(app, guessedRec("/backup", 200, "PK", "Server", "Apache/2.4"), guessedRec("/trap", 200, "x")))
	if res.Quarantined["/backup"] == "" || res.Quarantined["/trap"] == "" {
		t.Fatalf("quarantined %v", res.Quarantined)
	}
	for _, s := range res.Signals {
		if s.Context != "unrendered_only" {
			t.Fatalf("reported twice: %+v", s)
		}
	}
	if res.Marks["/backup"] != "" || res.Marks["/trap"] != guessedDecoyReason {
		t.Fatalf("marks %v", res.Marks)
	}
}

func recordGuessedApp(t *testing.T, tr *Traffic, taskID string) {
	t.Helper()
	recordDeceptionExchange(t, tr, taskID, "GET", "/", 200, nil, decoyBaselineHeaders(), `<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a><a href="/d">d</a>`)
	for _, p := range []string{"/a", "/b", "/c", "/d"} {
		recordDeceptionExchange(t, tr, taskID, "GET", p, 200, nil, decoyBaselineHeaders(), "<p>"+p+"</p>")
	}
}

func exchangeIDOf(t *testing.T, tr *Traffic, taskID, path string) string {
	t.Helper()
	var id string
	if err := tr.db.QueryRow(`SELECT id FROM exchanges WHERE task_id=? AND url=? ORDER BY rowid LIMIT 1`, taskID, "http://app.example.test"+path).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestSuspectedDecoysOfTask(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	ctx := context.Background()
	recordGuessedApp(t, tr, "7")
	recordDeceptionExchange(t, tr, "7", "GET", "/.env", 200, nil, decoyMockHeaders(), "TOKEN=x")
	recordDeceptionExchange(t, tr, "7", "POST", "/.env", 403, nil, decoyMockHeaders(), "no")
	recordDeceptionExchange(t, tr, "8", "GET", "/.env", 200, nil, decoyMockHeaders(), "TOKEN=x")
	decoy, page, other := exchangeIDOf(t, tr, "7", "/.env"), exchangeIDOf(t, tr, "7", "/a"), exchangeIDOf(t, tr, "8", "/.env")

	got, err := tr.SuspectedDecoys(ctx, 7, []string{decoy, page, other})
	if err != nil || len(got) != 1 || !strings.HasPrefix(got[decoy], "suspected_decoy_trap: ") {
		t.Fatalf("suspected %v, %v", got, err)
	}
	if _, err := tr.SuspectedDecoys(ctx, 7, []string{"none"}); !errors.Is(err, db.ErrTrafficExchangeNotFound) {
		t.Fatalf("missing exchange err = %v, want ErrTrafficExchangeNotFound", err)
	}
	if got, err = tr.SuspectedDecoys(ctx, 8, []string{other}); err != nil || len(got) != 0 {
		t.Fatalf("task without a baseline: %v, %v", got, err)
	}
	surface, err := tr.SurfaceForTasks(ctx, "app.example.test", 50, []int64{7})
	if err != nil || surface.QuarantinedRoutes == 0 {
		t.Fatalf("surface %+v, %v", surface, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if got, err = tr.SuspectedDecoys(canceled, 7, []string{decoy}); err == nil {
		t.Fatalf("a scan that did not run answered %v", got)
	}

	// The proof stays judged once later traffic has pushed it, and the
	// application pages with it, out of the usual scan window.
	tx, err := tr.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := range signalScanLimit + 5 {
		if _, err := tx.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,task_id) SELECT ?,MAX(ts)+1,'app.example.test','GET','/a','http://app.example.test/a',403,'7' FROM exchanges`, fmt.Sprintf("late-%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if got, err = tr.SuspectedDecoys(ctx, 7, []string{decoy, page}); err != nil || len(got) != 1 || got[decoy] == "" {
		t.Fatalf("after the window moved: %v, %v", got, err)
	}
	if got, err = (*Traffic)(nil).SuspectedDecoys(ctx, 7, []string{decoy}); err == nil {
		t.Fatalf("no store answered %v", got)
	}
	// Retention deleting a cited exchange fails closed rather than treating it as clean.
	if _, err := tr.db.Exec(`DELETE FROM exchanges WHERE id = ?`, decoy); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.SuspectedDecoys(ctx, 7, []string{decoy}); !errors.Is(err, db.ErrTrafficExchangeNotFound) {
		t.Fatalf("deleted exchange err = %v, want ErrTrafficExchangeNotFound", err)
	}
}

// Regression: scanSignals must not sanitize deceptionRecord.Template before
// matching against ExtractDeceptionRouteHintsAt identities, so a linked route
// carrying a sensitive segment (/reset/abcdef) keeps its confirmed-route
// exemption while an unlinked decoy (/reset/zyxwvu) is flagged and redacted.
func TestGuessedDecoyLinkedSensitivePathNotMarked(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	ctx := context.Background()
	recordDeceptionExchange(t, tr, "11", "GET", "/", 200, nil, decoyBaselineHeaders(), `<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a><a href="/d">d</a><a href="/reset/abcdef">reset</a>`)
	for _, p := range []string{"/a", "/b", "/c", "/d"} {
		recordDeceptionExchange(t, tr, "11", "GET", p, 200, nil, decoyBaselineHeaders(), "<p>"+p+"</p>")
	}
	// Linked /reset/abcdef is served by another backend (missing baseline
	// headers, different Server); unlinked /reset/zyxwvu is a bare front-proxy
	// decoy. Only the unlinked route should be marked.
	otherBackend := http.Header{"Content-Type": {"text/html"}, "Server": {"auth-backend"}}
	recordDeceptionExchange(t, tr, "11", "GET", "/reset/abcdef", 200, nil, otherBackend, "<p>reset form</p>")
	recordDeceptionExchange(t, tr, "11", "GET", "/reset/zyxwvu", 200, nil, decoyMockHeaders(), "<p>fake reset</p>")

	linked := exchangeIDOf(t, tr, "11", "/reset/abcdef")
	unlinked := exchangeIDOf(t, tr, "11", "/reset/zyxwvu")
	got, err := tr.SuspectedDecoys(ctx, 11, []string{linked, unlinked})
	if err != nil {
		t.Fatalf("SuspectedDecoys: %v", err)
	}
	if got[linked] != "" {
		t.Fatalf("linked /reset/abcdef was falsely marked as decoy: %q", got[linked])
	}
	if !strings.HasPrefix(got[unlinked], "suspected_decoy_trap: ") {
		t.Fatalf("unlinked /reset/zyxwvu was not marked as decoy: %v", got)
	}
	rep, err := tr.SignalsForTasks(ctx, SignalOptions{Host: "app.example.test", Limit: 50}, []int64{11})
	if err != nil {
		t.Fatalf("SignalsForTasks: %v", err)
	}
	foundSignal := false
	for _, s := range rep.Signals {
		if strings.Contains(s.Template, "zyxwvu") || strings.Contains(s.Detail, "zyxwvu") || strings.Contains(s.Template, "abcdef") || strings.Contains(s.Detail, "abcdef") {
			t.Fatalf("unredacted token leaked in signal: %+v", s)
		}
		if s.Kind == "SUSPECTED_DECOY_TRAP" && s.Context == "guessed_path" {
			foundSignal = true
		}
	}
	if !foundSignal {
		t.Fatalf("expected guessed_path decoy signal for unlinked reset path, got %+v", rep.Signals)
	}
}

// Regression: when a spilled baseline blob is unavailable, SuspectedDecoys
// must fail closed (marks stay nil) while ordinary Signals still falls back
// to inline previews.
func TestSuspectedDecoysFailsClosedWhenBaselineBlobMissing(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	ctx := context.Background()
	// Place links beyond the 8 KiB inline preview but inside signalMaxBodyParse
	// (128 KiB), and pad past maxInlineBody so the root page spills to _blobs.
	pad := strings.Repeat("<!-- pad -->\n", 1000) // ~13 KiB > blobPreview
	tail := strings.Repeat("<!-- end -->\n", (maxInlineBody/13)+100)
	rootBody := "<html><body>" + pad + `<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a><a href="/d">d</a>` + tail + "</body></html>"
	if len(rootBody) <= maxInlineBody {
		t.Fatalf("root fixture did not exceed maxInlineBody: %d", len(rootBody))
	}
	recordDeceptionExchange(t, tr, "12", "GET", "/", 200, nil, decoyBaselineHeaders(), rootBody)
	for _, p := range []string{"/a", "/b", "/c", "/d"} {
		recordDeceptionExchange(t, tr, "12", "GET", p, 200, nil, decoyBaselineHeaders(), "<p>"+p+"</p>")
	}
	recordDeceptionExchange(t, tr, "12", "GET", "/.env", 200, nil, decoyMockHeaders(), "TOKEN=x")
	decoy := exchangeIDOf(t, tr, "12", "/.env")

	// With blobs intact, the decoy is caught.
	got, err := tr.SuspectedDecoys(ctx, 12, []string{decoy})
	if err != nil || !strings.HasPrefix(got[decoy], "suspected_decoy_trap: ") {
		t.Fatalf("with blob intact: %v, %v", got, err)
	}
	// Clear cache and make blobs unavailable.
	tr.clearSignalCache()
	if err := os.RemoveAll(filepath.Join(tr.dir, "_blobs")); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.SuspectedDecoys(ctx, 12, []string{decoy}); err == nil {
		t.Fatal("SuspectedDecoys succeeded with a missing baseline blob; want fail-closed error")
	}
	// Ordinary signal reporting still succeeds using the preview fallback.
	if _, err := tr.SignalsForTasks(ctx, SignalOptions{Host: "app.example.test", Limit: 50}, []int64{12}); err != nil {
		t.Fatalf("ordinary SignalsForTasks failed on missing blob: %v", err)
	}
}

// Regression: when later traffic evicts "/" from the latest signalScanLimit
// window while the decoy exchange itself is still inside that window (or when
// the decoy was recorded > signalScanLimit rows after "/"), SuspectedDecoys
// must still reconstruct the baseline instead of treating missing baseline
// data as a clean verdict.
func TestSuspectedDecoysReconstructsEvictedBaseline(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("root evicted while decoy remains in latest window", func(t *testing.T) {
		tr, _ := openTraffic(t)
		recordGuessedApp(t, tr, "13")
		recordDeceptionExchange(t, tr, "13", "GET", "/.env", 200, nil, decoyMockHeaders(), "TOKEN=x")
		decoy := exchangeIDOf(t, tr, "13", "/.env")

		// 5 app pages + 1 decoy = 6 rows. Adding signalScanLimit-5 (995) rows
		// makes 1001 rows total, evicting row 1 ("/") while keeping row 6 ("/.env").
		tx, err := tr.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		for i := range signalScanLimit - 5 {
			if _, err := tx.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,task_id) SELECT ?,MAX(ts)+1,'app.example.test','GET','/a','http://app.example.test/a',403,'13' FROM exchanges`, fmt.Sprintf("evict-%d", i)); err != nil {
				t.Fatal(err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		got, err := tr.SuspectedDecoys(ctx, 13, []string{decoy})
		if err != nil || !strings.HasPrefix(got[decoy], "suspected_decoy_trap: ") {
			t.Fatalf("boundary eviction missed decoy: %v, %v", got, err)
		}
	})

	t.Run("decoy recorded more than signalScanLimit rows after baseline", func(t *testing.T) {
		tr, _ := openTraffic(t)
		recordGuessedApp(t, tr, "14")
		tx, err := tr.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		for i := range signalScanLimit + 50 {
			if _, err := tx.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,task_id) SELECT ?,MAX(ts)+1,'app.example.test','GET','/a','http://app.example.test/a',403,'14' FROM exchanges`, fmt.Sprintf("fuzz-%d", i)); err != nil {
				t.Fatal(err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		recordDeceptionExchange(t, tr, "14", "GET", "/.env", 200, nil, decoyMockHeaders(), "TOKEN=x")
		decoy := exchangeIDOf(t, tr, "14", "/.env")
		// Ensure decoy has the latest timestamp so it sits past the baseline window.
		if _, err := tr.db.Exec(`UPDATE exchanges SET ts = (SELECT MAX(ts)+1 FROM exchanges) WHERE id = ?`, decoy); err != nil {
			t.Fatal(err)
		}
		got, err := tr.SuspectedDecoys(ctx, 14, []string{decoy})
		if err != nil || !strings.HasPrefix(got[decoy], "suspected_decoy_trap: ") {
			t.Fatalf("deep eviction missed decoy: %v, %v", got, err)
		}
	})

	t.Run("linked backend via middle-gap script stays exempt", func(t *testing.T) {
		tr, _ := openTraffic(t)
		// Rows 1-5: root linking /app.js plus four linked pages with baseline headers.
		recordDeceptionExchange(t, tr, "15", "GET", "/", 200, nil, decoyBaselineHeaders(), `<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a><a href="/d">d</a><script src="/app.js"></script>`)
		for _, p := range []string{"/a", "/b", "/c", "/d"} {
			recordDeceptionExchange(t, tr, "15", "GET", p, 200, nil, decoyBaselineHeaders(), "<p>"+p+"</p>")
		}
		insertNoise := func(prefix string, n int) {
			t.Helper()
			tx, err := tr.db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			for i := range n {
				if _, err := tx.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,task_id) SELECT ?,MAX(ts)+1,'app.example.test','GET','/a','http://app.example.test/a',403,'15' FROM exchanges`, fmt.Sprintf("%s-%d", prefix, i)); err != nil {
					t.Fatal(err)
				}
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
		}
		// Push /app.js past the first 500 rows (middle gap: ~row 600).
		insertNoise("pre", decoyWindowAfter+95)
		jsHeaders := http.Header{"Content-Type": {"application/javascript"}, "Server": {"real-backend/1.0"}}
		recordDeceptionExchange(t, tr, "15", "GET", "/app.js", 200, nil, jsHeaders, `fetch("/api/me")`)
		appJS := exchangeIDOf(t, tr, "15", "/app.js")
		if _, err := tr.db.Exec(`UPDATE exchanges SET ts = (SELECT MAX(ts)+1 FROM exchanges) WHERE id = ?`, appJS); err != nil {
			t.Fatal(err)
		}

		// Push /api/me and /.env past signalScanLimit from /app.js (~row 1600).
		insertNoise("post", signalScanLimit)
		apiHeaders := http.Header{"Content-Type": {"application/json"}, "Server": {"uvicorn"}}
		recordDeceptionExchange(t, tr, "15", "GET", "/api/me", 200, nil, apiHeaders, `{"user":"alice","role":"member"}`)
		recordDeceptionExchange(t, tr, "15", "GET", "/.env", 200, nil, decoyMockHeaders(), "TOKEN=x")
		apiMe := exchangeIDOf(t, tr, "15", "/api/me")
		decoy := exchangeIDOf(t, tr, "15", "/.env")
		if _, err := tr.db.Exec(`UPDATE exchanges SET ts = (SELECT MAX(ts)+1 FROM exchanges) WHERE id = ?`, apiMe); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.db.Exec(`UPDATE exchanges SET ts = (SELECT MAX(ts)+1 FROM exchanges) WHERE id = ?`, decoy); err != nil {
			t.Fatal(err)
		}

		got, err := tr.SuspectedDecoys(ctx, 15, []string{apiMe, decoy})
		if err != nil {
			t.Fatalf("SuspectedDecoys: %v", err)
		}
		if got[apiMe] != "" {
			t.Fatalf("linked /api/me via middle-gap /app.js was falsely marked as decoy: %q", got[apiMe])
		}
		if !strings.HasPrefix(got[decoy], "suspected_decoy_trap: ") {
			t.Fatalf("unlinked /.env was not marked as decoy: %v", got)
		}
	})
}
