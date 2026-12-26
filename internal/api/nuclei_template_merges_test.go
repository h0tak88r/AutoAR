package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// fakeTplRepo is nuclei-templates on GitHub: the commits of its list of
// additions, and the files as they are now.
type fakeTplRepo struct {
	sync.Mutex
	prefix  string
	commits []fakeTplCommit // oldest first
	files   map[string]string
	down    bool
	lists   int // how often a list was read
}

type fakeTplCommit struct {
	at   time.Time
	list []string
}

// withTplRepo serves an empty nuclei-templates instead of the real one.
func withTplRepo(t *testing.T) *fakeTplRepo {
	t.Helper()
	f := &fakeTplRepo{files: map[string]string{}, prefix: strconv.FormatInt(time.Now().UnixNano(), 36)}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	raw, api, wait := nucleiTplRawBase, nucleiTplRepoAPI, cveRadarGHBackoffUntil.Load()
	t.Cleanup(func() { nucleiTplRawBase, nucleiTplRepoAPI = raw, api; cveRadarGHBackoffUntil.Store(wait) })
	nucleiTplRawBase, nucleiTplRepoAPI = srv.URL+"/raw/main", srv.URL+"/repo"
	cveRadarGHBackoffUntil.Store(0)
	return f
}

func (f *fakeTplRepo) sha(i int) string { return fmt.Sprintf("%s-%d", f.prefix, i) }

func (f *fakeTplRepo) serve(w http.ResponseWriter, r *http.Request) {
	f.Lock()
	defer f.Unlock()
	if f.down {
		http.Error(w, "down", http.StatusBadGateway)
		return
	}
	if r.URL.Path == "/repo/commits" && r.URL.Query().Get("path") == ".new-additions" {
		since, _ := time.Parse(time.RFC3339, r.URL.Query().Get("since"))
		out := []any{}
		for i := len(f.commits) - 1; i >= 0; i-- {
			if at := f.commits[i].at; !at.Before(since) {
				out = append(out, map[string]any{"sha": f.sha(i), "parents": []any{map[string]any{"sha": f.sha(i - 1)}},
					"commit": map[string]any{"committer": map[string]any{"date": at.UTC().Format(time.RFC3339)}}})
			}
		}
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		from := min(100*(max(page, 1)-1), len(out))
		_ = json.NewEncoder(w).Encode(out[from:min(from+100, len(out))])
		return
	}
	commit, file, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/raw/"), "/")
	i, err := strconv.Atoi(strings.TrimPrefix(commit, f.prefix+"-"))
	if err != nil || i >= len(f.commits) {
		http.NotFound(w, r)
		return
	}
	if file == ".new-additions" {
		f.lists++
		if i >= 0 {
			fmt.Fprintln(w, strings.Join(f.commits[i].list, "\n"))
		}
		return
	}
	if raw, ok := f.files[file]; ok {
		fmt.Fprint(w, raw)
		return
	}
	http.NotFound(w, r)
}

// merge adds a template to the main branch.
func (f *fakeTplRepo) merge(at time.Time, path, severity string) {
	f.Lock()
	defer f.Unlock()
	id := strings.TrimSuffix(path[strings.LastIndex(path, "/")+1:], ".yaml")
	f.files[path] = fmt.Sprintf("id: %s\ninfo:\n  name: Example %s\n  severity: %s\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n", id, id, severity)
	var list []string
	if n := len(f.commits); n > 0 {
		list = slices.Clone(f.commits[n-1].list)
	}
	list = append(list, path)
	slices.Sort(list)
	f.commits = append(f.commits, fakeTplCommit{at, list})
}

// release empties the list of additions.
func (f *fakeTplRepo) release(at time.Time) {
	f.Lock()
	defer f.Unlock()
	f.commits = append(f.commits, fakeTplCommit{at: at})
}

// catchDiscord records what goes to Discord.
func catchDiscord(t *testing.T) func() []string {
	t.Helper()
	var mu sync.Mutex
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		got = append(got, string(b))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("MONITOR_WEBHOOK_URL", srv.URL)
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(got)
	}
}

// startWatch prepares a watch that has run before and did its one-time catch-ups.
func startWatch(t *testing.T, watermark time.Time, seen ...string) {
	t.Helper()
	t.Setenv("NUCLEI_TEMPLATE_AUTORUN", "")
	t.Setenv("NUCLEI_TEMPLATE_IGNORE", "")
	t.Setenv("CVE_SCAN_APPROVAL", "")
	t.Setenv("RACE_PASS", "off")
	for k, v := range map[string]string{
		nucleiWatchWatermarkKey: watermark.UTC().Format(time.RFC3339), nucleiWatchSeenKey: strings.Join(seen, ","),
		nucleiWatchCatchupKey: "1", nucleiWatchEarlyCatchupKey: "1",
	} {
		if err := db.SetSetting(k, v); err != nil {
			t.Fatal(err)
		}
	}
}

func pdcpDoc(id, severity string, created time.Time, draft bool) map[string]any {
	return map[string]any{"id": id, "name": "Example " + id, "severity": severity, "created_at": created.UTC().Format(time.RFC3339),
		"uri": "http/" + id + ".yaml", "is_draft": draft, "raw": strings.Replace(safeHTTPTemplate, "CVE-2026-1111", id, 1)}
}

// A template the watch announced as a pull request is merged: the index keeps its
// old date, or does not know yet. It is announced as merged and runs, once.
func TestNucleiWatchRunsADraftOnceItIsMerged(t *testing.T) {
	withTestDB(t)
	repo, told := withTplRepo(t), catchDiscord(t)
	now := time.Now()
	draft := pdcpDoc("tpl-was-pr", "high", now.Add(-3*24*time.Hour), true)
	docs := []map[string]any{pdcpDoc("tpl-last", "high", now.Add(-37*time.Hour), false), draft}
	swept := withPDCPDocs(t, docs)
	startWatch(t, now.Add(-37*time.Hour), "tpl-last", "tpl-last#draft", "tpl-was-pr#draft", "tpl-low#draft", "tpl-ran", "tpl-ran#draft")

	repo.merge(now.Add(-8*24*time.Hour), "http/tpl-old.yaml", "high")   // before the first look
	repo.merge(now.Add(-40*time.Hour), "http/tpl-ran.yaml", "high")     // the index showed it as merged
	repo.merge(now.Add(-19*time.Hour), "http/tpl-was-pr.yaml", "high")  // seen as a pull request
	repo.release(now.Add(-18*time.Hour - 30*time.Minute))               // the list starts again
	repo.merge(now.Add(-18*time.Hour), "http/tpl-low.yaml", "low")      // below medium: Tasks
	repo.merge(now.Add(-17*time.Hour), "http/tpl-new.yaml", "critical") // never seen
	repo.merge(now.Add(-16*time.Hour), "http/tpl-gone.yaml", "high")    // removed again
	delete(repo.files, "http/tpl-gone.yaml")

	nucleiTemplateWatchCycle()
	if len(*swept) != 1 || strings.Join((*swept)[0], ",") != "tpl-was-pr,tpl-new" {
		t.Fatalf("swept %v, want the two merged templates in one sweep", *swept)
	}
	msgs := told()
	if len(msgs) != 1 || !strings.Contains(msgs[0], "3 new Nuclei template(s)") || !strings.Contains(msgs[0], "blob/main/http/tpl-was-pr.yaml") || !strings.Contains(msgs[0], "· merged") {
		t.Fatalf("messages = %v", msgs)
	}
	if cards := reviewCards(t, reviewQueueTemplates); len(cards) != 1 || len(cards[0].Checklist) != 1 || !strings.HasPrefix(cards[0].Checklist[0].Text, "tpl-low ") {
		t.Fatalf("Tasks = %+v, want only the low one", cards)
	}

	// The index catches up: with the old date, and with one after the watermark.
	draft["is_draft"] = false
	docs[0] = pdcpDoc("tpl-new", "critical", now.Add(-17*time.Hour), false)
	lists := repo.lists
	for range 2 {
		nucleiTemplateWatchCycle()
	}
	if len(*swept) != 1 || len(told()) != 1 {
		t.Fatalf("handled twice: swept %v, messages %v", *swept, told())
	}
	if repo.lists != lists {
		t.Errorf("the list was read %d times again although nothing was merged", repo.lists-lists)
	}
}

// What waits for its sweep is announced once and runs once, also when AutoAR
// starts again meanwhile, and at most ten go into one sweep.
func TestNucleiWatchMergedTemplatesWaitForTheirSweep(t *testing.T) {
	withTestDB(t)
	repo, told := withTplRepo(t), catchDiscord(t)
	now := time.Now()
	swept := withPDCPDocs(t, []map[string]any{pdcpDoc("tpl-index", "high", now, false)})
	startWatch(t, now.Add(-time.Hour))
	for i := range nucleiWatchMaxTemplates + 2 {
		repo.merge(now.Add(time.Duration(i-60)*time.Minute), fmt.Sprintf("http/tpl-%02d.yaml", i), "high")
	}

	nucleiWatchSweepBusy.Store(true)
	t.Cleanup(func() { nucleiWatchSweepBusy.Store(false) })
	for range 2 {
		nucleiTemplateWatchCycle()
	}
	if len(*swept) != 0 || len(told()) != 1 {
		t.Fatalf("while another sweep runs: swept %v, messages %v", *swept, told())
	}
	nucleiWatchSweepBusy.Store(false)
	for range 3 {
		nucleiTemplateWatchCycle()
	}
	if len(*swept) != 2 || len((*swept)[0]) != nucleiWatchMaxTemplates || len((*swept)[1]) != 3 {
		t.Fatalf("swept %v, want ten and then the other three", *swept)
	}
	ran := map[string]bool{}
	for _, id := range append(slices.Clone((*swept)[0]), (*swept)[1]...) {
		ran[id] = true
	}
	if len(ran) != nucleiWatchMaxTemplates+3 || len(told()) != 1 {
		t.Fatalf("ran %v, messages %v", ran, told())
	}
}

// The first look settles how far back it goes: what waits for its sweep does not
// drop out of the window while time goes on.
func TestNucleiWatchFirstLookKeepsItsStart(t *testing.T) {
	withTestDB(t)
	repo := withTplRepo(t)
	now := time.Now()
	swept := withPDCPDocs(t, []map[string]any{pdcpDoc("tpl-last", "high", now.Add(-time.Hour), false)})
	startWatch(t, now.Add(-time.Hour), "tpl-last")
	repo.merge(now.Add(-6*24*time.Hour), "http/tpl-first.yaml", "high")
	repo.merge(now.Add(-24*time.Hour), "http/tpl-second.yaml", "high")

	nucleiWatchSweepBusy.Store(true)
	window := nucleiWatchMergedWindow
	t.Cleanup(func() { nucleiWatchSweepBusy.Store(false); nucleiWatchMergedWindow = window })
	nucleiTemplateWatchCycle()
	nucleiWatchMergedWindow -= 2 * 24 * time.Hour // the sweep before took two days
	nucleiWatchSweepBusy.Store(false)
	nucleiTemplateWatchCycle()
	if fmt.Sprint(*swept) != "[[tpl-first tpl-second]]" {
		t.Fatalf("swept %v, want both", *swept)
	}
}

// Once a template was merged, the pull request it came from is settled. A later
// pull request that changes it, and a later merged version, are new again, once.
func TestNucleiWatchLaterChangeOfAMergedTemplate(t *testing.T) {
	withTestDB(t)
	repo, told := withTplRepo(t), catchDiscord(t)
	now := time.Now()
	docs := []map[string]any{pdcpDoc("tpl-last", "high", now.Add(-6*time.Hour), false)}
	swept := withPDCPDocs(t, docs)
	startWatch(t, now.Add(-6*time.Hour), "tpl-last")
	repo.merge(now.Add(-3*time.Hour), "http/tpl-x.yaml", "high")
	for _, c := range []struct {
		name  string
		doc   map[string]any
		msgs  int
		steps int
		swept string
	}{
		{"merged", docs[0], 1, 0, "[[tpl-x]]"},
		{"its own pull request", pdcpDoc("tpl-x", "high", now.Add(-4*time.Hour), true), 1, 0, "[[tpl-x]]"},
		{"a later pull request", pdcpDoc("tpl-x", "high", now.Add(-time.Hour), true), 2, 1, "[[tpl-x]]"},
		{"a later version", pdcpDoc("tpl-x", "high", now.Add(-30*time.Minute), false), 3, 1, "[[tpl-x] [tpl-x]]"},
	} {
		docs[0] = c.doc
		for range 2 {
			nucleiTemplateWatchCycle()
		}
		steps := 0
		for _, card := range reviewCards(t, reviewQueueTemplates) {
			steps += len(card.Checklist)
		}
		if len(told()) != c.msgs || steps != c.steps || fmt.Sprint(*swept) != c.swept {
			t.Fatalf("%s: messages %v, %d steps in Tasks, swept %v", c.name, told(), steps, *swept)
		}
	}
}

// A template that waits in Tasks as a pull request and is merged keeps its one
// step, and the step says so.
func TestNucleiWatchMergeUpdatesTheStepOfThePullRequest(t *testing.T) {
	withTestDB(t)
	repo := withTplRepo(t)
	now := time.Now()
	var docs []map[string]any
	for id, severity := range map[string]string{"tpl-low": "low", "tpl-ticked": "low", "tpl-mine": "low", "tpl-high": "high"} {
		docs = append(docs, pdcpDoc(id, severity, now.Add(-3*time.Hour), true))
	}
	withPDCPDocs(t, docs)
	startWatch(t, now.Add(-4*time.Hour))
	nucleiTemplateWatchCycle()
	steps := func() map[string][]string {
		out := map[string][]string{}
		for _, card := range reviewCards(t, reviewQueueTemplates) {
			for _, s := range card.Checklist {
				id, _, _ := strings.Cut(s.Text, " ")
				out[id] = append(out[id], s.Note)
			}
		}
		return out
	}
	if got := steps(); len(got) != 4 || !strings.HasPrefix(got["tpl-low"][0], "community PR, not merged yet · ") {
		t.Fatalf("as pull requests: %v", got)
	}
	if _, err := taskMutate(reviewCards(t, reviewQueueTemplates)[0].ID, func(e *TaskEngagement, _ time.Time) error {
		for i := range e.Checklist {
			switch s := &e.Checklist[i]; {
			case strings.HasPrefix(s.Text, "tpl-ticked "):
				s.Status, s.Done = "done", true
			case strings.HasPrefix(s.Text, "tpl-mine "):
				s.Note = "ask Alice first"
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	for _, id := range []string{"tpl-low", "tpl-ticked", "tpl-mine"} {
		repo.merge(now.Add(-time.Hour), "http/"+id+".yaml", "low")
	}
	repo.merge(now.Add(-time.Hour), "http/tpl-high.yaml", "high")
	for range 2 {
		nucleiTemplateWatchCycle()
	}
	low := func(id string) string {
		return "low severity, below medium · " + nucleiWatchRepoURL + "/blob/main/http/" + id + ".yaml"
	}
	got := steps()
	for id, want := range map[string][]string{
		"tpl-low":    {low("tpl-low")},
		"tpl-ticked": {got["tpl-ticked"][0], low("tpl-ticked")}, // that one was done: a new step
		"tpl-mine":   {"ask Alice first"},
		"tpl-high":   {"merged, runs by itself · " + nucleiWatchRepoURL + "/blob/main/http/tpl-high.yaml"},
	} {
		if !slices.Equal(got[id], want) {
			t.Errorf("%s: notes %q, want %q", id, got[id], want)
		}
	}
}

// A CVE that had its race pass does not get a second one while the rest of the
// batch waits, although a bot signs the file in between.
func TestNucleiWatchRacePassOnceForASignedTemplate(t *testing.T) {
	withTestDB(t)
	repo := withTplRepo(t)
	now := time.Now()
	swept := withPDCPDocs(t, []map[string]any{pdcpDoc("tpl-last", "high", now.Add(-3*time.Hour), false)})
	startWatch(t, now.Add(-3*time.Hour), "tpl-last")
	t.Setenv("RACE_PASS", "")
	passes := catchRacePasses(t)
	const cve = "http/cves/2026/CVE-2026-1111.yaml"
	repo.merge(now.Add(-2*time.Hour), cve, "critical")
	repo.merge(now.Add(-time.Hour), "http/tpl-other.yaml", "medium")

	nucleiWatchSweepBusy.Store(true) // the pass itself keeps the others waiting
	t.Cleanup(func() { nucleiWatchSweepBusy.Store(false) })
	nucleiTemplateWatchCycle()
	repo.Lock()
	repo.files[cve] += "# digest: 1234\n"
	repo.Unlock()
	nucleiWatchSweepBusy.Store(false)
	nucleiTemplateWatchCycle()
	if len(*passes) != 1 || len(*swept) != 1 || strings.Join((*swept)[0], ",") != "tpl-other" {
		t.Fatalf("passes %v, swept %v", *passes, *swept)
	}
}

// Each source goes on without the other, and nothing is lost meanwhile.
func TestNucleiWatchOneSourceFails(t *testing.T) {
	withTestDB(t)
	repo := withTplRepo(t)
	now := time.Now()
	swept := withPDCPDocs(t, []map[string]any{pdcpDoc("tpl-index", "high", now, false)})
	startWatch(t, now.Add(-time.Hour), "tpl-merged#draft")
	repo.merge(now.Add(-2*time.Hour), "http/tpl-merged.yaml", "high")

	repo.down = true
	nucleiTemplateWatchCycle()
	repo.down = false
	index := nucleiWatchSearchEndpoint
	nucleiWatchSearchEndpoint = repo.prefix + "://no-index"
	nucleiTemplateWatchCycle()
	nucleiWatchSearchEndpoint = index
	nucleiTemplateWatchCycle()
	if fmt.Sprint(*swept) != "[[tpl-index] [tpl-merged]]" {
		t.Fatalf("swept %v", *swept)
	}
}

// A new installation does not run what was merged before it.
func TestNucleiWatchFirstRunIsQuiet(t *testing.T) {
	withTestDB(t)
	repo := withTplRepo(t)
	now := time.Now()
	swept := withPDCPDocs(t, []map[string]any{pdcpDoc("tpl-last", "high", now.Add(-24*time.Hour), false)})
	startWatch(t, now)
	if err := db.SetSetting(nucleiWatchWatermarkKey, ""); err != nil {
		t.Fatal(err)
	}
	repo.merge(now.Add(-2*time.Hour), "http/tpl-merged.yaml", "high")
	for range 2 {
		nucleiTemplateWatchCycle()
	}
	if len(*swept) != 0 {
		t.Fatalf("swept %v", *swept)
	}
}

// The word about a quiet time counts from the newest template of any source,
// comes once, and names what is in the way.
func TestNucleiWatchQuietAlert(t *testing.T) {
	day := 24 * time.Hour
	cases := map[string]struct {
		indexed, merged time.Duration // ago; 0 = none was merged
		shown           string        // the merge in the index: a draft still, merged, merged but far down, "" = not there
		down            bool          // GitHub is down
		want            string        // "" = no message
	}{
		"a merge the index has no date for":              {indexed: 5 * day, merged: 30 * time.Hour},
		"a pull request yesterday":                       {indexed: 30 * time.Hour, merged: 5 * day},
		"quiet":                                          {indexed: 3*day + time.Hour, want: "No new nuclei template for 3 days"},
		"quiet since a merge":                            {indexed: 5 * day, merged: 2*day + time.Hour, shown: "merged", want: "No new nuclei template for 2 days"},
		"quiet since the merge of an old pull request":   {indexed: 5 * day, merged: 2*day + time.Hour, shown: "far down", want: "No new nuclei template for 2 days"},
		"quiet since a merge the index does not mention": {indexed: 5 * day, merged: 2*day + time.Hour, want: "No new nuclei template for 2 days"},
		"the index is behind":                            {indexed: 5 * day, merged: 2*day + time.Hour, shown: "draft", want: "template index is behind GitHub"},
		"GitHub is down":                                 {indexed: 4*day + time.Hour, down: true, want: "No new nuclei template for 4 days, but GitHub cannot be read"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			withTestDB(t)
			repo, told := withTplRepo(t), catchDiscord(t)
			now := time.Now()
			docs := []map[string]any{pdcpDoc("tpl-last", "high", now.Add(-c.indexed), false)}
			if c.shown == "far down" {
				for i := range nucleiWatchPageSize * pocScanSearchWindowPages {
					docs = append(docs, pdcpDoc(fmt.Sprintf("tpl-%d", i), "high", now.Add(-6*day-time.Duration(i)*time.Hour), false))
				}
			}
			if c.shown != "" {
				docs = append(docs, pdcpDoc("tpl-merged", "high", now.Add(-30*day), c.shown == "draft"))
			}
			withPDCPDocs(t, docs)
			startWatch(t, now.Add(-c.indexed), "tpl-last", "tpl-merged")
			// The old version stored when it had warned last.
			if err := db.SetSetting("nuclei_templates_stale_alert_at", strconv.FormatInt(now.Add(-13*time.Hour).Unix(), 10)); err != nil {
				t.Fatal(err)
			}
			if c.merged > 0 {
				repo.merge(now.Add(-c.merged), "http/tpl-merged.yaml", "high")
			}
			repo.down = c.down
			for range 3 {
				nucleiTemplateWatchCycle()
			}
			msgs := told()
			if c.want == "" {
				if len(msgs) != 0 {
					t.Fatalf("messages = %v", msgs)
				}
				return
			}
			if len(msgs) != 1 || !strings.Contains(msgs[0], c.want) {
				t.Fatalf("messages = %v, want one with %q", msgs, c.want)
			}
		})
	}
}

// The newest template of the index can go away, for example a pull request that
// was closed: that is no new quiet time.
func TestNucleiWatchQuietAlertOncePerPeriod(t *testing.T) {
	withTestDB(t)
	withTplRepo(t)
	told := catchDiscord(t)
	now := time.Now()
	docs := []map[string]any{pdcpDoc("tpl-closed", "high", now.Add(-52*time.Hour), true), pdcpDoc("tpl-last", "high", now.Add(-60*time.Hour), false)}
	withPDCPDocs(t, docs)
	startWatch(t, now.Add(-52*time.Hour), "tpl-closed#draft", "tpl-last")
	quiet := func() (n int) {
		for range 2 {
			nucleiTemplateWatchCycle()
		}
		for _, m := range told() {
			n += strings.Count(m, "No new nuclei template for 2 days")
		}
		return n
	}
	if n := quiet(); n != 1 {
		t.Fatalf("%d warnings: %v", n, told())
	}
	docs[0] = docs[1]
	if n := quiet(); n != 1 {
		t.Fatalf("%d warnings after the newest one went away: %v", n, told())
	}
	docs[0] = pdcpDoc("tpl-next", "high", now.Add(-50*time.Hour), false)
	if n := quiet(); n != 2 {
		t.Fatalf("%d warnings after the next template: %v", n, told())
	}
}

// Templates that wait for days are read again with everything merged since then.
func TestNucleiAdditionsBeyondOnePage(t *testing.T) {
	for _, n := range []int{99, 100, 101, 230} {
		f := withTplRepo(t)
		start := time.Now().Add(-9 * 24 * time.Hour).Truncate(time.Second)
		for i := range n {
			f.merge(start.Add(time.Duration(i+1)*time.Minute), fmt.Sprintf("http/tpl-%04d.yaml", i), "medium")
		}
		adds, head, err := nucleiAdditionsSince(start)
		if err != nil || head != f.sha(n-1) {
			t.Fatalf("%d merges: newest commit %q, %v", n, head, err)
		}
		if len(adds) != n || adds[0].Path != "http/tpl-0000.yaml" || adds[n-1].Path != fmt.Sprintf("http/tpl-%04d.yaml", n-1) {
			t.Errorf("%d merges: %d additions", n, len(adds))
		}
	}
}
