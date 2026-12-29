package bbcatalog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/bbcatalog/fakeplatform"
	"github.com/h0tak88r/AutoAR/internal/bbsa"
	"github.com/h0tak88r/AutoAR/internal/bugcrowd"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/db/pgtest"
	"github.com/h0tak88r/AutoAR/internal/logger"
	bbscope "github.com/sw33tLie/bbscope/pkg/scope"
	"github.com/tidwall/gjson"
)

// A sync child of a test is this test binary: it syncs one source, as the
// catalog-sync command does.
func TestMain(m *testing.M) {
	if os.Getenv(childEnv) != "1" {
		pgtest.Main(m)
		return
	}
	fakeplatform.UseFromEnv()
	arg := func(name string) string { return os.Args[slices.Index(os.Args, name)+1] }
	res, err := Sync(arg("--source"))
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	out, _ := json.Marshal(res)
	_ = os.WriteFile(arg("--out"), out, 0o600)
	os.Exit(0)
}

type asset = fakeplatform.Asset

func hosts(names ...string) (out []asset) {
	for _, n := range names {
		a := asset{Name: strings.TrimPrefix(n, "-"), Type: "url", Out: strings.HasPrefix(n, "-")}
		if strings.HasPrefix(a.Name, "*.") {
			a.Type = "wildcard"
		}
		out = append(out, a)
	}
	return out
}

func many(prefix string, n int) (out []asset) {
	for i := range n {
		out = append(out, hosts(fmt.Sprintf("%s%d.example.com", prefix, i))...)
	}
	return out
}

// before stores what a program had, read long ago.
func before(t *testing.T, code, handle string, scope []asset, labels ...string) {
	t.Helper()
	p := programAt(map[string]string{"h1": "https://hackerone.com/", "bc": "https://bugcrowd.com/engagements/",
		"it": "https://app.intigriti.com/researcher/programs/acmecorp/", "ywh": "https://yeswehack.com/programs/"}[code] + handle)
	for _, a := range scope {
		el := bbscope.ScopeElement{Target: a.Name, Category: a.Type}
		if a.Out {
			p.OutOfScope = append(p.OutOfScope, el)
		} else {
			p.InScope = append(p.InScope, el)
		}
	}
	if err := StoreProgram(code, p); err != nil {
		t.Fatal(err)
	}
	if err := SaveProgramVisibility(code, handle, labels); err != nil {
		t.Fatal(err)
	}
}

// inventory is a program's current rows: "host", or "-host" when excluded.
func inventory(t *testing.T, code, handle string) []string {
	t.Helper()
	in, err := db.AllProgramInScopeAssets(code, handle)
	if err != nil {
		t.Fatal(err)
	}
	out, err := db.ListProgramOutOfScopeAssets(code, handle)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, a := range in {
		names = append(names, a.Asset)
	}
	for _, a := range out {
		names = append(names, "-"+a.Asset)
	}
	slices.Sort(names)
	return names
}

// catalog is the same of the catalog's hosts, nil when the program is not there.
func catalog(t *testing.T, code, handle string) []string {
	t.Helper()
	rows, err := db.CatalogProgramsNamed(handle)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Source != code {
			continue
		}
		doms, err := db.CatalogDomainsOf(r.ID)
		if err != nil {
			t.Fatal(err)
		}
		names := []string{}
		for _, d := range doms {
			name := d.Domain
			if !d.InScope {
				name = "-" + name
			}
			names = append(names, name)
		}
		slices.Sort(names)
		return names
	}
	return nil
}

func wantScope(t *testing.T, code, handle string, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got := inventory(t, code, handle); !slices.Equal(got, want) {
		t.Errorf("%s %s: inventory = %v, want %v", code, handle, got, want)
	}
	if got := catalog(t, code, handle); !slices.Equal(got, want) {
		t.Errorf("%s %s: catalog = %v, want %v", code, handle, got, want)
	}
}

func newResult() *SyncResult { return &SyncResult{Sources: map[string]int{}} }

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	l, buf := logger.GetLogger(), &bytes.Buffer{}
	old := l.Out
	l.SetOutput(buf)
	t.Cleanup(func() { l.SetOutput(old) })
	return buf
}

// Raw types are kept, an exclusion wins, an address and its host are one asset,
// and a host is never widened to its domain.
func TestStoreProgramKeepsWhatThePlatformSays(t *testing.T) {
	fakeplatform.OpenDB(t)
	p := programAt("https://app.intigriti.com/researcher/programs/acme/acme-bbp/detail")
	p.InScope = []bbscope.ScopeElement{
		{Target: "com.acme.ios", Category: "APPLE_STORE_APP_ID"},
		{Target: "App.Acme.com", Category: "URL"},
		{Target: "https://API.Acme.com:8443/v1", Category: "URL"},
		{Target: "api.acme.com", Category: "URL"},
		{Target: "https://github.com/acme/repo", Category: "SOURCE_CODE"},
		{Target: "*.dev.acme.com", Category: "Wildcard"},
	}
	long := "é" // a sentence of 5,000 letters
	for i := range uint64(400) {
		long += strconv.FormatUint((i+1)*11400714819323198485, 36) + "é"
	}
	p.OutOfScope = []bbscope.ScopeElement{{Target: "APP.ACME.COM", Category: "URL"}, {Target: long}}
	if err := StoreProgram("it", p); err != nil {
		t.Fatal(err)
	}
	want := []string{"*.dev.acme.com", "-APP.ACME.COM", "-" + strings.ToValidUTF8(long[:2000], ""), "com.acme.ios", "https://API.Acme.com:8443/v1", "https://github.com/acme/repo"}
	if got := inventory(t, "it", "acme-bbp"); !slices.Equal(got, want) {
		t.Errorf("inventory = %v, want %v", got, want)
	}
	if got := catalog(t, "it", "acme-bbp"); !slices.Equal(got, []string{"*.dev.acme.com", "-app.acme.com", "api.acme.com"}) {
		t.Errorf("catalog = %v", got)
	}
}

// The first read after a long gap: a host that moved out of scope is excluded, a
// host and a program that left are gone, what is new is there.
func TestSyncPlatformOverOldRows(t *testing.T) {
	for _, code := range []string{"h1", "bc", "it", "ywh"} {
		t.Run(code, func(t *testing.T) {
			fakeplatform.OpenDB(t)
			f := fakeplatform.New(t)
			main := f.Account(t, code, "main")
			before(t, code, "acme", hosts("app.example.com", "moved.example.com", "left.example.com"), "main")
			before(t, code, "closed", hosts("closed.example.com"), "main")
			f.Set(code+"|acme", hosts("app.example.com", "*.new.example.com", "-moved.example.com"), main)
			f.Set(code+"|other", hosts("other.example.com"), main)

			res := newResult()
			syncPlatform(code, res)
			if len(res.Errors) > 0 || res.Sources[code] != 2 {
				t.Fatalf("result = %+v", res)
			}
			wantScope(t, code, "acme", "app.example.com", "*.new.example.com", "-moved.example.com")
			wantScope(t, code, "other", "other.example.com")
			if got := inventory(t, code, "closed"); len(got) > 0 || catalog(t, code, "closed") != nil {
				t.Errorf("a program nobody sees any more is still there: %v", got)
			}
			if got := programLabels(code, "acme"); !slices.Equal(got, []string{"main"}) {
				t.Errorf("labels = %v", got)
			}
			page, err := db.ListProgramScopeInventory(db.ProgramScopeAssetFilter{Platform: code, Present: "removed", Limit: 10})
			if err != nil || page.Total != 2 {
				t.Errorf("removed rows = %+v, %v", page.Assets, err)
			}
		})
	}
}

// One program that cannot be read keeps what it has and costs nobody else
// anything; an answer without any entry is not a read.
func TestSyncPlatformFailedPrograms(t *testing.T) {
	fakeplatform.OpenDB(t)
	f := fakeplatform.New(t)
	main := f.Account(t, "it", "main")
	for _, h := range []string{"broken", "empty", "fine"} {
		before(t, "it", h, hosts(h+".example.com", "old."+h+".example.com", "-out."+h+".example.com"), "main")
	}
	before(t, "it", "never", []asset{{Name: "NO_IN_SCOPE_TABLE"}}, "main")
	f.Set("it|broken", hosts("nothing.example.com"), main)
	f.Break("it|broken", fakeplatform.Status(500))
	f.Set("it|empty", nil, main)
	f.Set("it|never", nil, main)
	f.Set("it|fine", hosts("fine.example.com", "-out.fine.example.com"), main)
	log := captureLog(t)

	res := newResult()
	syncPlatform("it", res)
	wantScope(t, "it", "broken", "broken.example.com", "old.broken.example.com", "-out.broken.example.com")
	wantScope(t, "it", "empty", "empty.example.com", "old.empty.example.com", "-out.empty.example.com")
	wantScope(t, "it", "fine", "fine.example.com", "-out.fine.example.com")
	wantScope(t, "it", "never")
	if len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "2 of 4 programs could not be read") {
		t.Errorf("errors = %q", res.Errors)
	}
	for _, want := range []string{"it/main broken: intigriti: HTTP 500", "it empty: the answer has no scope at all"} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("the log does not say %q:\n%s", want, log)
		}
	}
}

// Programs that never can be read (terms to accept, a scope that is hidden) have the
// oldest scope of all, so they come first in every sync: the others are read all the
// same. A firewall that answers for every program ends the asking.
func TestSyncAsksOnAfterUnreadablePrograms(t *testing.T) {
	for code, instead := range map[string]string{
		"h1": `{"data":null}`, "it": `{"id":"x"}`, "ywh": `{"slug":"x"}`,
		"bc": `{"data":{"in_scope":[{"type":"website","value":"REDACTED"}],"out_of_scope":[]}}`,
	} {
		t.Run(code, func(t *testing.T) {
			fakeplatform.OpenDB(t)
			f := fakeplatform.New(t)
			main, asked := f.Account(t, code, "main"), 0
			answer := func(status int, body string) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) { asked++; w.WriteHeader(status); fmt.Fprint(w, body) }
			}
			var handles []string
			for i := range 7 {
				handles = append(handles, fmt.Sprintf("terms%d", i))
				f.Set(code+"|"+handles[i], hosts("nothing.example.com"), main)
				f.Break(code+"|"+handles[i], answer(http.StatusOK, instead))
			}
			before(t, code, "acme", hosts("app.example.com", "left.example.com"), "main")
			f.Set(code+"|acme", hosts("app.example.com"), main)
			syncPlatform(code, newResult())
			wantScope(t, code, "acme", "app.example.com")

			asked = 0
			for _, h := range append(handles, "acme") {
				f.Break(code+"|"+h, answer(http.StatusForbidden, "<html>no</html>"))
			}
			if syncPlatform(code, newResult()); asked != accountDone {
				t.Errorf("behind a firewall %d programs were asked for", asked)
			}
		})
	}
}

// Every account's list decides who sees what. An account that cannot be read
// keeps its labels, and then no program is taken for gone.
func TestListProgramsAccounts(t *testing.T) {
	fakeplatform.OpenDB(t)
	f := fakeplatform.New(t)
	one, two := f.Account(t, "h1", "one"), f.Account(t, "h1", "two")
	f.Set("h1|Public", hosts("public.example.com"), one, two)
	f.Set("h1|private-one", hosts("one.example.com"), one)
	f.Set("h1|private-two", hosts("two.example.com"), two)
	syncPlatform("h1", newResult())
	labels := func(handle string, want ...string) {
		t.Helper()
		if got := programLabels("h1", handle); !slices.Equal(got, want) {
			t.Errorf("%s: seen by %v, want %v", handle, got, want)
		}
		in, err := db.AllProgramInScopeAssets("h1", handle)
		if err != nil || len(in) != 1 || !slices.Equal(in[0].Accounts, want) {
			t.Errorf("%s: rows = %+v, %v, want accounts %v", handle, in, err, want)
		}
	}
	labels("Public", "one", "two")
	labels("private-one", "one")
	labels("private-two", "two")

	// Two's token expires, and one loses its private program.
	f.Expire(two)
	f.Remove("h1|private-one")
	res := newResult()
	syncPlatform("h1", res)
	if len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "h1/two: the list of programs: the platform refused this account's token") {
		t.Errorf("errors = %q", res.Errors)
	}
	labels("Public", "one", "two")
	labels("private-two", "two")
	wantScope(t, "h1", "private-one", "one.example.com") // not every list is complete
	if got := programLabels("h1", "private-one"); len(got) > 0 {
		t.Errorf("one no longer sees private-one, stored %v", got)
	}
	if err := RefreshProgram("h1", "private-one"); !errors.Is(err, ErrNotVisible) { // but only one saw it
		t.Errorf("a hunt on private-one: %v", err)
	}
	// Of its own accord nothing else changes either: the other platforms' labels stay.
	if err := SaveProgramVisibility("ywh", "Public", []string{"three"}); err != nil {
		t.Fatal(err)
	}
	if ListPrograms("h1", newResult()); !slices.Equal(programLabels("ywh", "Public"), []string{"three"}) {
		t.Error("a list of HackerOne changed YesWeHack's labels")
	}
}

// A list of programs that ends early is not complete: no program is taken for gone.
func TestListThatEndsEarly(t *testing.T) {
	programs := func(format string) string {
		var out []string
		for i := range 3 {
			out = append(out, strings.ReplaceAll(format, "%", fmt.Sprintf("p%d", i)))
		}
		return strings.Join(out, ",")
	}
	for code, page := range map[string][2]string{
		"it":  {`{"maxCount":5,"records":[` + programs(`{"id":"id-%","webLinks":{"detail":"/programs/acmecorp/%/detail"}}`) + `]}`, `{"maxCount":5,"records":[]}`},
		"bc":  {`{"data":[` + programs(`{"id":"id-%","attributes":{"code":"%"}}`) + `],"pagination":{"has_more":true}}`, `{"data":[],"pagination":{"has_more":true}}`},
		"ywh": {`{"items":[` + programs(`{"slug":"%"}`) + `],"pagination":{"nb_pages":2}}`, `{"message":"hello"}`},
	} {
		t.Run(code, func(t *testing.T) {
			fakeplatform.OpenDB(t)
			f := fakeplatform.New(t)
			main := f.Account(t, code, "main")
			for i := range 5 {
				h := fmt.Sprintf("p%d", i)
				before(t, code, h, hosts(h+".example.com"), "main")
				f.Set(code+"|"+h, hosts(h+".example.com"), main)
			}
			f.Break(code+"|", func(w http.ResponseWriter, r *http.Request) {
				if q := r.URL.Query(); q.Get("offset") == "3" || q.Get("page") == "2" {
					fmt.Fprint(w, page[1])
					return
				}
				fmt.Fprint(w, page[0])
			})
			res := newResult()
			if syncPlatform(code, res); len(res.Errors) != 1 || len(res.News) > 0 || res.Sources[code] != 3 {
				t.Errorf("result = %+v", res)
			}
			wantScope(t, code, "p4", "p4.example.com")
		})
	}
}

// A platform that suddenly answers with little is not believed; one program that
// shrank is.
func TestShrunkenAnswers(t *testing.T) {
	fakeplatform.OpenDB(t)
	f := fakeplatform.New(t)
	main := f.Account(t, "it", "main")
	for i := range 4 {
		h := fmt.Sprintf("p%d", i)
		before(t, "it", h, many(h, 10), "main")
		f.Set("it|"+h, many(h, 2), main)
	}
	res := newResult()
	syncPlatform("it", res)
	if res.Sources["it"] != 0 || len(inventory(t, "it", "p0")) != 10 {
		t.Fatalf("a platform that shrank to a fifth was stored: %+v", res)
	}
	for i := 1; i < 4; i++ {
		f.Set(fmt.Sprintf("it|p%d", i), many(fmt.Sprintf("p%d", i), 10))
	}
	if syncPlatform("it", res); len(inventory(t, "it", "p0")) != 2 {
		t.Fatal("one program that cut its scope was not stored")
	}
	// The same for programs: 1 of 4 left in the list is not a list.
	for i := 1; i < 4; i++ {
		f.Remove(fmt.Sprintf("it|p%d", i))
	}
	res = newResult()
	if syncPlatform("it", res); len(inventory(t, "it", "p3")) != 10 || len(res.Errors) != 1 {
		t.Fatalf("a list that shrank to a quarter removed programs: %+v", res)
	}
	t.Setenv("CATALOG_SYNC_FORCE", "true")
	if syncPlatform("it", res); len(inventory(t, "it", "p3")) != 0 {
		t.Fatal("CATALOG_SYNC_FORCE=true must override the guard")
	}
}

// One excluded entry that lists several hosts keeps each of them out. The next answer has
// fewer entries than are stored, and is still not taken for one that shrank.
func TestExclusionThatListsHosts(t *testing.T) {
	fakeplatform.OpenDB(t)
	f := fakeplatform.New(t)
	f.Set("it|acme", hosts("*.acme.com", "-a.acme.com, https://b.acme.com/*;c-*.acme.com\nd.acme.com, 192.0.2.0/24 g.acme.com", "-e.acme.com and the rest", "-https://f.acme.com/a,b.html"),
		f.Account(t, "it", "main"))
	want := []string{"*.acme.com", "-192.0.2.0/24", "-a.acme.com", "-c-*.acme.com", "-d.acme.com", "-e.acme.com and the rest", "-g.acme.com", "-https://b.acme.com/*", "-https://f.acme.com/a,b.html"}
	for pass := 1; pass < 3; pass++ {
		res := newResult()
		syncPlatform("it", res)
		if got := inventory(t, "it", "acme"); !slices.Equal(got, want) || res.Sources["it"] != 1 {
			t.Errorf("pass %d: %+v, inventory = %q", pass, res, got)
		}
	}
}

// The program that shrank waits for the end of the sync. What a hunt read of it in the
// meantime is newer.
func TestShrunkProgramIsReadAgain(t *testing.T) {
	fakeplatform.OpenDB(t)
	f := fakeplatform.New(t)
	main := f.Account(t, "it", "main")
	for _, h := range []string{"shrunk", "p1", "p2"} {
		before(t, "it", h, many(h, 10), "main")
		f.Set("it|"+h, many(h, 10), main)
	}
	f.Set("it|shrunk", hosts("a.example.com", "b.example.com"))
	f.Break("it|p2", func(w http.ResponseWriter, r *http.Request) {
		f.Set("it|shrunk", hosts("a.example.com", "-b.example.com"))
		if err := RefreshProgram("it", "shrunk"); err != nil {
			t.Error(err)
		}
		fakeplatform.Status(500)(w, r)
	})
	syncPlatform("it", newResult())
	wantScope(t, "it", "shrunk", "a.example.com", "-b.example.com")
}

// A program with more than one page of scope, and a page that fails.
func TestSyncLargeProgram(t *testing.T) {
	fakeplatform.OpenDB(t)
	f := fakeplatform.New(t)
	main := f.Account(t, "h1", "main")
	f.Set("h1|big", append(many("a", 229), hosts("-last.example.com")...), main)
	if syncPlatform("h1", newResult()); len(inventory(t, "h1", "big")) != 230 {
		t.Fatalf("stored %d of 230 assets", len(inventory(t, "h1", "big")))
	}
	pages := 0
	f.Break("h1|big", func(w http.ResponseWriter, r *http.Request) {
		if pages++; r.URL.Query().Get("page[number]") == "2" {
			fakeplatform.Status(500)(w, r)
			return
		}
		fmt.Fprintf(w, `{"data":[{"attributes":{"asset_identifier":"only.example.com","asset_type":"URL","eligible_for_submission":true}}],
			"links":{"next":"http://%s/v1/hackers/programs/big/structured_scopes?page%%5Bnumber%%5D=2"}}`, r.Host)
	})
	res := newResult()
	if syncPlatform("h1", res); pages != 2 || len(res.Errors) != 1 || len(inventory(t, "h1", "big")) != 230 {
		t.Fatalf("after a failed second page: %d pages, %d assets, %+v", pages, len(inventory(t, "h1", "big")), res)
	}
}

// A second read of the same scope changes nothing but the date.
func TestUnchangedSyncWritesOnlyTheDate(t *testing.T) {
	fakeplatform.OpenDB(t)
	f := fakeplatform.New(t)
	main := f.Account(t, "h1", "main")
	for i := range 20 {
		f.Set(fmt.Sprintf("h1|p%d", i), many(fmt.Sprintf("p%d-", i), 10), main)
	}
	syncPlatform("h1", newResult())
	rows := func() (string, int64) {
		page, err := db.ListProgramScopeInventory(db.ProgramScopeAssetFilter{Platform: "h1", Present: "all", Limit: 1000})
		if err != nil || page.Total != 200 {
			t.Fatalf("rows = %d, %v", page.Total, err)
		}
		oldest := page.Assets[0].LastSeenAt
		for i := range page.Assets {
			oldest = min(oldest, page.Assets[i].LastSeenAt)
			page.Assets[i].LastSeenAt = 0
		}
		programs, err := db.CatalogProgramsBySource("h1")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal([]any{page.Assets, programs})
		return string(b), oldest
	}
	first, at := rows()
	time.Sleep(1100 * time.Millisecond)
	syncPlatform("h1", newResult())
	second, later := rows()
	if first != second || later <= at {
		t.Fatalf("an unchanged read changed rows, or not the date (%d, %d)", at, later)
	}
}

// The real thing: sync children that are killed or refused, one source after the
// other. What was read before is stored, the log says what went wrong before the
// kill, and the next source has its turn.
func TestKilledChildCostsNobodyElse(t *testing.T) {
	sent := messages(t)
	fakeplatform.OpenDB(t)
	f := fakeplatform.New(t)
	it, bc := f.Account(t, "it", "main"), f.Account(t, "bc", "main")
	ywh := f.Account(t, "ywh", "main")
	f.Set("it|fine", hosts("fine.example.com"), it)
	f.Set("it|broken", hosts("broken.example.com"), it)
	f.Break("it|broken", fakeplatform.Status(500))
	f.Set("it|slow", hosts("slow.example.com"), it)
	f.Break("it|slow", func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	f.Set("bc|next", hosts("next.example.com"), bc)
	f.Expire(ywh)
	before(t, "ywh", "acme", hosts("kept.example.com"), "main")
	before(t, "bc", "goes", hosts("goes.example.com"), "main")

	oldBinary, oldLog, oldSources := childBinary, childLog, sources
	t.Cleanup(func() { childBinary, childLog, sources = oldBinary, oldLog, oldSources })
	log := &bytes.Buffer{}
	childBinary, childLog = func() (string, error) { return os.Args[0], nil }, log
	t.Setenv("AUTOAR_SILENT", "")
	sources = nil
	for _, s := range oldSources {
		switch s.name {
		case "it":
			s.limit = 4 * time.Second
			sources = append(sources, s)
		case "bc", "ywh":
			sources = append(sources, s)
		}
	}
	if !RunSyncChild() {
		t.Fatal("a sync is running already")
	}
	wantScope(t, "it", "fine", "fine.example.com")
	wantScope(t, "bc", "next", "next.example.com")
	wantScope(t, "ywh", "acme", "kept.example.com")
	_, last, _ := SyncStatus()
	if last.Sources["bc"] != 1 {
		t.Errorf("result = %+v", last)
	}
	all := strings.Join(last.Errors, "\n")
	for _, want := range []string{"it: stopped at its limit of 4s", "ywh/main: the list of programs: the platform refused this account's token"} {
		if !strings.Contains(all, want) {
			t.Errorf("errors = %q, want %q", last.Errors, want)
		}
	}
	if want := "it/main broken: intigriti: HTTP 500"; !strings.Contains(log.String(), want) {
		t.Errorf("the killed child's log does not say %q:\n%s", want, log)
	}
	if got := sent(); len(got) != 1 || !strings.Contains(got[0], "Bugcrowd: Goes is gone") {
		t.Errorf("sent %q", got)
	}
}

// A YesWeHack token that expired is renewed once, and the new one serves the
// rest of the sync.
func TestYWHTokenRenewed(t *testing.T) {
	fakeplatform.OpenDB(t)
	f := fakeplatform.New(t)
	fresh := f.Account(t, "ywh", "fresh")
	rows, _ := db.ListBBPAccounts("ywh")
	if err := db.DeleteBBPAccount(rows[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertBBPAccount(db.BBPAccount{Platform: "ywh", Label: "main", Token: "expired", Email: "main@example.com", Password: "fixture", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	f.Set("ywh|one", hosts("one.example.com"), fresh)
	f.Set("ywh|two", hosts("two.example.com"), fresh)
	logins, old := 0, YWHLogin
	t.Cleanup(func() { YWHLogin = old })
	YWHLogin = func(a accounts.Account) (string, error) { logins++; return fresh, nil }
	res := newResult()
	if syncPlatform("ywh", res); logins != 1 || res.Sources["ywh"] != 2 {
		t.Fatalf("%d logins, %+v", logins, res)
	}
	YWHLogin = func(a accounts.Account) (string, error) { return "", errors.New("wrong password") }
	if err := RefreshProgram("ywh", "one"); !errors.Is(err, ErrToken) || !strings.Contains(err.Error(), "wrong password") {
		t.Fatalf("a login that fails: %v", err)
	}
}

// site is bugcrowd.com: the answer of each page, 404 for the others.
type site map[string]string

func (s site) RoundTrip(r *http.Request) (*http.Response, error) {
	body, ok := s[r.URL.Path]
	status := http.StatusOK
	if !ok {
		status = http.StatusNotFound
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

// An account with a session is read from Bugcrowd's site. A program that has no page
// under /engagements/ cannot be read there: it keeps its scope and is not taken for gone.
func TestBugcrowdWithASession(t *testing.T) {
	transport, pace := bugcrowd.Transport, bugcrowd.Pace
	t.Cleanup(func() { bugcrowd.Transport, bugcrowd.Pace = transport, pace })
	bugcrowd.Pace, bugcrowd.Transport = 0, site{
		"/dashboard":        "signed in",
		"/engagements.json": `{"engagements":[{"briefUrl":"/engagements/acme"},{"briefUrl":"/engagements/next"},{"briefUrl":"/old"},{"name":"No page"}],"paginationMeta":{"totalCount":4}}`,
		"/engagements/acme": `<div data-api-endpoints='{"engagementBriefApi":{"getBriefVersionDocument":"/engagements/acme/changelog/v7"}}'></div>`,
		"/engagements/acme/changelog/v7.json": `{"data":{"scope":[{"inScope":true,"targets":[{"name":"App","uri":"app.example.com","category":"website"}]},
			{"inScope":false,"targets":[{"name":"blog.example.com","category":"website"}]}]}}`,
	}
	fakeplatform.OpenDB(t)
	if _, err := db.UpsertBBPAccount(db.BBPAccount{Platform: "bc", Label: "main", Token: "s1", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	before(t, "bc", "acme", hosts("app.example.com", "left.example.com"), "main")
	before(t, "bc", "old", hosts("old.example.com", "-blog.old.example.com"), "main")
	before(t, "bc", "goes", hosts("goes.example.com"), "main")
	log, res := captureLog(t), newResult()
	syncPlatform("bc", res)
	wantScope(t, "bc", "acme", "-blog.example.com", "app.example.com")
	wantScope(t, "bc", "old", "-blog.old.example.com", "old.example.com")
	wantScope(t, "bc", "goes")
	if len(res.News) != 1 || !strings.Contains(log.String(), "bc/main old: ") || catalog(t, "bc", "bugcrowd.com") != nil {
		t.Errorf("news %+v, log %s", res.News, log)
	}
}

// One program, now: by the account that sees it, or why not.
func TestRefreshProgram(t *testing.T) {
	for _, code := range []string{"h1", "bc", "it", "ywh"} {
		t.Run(code, func(t *testing.T) {
			fakeplatform.OpenDB(t)
			f := fakeplatform.New(t)
			if err := RefreshProgram(code, "acme"); !errors.Is(err, ErrNoAccount) {
				t.Fatalf("without an account: %v", err)
			}
			one, two := f.Account(t, code, "one"), f.Account(t, code, "two")
			before(t, code, "Acme", hosts("old.example.com"), "two")
			f.Set(code+"|Acme", hosts("new.example.com"), two)
			if err := RefreshProgram(code, "acme"); err != nil {
				t.Fatal(err)
			}
			wantScope(t, code, "acme", "new.example.com")
			if rows, _ := db.CatalogProgramsNamed("acme"); len(rows) != 1 || rows[0].Handle != "Acme" || !strings.Contains(rows[0].URL, "/Acme") {
				t.Errorf("the platform's spelling is lost: %+v", rows)
			}

			f.Break(code+"|Acme", fakeplatform.Status(500))
			var ae *AccountError
			if err := RefreshProgram(code, "acme"); !errors.As(err, &ae) || ae.Account != "two" || errors.Is(err, ErrNotVisible) {
				t.Errorf("a platform that is down: %v", err)
			}
			f.Break(code+"|Acme", nil)
			f.Remove(code + "|Acme")
			if err := RefreshProgram(code, "acme"); !errors.Is(err, ErrNotVisible) {
				t.Errorf("a program that is gone: %v", err)
			}
			f.Expire(one)
			if err := RefreshProgram(code, "acme"); !errors.Is(err, ErrNotVisible) {
				t.Errorf("gone for two, and one never saw it: %v", err)
			}
			if err := SaveProgramVisibility(code, "Acme", []string{"one", "two"}); err != nil {
				t.Fatal(err)
			}
			if err := RefreshProgram(code, "acme"); !errors.As(err, &ae) || ae.Account != "one" || !errors.Is(err, ErrToken) {
				t.Errorf("gone for two, and one that saw it too was not asked: %v", err)
			}
			wantScope(t, code, "acme", "new.example.com")
		})
	}
}

// messages counts what a test sends to Discord.
func messages(t *testing.T) func() []string {
	t.Helper()
	var mu sync.Mutex
	var sent []string
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		sent = append(sent, gjson.GetBytes(raw, "embeds.0.title").Str+"\n"+gjson.GetBytes(raw, "embeds.0.description").Str)
	}))
	t.Cleanup(hook.Close)
	t.Setenv("MONITOR_WEBHOOK_URL", hook.URL)
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := sent
		sent = nil
		return out
	}
}

// Hundreds of changes after a gap of two months send nothing.
func TestSyncAfterAGapSendsNoMessage(t *testing.T) {
	sent := messages(t)
	fakeplatform.OpenDB(t)
	f := fakeplatform.New(t)
	main := f.Account(t, "it", "main")
	var old []db.ProgramScopeAsset
	for i := range 150 {
		h := fmt.Sprintf("old%d", i)
		if err := db.SaveCatalogProgram(db.CatalogProgram{Source: "it", Handle: h, Company: h}, []db.CatalogDomain{{Domain: h + ".example.com", InScope: true}}); err != nil {
			t.Fatal(err)
		}
		old = append(old, db.ProgramScopeAsset{Platform: "it", Handle: h, Asset: h + ".example.com", AssetType: "url", InScope: true,
			Accounts: []string{"main"}, SeenAt: time.Now().Add(-65 * 24 * time.Hour).Unix()})
		f.Set(fmt.Sprintf("it|new%d", i), hosts(fmt.Sprintf("new%d.example.com", i)), main)
		if i < 60 { // the others are gone
			f.Set("it|"+h, hosts(fmt.Sprintf("changed%d.example.com", i)), main)
		}
		if i < 30 {
			f.Pause("it|"+h, true)
		}
	}
	if err := db.MergeProgramScopeInventory(old); err != nil {
		t.Fatal(err)
	}
	res := newResult()
	syncPlatform("it", res)
	res.Announce()
	if got := sent(); res.Sources["it"] != 210 || len(res.Errors) > 0 || len(got) > 0 {
		t.Fatalf("result = %+v, sent %q", res, got)
	}
	wantScope(t, "it", "old0", "changed0.example.com")
	wantScope(t, "it", "old149")
}

// What the program watch does not see is told, in one message: a program that left
// its platform, and one that Intigriti paused.
func TestSyncTellsWhatLeft(t *testing.T) {
	sent := messages(t)
	fakeplatform.OpenDB(t)
	f := fakeplatform.New(t)
	main := f.Account(t, "it", "main")
	for _, h := range []string{"same", "stops", "goes"} {
		before(t, "it", h, hosts(h+".example.com"), "main")
		f.Set("it|"+h, hosts(h+".example.com"), main)
	}
	// One the catalog does not have: the watch has noted it just now, no sync ever read it.
	if err := db.ReplaceProgramScopeFor("it", "noted", []db.ProgramScopeAsset{{Asset: "noted.example.com", AssetType: "url", InScope: true}}); err != nil {
		t.Fatal(err)
	}
	f.Set("it|new", hosts("new.example.com"), main) // the watch tells about this one
	f.Set("it|same", hosts("other.example.com"))    // and about this
	f.Remove("it|goes")
	f.Pause("it|stops", true)
	pass := func() []string {
		res := newResult()
		if syncPlatform("it", res); len(res.Errors) > 0 {
			t.Fatalf("result = %+v", res)
		}
		res.Announce()
		return sent()
	}
	if got := pass(); len(got) != 1 || got[0] != "Bug bounty programs that changed\n"+
		"Intigriti: Goes is gone, or none of your accounts sees it any more. <https://app.intigriti.com/researcher/programs/acmecorp/goes>\n"+
		"Intigriti: Stops went from active to paused. <https://app.intigriti.com/researcher/programs/acmecorp/stops>" {
		t.Errorf("sent %q", got)
	}
	wantScope(t, "it", "noted")
	if got := pass(); len(got) > 0 {
		t.Errorf("nothing changed, and it sent %q", got)
	}
	for i := range 25 {
		before(t, "it", fmt.Sprintf("many%d", i), hosts(fmt.Sprintf("many%d.example.com", i)), "main")
		f.Set(fmt.Sprintf("it|stay%d", i), hosts(fmt.Sprintf("stay%d.example.com", i)), main)
	}
	if got := pass(); len(got) != 1 || strings.Count(got[0], "is gone") != 10 || !strings.HasSuffix(got[0], "\nand 15 more") {
		t.Errorf("25 programs that left: sent %q", got)
	}
}

// The operator's own bugbounty.sa list: an entry that left it leaves the inventory.
func TestStoreBBSA(t *testing.T) {
	fakeplatform.OpenDB(t)
	store := func(progs ...bbsa.Program) {
		t.Helper()
		res := newResult()
		if storeBBSA(progs, res); len(res.Errors) > 0 {
			t.Fatal(res.Errors)
		}
	}
	store(bbsa.Program{Handle: "acme", Name: "Acme", Hosts: []string{"a.example.com", "b.example.com"}, MobileAssets: []string{"android:com.example"}},
		bbsa.Program{Handle: "other", Name: "Other", Hosts: []string{"other.example.com"}})
	store(bbsa.Program{Handle: "acme", Name: "Acme", Hosts: []string{"a.example.com"}, Unrepresentable: []string{"x-*.example.com"}})
	if got := inventory(t, "sa", "acme"); !slices.Equal(got, []string{"a.example.com", "x-*.example.com"}) {
		t.Errorf("acme = %v", got)
	}
	if got := inventory(t, "sa", "other"); len(got) > 0 {
		t.Errorf("other = %v", got)
	}
}

func TestSyncUnknownSource(t *testing.T) {
	if _, err := Sync("nothing"); err == nil {
		t.Fatal("a source that does not exist must be an error")
	}
}

// While the server's own sweep reads HackerOne, a sync of every source does not.
func TestSyncLeavesHackerOneToTheSweep(t *testing.T) {
	fakeplatform.OpenDB(t)
	f := fakeplatform.New(t)
	f.Set("h1|acme", hosts("app.example.com"), f.Account(t, "h1", "main"))
	old := sources
	t.Cleanup(func() { sources = old })
	sources = slices.DeleteFunc(slices.Clone(old), func(s source) bool { return s.name != "h1" })
	for i, c := range []struct {
		watch, source string
		reads         int
	}{{"", "", 0}, {"", "h1", 1}, {"off", "", 2}} {
		t.Setenv("H1_SCOPE_WATCH", c.watch)
		if _, err := Sync(c.source); err != nil || f.Reads("h1|acme") != c.reads {
			t.Errorf("case %d: %d reads so far, want %d (%v)", i, f.Reads("h1|acme"), c.reads, err)
		}
	}
}

// A paused program stays in the catalog and is marked: with its scope when the platform
// shows that, by name alone when it never did. Nothing of it is announced here, the
// program watch does that.
func TestSyncPausedPrograms(t *testing.T) {
	status := func(code, handle string) string {
		all, err := db.CatalogStatuses()
		if err != nil {
			t.Fatal(err)
		}
		return all[code+"|"+handle]
	}
	for _, code := range []string{"h1", "bc", "it", "ywh"} {
		t.Run(code, func(t *testing.T) {
			sent := messages(t)
			fakeplatform.OpenDB(t)
			f := fakeplatform.New(t)
			main := f.Account(t, code, "main")
			before(t, code, "stops", hosts("stops.example.com"), "main")
			for _, h := range []string{"stops", "hidden", "runs"} {
				f.Set(code+"|"+h, hosts(h+".example.com"), main)
			}
			f.Pause(code+"|stops", true)
			f.Pause(code+"|hidden", true)
			f.Break(code+"|hidden", fakeplatform.Status(http.StatusForbidden))
			pass := func(stops, news string) {
				t.Helper()
				res := newResult()
				syncPlatform(code, res)
				res.Announce()
				if a, b, c := status(code, "stops"), status(code, "hidden"), status(code, "runs"); a != stops || b != "paused" || c != "active" {
					t.Errorf("stops %q, hidden %q, runs %q", a, b, c)
				}
				if got := sent(); len(got) > 0 != (code == "it") || code == "it" && !strings.Contains(got[0], news) {
					t.Errorf("sent %q", got)
				}
				wantScope(t, code, "stops", "stops.example.com")
				wantScope(t, code, "runs", "runs.example.com")
				if got := catalog(t, code, "hidden"); got == nil || len(got) > 0 {
					t.Errorf("a program whose scope cannot be read: %v, want it without hosts", got)
				}
			}
			pass("paused", "Stops went from active to paused.")
			f.Pause(code+"|stops", false)
			pass("active", "Stops went from paused to active.")

			f.Pause(code+"|stops", true)
			if err := RefreshProgram(code, "stops"); code == "bc" != errors.Is(err, ErrPaused) || code != "bc" && err != nil {
				t.Errorf("read for a hunt: %v", err)
			}
			if got := status(code, "stops"); code != "h1" && got != "paused" { // HackerOne says it in its list alone
				t.Errorf("read for a hunt, it is %q", got)
			}
		})
	}
}
