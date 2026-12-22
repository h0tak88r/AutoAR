package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/bbcatalog"
	"github.com/h0tak88r/AutoAR/internal/bbcatalog/fakeplatform"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// huntRules are the hosts a created hunt may and may not reach, as "allow
// exact_domain app.example.com" lines, sorted: the databases order their rows differently.
func huntRules(task map[string]any) string {
	var rules []huntRule
	raw, _ := json.Marshal(task["intercept_rules"])
	_ = json.Unmarshal(raw, &rules)
	var out []string
	for _, r := range rules {
		out = append(out, r.Action+" "+r.Kind+" "+r.Pattern)
	}
	slices.Sort(out)
	return strings.Join(out, "\n") + "\n"
}

// readAgo stores a program's scope as a sync that long ago left it, in the inventory and
// the catalog: hosts, and "-host" for an excluded one. What AutoAR cannot read itself is
// in the inventory only. It returns the time of that sync.
func readAgo(t *testing.T, platform, handle string, ago time.Duration, assets ...string) int64 {
	t.Helper()
	at := time.Now().Add(-ago)
	var rows []db.ProgramScopeAsset
	var domains []db.CatalogDomain
	for _, a := range assets {
		name, out := strings.CutPrefix(a, "-")
		rows = append(rows, db.ProgramScopeAsset{Platform: platform, Handle: handle, ProgramName: handle, Asset: name, AssetType: "URL",
			InScope: !out, Accounts: []string{"main"}, SeenAt: at.Unix()})
		domains = append(domains, db.CatalogDomain{Domain: name, InScope: !out})
	}
	if err := db.MergeProgramScopeInventory(rows); err != nil {
		t.Fatal(err)
	}
	if bbcatalog.CanRefresh(platform) {
		if err := db.SaveCatalogProgram(db.CatalogProgram{Source: platform, Handle: handle, Company: handle}, domains); err != nil {
			t.Fatal(err)
		}
	}
	return at.Unix()
}

func freshHuntSetup(t *testing.T) (*fakeplatform.Fake, *fakeEngine) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	programPauseStatesInvalidate()
	invalidateHostProgramCache()
	wait := huntScopeWait
	t.Cleanup(func() { huntScopeWait = wait; programPauseStatesInvalidate(); invalidateHostProgramCache() })
	return fakeplatform.New(t), newFakeEngine(t)
}

// A new hunt reads its program's scope from the platform first. When that does not
// work, it goes by a stored one of the last week and says so, and is refused
// otherwise; and it is always refused when the platform does not have the program.
func TestHuntReadsTheScopeFirst(t *testing.T) {
	names := map[string]string{"h1": "HackerOne", "bc": "Bugcrowd", "it": "Intigriti", "ywh": "YesWeHack"}
	fakeplatform.DBs(t, func(t *testing.T) {
		f, e := freshHuntSetup(t)
		day := 24 * time.Hour
		date := func(ago time.Duration) string { return time.Now().Add(-ago).UTC().Format("2 January 2006") }
		tokens := map[string]string{}
		for code := range names {
			tokens[code] = f.Account(t, code, "main")
		}
		for code, name := range names {
			for _, c := range []struct {
				state string
				ago   time.Duration
				reads int
				code  int
				says  string // the note, or the refusal
			}{
				{"up", 10 * time.Minute, 0, 201, ""},
				{"up", 3 * day, 1, 201, ""},
				{"up", 65 * day, 1, 201, ""},
				{"down", 10 * time.Minute, 0, 201, ""},
				{"down", 5 * time.Hour, 1, 201, "could not be read from " + name + " just now. The hunt goes by the one read on " + date(5*time.Hour) + ", 5 hours ago."},
				{"down", 3 * day, 1, 201, "The hunt goes by the one read on " + date(3*day) + ", 3 days ago."},
				{"down", 65 * day, 1, 409, "the stored one is from " + date(65*day) + ", so nothing was started. Try again later, or renew the " + name + " account \"main\" in Settings."},
				{"slow", 3 * day, 1, 201, "The hunt goes by the one read on " + date(3*day)},
				{"slow", 65 * day, 1, 409, "the stored one is from " + date(65*day) + ", so nothing was started. Try again later, or renew the " + name + " account \"main\" in Settings."},
				{"gone", 10 * time.Minute, 0, 201, ""},
				{"gone", 3 * day, -1, 409, name + " says that "},
				{"gone", 65 * day, -1, 409, "is not there, or not visible to any of your accounts, so it cannot be hunted."},
				{"empty", 3 * day, 1, 201, "The hunt goes by the one read on " + date(3*day)},
				{"empty", 65 * day, 1, 409, "the stored one is from " + date(65*day)},
			} {
				h := fmt.Sprintf("%s-%s-%d", code, c.state, int(c.ago.Hours()))
				what, at := fmt.Sprintf("%s, %s, stored %s ago", name, c.state, c.ago), "."+h+".example.com"
				readAgo(t, code, h, c.ago, "app"+at, "moved"+at, "left"+at)
				if c.state != "gone" {
					f.Set(code+"|"+h, []fakeplatform.Asset{{Name: "app" + at, Type: "url"}, {Name: "new" + at, Type: "url"}, {Name: "moved" + at, Type: "url", Out: true}}, tokens[code])
				}
				huntScopeWait = 20 * time.Second
				switch c.state {
				case "down":
					f.Break(code+"|"+h, fakeplatform.Status(http.StatusBadGateway))
				case "slow":
					huntScopeWait = 100 * time.Millisecond
					f.Break(code+"|"+h, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
				case "empty":
					f.Set(code+"|"+h, nil)
				}
				made := len(e.created)
				status, out, raw := huntReq(t, "member", "POST", "/api/hunt/engine/tasks", map[string]any{"platform": code, "handle": h})
				if status != c.code || len(e.created)-made != map[bool]int{true: 1}[status == 201] {
					t.Errorf("%s: %d %s", what, status, raw)
					continue
				}
				if c.reads >= 0 && f.Reads(code+"|"+h) != c.reads {
					t.Errorf("%s: the scope was read %d times, want %d", what, f.Reads(code+"|"+h), c.reads)
				}
				said := fmt.Sprint(out["note"])
				if status != 201 {
					said = fmt.Sprint(out["error"])
				}
				if c.says == "" && said != "" || !strings.Contains(said, c.says) {
					t.Errorf("%s: it says %q, want %q", what, said, c.says)
				}
				if status != 201 {
					continue
				}
				rules := huntRules(e.created[made])
				want := []string{"allow exact_domain app", "allow exact_domain moved", "allow exact_domain left"}
				not := []string{"new", "block exact_domain moved"}
				if c.state == "up" && c.reads == 1 {
					want, not = []string{"allow exact_domain app", "allow exact_domain new", "block exact_domain moved"}, []string{"allow exact_domain moved", "left"}
				}
				for _, w := range want {
					if !strings.Contains(rules, w+at+"\n") {
						t.Errorf("%s: no rule %q in\n%s", what, w, rules)
					}
				}
				for _, n := range not {
					if strings.Contains(rules, n+at+"\n") {
						t.Errorf("%s: there must be no rule %q in\n%s", what, n, rules)
					}
				}
			}
		}
	})
}

// Which account to renew, and what to do without one.
func TestHuntScopeRefusalNamesTheAccount(t *testing.T) {
	huntTestDB(t)
	f, _ := freshHuntSetup(t)
	readAgo(t, "h1", "old", 65*24*time.Hour, "app.old.example")
	hunt := func() string {
		code, out, raw := huntReq(t, "admin", "POST", "/api/hunt/engine/tasks", map[string]any{"platform": "h1", "handle": "old"})
		if code != 409 {
			t.Fatalf("%d %s", code, raw)
		}
		return fmt.Sprint(out["error"])
	}
	if got := hunt(); !strings.HasSuffix(got, "Add a HackerOne account in Settings.") {
		t.Errorf("without an account: %s", got)
	}
	f.Expire(f.Account(t, "h1", "second"))
	if got := hunt(); !strings.HasSuffix(got, "Renew the HackerOne account \"second\" in Settings.") {
		t.Errorf("with an expired token: %s", got)
	}
	// Another account being told "not there" does not make up for it.
	f.Account(t, "h1", "third")
	if got := hunt(); !strings.HasSuffix(got, "Renew the HackerOne account \"second\" in Settings.") {
		t.Errorf("with an expired token and a stranger: %s", got)
	}
	// A program that is listed and was never read.
	if err := db.SaveCatalogProgram(db.CatalogProgram{Source: "h1", Handle: "new", Company: "New"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, out, _ := huntReq(t, "admin", "POST", "/api/hunt/engine/tasks", map[string]any{"platform": "h1", "handle": "new"}); !strings.Contains(fmt.Sprint(out["error"]), "AutoAR has not read it before") {
		t.Errorf("never read: %v", out)
	}
	f.Set("h1|new", []fakeplatform.Asset{{Name: "app.new.example", Type: "URL"}}, f.Account(t, "h1", "fourth"))
	if code, _, raw := huntReq(t, "admin", "POST", "/api/hunt/engine/tasks", map[string]any{"platform": "h1", "handle": "new"}); code != 201 {
		t.Errorf("never read, and now it was: %d %s", code, raw)
	}
	// The one account that saw a program is told that it is gone. Nobody waits for the others.
	readAgo(t, "h1", "left", 3*24*time.Hour, "app.left.example") // as "main" saw it
	f.Account(t, "h1", "main")
	if code, out, raw := huntReq(t, "admin", "POST", "/api/hunt/engine/tasks", map[string]any{"platform": "h1", "handle": "left"}); code != 409 || !strings.Contains(fmt.Sprint(out["error"]), "HackerOne says that left is not there") {
		t.Errorf("gone, with a stranger's expired token: %d %s", code, raw)
	}
}

// What AutoAR cannot read again is never refused: a platform it has no reader for
// says its date after a week, and a program added by hand says nothing.
func TestHuntOnScopeNobodyCanRead(t *testing.T) {
	huntTestDB(t) // "acme" on HackerOne and "beta", imported by hand
	f, _ := freshHuntSetup(t)
	f.Account(t, "h1", "main")
	zone := readAgo(t, "bizone", "zone", 104*24*time.Hour, "app.zone.example")
	readAgo(t, "bizone", "young", 3*24*time.Hour, "app.young.example")
	for program, want := range map[string]string{"bizone zone": "was last read from BI.ZONE on " + time.Now().Add(-104*24*time.Hour).UTC().Format("2 January 2006"),
		"bizone young": "", "h1 acme": "", "manual acme": "", "manual beta": ""} {
		platform, handle, _ := strings.Cut(program, " ")
		code, out, raw := huntReq(t, "member", "POST", "/api/hunt/engine/tasks", map[string]any{"platform": platform, "handle": handle})
		if note := fmt.Sprint(out["note"]); code != 201 || !strings.Contains(note, want) || want == "" && note != "" {
			t.Errorf("%s: %d %s, want the note %q", program, code, raw, want)
		}
	}
	if f.Reads("h1|") > 0 || f.Reads("h1|acme") > 0 {
		t.Error("a program added by hand was asked for at HackerOne")
	}
	for program, want := range map[string]string{"bizone/zone": fmt.Sprintf(`"scope_from":"BI.ZONE","scope_read_at":%d,`, zone),
		"h1/acme": `"scope_from":"","scope_read_at":0,`, "manual/beta": `"scope_from":"","scope_read_at":0,`} {
		if code, _, raw := huntReq(t, "member", "GET", "/api/hunt/engine/programs/"+program, nil); code != 200 || !strings.Contains(raw, want) {
			t.Errorf("%s, what the form shows: %d %s, want %s", program, code, raw, want)
		}
	}
	if said := fmt.Sprint(mcpHuntEngineRuns(mcpRoleAdmin, "mcp", "create", "", map[string]any{"program": "bizone zone"})); !strings.Contains(said, "created and started") || !strings.Contains(said, "was last read from BI.ZONE on ") {
		t.Errorf("MCP: %s", said)
	}
}

// What the program watch noted of a program is what is in scope there, not what is
// excluded: that is no read of the program, however new it is.
func TestHuntOnWhatOnlyTheWatchSaw(t *testing.T) {
	fakeplatform.DBs(t, func(t *testing.T) {
		f, e := freshHuntSetup(t)
		main := f.Account(t, "bc", "main")
		for _, h := range []string{"up", "down"} {
			if err := db.SaveAssetSnapshot("bc|"+h, "digest", []db.ScopeAsset{{Asset: "*." + h + ".example", Type: "website"}}); err != nil {
				t.Fatal(err)
			}
			f.Set("bc|"+h, []fakeplatform.Asset{{Name: "*." + h + ".example", Type: "website"}, {Name: "pay." + h + ".example", Type: "website", Out: true}}, main)
		}
		f.Break("bc|down", fakeplatform.Status(http.StatusBadGateway))
		if _, err := db.BackfillProgramScopeAssets(); err != nil { // as every start does
			t.Fatal(err)
		}
		if code, out, raw := huntReq(t, "member", "GET", "/api/hunt/engine/programs/bc/up", nil); code != 200 || fmt.Sprint(out["scope_read_at"]) != "0" {
			t.Errorf("the form shows a read that never was: %d %s", code, raw)
		}
		if code, _, raw := huntReq(t, "member", "POST", "/api/hunt/engine/tasks", map[string]any{"platform": "bc", "handle": "up"}); code != 201 || !strings.Contains(huntRules(e.created[0]), "block exact_domain pay.up.example\n") {
			t.Errorf("the exclusion is not known: %d %s", code, raw)
		}
		if code, _, raw := huntReq(t, "member", "POST", "/api/hunt/engine/tasks", map[string]any{"platform": "bc", "handle": "down"}); code != 409 || !strings.Contains(raw, "AutoAR has not read it before, so nothing was started") {
			t.Errorf("a program whose exclusions nobody knows: %d %s", code, raw)
		}
	})
}

// A program that its platform calls suspended (Intigriti) or switched off (YesWeHack), or
// hides the scope of because it is paused (Bugcrowd), when its scope is read for the hunt:
// not hunted until it is open again.
func TestHuntOnAPausedProgram(t *testing.T) {
	fakeplatform.DBs(t, func(t *testing.T) {
		for _, code := range []string{"it", "bc", "ywh"} {
			f, e := freshHuntSetup(t)
			main := f.Account(t, code, "main")
			readAgo(t, code, "acme", 3*24*time.Hour, "app.acme.example")
			f.Set(code+"|acme", []fakeplatform.Asset{{Name: "app.acme.example", Type: "url"}}, main)
			hunt := func() (int, string) {
				status, _, raw := huntReq(t, "member", "POST", "/api/hunt/engine/tasks", map[string]any{"platform": code, "handle": "acme"})
				return status, raw
			}
			f.Pause(code+"|acme", true)
			for i := range 2 { // read now, and with Intigriti read just before
				if code == "ywh" && i == 1 { // the other word for it
					f.Break("ywh|acme", func(w http.ResponseWriter, _ *http.Request) {
						fmt.Fprint(w, `{"archived":true,"scopes":[{"scope":"app.acme.example","scope_type":"web-application"}]}`)
					})
				}
				if status, raw := hunt(); status != 409 || !strings.Contains(raw, "cme is paused right now, so it cannot be hunted.") {
					t.Errorf("%s, a paused program: %d %s", code, status, raw)
				}
			}
			f.Break(code+"|acme", nil)
			f.Pause(code+"|acme", false)
			if err := bbcatalog.RefreshProgram(code, "acme"); err != nil {
				t.Fatal(err)
			}
			if status, raw := hunt(); status != 201 || len(e.created) != 1 {
				t.Errorf("%s, open again: %d %s", code, status, raw)
			}
		}
	})
}

// Right after the first pass over rows of two months ago, a new hunt has today's
// scope: what moved out is forbidden, what left is not in it, and a copy of the
// program that was made by hand before that does not bring it back.
func TestHuntAfterTheFirstPass(t *testing.T) {
	fakeplatform.DBs(t, func(t *testing.T) {
		f, e := freshHuntSetup(t)
		resetH1Sweep(t)
		var copied []importScopeInput
		for _, a := range []string{"app.acme.example", "moved.acme.example", "left.acme.example", "extra.acme.example"} {
			copied = append(copied, importScopeInput{Asset: a, Type: "URL"})
		}
		if res, err := importPrograms([]importProgramInput{{Name: "Acme", Handle: "acme", Platform: "HackerOne", Scope: copied}}, "test"); err != nil || res[0].Error != "" {
			t.Fatal(res, err)
		}
		if _, err := db.BackfillProgramScopeAssets(); err != nil { // as every start does
			t.Fatal(err)
		}
		for _, code := range []string{"h1", "it"} {
			readAgo(t, code, "acme", 65*24*time.Hour, "app.acme.example", "moved.acme.example", "left.acme.example")
			f.Set(code+"|acme", []fakeplatform.Asset{{Name: "app.acme.example", Type: "URL"}, {Name: "new.acme.example", Type: "URL"}, {Name: "moved.acme.example", Type: "URL", Out: true}},
				f.Account(t, code, "main"))
		}
		h1ScopeSweepOnce()
		if res, err := bbcatalog.Sync("it"); err != nil || len(res.Errors) > 0 {
			t.Fatal(res, err)
		}
		if _, err := db.BackfillProgramScopeAssets(); err != nil {
			t.Fatal(err)
		}
		for _, program := range []string{"h1", "it", "manual"} {
			hunt := func(targets ...string) (int, string) {
				code, _, raw := huntReq(t, "member", "POST", "/api/hunt/engine/tasks", map[string]any{"platform": program, "handle": "acme", "targets": targets})
				return code, raw
			}
			if code, raw := hunt("left.acme.example"); code != 400 || !strings.Contains(raw, "not in the scope") {
				t.Errorf("%s, a host that left: %d %s", program, code, raw)
			}
			if code, raw := hunt("moved.acme.example"); code != 400 || !strings.Contains(raw, "out of scope") {
				t.Errorf("%s, a host that moved out: %d %s", program, code, raw)
			}
			if code, raw := hunt(); code != 201 {
				t.Errorf("%s: %d %s", program, code, raw)
				continue
			}
			task := e.created[len(e.created)-1]
			rules, all := huntRules(task), fmt.Sprint(task)
			if strings.Contains(all, "left.acme.example") || strings.Contains(rules, "allow exact_domain moved") || !strings.Contains(rules, "block exact_domain moved.acme.example\n") ||
				!strings.Contains(rules, "allow exact_domain app.acme.example\n") || !strings.Contains(rules, "allow exact_domain new.acme.example\n") ||
				strings.Contains(rules, "extra.acme.example") != (program != "it") {
				t.Errorf("%s: the hunt is\n%s", program, rules)
			}
			if sc := triageScopeFor("left.acme.example"); sc.Status != "unknown" {
				t.Errorf("scope check of a host that left: %+v", sc)
			}
		}
		if f.Reads("h1|acme") != 1 || f.Reads("it|acme") != 1 {
			t.Errorf("read %d and %d times; what a pass has just read is not read again", f.Reads("h1|acme"), f.Reads("it|acme"))
		}
	})
}

// A program added by hand is a copy of its platform's: what the platform has removed
// since is not in it any more, unless it was added again after that.
func TestHuntOnACopyOfWhatLeft(t *testing.T) {
	fakeplatform.DBs(t, func(t *testing.T) {
		freshHuntSetup(t)
		asset := []db.ProgramScopeAsset{{Asset: "app.copy.example", AssetType: "URL", InScope: true}}
		hunt := func() int {
			code, _, _ := huntReq(t, "member", "POST", "/api/hunt/engine/tasks", map[string]any{"platform": "h1", "handle": "copy"})
			return code
		}
		add := func() {
			t.Helper()
			if _, _, err := db.AddManualCatalogProgram("h1", db.CatalogProgram{Handle: "copy", Company: "Copy"}, []db.CatalogDomain{{Domain: "app.copy.example", InScope: true}}); err != nil {
				t.Fatal(err)
			}
		}
		add()
		if code := hunt(); code != 201 {
			t.Fatalf("a program added by hand: %d", code)
		}
		if err := db.ReplaceProgramScopeFor("h1", "copy", asset); err != nil {
			t.Fatal(err)
		}
		time.Sleep(1100 * time.Millisecond) // the dates are whole seconds
		if err := db.ReplaceProgramScopeFor("h1", "copy", nil); err != nil {
			t.Fatal(err)
		}
		if code := hunt(); code == 201 {
			t.Error("the copy brings back what the platform removed")
		}
		if _, err := db.BackfillProgramScopeAssets(); err != nil {
			t.Fatal(err)
		}
		if code := hunt(); code == 201 {
			t.Error("the copy brings back what the platform removed, after a restart")
		}
		time.Sleep(1100 * time.Millisecond)
		add()
		if code := hunt(); code != 201 {
			t.Errorf("a program added again after that: %d", code)
		}
	})
}

// While the platform lists the program, what it removed stays out of a hunt and of the
// scope check, whatever a copy made by hand says and however new that is: one more host
// added to the copy does not make its other hosts new.
func TestCopyKeepsOutWhatThePlatformRemoved(t *testing.T) {
	fakeplatform.DBs(t, func(t *testing.T) {
		f, e := freshHuntSetup(t)
		main := f.Account(t, "h1", "main")
		add := func(handle string, hosts ...string) {
			t.Helper()
			var domains []db.CatalogDomain
			for _, h := range hosts {
				domains = append(domains, db.CatalogDomain{Domain: h, InScope: true})
			}
			if _, _, err := db.AddManualCatalogProgram("h1", db.CatalogProgram{Handle: handle, Company: handle}, domains); err != nil {
				t.Fatal(err)
			}
		}
		lists := func(handle string, names ...string) {
			t.Helper()
			var scope []fakeplatform.Asset
			for _, n := range names {
				scope = append(scope, fakeplatform.Asset{Name: n, Type: "URL"})
			}
			f.Set("h1|"+handle, scope, main)
			if err := bbcatalog.RefreshProgram("h1", handle); err != nil {
				t.Fatal(err)
			}
		}
		check := func(when, handle string, want map[string]string, rules ...string) {
			t.Helper()
			slices.Sort(rules)
			invalidateHostProgramCache()
			for host, status := range want {
				if sc := triageScopeFor(host); sc.Status != status {
					t.Errorf("%s: scope check of %s: %+v, want %s", when, host, sc, status)
				}
				code, _, raw := huntReq(t, "member", "POST", "/api/hunt/engine/tasks", map[string]any{"platform": "h1", "handle": handle, "targets": []string{host}})
				if (code == 201) != (status == "in") {
					t.Errorf("%s: a hunt on %s: %d %s", when, host, code, raw)
				}
			}
			if code, _, raw := huntReq(t, "member", "POST", "/api/hunt/engine/tasks", map[string]any{"platform": "h1", "handle": handle}); code != 201 {
				t.Fatalf("%s: %d %s", when, code, raw)
			}
			if got := strings.Split(strings.TrimSpace(huntRules(e.created[len(e.created)-1])), "\n"); !slices.Equal(got, rules) {
				t.Errorf("%s: the hunt's rules are %q, want %q", when, got, rules)
			}
		}
		// A copy with single hosts, one of them below a wildcard that is removed.
		add("acme", "app.acme.example", "old.acme.example", "x.dev.acme.example")
		lists("acme", "app.acme.example", "old.acme.example", "*.dev.acme.example")
		lists("acme", "app.acme.example")
		want := map[string]string{"app.acme.example": "in", "old.acme.example": "unknown", "x.dev.acme.example": "unknown"}
		check("the platform removed them", "acme", want, "allow exact_domain app.acme.example")
		// A copy with a wildcard over what is removed.
		add("wide", "*.wide.example")
		lists("wide", "app.wide.example", "old.wide.example", "*.dev.wide.example")
		lists("wide", "app.wide.example")
		wide := map[string]string{"app.wide.example": "in", "blog.wide.example": "in", "old.wide.example": "unknown", "x.dev.wide.example": "unknown"}
		wideRules := []string{"allow exact_domain app.wide.example", "allow domain_suffix wide.example", "block fuzzy_url ://wide.example",
			"block domain_suffix dev.wide.example", "block exact_domain old.wide.example"}
		check("the platform removed them under the copy's wildcard", "wide", wide, wideRules...)

		time.Sleep(1100 * time.Millisecond) // the dates are whole seconds
		add("acme", "extra.acme.example")
		add("wide", "extra.wide.example")
		want["extra.acme.example"], wide["extra.wide.example"] = "in", "in"
		for _, when := range []string{"one more host in the copy", "and a restart"} {
			check(when, "acme", want, "allow exact_domain app.acme.example", "allow exact_domain extra.acme.example")
			check(when, "wide", wide, append([]string{"allow exact_domain extra.wide.example"}, wideRules...)...)
			if _, err := db.BackfillProgramScopeAssets(); err != nil {
				t.Fatal(err)
			}
		}
	})
}
