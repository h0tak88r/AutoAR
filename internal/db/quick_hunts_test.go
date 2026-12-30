package db

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestQuickHuntRows(t *testing.T) {
	testDB(t)
	add := func(target, state, kind string) *QuickHunt {
		t.Helper()
		h := &QuickHunt{Target: target, Kind: kind, State: state, Platform: "ywh", Handle: "acme", Program: "Acme 100%", Facts: []QuickFact{{Label: "Added by", Value: "a \"platform\""}}}
		if ok, err := AddQuickHunt(h); err != nil || !ok || h.ID == 0 {
			t.Fatalf("add %s: %v %v", target, ok, err)
		}
		return h
	}
	first, second := add("app.example.com", QuickChecking, QuickScope), add("api.example.com", QuickChecking, QuickSubdomain)
	if ok, err := AddQuickHunt(&QuickHunt{Target: "app.example.com", Kind: QuickSubdomain, State: QuickChecking}); err != nil || ok {
		t.Fatalf("an address had its turn twice: %v %v", ok, err)
	}
	now := time.Now()
	if due, err := QuickHuntsDue(QuickChecking, now, 10); err != nil || len(due) != 2 || due[0].ID != first.ID || due[0].Facts[0].Value != "a \"platform\"" {
		t.Fatalf("due: %+v %v", due, err)
	}
	first.NextTry = now.Add(time.Hour).Unix()
	if ok, err := SaveQuickHunt(first, QuickChecking); err != nil || !ok {
		t.Fatalf("save: %v %v", ok, err)
	}
	second.DecidedBy, second.State, second.TaskID, second.Findings = "tester", QuickRunning, 7, QuickFindings{High: 2}
	if ok, err := SaveQuickHunt(second, QuickChecking); err != nil || !ok {
		t.Fatalf("save: %v %v", ok, err)
	}
	second.State = QuickDone
	if ok, err := SaveQuickHunt(second, QuickChecking); err != nil || ok {
		t.Fatalf("an old copy was saved over a newer one: %v %v", ok, err)
	}
	if due, _ := QuickHuntsDue(QuickChecking, now, 10); len(due) != 0 {
		t.Errorf("due before its time: %+v", due)
	}
	waits := add("ask.example.com", QuickWaiting, QuickScope)
	counts, err := CountQuickHunts()
	if err != nil || counts[QuickRunning] != 1 || counts[QuickWaiting] != 1 || counts[QuickChecking] != 1 || counts[QuickDone] != 0 {
		t.Errorf("counts: %v %v", counts, err)
	}
	for _, c := range []struct {
		state, q string
		want     int
	}{{"", "", 2}, {QuickWaiting, "", 1}, {"", "API.", 1}, {"", "100%", 2}, {"", "0_%", 0}, {QuickDone, "", 0}} {
		if list, n, err := ListQuickHunts(c.state, c.q, 10, 0); err != nil || n != c.want || len(list) != c.want {
			t.Errorf("list %q %q: %d of %d, %v", c.state, c.q, len(list), n, err)
		}
	}
	if h, err := QuickHuntOn("api.example.com"); err != nil || h.TaskID != 7 || h.Findings.High != 2 || h.State != QuickRunning {
		t.Errorf("by address: %+v %v", h, err)
	}
	if _, err := GetQuickHunt(waits.ID + 99); !errors.Is(err, ErrNoQuickHunt) {
		t.Errorf("no such one: %v", err)
	}
	if ids, err := QuickHuntTasks(); err != nil || !slices.Equal(ids, []int64{7}) {
		t.Errorf("hunts: %v %v", ids, err)
	}
}

func TestProgramAssetHistory(t *testing.T) {
	testDB(t)
	old, now := time.Unix(1700000000, 0), time.Unix(1800000000, 0)
	for _, n := range []struct {
		key    string
		assets []string
		at     time.Time
	}{{"ywh|acme", []string{"app.example.com", "*.example.com"}, old}, {"ywh|acme", []string{"app.example.com", "new.example.com"}, now}, {"bc|other", []string{"app.example.com"}, now}, {"bc|other", nil, now}} {
		if err := NoteProgramAssets(n.key, n.assets, n.at); err != nil {
			t.Fatal(err)
		}
	}
	got, err := ProgramAssetHistory("app.example.com")
	if err != nil || len(got) != 2 || got[0].ProgramKey != "ywh|acme" || !got[0].At.Equal(old) || !got[1].At.Equal(now) {
		t.Errorf("history: %+v %v", got, err)
	}
	// What was stored before there was a history, also what the platform has taken out since.
	c, err := programScopeAssetsDB()
	if err != nil {
		t.Fatal(err)
	}
	for asset, at := range map[string]int64{"https://api.example.com/": 1600000000, "api.example.com": 1650000000, "app.example.com": 1500000000, "late.example.com": 1799999999} {
		if err := c.exec(`INSERT INTO program_scope_assets (platform, handle, asset, asset_key, present, first_seen_at) VALUES ('ywh', 'acme', ?, ?, 0, ?)`, asset, asset, at); err != nil {
			t.Fatal(err)
		}
	}
	if err := SeedProgramAssetHistory(time.Unix(1790000000, 0), func(platform, handle, asset, typ string) (string, string) {
		return platform + "|" + handle, strings.Trim(strings.TrimPrefix(asset, "https://"), "/")
	}); err != nil {
		t.Fatal(err)
	}
	for asset, want := range map[string]int64{"api.example.com": 1600000000, "app.example.com": 1500000000, "new.example.com": now.Unix(), "late.example.com": 0} {
		at := int64(0)
		if got, err := ProgramAssetHistory(asset); err != nil {
			t.Fatal(err)
		} else if len(got) > 0 {
			at = got[0].At.Unix()
		}
		if at != want {
			t.Errorf("%s first seen at %d, want %d", asset, at, want)
		}
	}
	if got, err := ProgramAssetHistory("none.example.com"); err != nil || len(got) != 0 {
		t.Errorf("history of nothing: %+v %v", got, err)
	}
}

// A new live name is one that turned up by itself under a domain that is known for a while.
func TestNewLiveHosts(t *testing.T) {
	testDB(t)
	c, err := quickHuntDB()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	host := func(domain, name, source string, live bool, domainAt, at time.Time) {
		t.Helper()
		if err := c.exec(`INSERT INTO domains (domain, created_at) VALUES (?, ?) ON CONFLICT (domain) DO NOTHING`, domain, domainAt); err != nil {
			t.Fatal(err)
		}
		if err := c.exec(`INSERT INTO subdomains (domain_id, subdomain, is_live, source, created_at) SELECT id, ?, ?, ?, ? FROM domains WHERE domain = ?`, name, live, source, at, domain); err != nil {
			t.Fatal(err)
		}
	}
	month, hour := now.AddDate(0, -1, 0), now.Add(-time.Hour)
	host("example.com", "new.example.com", "", true, month, hour)
	host("example.com", "dead.example.com", "", false, month, hour)
	host("example.com", "hunted.example.com", "hunt", true, month, hour)
	host("example.com", "old.example.com", "", true, month, now.AddDate(0, 0, -10))
	host("example.com", "done.example.com", "", true, month, hour)
	host("fresh.example", "www.fresh.example", "", true, now.Add(-2*time.Hour), hour)
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		host("import.example", n+".import.example", "", true, month, hour)
	}
	if _, err := AddQuickHunt(&QuickHunt{Target: "done.example.com", Kind: QuickSubdomain, State: QuickSkipped}); err != nil {
		t.Fatal(err)
	}
	got, err := NewLiveHosts(now.AddDate(0, 0, -2), 4)
	if err != nil || len(got) != 1 || got[0].Host != "new.example.com" || got[0].Domain != "example.com" {
		t.Errorf("new names: %+v %v", got, err)
	}
	if at, err := HostKnownSince("OLD.example.com"); err != nil || now.Sub(at) < 9*24*time.Hour {
		t.Errorf("known since %v %v", at, err)
	}
	if at, err := HostKnownSince("never.example.com"); err != nil || !at.IsZero() {
		t.Errorf("never seen: %v %v", at, err)
	}
}
