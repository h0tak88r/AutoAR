package api

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/scanner/dockerhunt"
)

// setPauseState marks "platform|handle" programs paused for the scope gate.
func setPauseState(t *testing.T, paused ...string) {
	t.Helper()
	st := pauseStore{Programs: map[string]pauseEntry{}, Baselined: map[string]bool{}}
	for _, k := range paused {
		st.Programs[strings.ToLower(k)] = pauseEntry{S: "paused", T: 1}
	}
	b, _ := json.Marshal(st)
	if err := db.SetSetting(programWatchPauseKeyV2, string(b)); err != nil {
		t.Fatal(err)
	}
	programPauseStatesInvalidate()
	t.Cleanup(programPauseStatesInvalidate)
}

// sweepHunts replaces the scan of one domain. Each waits for a receive from next when
// next is not nil. It returns the domains that were scanned.
func sweepHunts(t *testing.T, next chan struct{}, hunt func(dockerhunt.Options) *dockerhunt.Result) func() []string {
	t.Helper()
	var mu sync.Mutex
	var ran []string
	old, workers := dockerSweepHunt, dockerSweepWorkers
	t.Cleanup(func() { dockerSweepHunt, dockerSweepWorkers = old, workers })
	dockerSweepHunt = func(_ context.Context, o dockerhunt.Options) (*dockerhunt.Result, error) {
		mu.Lock()
		name := o.Target
		if o.InfraOnly {
			name += " (hosts only)"
		}
		if len(o.Aliases) > 0 {
			name += " and " + strings.Join(o.Aliases, " ")
		}
		ran = append(ran, name)
		mu.Unlock()
		if next != nil {
			<-next
		}
		res := &dockerhunt.Result{Target: o.Target, RootDomain: o.Target}
		if hunt != nil {
			res = hunt(o)
		}
		return res, nil
	}
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := slices.Clone(ran)
		slices.Sort(out)
		return out
	}
}

func sweepScopes(t *testing.T) {
	t.Helper()
	withTestDB(t)
	asset := func(p, handle, a string, in bool) db.ProgramScopeAsset {
		return db.ProgramScopeAsset{Platform: p, Handle: handle, Asset: a, AssetType: "URL", InScope: in}
	}
	for platform, assets := range map[string][]db.ProgramScopeAsset{
		"cantina": {
			asset("cantina", "prog-a", "app.alpha.com", true),
			asset("cantina", "prog-a", "api.alpha.com", true),
			asset("cantina", "prog-a", "alpha.co.uk", true), // the same name: only its hosts
			asset("cantina", "prog-a", "https://github.com/alpha", true),
			asset("cantina", "prog-a", "https://app.alpha.com/robots.txt", true),
			asset("cantina", "prog-a", "robots.txt", true),
			{Platform: "cantina", Handle: "prog-a", Asset: "*.beta.com", AssetType: "WILDCARD", InScope: true},
			{Platform: "cantina", Handle: "prog-a", Asset: "*.github.io", AssetType: "WILDCARD", InScope: true}, // no domain of anybody
			asset("cantina", "prog-oos", "out.gamma.com", false),
			asset("cantina", "prog-paused", "app.delta.com", true),
		},
		"h1": {asset("h1", "prog-b", "bravo.com", true), asset("h1", "prog-c", "charlie.com", true)},
	} {
		if err := replaceProgramScopes(platform, assets); err != nil {
			t.Fatal(err)
		}
	}
	setPauseState(t, "cantina|prog-paused")
}

func bulkScan(t *testing.T, args map[string]any) string {
	t.Helper()
	var out struct {
		ScanID string `json:"scan_id"`
	}
	if err := json.Unmarshal([]byte(mcpOK(t, mcpCallTool("bulk_scan", args))), &out); err != nil || out.ScanID == "" {
		t.Fatalf("no scan id: %v %+v", err, out)
	}
	return out.ScanID
}

func scanEnded(id string) func() bool {
	return func() bool { return scanStatus(id) == "completed" && !scanWorkerTracked(id) }
}

// One call is one scan over every domain in scope, without those of paused programs.
func TestBulkScanIsOneScan(t *testing.T) {
	sweepScopes(t)
	ran := sweepHunts(t, nil, nil)
	for _, c := range []struct {
		args   map[string]any
		target string
		want   []string
	}{
		{map[string]any{}, "all-programs", []string{"alpha.co.uk (hosts only)", "alpha.com and alpha.co.uk", "beta.com", "bravo.com", "charlie.com"}},
		{map[string]any{"platform": "hackerone"}, "all-programs-h1", []string{"bravo.com", "charlie.com"}},
		{map[string]any{"platform": "h1", "program": "Prog-B"}, "h1/prog-b", []string{"bravo.com"}},
	} {
		before := len(ran())
		id := bulkScan(t, c.args)
		waitFor(t, "the scan to end", scanEnded(id))
		rec, _ := db.GetScan(id)
		if rec.Target != c.target || rec.ScanType != dockerScanType {
			t.Errorf("%v: target %q type %q", c.args, rec.Target, rec.ScanType)
		}
		if n := len(ran()) - before; n != len(c.want) {
			t.Errorf("%v: %d domains, want %q (all so far: %q)", c.args, n, c.want, ran())
		}
		if before == 0 && !slices.Equal(ran(), c.want) {
			t.Errorf("%v: scanned %q, want %q", c.args, ran(), c.want)
		}
		if _, err := os.Stat(dockerSweepDomainsPath(id)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the state of a finished scan stays: %v", err)
		}
	}
	// run_scan reaches the same scan.
	res := mcpCallTool("run_scan", map[string]any{"type": "docker", "corpus": true, "platform": "h1", "name": "all of h1"})
	if res["isError"] == true {
		t.Fatalf("run_scan: %v", res)
	}
	waitFor(t, "it to run", func() bool { return len(ran()) == 10 })
}

func TestBulkScanRefuses(t *testing.T) {
	sweepScopes(t)
	next := make(chan struct{})
	sweepHunts(t, next, nil)
	refused := func(tool string, args map[string]any, want string) {
		t.Helper()
		res := mcpCallTool(tool, args)
		if text := resText(res); res["isError"] != true || !strings.Contains(text, want) {
			t.Errorf("%s %v: %s, want %q", tool, args, text, want)
		}
	}
	refused("bulk_scan", map[string]any{"platform": "notaplatform"}, "unknown platform")
	refused("bulk_scan", map[string]any{"program": "prog-a"}, "needs its platform")
	refused("bulk_scan", map[string]any{"platform": "h1", "program": "a b"}, "invalid program")
	refused("bulk_scan", map[string]any{"platform": "immunefi"}, "no in-scope web targets")
	refused("bulk_scan", map[string]any{"platform": "h1", "program": "prog-nobody"}, "h1/prog-nobody")
	refused("run_scan", map[string]any{"type": "docker", "corpus": true, "target": "bravo.com"}, "not both")
	refused("run_scan", map[string]any{"type": "docker"}, "needs a target")

	// A second one for the same programs would only repeat the first.
	id := bulkScan(t, map[string]any{"platform": "h1"})
	waitFor(t, "the first to run", func() bool { return scanStatus(id) == "running" })
	refused("bulk_scan", map[string]any{"platform": "h1"}, id)
	refused("bulk_scan", map[string]any{}, "all-programs-h1 is running already")
	other := bulkScan(t, map[string]any{"platform": "cantina"})
	close(next)
	waitFor(t, "both to end", func() bool { return scanEnded(id)() && scanEnded(other)() })
}

// It pauses between two domains and goes on with the ones that are left, also after a restart.
func TestDockerSweepPausesAndGoesOn(t *testing.T) {
	sweepScopes(t)
	next := make(chan struct{})
	ran := sweepHunts(t, next, nil)
	dockerSweepWorkers = 1
	id := bulkScan(t, map[string]any{})
	waitFor(t, "the first domain", func() bool { return len(ran()) == 1 })
	if _, err := PauseScanByID(id); err != nil {
		t.Fatal(err)
	}
	next <- struct{}{}
	waitFor(t, "the scan to pause", func() bool { return scanStatus(id) == scanStatusPaused && !scanWorkerTracked(id) })
	if ck, ok := loadSweepCheckpoint(id); !ok || ck.Scanned != 1 || ck.Total != 5 {
		t.Fatalf("checkpoint: %+v %v", ck, ok)
	}
	if _, err := ResumeScanByID(id, "alice"); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		next <- struct{}{}
	}
	waitFor(t, "the scan to end", scanEnded(id))
	if got := ran(); len(got) != 5 || len(slices.Compact(got)) != 5 {
		t.Errorf("scanned %q, want each of the five once", got)
	}

	// Cut off by a restart with one domain done.
	rec := &db.ScanRecord{ScanID: "cut-off", ScanType: dockerScanType, Target: "all-programs-h1", Status: "running",
		Command: dockerSweep{Platform: "h1", NoVerify: true}.command(), StartedAt: time.Now(), LastUpdate: time.Now()}
	if err := db.CreateScan(rec); err != nil {
		t.Fatal(err)
	}
	saveSweepCheckpoint(rec.ScanID, sweepCheckpoint{Total: 2, Scanned: 1, Tries: 1})
	for p, text := range map[string]string{
		dockerSweepDomainsPath(rec.ScanID): `[{"root":"bravo.com","program":"h1 prog-b"},{"root":"charlie.com","program":"h1 prog-c"}]`,
		dockerSweepDonePath(rec.ScanID):    `{"target":"bravo.com"}` + "\n" + `{"target":"charl`,
	} {
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	before := len(ran())
	fn, why := interruptedScanResume(rec)
	if fn == nil {
		t.Fatal(why)
	}
	go func() { next <- struct{}{} }()
	if err := fn(); err != nil {
		t.Fatal(err)
	}
	if n := len(ran()) - before; n != 1 {
		t.Errorf("%d domains after the restart, want charlie.com only", n)
	}
}

// Only what is the company's and confirmed becomes a finding, and it names the company.
func TestDockerSweepFindings(t *testing.T) {
	sweepScopes(t)
	sweepHunts(t, nil, func(o dockerhunt.Options) *dockerhunt.Result {
		if !o.Strict || o.HostAllowed == nil || o.HostAllowed("out.gamma.com") || !o.HostAllowed("bravo.com") {
			t.Errorf("options of %s: %+v", o.Target, o)
		}
		res := &dockerhunt.Result{Target: o.Target, RootDomain: o.Target}
		if o.Target == "bravo.com" {
			key := func(name string, verified string) string {
				return `{"DetectorName":"` + name + `","Verified":` + verified + `,"SourceMetadata":{"Data":{"Docker":{"image":"bravo/app","tag":"1","file":"/` + name + `"}}}}`
			}
			res.Secrets = []string{key("AWS", "true"), key("Box", "false"), key("URI", "false")}
			res.HistoryHits = []dockerhunt.HistoryHit{{Image: "bravo/app:1", Step: 2, Rule: "ssh-private-key-copied", Severity: "high", Instruction: "COPY id_rsa /root"}}
			res.Exposures = []dockerhunt.InfraExposure{{Kind: "docker-api-open", URL: "http://build.bravo.com:2375/version", Severity: "high", Detail: "Docker Engine API without a login"},
				{Kind: "harbor", URL: "https://harbor.bravo.com", Severity: "info", Detail: "Harbor"}}
		}
		return res
	})
	id := bulkScan(t, map[string]any{"platform": "h1"})
	waitFor(t, "the scan to end", scanEnded(id))
	if j, ok := scanImports.next(); !ok || j.ScanID != id { // each find is told at once
		t.Errorf("queued for Findings: %+v %v", j, ok)
	}
	if hits, created := ingestScanFindings(id, false); hits != 2 || created != 2 {
		t.Errorf("%d findings, %d new, want 2", hits, created)
	}
	list, _, err := db.ListFindings(db.FindingFilter{ScanID: id, Limit: 10})
	if err != nil || len(list) != 2 {
		t.Fatalf("findings: %v %v", list, err)
	}
	hosts := []string{list[0].Host, list[1].Host}
	slices.Sort(hosts)
	if !slices.Equal(hosts, []string{"bravo.com", "build.bravo.com"}) || list[0].Severity != "high" || list[1].Severity != "high" {
		t.Errorf("%+v and %+v", list[0], list[1])
	}
	if rec, _ := db.GetScan(id); rec.FilesUploaded != 2 {
		t.Errorf("the scan says %d findings, want 2", rec.FilesUploaded)
	}
}

// Exposed services reach Findings with their own title; leads do not.
func TestDockerRows(t *testing.T) {
	p := parseFindingFromObject(map[string]any{"module": dockerScanType, "type": "docker-docker-api-open", "target": "example.com", "severity": "critical",
		"finding": "Docker Engine API without a login", "url": "http://build.example.com:2375/version"}, "")
	p.File = "docker-exposed-infra-00001.json"
	f, ok := findingFromRow("s", p)
	if !ok || f.Name != "Docker Engine API without a login" || f.Host != "build.example.com" || f.Severity != "critical" {
		t.Errorf("%+v", f)
	}
	for file, want := range map[string]bool{"docker-exposed-infra.json": true, "docker-exposed-infra-00001.json": true, "docker-layer-secrets-00001.json": true,
		"docker-inventory.json": false, "docker-inventory-build-steps.json": false, "docker-inventory-unconfirmed-keys.json": false} {
		if got := ingestableVulnFile(file) && inferCategoryFromFileName(file) == "vulnerability"; got != want {
			t.Errorf("%s goes into Findings: %v, want %v", file, got, want)
		}
	}
}

func TestDockerSweepCommand(t *testing.T) {
	for _, o := range []dockerSweep{{}, {Platform: "h1"}, {Platform: "ywh", Program: "acme", NoVerify: true}} {
		if got := dockerSweepOf(o.command()); got != o || !isDockerSweep(dockerScanType, o.command()) || !sweepCanPause(dockerScanType, o.target(), o.command()) {
			t.Errorf("%+v became %+v (%s)", o, got, o.command())
		}
	}
	if isDockerSweep(dockerScanType, "inprocess:docker-exposure target=example.com no_verify=true") {
		t.Error("the scan of one domain is no sweep")
	}
	h1, acme, other := dockerSweep{Platform: "h1"}, dockerSweep{Platform: "h1", Program: "acme"}, dockerSweep{Platform: "h1", Program: "other"}
	if !h1.overlaps(dockerSweep{}) || !acme.overlaps(h1) || acme.overlaps(other) || h1.overlaps(dockerSweep{Platform: "bc"}) {
		t.Error("overlaps")
	}
	for root, want := range map[string]bool{"example.com": true, "example.co.uk": true, "acme.github.io": true, "robots.txt": false, "boot.ini": false, "co.uk": false, "": false} {
		if realRootDomain(root) != want {
			t.Errorf("%q: want %v", root, want)
		}
	}
}

// bulk_scan is a member-allowed tool, the same tier as run_scan.
func TestBulkScanMemberAllowed(t *testing.T) {
	if !mcpMemberTools["bulk_scan"] {
		t.Fatal("bulk_scan must be on the member allowlist (same tier as run_scan)")
	}
	if _, admin := mcpAdminOnlyTools["bulk_scan"]; admin {
		t.Fatal("bulk_scan must not be admin-only")
	}
}
