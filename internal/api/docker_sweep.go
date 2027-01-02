package api

// The docker exposure scan over every program at once: one scan that goes through the
// root domains of all in-scope, running programs, as the global nuclei sweep goes through
// the live hosts. It can pause, and goes on after a restart where it stopped.
//
// It asks the registries once for a company's name, however many country domains its
// program lists, and reports only what is clearly the company's (dockerhunt.Options.Strict).

import (
	"bufio"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/net/publicsuffix"

	"github.com/h0tak88r/AutoAR/internal/apikeys"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/scanner/dockerhunt"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const (
	dockerScanType    = "docker-exposure"
	dockerSweepTarget = "all-programs" // of one platform: all-programs-h1; of one program: h1/handle

	// dockerSweepBudget is how long a sweep may run. Docker Hub and GitHub answer only so
	// many requests an hour, and there are thousands of companies.
	dockerSweepBudget = 14 * 24 * time.Hour
)

// Seams for tests.
var (
	dockerSweepWorkers = 6
	dockerSweepHunt    = dockerhunt.Hunt
)

// dockerSweep is what a sweep covers. No platform: every program.
type dockerSweep struct {
	Platform, Program string
	NoVerify          bool
}

var programHandleRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)

func (o dockerSweep) target() string {
	switch {
	case o.Program != "":
		return o.Platform + "/" + o.Program
	case o.Platform != "":
		return dockerSweepTarget + "-" + o.Platform
	}
	return dockerSweepTarget
}

func (o dockerSweep) command() string {
	opt := func(k, v string) string {
		if v == "" {
			return ""
		}
		return k + "=" + v
	}
	return inprocessCommand(dockerScanType, o.target(), "sweep=true", opt("platform", o.Platform), opt("program", o.Program), boolOpt("no_verify", o.NoVerify))
}

// isDockerSweep tells a sweep from the scan of one domain.
func isDockerSweep(scanType, command string) bool {
	return strings.EqualFold(scanType, dockerScanType) && commandFlag(command, "sweep")
}

// dockerSweepOf reads back what command stored.
func dockerSweepOf(command string) dockerSweep {
	o := dockerSweep{NoVerify: commandFlag(command, "no_verify")}
	for _, f := range strings.Fields(command) {
		if v, ok := strings.CutPrefix(f, "platform="); ok {
			o.Platform = v
		} else if v, ok := strings.CutPrefix(f, "program="); ok {
			o.Program = v
		}
	}
	return o
}

// overlaps: both would look at the same programs.
func (o dockerSweep) overlaps(p dockerSweep) bool {
	return (o.Platform == "" || p.Platform == "" || o.Platform == p.Platform) &&
		(o.Program == "" || p.Program == "" || o.Program == p.Program)
}

// startDockerSweep answers POST /scan/docker with all=true.
func startDockerSweep(c *gin.Context, req ScanRequest) {
	bad := func(code int, format string, args ...any) {
		c.JSON(code, gin.H{"error": fmt.Sprintf(format, args...)})
	}
	if isTenant() {
		bad(http.StatusForbidden, "the docker scan of every program is disabled on this instance")
		return
	}
	o := dockerSweep{NoVerify: req.NoVerify != nil && *req.NoVerify}
	if req.Program != nil {
		o.Program = strings.ToLower(strings.TrimSpace(*req.Program))
	}
	if req.Platform != nil && strings.TrimSpace(*req.Platform) != "" {
		if p := strings.TrimSpace(*req.Platform); !strings.EqualFold(p, "all") {
			if o.Platform = bulkScanPlatformCode(p); o.Platform == "" {
				bad(http.StatusBadRequest, "unknown platform %q: use one of %s, or none for every program", p, strings.Join(bulkScanPlatforms, ", "))
				return
			}
		}
	}
	switch {
	case req.Domain != nil && strings.TrimSpace(*req.Domain) != "" || req.Namespaces != nil && strings.TrimSpace(*req.Namespaces) != "":
		bad(http.StatusBadRequest, "give a domain or all=true, not both")
		return
	case o.Program != "" && o.Platform == "":
		bad(http.StatusBadRequest, "program needs its platform")
		return
	case o.Program != "" && !programHandleRE.MatchString(o.Program):
		bad(http.StatusBadRequest, "invalid program handle %q", o.Program)
		return
	}
	if replayScanID(c) == "" {
		assets, err := db.InScopeWebAssets(o.Platform, o.Program)
		if err != nil {
			bad(http.StatusInternalServerError, "reading the scope: %v", err)
			return
		}
		if len(assets) == 0 {
			bad(http.StatusBadRequest, "no in-scope web targets found for %s; check that its scope is synced", o.target())
			return
		}
		active, err := db.ListActiveScans()
		if err != nil {
			bad(http.StatusInternalServerError, "reading the running scans: %v", err)
			return
		}
		for _, r := range active {
			if isDockerSweep(r.ScanType, r.Command) && o.overlaps(dockerSweepOf(r.Command)) {
				bad(http.StatusConflict, "a docker scan of %s is %s already (%s); it covers every domain by itself, so do not start it again", r.Target, r.Status, r.ScanID)
				return
			}
		}
	}
	scanID := generateScanID(c)
	go RunScanInProcessWithCommand(scanID, dockerScanType, o.target(), o.command(), func() error { return runDockerSweep(scanID, o) })
	okStarted(c, scanID, "Docker exposure scan of every in-scope program started ("+o.target()+")")
}

// dockerDomain is one root domain of a sweep.
type dockerDomain struct {
	Root    string `json:"root"`
	Program string `json:"program"`
	// InfraOnly: another domain of the program with the same name asks the registries.
	InfraOnly bool `json:"infra_only,omitempty"`
	// Aliases are those other domains, for the one that asks.
	Aliases []string `json:"aliases,omitempty"`
}

// dockerSkipped counts the domains that a sweep leaves out.
type dockerSkipped struct{ Paused, Out, Unknown int }

// dockerSweepDomains lists the root domains of the in-scope web assets, each confirmed by
// scope_check, so that nothing of a paused or closed program is in it.
func dockerSweepDomains(o dockerSweep) ([]dockerDomain, dockerSkipped, error) {
	var skipped dockerSkipped
	assets, err := db.InScopeWebAssets(o.Platform, o.Program)
	if err != nil {
		return nil, skipped, err
	}
	states := programPauseStates()
	type candidate struct {
		hosts  []string
		paused bool
	}
	roots := map[string]*candidate{}
	for _, a := range assets {
		host := bulkScanScopeHost(a.Asset)
		root := utils.RootDomain(strings.TrimPrefix(utils.HostOf(a.Asset), "*.")) // without the name that host asks for a wildcard
		if !realRootDomain(root) || sharedHosting[root] && !strings.Contains(strings.ToLower(a.Handle), dockerhunt.BrandLabel(root)) {
			continue
		}
		cand := roots[root]
		if cand == nil {
			cand = &candidate{}
			roots[root] = cand
		}
		switch states[strings.ToLower(a.Platform+"|"+a.Handle)] {
		case "paused", "closed":
			cand.paused = true
		default:
			if !slices.Contains(cand.hosts, host) {
				cand.hosts = append(cand.hosts, host)
			}
		}
	}
	var out []dockerDomain
	for root, cand := range roots {
		paused, outOf, program := cand.paused, false, ""
		for _, h := range cand.hosts {
			sc := triageScopeFor(h)
			if sc.Status == "in" {
				program = sc.Program
				break
			}
			paused = paused || sc.Status == "paused"
			outOf = outOf || sc.Status == "out"
		}
		switch {
		case program != "":
			out = append(out, dockerDomain{Root: root, Program: program})
		case paused:
			skipped.Paused++
		case outOf:
			skipped.Out++
		default:
			skipped.Unknown++
		}
	}
	// The shortest domain of a name asks for it, a .com before the others.
	slices.SortFunc(out, func(a, b dockerDomain) int {
		com := func(d dockerDomain) int {
			if strings.HasSuffix(d.Root, ".com") {
				return 0
			}
			return 1
		}
		return cmp.Or(cmp.Compare(a.Program, b.Program), cmp.Compare(com(a), com(b)), cmp.Compare(len(a.Root), len(b.Root)), cmp.Compare(a.Root, b.Root))
	})
	asks := map[string]int{}
	for i, d := range out {
		k := d.Program + "\x00" + dockerhunt.BrandLabel(d.Root)
		if first, ok := asks[k]; ok {
			out[i].InfraOnly = true
			out[first].Aliases = append(out[first].Aliases, d.Root)
		} else {
			asks[k] = i
		}
	}
	return out, skipped, nil
}

// realRootDomain leaves out what only looks like a domain in a scope list (robots.txt).
func realRootDomain(root string) bool {
	suffix, icann := publicsuffix.PublicSuffix(root)
	return root != suffix && (icann || strings.Contains(suffix, "."))
}

// sharedHosting are services where programs list a page or an app of theirs. Their own
// images and hosts are not that program's, only those of the service's own one.
var sharedHosting = map[string]bool{
	"github.com": true, "gitlab.com": true, "bitbucket.org": true, "docker.com": true, "quay.io": true, "npmjs.com": true, "pypi.org": true,
	"apple.com": true, "google.com": true, "microsoft.com": true, "amazonaws.com": true, "cloudfront.net": true, "windows.net": true,
	"facebook.com": true, "linkedin.com": true, "twitter.com": true, "x.com": true, "youtube.com": true, "instagram.com": true, "t.me": true,
	"notion.site": true, "atlassian.net": true, "zendesk.com": true, "salesforce.com": true, "hackerone.com": true, "bugcrowd.com": true,
}

// dockerSweepState is what a sweep that is not over keeps in its results folder: the
// domains, and one line for each that is done.
type dockerSweepState struct {
	scanID  string
	domains []dockerDomain

	mu      sync.Mutex
	done    map[string]bool
	entries []dockerhunt.SweepEntry
	at      sweepCheckpoint
}

func dockerSweepDomainsPath(scanID string) string {
	return sweepStateFile(scanID, ".docker-sweep-domains.json")
}

func dockerSweepDonePath(scanID string) string {
	return sweepStateFile(scanID, ".docker-sweep-done.jsonl")
}

// loadDockerSweep reads where a sweep stands, or lists its domains when it begins.
func loadDockerSweep(scanID string, o dockerSweep) (*dockerSweepState, error) {
	st := &dockerSweepState{scanID: scanID, done: map[string]bool{}}
	// A cut-off sweep has its tries in the checkpoint, also from before it had domains.
	st.at.Tries = readSweepCheckpoint(scanID).Tries + 1
	raw, err := os.ReadFile(dockerSweepDomainsPath(scanID))
	if err != nil || json.Unmarshal(raw, &st.domains) != nil || len(st.domains) == 0 {
		saveSweepCheckpoint(scanID, st.at)
		stdLog(scanID, "[INFO] Listing the root domains in scope…")
		var skipped dockerSkipped
		if st.domains, skipped, err = dockerSweepDomains(o); err != nil {
			return nil, err
		}
		if len(st.domains) == 0 {
			return nil, fmt.Errorf("no in-scope domain of a running program found for %s (%d paused, %d out of scope, %d unknown)", o.target(), skipped.Paused, skipped.Out, skipped.Unknown)
		}
		raw, _ = json.Marshal(st.domains)
		_ = os.Remove(dockerSweepDonePath(scanID))
		if err := os.WriteFile(dockerSweepDomainsPath(scanID), raw, 0o644); err != nil {
			return nil, fmt.Errorf("keeping the list of domains: %w", err)
		}
		names := 0
		for _, d := range st.domains {
			if !d.InfraOnly {
				names++
			}
		}
		stdLog(scanID, "[INFO] %d root domain(s) in scope, %d company name(s) to look up in the registries; left out: %d of paused or closed programs, %d out of scope, %d unknown",
			len(st.domains), names, skipped.Paused, skipped.Out, skipped.Unknown)
	} else if err := st.readDone(); err != nil {
		return nil, err
	} else {
		stdLog(scanID, "[INFO] Going on where it stopped: %d of %d domain(s) are done", len(st.done), len(st.domains))
	}
	st.at.Total = len(st.domains)
	st.at.Scanned, st.at.Batches = len(st.done), len(st.done)
	saveSweepCheckpoint(scanID, st.at)
	return st, nil
}

func (st *dockerSweepState) readDone() error {
	f, err := os.Open(dockerSweepDonePath(st.scanID))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 64<<20)
	for sc.Scan() {
		var e dockerhunt.SweepEntry
		// The last line may be cut off: that domain runs again.
		if json.Unmarshal(sc.Bytes(), &e) == nil && !st.done[e.Target] {
			st.done[e.Target] = true
			st.entries = append(st.entries, e)
		}
	}
	return sc.Err()
}

// finish writes what one domain gave and counts it as done.
func (st *dockerSweepState) finish(n int, d dockerDomain, res *dockerhunt.Result, runErr error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	e := dockerhunt.SweepEntry{Target: d.Root}
	if runErr == nil {
		e, runErr = dockerhunt.WriteSweepFindings(st.scanID, n, res)
	}
	e.Target, e.Program = d.Root, d.Program
	if runErr != nil {
		e.Error = runErr.Error()
		utils.RecordScanWarning(st.scanID, "[DOCKER] %s: %v", d.Root, runErr)
	}
	line, _ := json.Marshal(e)
	f, err := os.OpenFile(dockerSweepDonePath(st.scanID), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err == nil {
		// Its own line, also after one that was cut off.
		_, err = f.Write(append(append([]byte("\n"), line...), '\n'))
		err = errors.Join(err, f.Close())
	}
	if err != nil {
		stdLog(st.scanID, "[WARN] %s would run again after a restart: %v", d.Root, err)
	}
	st.done[d.Root] = true
	st.entries = append(st.entries, e)
	st.at.Scanned, st.at.Batches, st.at.Tries = len(st.done), len(st.done), 1
	saveSweepCheckpoint(st.scanID, st.at)
	if e.Findings > 0 {
		stdLog(st.scanID, "[FOUND] %s (%s): %d finding(s)", d.Root, d.Program, e.Findings)
		queueScanImport(scanImport{ScanID: st.scanID, Reason: "docker sweep: " + d.Root, Finished: true}, false)
	}
}

func (st *dockerSweepState) remove() {
	clearSweepCheckpoint(st.scanID)
	for _, p := range []string{dockerSweepDomainsPath(st.scanID), dockerSweepDonePath(st.scanID)} {
		_ = os.Remove(p)
	}
}

// runDockerSweep goes through the domains, several at once. It returns ErrScanPaused
// when somebody paused it, after the domains that were running.
func runDockerSweep(scanID string, o dockerSweep) (ended error) {
	ctx := utils.CurrentScanContext()
	if err := os.MkdirAll(filepath.Dir(dockerSweepDomainsPath(scanID)), 0o755); err != nil {
		return err
	}
	st, err := loadDockerSweep(scanID, o)
	if err != nil {
		clearSweepCheckpoint(scanID)
		return err
	}
	defer func() {
		if !errors.Is(ended, ErrScanPaused) {
			st.remove()
		}
	}()

	hubUser, hubToken, github := apikeys.Get("DOCKERHUB_USERNAME"), apikeys.Get("DOCKERHUB_TOKEN"), apikeys.Get("GITHUB_TOKEN")
	if hubToken == "" {
		stdLog(scanID, "[WARN] No Docker Hub token in Settings: fewer images can be pulled")
	}
	if github == "" {
		stdLog(scanID, "[WARN] No GitHub token in Settings: images on GHCR are only looked up for the first domains")
	}
	route := &nodeRoute{scanID: scanID}
	defer route.close()
	opts := dockerhunt.Options{
		Route:    route.get,
		NoVerify: o.NoVerify, Strict: true, MaxNamespaces: 5, MaxLookups: 8, MaxRepos: 50, MaxTags: 3, MaxDeep: 5,
		Clients:     dockerhunt.NewClients(hubUser, hubToken, github),
		HostAllowed: func(host string) bool { return triageScopeFor(host).Status == "in" },
	}
	var wg sync.WaitGroup
	places := make(chan struct{}, dockerSweepWorkers)
	paused := false
	for i, d := range st.domains {
		st.mu.Lock()
		done := st.done[d.Root]
		st.mu.Unlock()
		if done {
			continue
		}
		select {
		case places <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
		if paused = takeScanPause(scanID); paused {
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-places }()
			utils.SetGoroutineScanID(scanID)
			defer utils.ClearGoroutineScanID()
			var res *dockerhunt.Result
			err := utils.SafeCall(func() (err error) {
				opts := opts
				opts.Target, opts.InfraOnly, opts.Aliases = d.Root, d.InfraOnly, d.Aliases
				res, err = dockerSweepHunt(ctx, opts)
				return err
			})
			if ctx.Err() == nil { // else it was cut off and is not done
				st.finish(i, d, res, err)
			}
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		st.writeInventory(o)
		return err
	}
	if paused {
		return ErrScanPaused
	}
	return st.writeInventory(o)
}

// writeInventory writes what was seen besides the findings, at the end.
func (st *dockerSweepState) writeInventory(o dockerSweep) error {
	found, unconfirmed, pulled, skipped := 0, 0, 0, 0
	for _, e := range st.entries {
		found += e.Findings
		unconfirmed += e.UnverifiedTotal
		pulled += len(e.Scanned)
		skipped += len(e.Skipped)
	}
	stdLog(st.scanID, "[SUMMARY] docker exposure of %s: %d of %d domain(s) done, %d finding(s), %d key(s) that no provider confirmed (in the inventory), %d image(s) scanned, %d left out by size or limits",
		o.target(), len(st.entries), len(st.domains), found, unconfirmed, pulled, skipped)
	return dockerhunt.WriteSweepInventory(st.scanID, o.target(), st.entries)
}
