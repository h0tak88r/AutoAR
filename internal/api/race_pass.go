package api

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
)

// cveRe pulls a CVE id out of a template id or path. Compiled once rather
// than per template.
var cveRe = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

// ─── Race pass ────────────────────────────────────────────────────────────────
// When the template watch picks up a HIGH/CRITICAL CVE template, that CVE gets
// a sweep of its own over EVERY live target, put in the scan queue at once,
// instead of waiting with the rest of the batch until no sweep runs.
//
// No host is picked or left out by its fingerprint: a fingerprint misses
// products behind a proxy, a custom title or a blank page. The scan is an
// ordinary sweep, so it waits for the scans before it, ends at the scan time
// limit of the settings, can be paused, and goes on after a restart. Its hits
// become alerts and findings like those of every sweep; nothing is submitted.
//
// One race pass waits at a time. CVE templates that arrive meanwhile are kept
// for the next one and run together: several templates in one sweep cost far
// less than a sweep each.
//
// RACE_PASS=off (setting or env) puts these templates back in the batch.

const (
	// racePassRanKey is the setting that remembers which template revisions had
	// their pass: a batch that waits is read again on every tick, also after a
	// restart.
	racePassRanKey = "nuclei_race_pass_ran"
	racePassRanTTL = 30 * 24 * time.Hour

	racePassIDPrefix = "race-"
)

var (
	// racePassWaiting: a race pass is in the queue and has not had its turn.
	racePassWaiting atomic.Bool
	// racePassLaunch starts the sweep of a race pass (a seam for tests).
	racePassLaunch = racePassLaunchSweep
)

// racePassEnabled reports whether the race pass is active.
func racePassEnabled() bool {
	if v, _ := db.GetSetting("RACE_PASS"); strings.EqualFold(strings.TrimSpace(v), "off") {
		return false
	}
	return !strings.EqualFold(strings.TrimSpace(os.Getenv("RACE_PASS")), "off")
}

// racePassEligible reports whether a freshly watched template should get its
// own sweep: exploitable severity and a CVE anchor. The CVE anchor
// comes from the PDCP classification field when present, with a fallback to
// the template ID/URI — PDCP's classification index often lags the template
// itself by hours (exactly the window the race pass exists for). Like the
// full auto-run, only merged, statically safe templates qualify — an
// unreviewed PR draft never runs automatically.
func racePassEligible(t pdcpTemplate) bool {
	if racePassCVE(t) == "" || nucleiWatchAutoRunBlock(t) != "" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(t.Severity)) {
	case "high", "critical":
		return strings.TrimSpace(t.Raw) != ""
	}
	return false
}

// racePassCVE resolves the CVE a template targets: classification first, then
// the template ID, then the repo URI (http/cves/2026/CVE-2026-1234.yaml).
func racePassCVE(t pdcpTemplate) string {
	if len(t.Class.CVEs) > 0 && strings.HasPrefix(t.Class.CVEs[0], "CVE-") {
		return t.Class.CVEs[0]
	}
	if m := cveRe.FindString(t.ID); m != "" {
		return m
	}
	return cveRe.FindString(t.URI)
}

// racePassRan is what had its pass: template revision (nucleiTemplateRevKey)
// and when.
func racePassRan() map[string]int64 {
	ran := map[string]int64{}
	if v, _ := db.GetSetting(racePassRanKey); v != "" {
		if err := json.Unmarshal([]byte(v), &ran); err != nil {
			logger.GetLogger().Infof("[RACE-PASS] the list of finished passes is not readable, starting a new one: %v", err)
			return map[string]int64{}
		}
	}
	return ran
}

// racePassMarkRan adds revisions to racePassRan and drops the old ones.
func racePassMarkRan(revs ...string) {
	now := time.Now()
	ran := racePassRan()
	for rev, at := range ran {
		if now.Sub(time.Unix(at, 0)) > racePassRanTTL {
			delete(ran, rev)
		}
	}
	for _, rev := range revs {
		ran[rev] = now.Unix()
	}
	raw, err := json.Marshal(ran)
	if err == nil {
		err = db.SetSetting(racePassRanKey, string(raw))
	}
	if err != nil {
		logger.GetLogger().Infof("[RACE-PASS] could not save which templates ran: %v", err)
	}
}

// racePassTake puts the CVE templates of a watch batch in the scan queue as one
// sweep and returns the rest of the batch. later are those that have to wait for
// the next cycle: they must then be read again.
func racePassTake(batch []pdcpTemplate) (rest, later []pdcpTemplate) {
	ran := racePassRan()
	var fresh []pdcpTemplate
	for _, t := range batch {
		if !racePassEligible(t) {
			rest = append(rest, t)
		} else if _, done := ran[nucleiTemplateRevKey(t.ID, t.Raw)]; !done {
			fresh = append(fresh, t)
		}
	}
	if len(fresh) == 0 {
		return rest, nil
	}
	busy := rootPipelinesBusy()
	if racePassWaiting.Load() {
		busy = "the race pass before it is still in the queue"
	}
	if busy != "" {
		logger.GetLogger().Infof("[NUCLEI-WATCH] %d CVE template(s) wait for the next cycle: %s", len(fresh), busy)
		return rest, fresh
	}
	if len(fresh) > nucleiWatchMaxTemplates {
		fresh, later = fresh[:nucleiWatchMaxTemplates], fresh[nucleiWatchMaxTemplates:]
		logger.GetLogger().Infof("[NUCLEI-WATCH] %d CVE template(s) wait for the next cycle: more than one scan takes", len(later))
	}
	if !racePassLaunch(fresh) {
		return append(rest, fresh...), later
	}
	revs := make([]string, 0, len(fresh))
	for _, t := range fresh {
		revs = append(revs, nucleiTemplateRevKey(t.ID, t.Raw))
	}
	racePassMarkRan(revs...)
	return rest, later
}

// racePassWait notes that a race pass waits for its turn, until turn is called.
func racePassWait() (turn func()) {
	racePassWaiting.Store(true)
	var once sync.Once
	return func() { once.Do(func() { racePassWaiting.Store(false) }) }
}

// racePassLaunchSweep starts the sweep of a race pass; false when its templates
// could not be stored.
func racePassLaunchSweep(batch []pdcpTemplate) bool {
	cves := make([]string, 0, len(batch))
	for _, t := range batch {
		cves = append(cves, racePassCVE(t))
	}
	name := strings.Join(cves, ", ")
	if title := strings.TrimSpace(batch[0].Name); len(batch) == 1 && title != "" {
		name += " — " + title
	}
	turn := racePassWait()
	ok := startWatchSweep(batch, watchSweep{
		// The "race-cve-" ids are how Findings knows these hits (db/findings.go).
		ScanID: racePassIDPrefix + strings.ToLower(cves[0]) + "-" + time.Now().Format("20060102150405"),
		Name:   "Race pass: " + name,
		Banner: func(scanID string, _ int) string {
			return fmt.Sprintf("[RUN] **Race pass** — %s against all live hosts, in the scan queue (scan `%s`)", discordCode(strings.Join(cves, ", "), 300), scanID)
		},
		OnTurn: turn,
		OnEnd:  turn,
	})
	if !ok {
		turn()
	}
	return ok
}

// raceProgramsForHost resolves the catalog programs whose scope COVERS a
// matched host: an exact host entry or a "*." wildcard over one of its
// parents, out-of-scope entries taking precedence (db.SearchCatalogByDomain).
// Programs that merely list a parent host are dropped — app.acme.com in scope
// says nothing about x.acme.com. Order: in scope and accepting submissions,
// then in scope but paused/closed, then out of scope.
func raceProgramsForHost(host string) []db.CatalogDomainMatch {
	matches, err := db.SearchCatalogByDomain(host, 20)
	if err != nil {
		return nil
	}
	var live, paused, oos []db.CatalogDomainMatch
	var states map[string]string
	for _, m := range matches {
		switch {
		case m.MatchKind == db.CatalogMatchRelated:
			continue
		case !m.InScope:
			oos = append(oos, m)
		default:
			if states == nil {
				states = programPauseStates()
			}
			if catalogProgramInactive(states, m) != "" {
				paused = append(paused, m)
			} else {
				live = append(live, m)
			}
		}
	}
	return append(append(live, paused...), oos...)
}

// catalogProgramInactive returns "paused"/"closed" when the program-watch
// pause map (fed by the platforms' submission state) says the catalog
// program is not accepting submissions, "" otherwise.
func catalogProgramInactive(states map[string]string, m db.CatalogDomainMatch) string {
	switch st := states[strings.ToLower(m.Source+"|"+m.Handle)]; st {
	case "paused", "closed":
		return st
	}
	return ""
}

// raceHostOf reduces a matched-at URL to its bare host (port stripped when a
// numeric port suffix is present; bare IPv6 literals may lose their tail — a
// harmless edge for catalog lookups).
func raceHostOf(matched string) string {
	h := matched
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexByte(h, '/'); i >= 0 {
		h = h[:i]
	}
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		suffix := h[i+1:]
		port := suffix != ""
		for j := 0; j < len(suffix) && port; j++ {
			if suffix[j] < '0' || suffix[j] > '9' {
				port = false
			}
		}
		if port {
			h = h[:i]
		}
	}
	return h
}

// raceScopeTag renders the catalog verdict for a hit's host as one webhook
// line: [IN SCOPE], [PAUSED] (in scope but not accepting submissions),
// [OUT OF SCOPE] catalog-listed but out of scope, [NO PROGRAM MATCH] no
// covering program at all. Shared by
// the per-hit webhook in runGlobalNucleiScan so reportable hits are
// distinguishable from unreportable ones without opening the dashboard.
// programs comes from raceProgramsForHost (covering matches only, best first).
func raceScopeTag(programs []db.CatalogDomainMatch) string {
	if len(programs) == 0 {
		return "[NO PROGRAM MATCH]"
	}
	p := programs[0]
	if p.InScope {
		if st := catalogProgramInactive(programPauseStates(), p); st != "" {
			return fmt.Sprintf("[PAUSED] program %s — %s `%s` (in scope, not accepting submissions)", st, p.Source, discordSpanText(p.Handle, 80))
		}
		return fmt.Sprintf("[IN SCOPE] %s `%s`", p.Source, discordSpanText(p.Handle, 80))
	}
	return fmt.Sprintf("[OUT OF SCOPE] %s `%s`", p.Source, discordSpanText(p.Handle, 80))
}
