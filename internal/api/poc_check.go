package api

// The PoC check: is a public "PoC" worth a look? Every link that would confirm
// a CVE is read first (repo tree, README and code, or the write-up) and gets a
// verdict, kept on the link itself:
//
//	exploit | detect            a real PoC
//	version-only | writeup      kept and labelled: nothing in it triggers the bug
//	fake | empty | gone |       turned down: the link does not confirm the CVE,
//	advert | reference          the next PoC that appears still can
//
// What needs no judgement is decided by rule (the repo was taken down, has no
// commit, or holds a README without a single request); the rest is the AI's
// call. Without an AI answer the link counts as not checked and stays, and the
// background check comes back to it. The check also asks GitHub once a day
// whether the repos still exist: fakes are usually taken down within days.
//
// Nothing of a PoC is ever run, and no link is deleted: a turned-down one stays
// on the CVE with its verdict.

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const (
	pocCheckEvery    = 2 * time.Minute
	pocCheckPerTick  = 6
	pocCheckDeadline = 5 * time.Minute
	pocCheckAIPause  = 10 * time.Minute // after the provider failed
	pocCheckUpAfter  = 24 * time.Hour   // how often a repo is asked for
	pocCheckUpMax    = 25               // repos asked per tick
	pocEmptyFor      = 24 * time.Hour   // an empty repo may get its code later
)

// pocRejectedWhy: the kinds that do not confirm a CVE, as the page says them.
var pocRejectedWhy = map[string]string{
	"fake":      "fake",
	"empty":     "empty, or only a README",
	"gone":      "taken down",
	"advert":    "an advert",
	"reference": "the product's own code or notes, no PoC",
}

// pocKindRank orders the verdicts of a CVE's links: the best one speaks for it.
var pocKindRank = map[string]int{"exploit": 5, "detect": 4, "version-only": 3, "writeup": 2, "": 1, cveRadarPoCUnreviewed: 1}

// pocRead is what one link holds.
type pocRead struct {
	Source *pocdaySource // nil when nothing could be read
	Kind   string        // a verdict that needs no AI
	Note   string
	Warn   string // what the malware screen saw, for the AI to weigh
}

// Seams for tests.
var (
	pocCheckRead = pocCheckReadLink
	pocCheckUp   = pocCheckRepoState
)

// pocReadmeRequestRE: a README that carries the PoC itself, as a raw request, a
// command or a code block.
var pocReadmeRequestRE = regexp.MustCompile("(?im)^\\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) /\\S* HTTP/|\\bcurl\\s[^\\n]*https?://|^\\s*```\\s*(python|bash|sh|http|js|javascript|php|ruby|go|c|java|html|xml|yaml|powershell|console|shell)\\b")

// pocGitHubRepoRE finds the repo behind any GitHub link (commit, file, release).
var pocGitHubRepoRE = regexp.MustCompile(`^https://github\.com/([A-Za-z0-9-]+)/([A-Za-z0-9._-]+)`)

const pocGoneNote = "The repo no longer exists on GitHub."

func pocRepoErrKind(err error) (kind, note string) {
	if err == nil {
		return "", ""
	}
	switch msg := err.Error(); {
	case strings.HasSuffix(msg, "-> 404"), strings.HasSuffix(msg, "-> 451"):
		return "gone", pocGoneNote
	case strings.HasSuffix(msg, "-> 409"): // "Git Repository is empty."
		return "empty", "The repo has no files."
	}
	return "", ""
}

// pocCheckReadLink reads one PoC link as text. An error means "ask again
// later" (rate limit, network).
func pocCheckReadLink(cve, link string) (pocRead, error) {
	owner, repo, ref, sub := "", "", "", ""
	if m := ghTreeLinkRE.FindStringSubmatch(link); m != nil {
		owner, repo, ref, sub = m[1], m[2], m[3], m[4]
	} else if m := ghRepoLinkRE.FindStringSubmatch(link); m != nil {
		owner, repo = m[1], m[2]
	}
	if repo == "" {
		if sources, _ := pocdayGatherSources(cve, []db.CVEPoCLink{{Link: link}}); len(sources) > 0 {
			return pocRead{Source: &sources[0]}, nil
		}
		m := pocGitHubRepoRE.FindStringSubmatch(link)
		if m == nil {
			return pocRead{}, nil
		}
		if state, err := pocCheckUp(m[1], m[2]); err != nil || state == "" {
			return pocRead{}, err
		}
		return pocRead{Kind: "gone", Note: pocGoneNote}, nil
	}
	src, warn, err := pocdayRepoSource(owner, repo, cve, ref, sub)
	if err != nil {
		if kind, note := pocRepoErrKind(err); kind != "" {
			return pocRead{Kind: kind, Note: note}, nil
		}
		return pocRead{}, err
	}
	if len(src.Listing) == 0 && !pocReadmeRequestRE.MatchString(src.Text) {
		return pocRead{Kind: "empty", Note: "Only a README, with no request or code in it."}, nil
	}
	return pocRead{Source: src, Warn: warn}, nil
}

// pocCheckRepoState asks GitHub whether a repo is still there: "gone", or "".
func pocCheckRepoState(owner, repo string) (string, error) {
	_, err := pocdayGitHubGet("https://api.github.com/repos/" + owner + "/" + repo)
	if kind, _ := pocRepoErrKind(err); kind == "gone" {
		return kind, nil
	}
	return "", err
}

// pocCheckOne gives one link its verdict. PoC is "unreviewed" when there is
// none: nothing could be read, or useAI is false and it takes the AI. An error
// is errPoCUnread (GitHub, network) or the AI provider's.
func pocCheckOne(ctx context.Context, it cveRadarItem, link string, useAI bool) (cveRadarTags, error) {
	tags := cveRadarHeuristicTags(it)
	read, err := pocCheckRead(it.ID, link)
	if err != nil {
		return tags, fmt.Errorf("%w: %w", errPoCUnread, err)
	}
	if read.Kind != "" {
		tags.PoC, tags.Note = read.Kind, read.Note
		return tags, nil
	}
	if read.Source == nil || !useAI {
		return tags, nil
	}
	return cveRadarAIReview(ctx, it, *read.Source, read.Warn)
}

// ── verdicts on the stored links ─────────────────────────────────────────────

func pocLinkKey(link string) string {
	link = strings.TrimSpace(link)
	link = strings.TrimSuffix(strings.TrimPrefix(link, "<"), ">")
	return strings.ToLower(strings.TrimSuffix(strings.TrimRight(link, "/"), ".git"))
}

func pocLinkUsable(l db.CVEPoCLink) bool {
	if _, no := pocRejectedWhy[l.Kind]; no {
		return false
	}
	_, blocked := pocBlockedLink(l.Link)
	return !blocked
}

// pocState derives a CVE's PoC state from its links: confirmed while one
// usable link is left, and the best verdict among the usable ones.
func pocState(links []db.CVEPoCLink) db.CVEPoCState {
	st := db.CVEPoCState{Links: links}
	var usable []db.CVEPoCLink
	for _, l := range links {
		if !pocLinkUsable(l) {
			continue
		}
		usable = append(usable, l)
		if pocKindRank[l.Kind] > pocKindRank[st.Kind] {
			st.Kind = l.Kind
		}
	}
	st.Confirmed, st.FirstAt = len(usable) > 0, cveRadarEarliestPoC(usable)
	return st
}

// pocSaveVerdict keeps a verdict on a CVE's link, adding the link when the CVE
// does not have it yet.
func pocSaveVerdict(cveID, source, link string, tags cveRadarTags, now time.Time) error {
	kind := tags.PoC
	if kind == cveRadarPoCUnreviewed {
		return nil
	}
	defer pocRejectedForget()
	return db.EditCVEPoCLinks(cveID, func(links []db.CVEPoCLink) db.CVEPoCState {
		key := pocLinkKey(link)
		at := -1
		for i := range links {
			if pocLinkKey(links[i].Link) == key {
				at = i
			}
		}
		if at < 0 {
			links = append(links, db.CVEPoCLink{Source: source, Link: link, SeenAt: now.Unix()})
			at = len(links) - 1
		}
		links[at].Kind, links[at].Note, links[at].CheckedAt = kind, tags.Note, now.Unix()
		return pocState(links)
	})
}

var (
	pocRejectedMu  sync.Mutex
	pocRejectedAt  time.Time
	pocRejectedSet map[string]int64 // "CVE|link" -> when an empty repo may be read again (0 = never)
)

func pocRejectedForget() {
	pocRejectedMu.Lock()
	pocRejectedAt = time.Time{}
	pocRejectedMu.Unlock()
}

// pocLinkRejected reports whether the check turned this link down for this
// CVE. The radar's sources return the same repos every cycle.
func pocLinkRejected(cveID, link string) bool {
	pocRejectedMu.Lock()
	defer pocRejectedMu.Unlock()
	if time.Since(pocRejectedAt) > time.Minute {
		pocRejectedSet, pocRejectedAt = map[string]int64{}, time.Now()
		rows, err := db.ListCVEsWithPoCLinks()
		if err != nil {
			logger.GetLogger().Infof("[POC-CHECK] verdicts unavailable: %v", err)
		}
		for _, r := range rows {
			for _, l := range pocdayLinks(r) {
				if _, no := pocRejectedWhy[l.Kind]; no {
					until := int64(0)
					if l.Kind == "empty" {
						until = l.CheckedAt + int64(pocEmptyFor/time.Second)
					}
					pocRejectedSet[r.CVEID+"|"+pocLinkKey(l.Link)] = until
				}
			}
		}
	}
	until, ok := pocRejectedSet[strings.ToUpper(cveID)+"|"+pocLinkKey(link)]
	return ok && (until == 0 || time.Now().Unix() < until)
}

// pocRejectedLink is the turned-down link a person can look at.
func pocRejectedLink(rec *db.CVERecord) string {
	for _, l := range pocdayLinks(rec) {
		if pocRejectedWhy[l.Kind] != "" && l.Kind != "gone" {
			_, link := splitFeedProof(l.Link)
			return link
		}
	}
	return ""
}

// pocRejectedNote says why a CVE has no PoC left ("" when it has one, or never
// had any).
func pocRejectedNote(rec *db.CVERecord) string {
	if rec.PoCPublished {
		return ""
	}
	var parts []string
	seen := map[string]bool{}
	for _, l := range pocdayLinks(rec) {
		if why := pocRejectedWhy[l.Kind]; why != "" && !seen[l.Kind] {
			seen[l.Kind] = true
			parts = append(parts, strings.TrimSuffix(why+": "+l.Note, ": "))
		}
	}
	return strings.Join(parts, " · ")
}

// ── before the alert ─────────────────────────────────────────────────────────

// cveRadarAcceptPoCs stores what the review said about this cycle's CVEs and
// splits them: accepted ones are alerted, the ones whose every PoC was turned
// down go on waiting for a real one.
func cveRadarAcceptPoCs(items []cveRadarItem, now time.Time) (accepted, refused []cveRadarItem) {
	for _, it := range items {
		if _, no := pocRejectedWhy[it.Tags.PoC]; no {
			refused = append(refused, it)
		} else {
			accepted = append(accepted, it)
		}
		for _, p := range it.PoCs {
			if _, no := pocRejectedWhy[p.Tags.PoC]; !no {
				cveRadarLogPoC(it.ID, it.CVSS, p.Source, p.Link)
			}
			if err := pocSaveVerdict(it.ID, p.Source, p.Link, p.Tags, now); err != nil {
				logger.GetLogger().Infof("[POC-CHECK] %s: verdict not saved: %v", it.ID, err)
			}
		}
	}
	return accepted, refused
}

// ── in the background ────────────────────────────────────────────────────────

var (
	pocCheckOnce    sync.Once
	pocCheckAIAfter time.Time                // the provider failed: no AI before this
	pocCheckNext    = map[string]time.Time{} // "CVE|link" that gave no verdict -> next try
)

// StartPoCCheck checks the PoCs already listed, newest first, and keeps asking
// whether their repos still exist.
func StartPoCCheck() {
	pocCheckOnce.Do(func() {
		go func() {
			defer utils.RecoverPanic("poc-check:loop")
			for {
				time.Sleep(pocCheckEvery)
				utils.GuardedRun("poc-check:tick", func() { pocCheckTick(time.Now()) })
			}
		}()
	})
}

func pocCheckTick(now time.Time) {
	if !cveRadarEnabled() {
		return
	}
	rows, err := db.ListCVEsWithPoCLinks()
	if err != nil {
		return
	}
	upMax, perTick := pocCheckUpMax, pocCheckPerTick
	if cveRadarGitHubToken() == "" { // 60 requests an hour, and the radar needs them
		upMax, perTick = 1, 1
	}
	flagged := flaggedCVESet()
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].FirstPoCAt > rows[j].FirstPoCAt })
	checked, refused := 0, 0
	save := func(id, source, link string, tags cveRadarTags) {
		if err := pocSaveVerdict(id, source, link, tags, now); err != nil {
			logger.GetLogger().Infof("[POC-CHECK] %s: verdict not saved: %v", id, err)
			return
		}
		checked++
		if _, no := pocRejectedWhy[tags.PoC]; no {
			refused++
		}
	}

	// Repos taken down since the last look.
	state, asked := map[string]string{}, 0
	for _, r := range rows {
		if flagged[r.CVEID] {
			continue
		}
		for _, l := range pocdayLinks(r) {
			_, link := splitFeedProof(l.Link)
			m := pocGitHubRepoRE.FindStringSubmatch(link)
			if m == nil || l.Kind == "" || !pocLinkUsable(l) || now.Sub(time.Unix(l.CheckedAt, 0)) < pocCheckUpAfter {
				continue
			}
			key := strings.ToLower(m[1] + "/" + m[2])
			st, known := state[key]
			if !known {
				if asked >= upMax {
					continue
				}
				asked++
				if st, err = pocCheckUp(m[1], m[2]); err != nil {
					asked = upMax // rate limit or network: next tick
					continue
				}
				state[key] = st
			}
			tags := cveRadarTags{PoC: l.Kind, Note: l.Note}
			if st == "gone" {
				tags.PoC, tags.Note = st, pocGoneNote
			}
			save(r.CVEID, l.Source, l.Link, tags)
		}
	}

	// Links without a verdict.
	ctx, cancel := context.WithTimeout(context.Background(), pocCheckDeadline)
	defer cancel()
	useAI := cveRadarAIReviewEnabled() && cveRadarAIAvailable()
	if useAI && now.Before(pocCheckAIAfter) {
		perTick = 0
	}
	n := 0
links:
	for _, r := range rows {
		if flagged[r.CVEID] {
			continue
		}
		for _, l := range pocdayLinks(r) {
			key := r.CVEID + "|" + pocLinkKey(l.Link)
			if l.Kind != "" || !pocLinkUsable(l) || now.Before(pocCheckNext[key]) {
				continue
			}
			if n >= perTick || ctx.Err() != nil {
				break links
			}
			n++
			_, link := splitFeedProof(l.Link)
			tags, err := pocCheckOne(ctx, cveRadarItem{ID: r.CVEID, Desc: r.Description, CVSS: r.CVSSScore,
				Vector: r.CVSSVector, CWE: r.CWE, Published: r.PublishedAt}, link, useAI)
			switch {
			case errors.Is(err, errCVERadarRateLimited):
				break links
			case errors.Is(err, errPoCUnread), errors.Is(err, errCVERadarNoVerdict):
				pocCheckNext[key] = now.Add(6 * time.Hour)
			case err != nil: // the provider: the next link would fail the same way
				pocCheckNext[key] = now.Add(30 * time.Minute)
				pocCheckAIAfter = now.Add(pocCheckAIPause)
				logger.GetLogger().Infof("[POC-CHECK] paused for %s: %s: %v", pocCheckAIPause, r.CVEID, err)
				break links
			case tags.PoC == cveRadarPoCUnreviewed: // nothing readable behind it, or no AI set up
				pocCheckNext[key] = now.Add(pocCheckUpAfter)
			default:
				delete(pocCheckNext, key)
				save(r.CVEID, l.Source, l.Link, tags)
			}
		}
	}
	if checked > 0 {
		logger.GetLogger().Infof("[POC-CHECK] %d PoC link(s) checked, %d turned down", checked, refused)
	}
}

var (
	errCVERadarNoVerdict = errors.New("no usable review object in the reply")
	errPoCUnread         = errors.New("PoC not readable now")
)
