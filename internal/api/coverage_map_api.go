package api

// Coverage map: one program's (or one root domain's) hunt coverage, with every
// in-scope live host, so the dashboard can show what the agents tested, what
// they never reached and what stopped them. Agents record cells through the
// MCP coverage tool (hunt mode, OpenCode, Claude Code — anything on the ASM
// MCP); the operator works the rest here: marks a host or class as tested by
// hand, clears a blocker so the agents retry it, or puts a manual test on the
// program's engagement card. Hosts link to Findings, and the program to its card.

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const (
	coverageMapHostCap    = 3000
	coverageMapCellCap    = 5000
	coverageMapFindingCap = 2000
)

type coverageMapProgram struct {
	Platform string `json:"platform"`
	Handle   string `json:"handle"`
}

type coverageMapHost struct {
	Host     string             `json:"host"`
	Root     string             `json:"root,omitempty"`
	Live     bool               `json:"live"`
	InScope  bool               `json:"in_scope"`
	URL      string             `json:"url,omitempty"`
	Cells    []*db.HuntCoverage `json:"cells"`
	Findings int                `json:"findings"`
}

type coverageMapTask struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

type coverageMapView struct {
	Program   *coverageMapProgram `json:"program,omitempty"`
	Target    string              `json:"target,omitempty"`
	Scope     []string            `json:"scope"` // the in-scope web assets the hosts come from
	Hosts     []coverageMapHost   `json:"hosts"`
	Classes   []string            `json:"classes"`
	Summary   map[string]int      `json:"summary"`
	Task      *coverageMapTask    `json:"task,omitempty"`
	Truncated bool                `json:"truncated"`
}

// coverageScopePattern is one in-scope web asset: an exact host, or every host
// under base when wildcard.
type coverageScopePattern struct {
	base     string
	wildcard bool
}

func (p coverageScopePattern) matches(host string) bool {
	if host == p.base {
		return true
	}
	return p.wildcard && strings.HasSuffix(host, "."+p.base)
}

// coverageScopePatterns turns in-scope web assets (*.example.com,
// https://app.example.com/path, api.example.com) into host patterns.
func coverageScopePatterns(assets []string) []coverageScopePattern {
	seen := map[string]bool{}
	var out []coverageScopePattern
	for _, a := range assets {
		a = strings.ToLower(strings.TrimSpace(a))
		wild := strings.HasPrefix(a, "*.")
		a = strings.TrimPrefix(a, "*.")
		a = strings.TrimPrefix(strings.TrimPrefix(a, "https://"), "http://")
		if i := strings.IndexAny(a, "/?#@:"); i >= 0 {
			a = a[:i]
		}
		a = strings.TrimSuffix(a, ".")
		if a == "" || strings.ContainsAny(a, "* ") || !strings.Contains(a, ".") {
			continue
		}
		key := a + "|" + strconv.FormatBool(wild)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, coverageScopePattern{base: a, wildcard: wild})
	}
	return out
}

// coverageCorpusRoot is the corpus domain key a host's subdomains are stored
// under (its registrable root).
func coverageCorpusRoot(host string) string {
	if root, _, ok := utils.ParseSubdomainAndRoot(host); ok && root != "" {
		return root
	}
	return host
}

// buildCoverageMap assembles the map for a program (platform+handle) or a
// root domain (target). excludePrivate leaves findings from private scans out
// of the per-host counts (a member's view).
func buildCoverageMap(platform, handle, target string, excludePrivate bool) (*coverageMapView, error) {
	view := &coverageMapView{Scope: []string{}, Hosts: []coverageMapHost{}, Classes: []string{}, Summary: map[string]int{}}
	var patterns []coverageScopePattern
	var cells []*db.HuntCoverage
	seenCell := map[int64]bool{}
	addCells := func(f db.HuntCoverageFilter) error {
		f.Limit = coverageMapCellCap
		rows, total, err := db.ListHuntCoverage(f)
		if err != nil {
			return err
		}
		if total > len(rows) {
			view.Truncated = true
		}
		for _, r := range rows {
			if !seenCell[r.ID] {
				seenCell[r.ID] = true
				cells = append(cells, r)
			}
		}
		return nil
	}

	switch {
	case handle != "":
		platform = canonicalWatchPlatform(platform)
		view.Program = &coverageMapProgram{Platform: platform, Handle: handle}
		_, web := programScopeAssets(platform, handle)
		view.Scope = append(view.Scope, web...)
		patterns = coverageScopePatterns(web)
		if err := addCells(db.HuntCoverageFilter{Program: handle}); err != nil {
			return nil, err
		}
		for _, p := range patterns {
			if err := addCells(db.HuntCoverageFilter{Target: p.base}); err != nil {
				return nil, err
			}
		}
	case target != "":
		t := db.NormalizeTarget(target)
		if t == "" {
			return nil, errors.New("target must be a domain (example.com)")
		}
		view.Target = t
		view.Scope = []string{"*." + t}
		patterns = []coverageScopePattern{{base: t, wildcard: true}}
		if err := addCells(db.HuntCoverageFilter{Target: t}); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("pick a program (platform and handle) or a target domain")
	}

	inScope := func(host string) bool {
		for _, p := range patterns {
			if p.matches(host) {
				return true
			}
		}
		return false
	}

	// Every live in-scope host from the corpus, read once per root.
	hosts := map[string]*coverageMapHost{}
	var order []string
	addHost := func(host, root string) *coverageMapHost {
		h := hosts[host]
		if h == nil {
			if len(hosts) >= coverageMapHostCap {
				view.Truncated = true
				return nil
			}
			h = &coverageMapHost{Host: host, Root: root, Cells: []*db.HuntCoverage{}, InScope: inScope(host)}
			hosts[host] = h
			order = append(order, host)
		}
		return h
	}
	readRoots := map[string]bool{}
	for _, p := range patterns {
		root := coverageCorpusRoot(p.base)
		if !readRoots[root] {
			readRoots[root] = true
			subs, err := db.ListLiveSubdomains(root)
			if err != nil {
				return nil, err
			}
			for _, s := range subs {
				host := strings.ToLower(strings.TrimSpace(s.Subdomain))
				if host == "" || !inScope(host) {
					continue
				}
				if h := addHost(host, root); h != nil {
					h.Live = true
					h.URL = s.BestURL()
				}
			}
		}
		if !p.wildcard {
			addHost(p.base, root) // an exact in-scope host shows even if never probed
		}
	}
	classSet := map[string]bool{}
	for _, c := range cells {
		h := addHost(c.Host, coverageCorpusRoot(c.Host))
		if h == nil {
			continue
		}
		h.Cells = append(h.Cells, c)
		classSet[c.Class] = true
	}

	// Findings per host. An admin's count includes private scans; a member's
	// does not.
	for root := range readRoots {
		rows, _, err := db.ListFindings(db.FindingFilter{Target: root, Limit: coverageMapFindingCap, ExcludePrivate: excludePrivate})
		if err != nil {
			continue
		}
		for _, f := range rows {
			if h := hosts[db.HostOf(f.Host)]; h != nil {
				h.Findings++
			}
		}
	}

	for _, host := range order {
		h := hosts[host]
		sort.SliceStable(h.Cells, func(i, j int) bool { return h.Cells[i].Class < h.Cells[j].Class })
		view.Hosts = append(view.Hosts, *h)
		view.Summary["hosts"]++
		if len(h.Cells) == 0 {
			view.Summary["untested_hosts"]++
		} else {
			view.Summary["tested_hosts"]++
		}
		for _, c := range h.Cells {
			view.Summary[c.Result]++
			view.Summary["cells"]++
		}
		view.Summary["findings"] += h.Findings
	}
	sort.SliceStable(view.Hosts, func(i, j int) bool {
		if (len(view.Hosts[i].Cells) > 0) != (len(view.Hosts[j].Cells) > 0) {
			return len(view.Hosts[i].Cells) > 0
		}
		return view.Hosts[i].Host < view.Hosts[j].Host
	})
	for cl := range classSet {
		view.Classes = append(view.Classes, cl)
	}
	sort.Strings(view.Classes)

	if view.Program != nil {
		if list, err := loadTasks(); err == nil {
			if e := coverageTaskFor(list, view.Program.Platform, view.Program.Handle); e != nil {
				view.Task = &coverageMapTask{ID: e.ID, Name: e.Name, Status: e.Status}
			}
		}
	}
	return view, nil
}

// coverageTaskFor finds the program's engagement card: the one a new-program
// alert added, or one whose program URL names the handle. A handle belongs to
// different programs on different platforms, so a card of another one is not it.
func coverageTaskFor(list []TaskEngagement, platform, handle string) *TaskEngagement {
	handle = strings.ToLower(strings.TrimSpace(handle))
	platform = canonicalWatchPlatform(platform)
	src := "program:" + platform + "|" + handle
	known := func(p string) bool { return p != "" && p != "other" && p != "private" }
	for i := range list {
		if list[i].Source == src {
			return &list[i]
		}
	}
	for i := range list {
		e := &list[i]
		if e.Kind == "task" || e.ProgramURL == "" {
			continue
		}
		if p, _ := engagementProgramOf(*e); known(platform) && known(p) && canonicalWatchPlatform(p) != platform {
			continue
		}
		u, err := url.Parse(e.ProgramURL)
		if err != nil {
			continue
		}
		segs := strings.Split(strings.Trim(u.Path, "/"), "/")
		for _, s := range segs {
			if strings.EqualFold(s, handle) {
				return e
			}
		}
	}
	return nil
}

// GET /api/coverage/map?platform=&program=  or  ?target=
func apiCoverageMap(c *gin.Context) {
	view, err := buildCoverageMap(c.Query("platform"), strings.TrimSpace(c.Query("program")), strings.TrimSpace(c.Query("target")), !requestIsAdmin(c))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, view)
}

type coverageProgramOption struct {
	Platform  string         `json:"platform"`
	Program   string         `json:"program"`
	Name      string         `json:"name,omitempty"`
	Cells     int            `json:"cells"`
	ByResult  map[string]int `json:"by_result"`
	UpdatedAt int64          `json:"updated_at"`
	TaskID    string         `json:"task_id,omitempty"`
}

// GET /api/coverage/programs — the programs to pick from: those with coverage,
// then the programs of the engagement cards.
func apiCoveragePrograms(c *gin.Context) {
	stats, err := db.CoveragePrograms()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	tasks, _ := loadTasks()
	out := []coverageProgramOption{}
	seen := map[string]bool{}
	for _, st := range stats {
		o := coverageProgramOption{Platform: canonicalWatchPlatform(st.Platform), Program: st.Program, Cells: st.Cells, ByResult: st.ByResult, UpdatedAt: st.UpdatedAt}
		if e := coverageTaskFor(tasks, o.Platform, o.Program); e != nil {
			o.TaskID, o.Name = e.ID, e.Name
		}
		seen[o.Platform+"|"+strings.ToLower(o.Program)] = true
		out = append(out, o)
	}
	for _, e := range tasks {
		plat, handle, ok := strings.Cut(strings.TrimPrefix(e.Source, "program:"), "|")
		if !ok || !strings.HasPrefix(e.Source, "program:") || e.Status == "done" || seen[plat+"|"+handle] {
			continue
		}
		seen[plat+"|"+handle] = true
		out = append(out, coverageProgramOption{Platform: plat, Program: handle, Name: e.Name, ByResult: map[string]int{}, TaskID: e.ID})
	}
	c.JSON(http.StatusOK, gin.H{"programs": out})
}

type coverageCellReq struct {
	Host     string `json:"host"`
	Area     string `json:"area"`
	Class    string `json:"class"`
	Result   string `json:"result"`
	Detail   string `json:"detail"`
	Reason   string `json:"reason"`
	Platform string `json:"platform"`
	Program  string `json:"program"`
}

// POST /api/coverage/cells — the operator records a test done by hand.
func apiCoverageRecord(c *gin.Context) {
	var req coverageCellReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON"})
		return
	}
	res := strings.ToLower(strings.TrimSpace(req.Result))
	if res == db.CoverageRetry {
		c.JSON(http.StatusBadRequest, gin.H{"error": "use resolve on a blocked cell to mark it for retry"})
		return
	}
	row, _, err := db.RecordHuntCoverage(db.HuntCoverage{
		Host: req.Host, Area: req.Area, Class: req.Class, Result: res, Detail: req.Detail, Reason: req.Reason,
		Program: strings.TrimSpace(req.Program), Platform: canonicalWatchPlatform(req.Platform),
		Source: "manual", Agent: nonEmptyStr(currentUsername(c), "operator"),
	})
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if row.Program != "" {
		coverageEnsureCards(map[string][2]string{"": {row.Platform, row.Program}})
	}
	c.JSON(http.StatusOK, gin.H{"cell": row})
}

// POST /api/coverage/cells/:id/resolve {note} — the operator cleared what
// blocked a cell; agents see it as retry and test it again.
func apiCoverageResolve(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid cell id"})
		return
	}
	var req struct {
		Note string `json:"note"`
	}
	_ = c.ShouldBindJSON(&req)
	cell, err := db.GetHuntCoverage(id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if cell == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "cell not found"})
		return
	}
	if cell.Result != db.CoverageBlocked {
		c.JSON(http.StatusBadRequest, gin.H{"error": "only a blocked cell can be resolved (this one is " + cell.Result + ")"})
		return
	}
	who := nonEmptyStr(currentUsername(c), "operator")
	detail := "Unblocked by " + who
	if n := strings.TrimSpace(req.Note); n != "" {
		detail += ": " + n
	}
	if cell.Detail != "" {
		detail += " (was blocked: " + cell.Detail + ")"
	}
	row, _, err := db.RecordHuntCoverage(db.HuntCoverage{
		Host: cell.Host, Area: cell.Area, Class: cell.Class, Result: db.CoverageRetry, Detail: detail,
		Program: cell.Program, Platform: cell.Platform, Source: "manual", Agent: who, Session: cell.Session,
	})
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"cell": row})
}

// POST /api/coverage/cells/:id/skip {note} — the operator decided a blocked
// (or retry, or unfinished) cell will not be tested: agents leave it alone.
func apiCoverageSkip(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid cell id"})
		return
	}
	var req struct {
		Note string `json:"note"`
	}
	_ = c.ShouldBindJSON(&req)
	cell, err := db.GetHuntCoverage(id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if cell == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "cell not found"})
		return
	}
	switch cell.Result {
	case db.CoverageBlocked, db.CoverageRetry, db.CoveragePartial:
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "only an open cell (blocked, retry, in progress) can be skipped (this one is " + cell.Result + ")"})
		return
	}
	who := nonEmptyStr(currentUsername(c), "operator")
	detail := "Won't do — " + who
	if n := strings.TrimSpace(req.Note); n != "" {
		detail += ": " + n
	}
	if cell.Detail != "" {
		detail += " (was " + cell.Result + ": " + cell.Detail + ")"
	}
	row, _, err := db.RecordHuntCoverage(db.HuntCoverage{
		Host: cell.Host, Area: cell.Area, Class: cell.Class, Result: db.CoverageSkipped, Detail: detail,
		Program: cell.Program, Platform: cell.Platform, Source: "manual", Agent: who, Session: cell.Session,
	})
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"cell": row})
}

type coverageTodoReq struct {
	Platform string `json:"platform"`
	Program  string `json:"program"`
	Host     string `json:"host"`
	Area     string `json:"area"`
	Class    string `json:"class"`
	Note     string `json:"note"`
}

// coverageTodoText is the checklist line for a manual test.
func coverageTodoText(r coverageTodoReq) string {
	what := "Test"
	if cl := db.NormalizeCoverageClass(r.Class); cl != "" {
		what += " " + cl
	}
	what += " on " + db.HostOf(r.Host)
	if a := strings.TrimSpace(r.Area); a != "" {
		what += " " + a
	}
	what += " by hand"
	if n := strings.TrimSpace(r.Note); n != "" {
		what += " — " + n
	}
	return taskClip(what, 300)
}

// POST /api/coverage/todo — put a manual test on the program's engagement
// (made if the program has none).
func apiCoverageTodo(c *gin.Context) {
	var req coverageTodoReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON"})
		return
	}
	req.Program = strings.TrimSpace(req.Program)
	if req.Program == "" || db.HostOf(req.Host) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "program and host are required"})
		return
	}
	ensured, _, err := engagementEnsureCard(req.Platform, req.Program)
	if err != nil {
		taskRespondErr(c, err)
		return
	}
	text := coverageTodoText(req)
	card, err := taskMutate(ensured.ID, func(e *TaskEngagement, now time.Time) error {
		for _, it := range e.Checklist {
			if it.Text == text && !it.Done {
				return nil // already on the card
			}
		}
		if len(e.Checklist) >= tasksMaxChecklist {
			return taskBad("the card's checklist is full (%d steps)", tasksMaxChecklist)
		}
		e.Checklist = append(e.Checklist, TaskCheckItem{ID: taskNewID(), Text: text})
		return taskAddEntry(e, "event", fmt.Sprintf("Added from the coverage map: %s", text), now)
	})
	if err != nil {
		taskRespondErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"task": coverageMapTask{ID: card.ID, Name: card.Name, Status: card.Status}, "item": text})
}
