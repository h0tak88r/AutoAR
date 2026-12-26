package api

// Tasks: the page's list, one row per to-do and per program you work or that agents
// tested — its card (details, checklist, notes, findings) joined with what the
// coverage map holds for it and with its observations and facts
// (engagement_facts_api.go). A program agents tested but nobody
// made a card for still gets a row; the card is made the first time you add a
// step or a note to it (engagementEnsureCard), tied to the program so the
// coverage map and the agents find it again.
//
// An agent in another session continues an engagement from its id (the card
// id, or "platform|program" before there is a card): MCP tasks
// action=get returns the card, its checklist, its observations and facts, and
// the coverage that is still open.

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

type engagementRow struct {
	Key      string          `json:"key"` // card id, or "platform|program" when the program has no card yet
	Platform string          `json:"platform"`
	Program  string          `json:"program,omitempty"` // handle the coverage map is keyed by
	Name     string          `json:"name"`
	Card     *engagementCard `json:"card,omitempty"`
	Cells    int             `json:"cells"`
	Hosts    int             `json:"hosts"` // hosts with at least one cell
	ByResult map[string]int  `json:"by_result"`
	// Blocked counts the blocked tests by what they wait on (reason; "" =
	// recorded before reasons were required).
	Blocked map[string]int `json:"blocked"`
	// Accounts is how many test accounts are saved for the program.
	Accounts     int   `json:"accounts"`
	Observations int   `json:"observations"`
	Facts        int   `json:"facts"`
	FactsAt      int64 `json:"facts_at,omitempty"`
	CoverageAt   int64 `json:"coverage_at,omitempty"`
	ActivityAt   int64 `json:"activity_at"`

	platforms []string // the platform spellings its cells were recorded under ("" included)
}

// engagementCard is a card as the list shows it: the fields a row, its
// filters and its Details toggle need, and counts in place of the checklist,
// the notes timeline and the findings. GET /api/engagements/card sends the
// whole card when a row is opened.
type engagementCard struct {
	ID             string   `json:"id"`
	Kind           string   `json:"kind"` // engagement, or task for a plain to-do
	Name           string   `json:"name"`
	Platform       string   `json:"platform"`
	ProgramURL     string   `json:"program_url"`
	Status         string   `json:"status"`
	Priority       string   `json:"priority"`
	Tags           []string `json:"tags"`
	StartDate      string   `json:"start_date,omitempty"`
	DueDate        string   `json:"due_date,omitempty"`
	UpdatedAt      string   `json:"updated_at"`
	ChecklistDone  int      `json:"checklist_done"`
	ChecklistTotal int      `json:"checklist_total"`
	Notes          int      `json:"notes"`
	FindingsCount  int      `json:"findings_count"`
}

func engagementCardOf(e TaskEngagement) *engagementCard {
	c := &engagementCard{ID: e.ID, Kind: e.Kind, Name: e.Name, Platform: e.Platform, ProgramURL: e.ProgramURL, Status: e.Status,
		Priority: e.Priority, Tags: e.Tags, StartDate: e.StartDate, DueDate: e.DueDate, UpdatedAt: e.UpdatedAt,
		ChecklistTotal: len(e.Checklist), FindingsCount: len(e.FindingIDs)}
	if c.Tags == nil {
		c.Tags = []string{}
	}
	for _, it := range e.Checklist {
		if it.Done {
			c.ChecklistDone++
		}
	}
	for _, x := range e.Entries {
		if x.Kind == "note" {
			c.Notes++
		}
	}
	return c
}

// engagementProgramOf names the program a card is for: the program a
// new-program alert or the coverage map tied it to, else the last segment of
// its program URL. A plain to-do has none.
func engagementProgramOf(e TaskEngagement) (platform, program string) {
	if e.Kind == "task" {
		return "", ""
	}
	if rest, ok := strings.CutPrefix(e.Source, "program:"); ok {
		if p, h, ok := strings.Cut(rest, "|"); ok && h != "" {
			return p, h
		}
	}
	if e.ProgramURL == "" {
		return e.Platform, ""
	}
	u, err := url.Parse(e.ProgramURL)
	if err != nil {
		return e.Platform, ""
	}
	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	if seg := segs[len(segs)-1]; seg != "" {
		if s, err := url.PathUnescape(seg); err == nil {
			seg = s
		}
		return e.Platform, strings.ToLower(seg)
	}
	return e.Platform, ""
}

func taskUnix(s string) int64 {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.Unix()
	}
	return 0
}

// engagementRows joins the cards with the coverage and the observations and
// facts. list is the cards as the caller may see them (a member's without the
// findings from private scans).
func engagementRows(list []TaskEngagement, stats []db.CoverageProgramStat, facts []db.EngagementFactStat) []engagementRow {
	cardByID := map[string]*engagementCard{}
	for _, e := range list {
		cardByID[e.ID] = engagementCardOf(e)
	}
	used := map[string]bool{}
	seen := map[string]int{} // platform|program -> row index
	rows := []engagementRow{}
	// Cells an agent recorded without a platform belong to the program's row
	// when exactly one platform has that program (the map finds them by the
	// program alone); otherwise they keep a row of their own.
	platsOf := map[string]map[string]bool{}
	for _, st := range stats {
		if plat := canonicalWatchPlatform(st.Platform); plat != "" {
			prog := strings.ToLower(strings.TrimSpace(st.Program))
			if platsOf[prog] == nil {
				platsOf[prog] = map[string]bool{}
			}
			platsOf[prog][plat] = true
		}
	}
	for _, st := range stats {
		if strings.TrimSpace(st.Program) == "" {
			continue // cells recorded without a program live on the target view only
		}
		plat := canonicalWatchPlatform(st.Platform)
		if plat == "" {
			if ps := platsOf[strings.ToLower(strings.TrimSpace(st.Program))]; len(ps) == 1 {
				for p := range ps {
					plat = p
				}
			}
		}
		k := plat + "|" + strings.ToLower(st.Program)
		if i, ok := seen[k]; ok { // the same program under another platform spelling, or none
			r := &rows[i]
			r.Cells += st.Cells
			if st.Hosts > r.Hosts { // a lower bound, as in CoveragePrograms
				r.Hosts = st.Hosts
			}
			for res, n := range st.ByResult {
				r.ByResult[res] += n
			}
			for why, n := range st.Blocked {
				r.Blocked[why] += n
			}
			if st.UpdatedAt > r.CoverageAt {
				r.CoverageAt = st.UpdatedAt
			}
			r.platforms = append(r.platforms, st.Platform)
			continue
		}
		r := engagementRow{Key: k, Platform: plat, Program: st.Program, Name: st.Program, Cells: st.Cells, Hosts: st.Hosts,
			ByResult: map[string]int{}, Blocked: map[string]int{}, CoverageAt: st.UpdatedAt, platforms: []string{st.Platform}}
		for res, n := range st.ByResult {
			r.ByResult[res] = n
		}
		for why, n := range st.Blocked {
			r.Blocked[why] = n
		}
		if e := coverageTaskFor(list, plat, st.Program); e != nil && e.Kind != "task" {
			r.Key, r.Name, r.Card = e.ID, e.Name, cardByID[e.ID]
			used[e.ID] = true
		}
		seen[k] = len(rows)
		rows = append(rows, r)
	}
	for _, e := range list {
		if used[e.ID] {
			continue
		}
		plat, prog := engagementProgramOf(e)
		rows = append(rows, engagementRow{Key: e.ID, Platform: plat, Program: prog, Name: e.Name, Card: cardByID[e.ID], ByResult: map[string]int{}, Blocked: map[string]int{}})
	}
	for i := range rows {
		r := &rows[i]
		for _, f := range facts {
			if (r.Card != nil && f.Card == r.Card.ID) || (r.Program != "" && f.Program == strings.ToLower(r.Program) && f.Platform == r.Platform) {
				r.Observations += f.Observations
				r.Facts += f.Facts
				r.FactsAt = max(r.FactsAt, f.UpdatedAt)
			}
		}
		r.ActivityAt = max(r.CoverageAt, r.FactsAt)
		if r.Card != nil {
			if t := taskUnix(r.Card.UpdatedAt); t > r.ActivityAt {
				r.ActivityAt = t
			}
		}
	}
	done := func(r engagementRow) bool { return r.Card != nil && r.Card.Status == "done" }
	sort.SliceStable(rows, func(i, j int) bool {
		if done(rows[i]) != done(rows[j]) {
			return !done(rows[i])
		}
		return rows[i].ActivityAt > rows[j].ActivityAt
	})
	return rows
}

// GET /api/engagements — every engagement card and every program with
// coverage, as one list (admins and members; a member's cards leave out
// findings from private scans).
func apiListEngagements(c *gin.Context) {
	stats, err := db.CoveragePrograms()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	tasksMu.Lock()
	list, err := loadTasks()
	tasksMu.Unlock()
	if err != nil {
		taskRespondErr(c, err)
		return
	}
	facts, err := db.EngagementFactStats()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	rows := engagementRows(taskListHidePrivate(list, !requestIsAdmin(c)), stats, facts)
	if accounts, err := db.TestAccountCountsByProgram(); err == nil {
		for i := range rows {
			rows[i].Accounts = accounts[strings.ToLower(rows[i].Program)]
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"engagements": rows,
		"statuses":    taskStatuses, "platforms": taskPlatforms, "priorities": taskPriorities,
		"block_reasons": db.CoverageBlockReasons,
	})
}

// engagementEnsureCard returns the program's card, making one (with the
// default checklist, tied to the program) if it has none.
func engagementEnsureCard(platform, program string) (TaskEngagement, bool, error) {
	program = strings.TrimSpace(program)
	if program == "" {
		return TaskEngagement{}, false, taskBad("program is required")
	}
	tasksMu.Lock()
	list, err := loadTasks()
	tasksMu.Unlock()
	if err != nil {
		return TaskEngagement{}, false, err
	}
	if e := coverageTaskFor(list, platform, program); e != nil {
		return *e, false, nil
	}
	plat := canonicalWatchPlatform(platform)
	name := program
	if plat != "" {
		name += " (" + strings.ToUpper(plat) + ")"
	}
	cardPlat := plat
	if !taskOneOf(cardPlat, taskPlatforms) {
		cardPlat = "other"
	}
	created, err := taskCreate(taskPatch{Name: &name, Platform: &cardPlat})
	if err != nil {
		return TaskEngagement{}, false, err
	}
	// Tie the new card to the program, so the map and the agents find it.
	source := "program:" + plat + "|" + strings.ToLower(program)
	e, err := taskMutate(created.ID, func(e *TaskEngagement, _ time.Time) error {
		e.Source = source
		return nil
	})
	return e, true, err
}

// POST /api/engagements/card {platform, program} — the program's card, made
// if it has none (adding a step or a note to a program with no card yet).
func apiEnsureEngagementCard(c *gin.Context) {
	var req struct {
		Platform string `json:"platform"`
		Program  string `json:"program"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON"})
		return
	}
	e, created, err := engagementEnsureCard(req.Platform, req.Program)
	if err != nil {
		taskRespondErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"id": e.ID, "created": created, "card": taskViewOf(taskHidePrivate(e, !requestIsAdmin(c)))})
}

// engagementRef resolves what an agent was handed — a card id, or
// "platform|program" — to the card (nil when the program has none yet) and
// the program its coverage is keyed by.
func engagementRef(list []TaskEngagement, ref string) (card *TaskEngagement, platform, program string, err error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, "", "", taskBad("id is required: the card's id, or platform|program for an engagement")
	}
	if i := taskFind(list, ref); i >= 0 {
		p, h := engagementProgramOf(list[i])
		return &list[i], p, h, nil
	}
	if p, h, ok := strings.Cut(ref, "|"); ok && strings.TrimSpace(h) != "" {
		p, h = canonicalWatchPlatform(strings.TrimSpace(p)), strings.ToLower(strings.TrimSpace(h))
		return coverageTaskFor(list, p, h), p, h, nil
	}
	return nil, "", "", errTaskNotFound
}

// engagementCoverageBrief is what an agent continuing an engagement needs from
// the coverage map: the counts, the cells still open (retry first, then
// blocked, then in progress) and the live hosts nobody tested.
func engagementCoverageBrief(platform, program string, hidePrivate bool) map[string]any {
	if program == "" {
		return nil
	}
	view, err := buildCoverageMap(platform, program, "", hidePrivate)
	if err != nil || view == nil || len(view.Hosts) == 0 {
		return nil // nothing recorded and no known host: no coverage to show
	}
	rank := map[string]int{"retry": 0, "blocked": 1, "partial": 2}
	type openCell struct {
		ID     int64  `json:"id"`
		Host   string `json:"host"`
		Area   string `json:"area,omitempty"`
		Class  string `json:"class"`
		Result string `json:"result"`
		Detail string `json:"detail,omitempty"`
	}
	var open []openCell
	var untested []string
	done := 0
	for _, h := range view.Hosts {
		if len(h.Cells) == 0 {
			if h.Live {
				untested = append(untested, h.Host)
			}
			continue
		}
		for _, cell := range h.Cells {
			if _, ok := rank[cell.Result]; ok {
				open = append(open, openCell{ID: cell.ID, Host: h.Host, Area: cell.Area, Class: cell.Class, Result: cell.Result, Detail: taskClip(cell.Detail, 300)})
			} else {
				done++
			}
		}
	}
	sort.SliceStable(open, func(i, j int) bool { return rank[open[i].Result] < rank[open[j].Result] })
	more := 0
	if len(open) > 60 {
		more, open = len(open)-60, open[:60]
	}
	moreHosts := 0
	if len(untested) > 50 {
		moreHosts, untested = len(untested)-50, untested[:50]
	}
	return map[string]any{
		"platform": platform, "program": program, "summary": view.Summary,
		"done_cells": done, "open_cells": open, "open_cells_more": more,
		"untested_hosts": untested, "untested_hosts_more": moreHosts,
	}
}

// One checklist step at a time, so ticking a box in the browser never
// overwrites a step an agent added in the meantime.

type engagementStepReq struct {
	ID   string `json:"id"`   // card id
	Item string `json:"item"` // step id
	Text string `json:"text"`
	Done *bool  `json:"done"`
}

func engagementStepBind(c *gin.Context) (engagementStepReq, bool) {
	var req engagementStepReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON"})
		return req, false
	}
	req.ID, req.Item = strings.TrimSpace(req.ID), strings.TrimSpace(req.Item)
	return req, true
}

func engagementStepIndex(e *TaskEngagement, item string) (int, error) {
	for i, it := range e.Checklist {
		if it.ID == item {
			return i, nil
		}
	}
	return -1, taskBad("no such step on this card")
}

func engagementStepReply(c *gin.Context, e TaskEngagement, err error) {
	if err != nil {
		taskRespondErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"card": taskViewOf(taskHidePrivate(e, !requestIsAdmin(c)))})
}

// POST /api/engagements/step {id, text} — append a step (a step with the
// same text is not added twice).
func apiAddEngagementStep(c *gin.Context) {
	req, ok := engagementStepBind(c)
	if !ok {
		return
	}
	text := taskClip(req.Text, 300)
	if text == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "text is required"})
		return
	}
	e, err := taskMutate(req.ID, func(e *TaskEngagement, _ time.Time) error {
		for _, it := range e.Checklist {
			if strings.EqualFold(it.Text, text) {
				return nil
			}
		}
		if len(e.Checklist) >= tasksMaxChecklist {
			return taskBad("the checklist is full (%d steps)", tasksMaxChecklist)
		}
		e.Checklist = append(e.Checklist, TaskCheckItem{ID: taskNewID(), Text: text})
		return nil
	})
	engagementStepReply(c, e, err)
}

// POST /api/engagements/step/check {id, item, done} — tick or untick one step.
func apiCheckEngagementStep(c *gin.Context) {
	req, ok := engagementStepBind(c)
	if !ok {
		return
	}
	done := req.Done == nil || *req.Done
	e, err := taskMutate(req.ID, func(e *TaskEngagement, _ time.Time) error {
		i, err := engagementStepIndex(e, req.Item)
		if err != nil {
			return err
		}
		e.Checklist[i].Done = done
		return nil
	})
	engagementStepReply(c, e, err)
}

// POST /api/engagements/step/delete {id, item} — remove one step.
func apiDeleteEngagementStep(c *gin.Context) {
	req, ok := engagementStepBind(c)
	if !ok {
		return
	}
	e, err := taskMutate(req.ID, func(e *TaskEngagement, _ time.Time) error {
		i, err := engagementStepIndex(e, req.Item)
		if err != nil {
			return err
		}
		e.Checklist = append(e.Checklist[:i], e.Checklist[i+1:]...)
		return nil
	})
	engagementStepReply(c, e, err)
}

// POST /api/engagements/remove {key} — remove an engagement: its card and the
// tests the agents recorded on its program. Findings stay, and so do the
// observations and facts of a program: its next card has them again.
func apiRemoveEngagement(c *gin.Context) {
	var req struct {
		Key string `json:"key"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.Key) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "key is required"})
		return
	}
	stats, err := db.CoveragePrograms()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	tasksMu.Lock()
	list, err := loadTasks()
	tasksMu.Unlock()
	if err != nil {
		taskRespondErr(c, err)
		return
	}
	var row *engagementRow
	for _, r := range engagementRows(list, stats, nil) {
		if r.Key == strings.TrimSpace(req.Key) {
			row = &r
			break
		}
	}
	if row == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "no such engagement"})
		return
	}
	removedCard := false
	if row.Card != nil {
		if err := taskDelete(row.Card.ID); err != nil {
			taskRespondErr(c, err)
			return
		}
		removedCard = true
	}
	cells := 0
	if row.Program != "" && len(row.platforms) > 0 {
		if cells, err = db.DeleteHuntCoverageProgram(row.Program, row.platforms); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
	}
	audit(c, "engagements.remove", row.Key, fmt.Sprintf("card=%t cells=%d", removedCard, cells))
	c.JSON(http.StatusOK, gin.H{"ok": true, "removed_card": removedCard, "removed_cells": cells})
}

// GET /api/engagements/card?id= — one card in full (checklist, notes
// timeline, resolved findings), loaded when its row is opened.
func apiGetEngagementCard(c *gin.Context) {
	tasksMu.Lock()
	list, err := loadTasks()
	tasksMu.Unlock()
	if err != nil {
		taskRespondErr(c, err)
		return
	}
	i := taskFind(list, strings.TrimSpace(c.Query("id")))
	if i < 0 {
		taskRespondErr(c, errTaskNotFound)
		return
	}
	c.JSON(http.StatusOK, gin.H{"card": taskViewFor(c, list[i])})
}

// POST /api/engagements/step/update {id, item, text?, status?, priority?,
// who?, note?, finding_ids?} — edit one cell of the step table; the fields
// left out stay as they are.
func apiUpdateEngagementStep(c *gin.Context) {
	var req struct {
		ID       string   `json:"id"`
		Item     string   `json:"item"`
		Text     *string  `json:"text"`
		Status   *string  `json:"status"`
		Priority *string  `json:"priority"`
		Who      *string  `json:"who"`
		Note     *string  `json:"note"`
		Findings *[]int64 `json:"finding_ids"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON"})
		return
	}
	if req.Findings != nil {
		ids, err := taskCheckFindings(*req.Findings)
		if err != nil {
			taskRespondErr(c, err)
			return
		}
		req.Findings = &ids
	}
	e, err := taskMutate(strings.TrimSpace(req.ID), func(e *TaskEngagement, _ time.Time) error {
		i, err := engagementStepIndex(e, strings.TrimSpace(req.Item))
		if err != nil {
			return err
		}
		it := e.Checklist[i]
		if req.Text != nil {
			if it.Text = taskClip(*req.Text, 300); it.Text == "" {
				return taskBad("a step needs text")
			}
		}
		if req.Status != nil {
			if it.Status = *req.Status; strings.TrimSpace(it.Status) == "" {
				it.Status = "todo"
			}
		} else if it.Done {
			it.Status = "done"
		}
		if req.Priority != nil {
			it.Priority = *req.Priority
		}
		if req.Who != nil {
			it.Who = *req.Who
		}
		if req.Note != nil {
			it.Note = *req.Note
		}
		if req.Findings != nil {
			ids := *req.Findings
			if !requestIsAdmin(c) {
				if ids, err = taskMemberFindingIDs(it.Findings, ids); err != nil {
					return err
				}
			}
			it.Findings = ids
		}
		if err := taskStepClean(&it); err != nil {
			return err
		}
		e.Checklist[i] = it
		return nil
	})
	engagementStepReply(c, e, err)
}

// POST /api/engagements/step/move {id, item, to} — move a step to position
// to (0-based) in the table.
func apiMoveEngagementStep(c *gin.Context) {
	var req struct {
		ID   string `json:"id"`
		Item string `json:"item"`
		To   int    `json:"to"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON"})
		return
	}
	e, err := taskMutate(strings.TrimSpace(req.ID), func(e *TaskEngagement, _ time.Time) error {
		i, err := engagementStepIndex(e, strings.TrimSpace(req.Item))
		if err != nil {
			return err
		}
		to := req.To
		if to < 0 {
			to = 0
		}
		if to >= len(e.Checklist) {
			to = len(e.Checklist) - 1
		}
		it := e.Checklist[i]
		rest := append(append([]TaskCheckItem(nil), e.Checklist[:i]...), e.Checklist[i+1:]...)
		e.Checklist = append(append(append([]TaskCheckItem(nil), rest[:to]...), it), rest[to:]...)
		return nil
	})
	engagementStepReply(c, e, err)
}
