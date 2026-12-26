package api

// The observations and facts of an engagement, for its page and for agents
// (MCP tasks action=observe | fact | facts). See db/engagement_facts.go.

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func engagementScope(e TaskEngagement) db.EngagementScope {
	plat, prog := engagementProgramOf(e)
	return db.EngagementScope{Card: e.ID, Platform: plat, Program: prog}
}

// engagementScopeOfRef resolves a card id or "platform|program". With create a
// program without a card gets one.
func engagementScopeOfRef(ref string, create bool) (db.EngagementScope, error) {
	tasksMu.Lock()
	list, err := loadTasks()
	tasksMu.Unlock()
	if err != nil {
		return db.EngagementScope{}, err
	}
	card, plat, prog, err := engagementRef(list, ref)
	if err != nil {
		return db.EngagementScope{}, err
	}
	if card == nil && create {
		e, _, err := engagementEnsureCard(plat, prog)
		if err != nil {
			return db.EngagementScope{}, err
		}
		card = &e
	}
	if card == nil {
		return db.EngagementScope{Platform: plat, Program: prog}, nil
	}
	return engagementScope(*card), nil
}

// engagementFactsFor is rows as an admin or a member sees them: a member's
// have no finding from a private scan and no password or token.
func engagementFactsFor(admin bool, rows []db.EngagementFact) []db.EngagementFact {
	if admin || len(rows) == 0 {
		return rows
	}
	var ids []int64
	for _, f := range rows {
		ids = append(ids, f.Findings...)
	}
	private, err := db.PrivateFindingIDs(ids)
	hide := memberMask()
	out := make([]db.EngagementFact, len(rows))
	for i, f := range rows {
		f.Text = hide(f.Text)
		shown := []int64{}
		for _, id := range f.Findings {
			if err == nil && !private[id] {
				shown = append(shown, id)
			}
		}
		f.Findings = shown
		out[i] = f
	}
	return out
}

func engagementFactErr(err error) error {
	var bad db.EngagementFactInputError
	if errors.As(err, &bad) {
		return taskBad("%s", bad)
	}
	return err
}

// engagementFactFindings refuses a finding that does not exist, or that a member
// may not know of.
func engagementFactFindings(admin bool, ids []int64) ([]int64, error) {
	ids, err := taskCheckFindings(ids)
	if err == nil && !admin {
		ids, err = taskMemberFindingIDs(nil, ids)
	}
	return ids, err
}

// addEngagementFact stores what a person or an agent noticed or proved.
func addEngagementFact(admin bool, ref string, in db.EngagementFact) (*db.EngagementFact, bool, error) {
	ids, err := engagementFactFindings(admin, in.Findings)
	if err != nil {
		return nil, false, err
	}
	in.Findings = ids
	if _, err := db.CheckEngagementFact(in.Kind, in.Text); err != nil { // before a program gets its card
		return nil, false, engagementFactErr(err)
	}
	scope, err := engagementScopeOfRef(ref, true)
	if err != nil {
		return nil, false, err
	}
	row, created, err := db.AddEngagementFact(scope, in)
	if err != nil {
		return nil, false, engagementFactErr(err)
	}
	return &engagementFactsFor(admin, []db.EngagementFact{*row})[0], created, nil
}

// keepHiddenInFact puts back what a member read as "(hidden)" in the text of an entry, or refuses
// the new text: see keepHidden.
func keepHiddenInFact(scope db.EngagementScope, id int64, text string) (string, error) {
	rows, err := db.ListEngagementFacts(scope, "")
	if err != nil {
		return "", err
	}
	for _, f := range rows {
		if f.ID != id {
			continue
		}
		if err := keepHidden(&db.Finding{Notes: f.Text}, &db.FindingEdit{Notes: &text}); err != nil {
			return "", taskBad("%s", err)
		}
	}
	return text, nil
}

var errNoSuchFact = taskBad("this engagement has no such observation or fact")

func updateEngagementFact(admin bool, ref string, id int64, kind, text string, findings []int64) (*db.EngagementFact, error) {
	findings, err := engagementFactFindings(admin, findings)
	if err != nil {
		return nil, err
	}
	scope, err := engagementScopeOfRef(ref, false)
	if err != nil {
		return nil, err
	}
	if !admin && strings.Contains(text, "(hidden") {
		if text, err = keepHiddenInFact(scope, id, text); err != nil {
			return nil, err
		}
	}
	row, err := db.UpdateEngagementFact(scope, id, kind, text, findings)
	if err != nil {
		return nil, engagementFactErr(err)
	}
	if row == nil {
		return nil, errNoSuchFact
	}
	return &engagementFactsFor(admin, []db.EngagementFact{*row})[0], nil
}

// GET /api/engagements/facts?id= — an engagement's observations and facts, the
// latest first.
func apiListEngagementFacts(c *gin.Context) {
	scope, err := engagementScopeOfRef(c.Query("id"), false)
	if err != nil {
		taskRespondErr(c, err)
		return
	}
	rows, err := db.ListEngagementFacts(scope, "")
	if err != nil {
		taskRespondErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"facts": engagementFactsFor(requestIsAdmin(c), rows)})
}

type engagementFactReq struct {
	ID   string `json:"id"`   // engagement: card id or platform|program
	Fact int64  `json:"fact"` // the row, to change or delete it
	Kind string `json:"kind"`
	Text string `json:"text"`
	Host string `json:"host"`
}

func engagementFactBind(c *gin.Context) (engagementFactReq, bool) {
	var req engagementFactReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON"})
		return req, false
	}
	return req, true
}

// POST /api/engagements/fact {id, kind, text, host?}
func apiAddEngagementFact(c *gin.Context) {
	req, ok := engagementFactBind(c)
	if !ok {
		return
	}
	row, created, err := addEngagementFact(requestIsAdmin(c), req.ID, db.EngagementFact{Kind: req.Kind, Text: req.Text, Host: req.Host, Agent: currentUsername(c)})
	if err != nil {
		taskRespondErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"fact": row, "new": created})
}

// POST /api/engagements/fact/update {id, fact, kind?, text?} — an observation
// that is proven becomes a fact, or a fact goes back to an observation.
func apiUpdateEngagementFact(c *gin.Context) {
	req, ok := engagementFactBind(c)
	if !ok {
		return
	}
	row, err := updateEngagementFact(requestIsAdmin(c), req.ID, req.Fact, req.Kind, req.Text, nil)
	if err != nil {
		taskRespondErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"fact": row})
}

// POST /api/engagements/fact/delete {id, fact}
func apiDeleteEngagementFact(c *gin.Context) {
	req, ok := engagementFactBind(c)
	if !ok {
		return
	}
	scope, err := engagementScopeOfRef(req.ID, false)
	if err != nil {
		taskRespondErr(c, err)
		return
	}
	found, err := db.DeleteEngagementFact(scope, req.Fact)
	if err == nil && !found {
		err = errNoSuchFact
	}
	if err != nil {
		taskRespondErr(c, err)
		return
	}
	audit(c, "engagements.fact.delete", req.ID, fmt.Sprintf("#%d", req.Fact))
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// ── MCP ──────────────────────────────────────────────────────────────────

const (
	mcpFactsInGet        = 80 // get shows this many facts, and
	mcpObservationsInGet = 40 // this many observations
)

// engagementFactsBrief adds what is known about an engagement to what get
// answers.
func engagementFactsBrief(scope db.EngagementScope, admin bool, out map[string]any) error {
	for _, k := range []struct {
		key, kind string
		most      int
	}{{"facts", db.EngagementFactProven, mcpFactsInGet}, {"observations", db.EngagementObservation, mcpObservationsInGet}} {
		rows, err := db.ListEngagementFacts(scope, k.kind)
		if err != nil {
			return err
		}
		if n := len(rows); n > k.most {
			rows = rows[:k.most]
			out[k.key+"_more"] = n - k.most
		}
		out[k.key] = engagementFactsFor(admin, rows)
	}
	return nil
}

// mcpEngagementFacts runs observe, fact, correct and facts.
func mcpEngagementFacts(role, name string, args map[string]any) map[string]any {
	getStr := func(k string) string { s, _ := args[k].(string); return strings.TrimSpace(s) }
	admin := role == mcpRoleAdmin
	if name == "engagement_facts" {
		scope, err := engagementScopeOfRef(getStr("id"), false)
		if err != nil {
			return mcpErr(err)
		}
		rows, err := db.ListEngagementFacts(scope, strings.ToLower(getStr("kind")))
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(map[string]any{"facts": engagementFactsFor(admin, rows), "total": len(rows)}))
	}
	if name == "engagement_correct" {
		text, kind := getStr("text"), strings.ToLower(getStr("kind"))
		if text == "" && kind == "" {
			return mcpErr(errors.New("give the right text, or kind = observation or fact"))
		}
		row, err := updateEngagementFact(admin, getStr("id"), int64(argInt(args, "entry", 0)), kind, text, nil)
		if err != nil {
			return mcpErr(err)
		}
		auditActor(mcpActorOf(role), "engagements.fact.correct", getStr("id"), fmt.Sprintf("#%d", row.ID))
		return mcpText(mcpJSON(map[string]any{"ok": true, "fact": row}))
	}
	if name == "engagement_delete_fact" {
		entry := argInt(args, "entry", 0)
		if err := mcpSaidTwice(args, strconv.Itoa(entry), "deleting an observation or fact"); err != nil {
			return mcpErr(err)
		}
		return mcpPageText(role, apiDeleteEngagementFact, mcpPageCall{Body: map[string]any{"id": getStr("id"), "fact": entry}})
	}
	kind := db.EngagementObservation
	if name == "engagement_fact" {
		kind = db.EngagementFactProven
		if id := argInt(args, "observation", 0); id > 0 {
			row, err := updateEngagementFact(admin, getStr("id"), int64(id), kind, getStr("text"), mcpIDs(args["finding_ids"]))
			if err != nil {
				return mcpErr(err)
			}
			return mcpText(mcpJSON(map[string]any{"ok": true, "fact": row}))
		}
	}
	row, created, err := addEngagementFact(admin, getStr("id"), db.EngagementFact{Kind: kind, Text: getStr("text"), Host: getStr("host"),
		Findings: mcpIDs(args["finding_ids"]), Agent: firstNonEmptyStr(getStr("agent"), "mcp"), Session: getStr("session")})
	if err != nil {
		return mcpErr(err)
	}
	return mcpText(mcpJSON(map[string]any{"ok": true, "new": created, row.Kind: row}))
}

// mcpEngagementArgs lets the coverage actions of the tasks tool take the
// engagement's id like the others: it names the program for them. agent and
// session count for every row of a record.
func mcpEngagementArgs(args map[string]any) error {
	defaults, _ := args["defaults"].(map[string]any)
	if defaults == nil {
		defaults = map[string]any{}
	}
	fill := func(m map[string]any, k, v string) {
		if s, _ := m[k].(string); strings.TrimSpace(s) == "" && v != "" {
			m[k] = v
		}
	}
	if ref, _ := args["id"].(string); strings.TrimSpace(ref) != "" {
		scope, err := engagementScopeOfRef(ref, false)
		if err != nil {
			return err
		}
		if scope.Program == "" {
			return taskBad("this card has no program, so it holds no tests: give the engagement its program_url (action=update), or pass target")
		}
		for _, m := range []map[string]any{args, defaults} {
			fill(m, "platform", scope.Platform)
			fill(m, "program", scope.Program)
		}
		fill(args, "handle", scope.Program)
	}
	for _, k := range []string{"agent", "session"} {
		v, _ := args[k].(string)
		fill(defaults, k, v)
	}
	args["defaults"] = defaults
	return nil
}
