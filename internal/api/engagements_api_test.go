package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func engagementsRouter(role string) *gin.Engine {
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("auth_sub", "alice"); c.Set("auth_role", role); c.Next() })
	r.GET("/api/engagements", apiListEngagements)
	r.GET("/api/engagements/card", apiGetEngagementCard)
	r.POST("/api/engagements/card", apiEnsureEngagementCard)
	r.POST("/api/engagements/step", apiAddEngagementStep)
	r.POST("/api/engagements/step/check", apiCheckEngagementStep)
	r.POST("/api/engagements/step/delete", apiDeleteEngagementStep)
	return r
}

func engagementList(t *testing.T, r *gin.Engine) []map[string]any {
	t.Helper()
	code, out := coverageDo(t, r, http.MethodGet, "/api/engagements", nil)
	if code != http.StatusOK {
		t.Fatalf("list: %d %v", code, out)
	}
	var rows []map[string]any
	b, _ := json.Marshal(out["engagements"])
	_ = json.Unmarshal(b, &rows)
	return rows
}

// Programs the agents tested and the board's engagement cards make one list:
// a program with a card shows on its card's row, one without still gets a row.
func TestEngagementsJoinCardsAndCoverage(t *testing.T) {
	withTestDB(t)
	seedCoverage(t) // h1|acme: three cells
	name, plat, url := "Beta corp", "ywh", "https://yeswehack.com/programs/beta-bbp"
	beta, err := taskCreate(taskPatch{Name: &name, Platform: &plat, ProgramURL: &url})
	if err != nil {
		t.Fatal(err)
	}
	todo, kind := "Renew the VPN", "task"
	if _, err := taskCreate(taskPatch{Name: &todo, Kind: &kind}); err != nil {
		t.Fatal(err)
	}
	r := engagementsRouter("admin")
	rows := engagementList(t, r)
	if len(rows) != 3 {
		t.Fatalf("%d rows, want acme, beta and the to-do: %v", len(rows), rows)
	}
	byKey := map[string]map[string]any{}
	for _, row := range rows {
		byKey[row["key"].(string)] = row
	}
	acme := byKey["h1|acme"]
	if acme == nil || acme["card"] != nil || acme["cells"].(float64) != 3 || acme["program"] != "acme" {
		t.Fatalf("acme row: %v", acme)
	}
	b := byKey[beta.ID]
	if b == nil || b["program"] != "beta-bbp" || b["platform"] != "ywh" || b["card"] == nil {
		t.Fatalf("beta row: %v", b)
	}

	kinds := map[any]int{}
	for _, row := range rows {
		if c, ok := row["card"].(map[string]any); ok {
			kinds[c["kind"]]++
			if c["kind"] == "task" && (row["program"] != nil || row["name"] != todo) {
				t.Fatalf("a to-do belongs to no program: %v", row)
			}
		}
	}
	if kinds["task"] != 1 || kinds["engagement"] != 1 {
		t.Fatalf("kinds of the cards: %v", kinds)
	}

	// Adding a step to acme makes its card, tied to the program, once.
	for i := 0; i < 2; i++ {
		code, out := coverageDo(t, r, http.MethodPost, "/api/engagements/card", map[string]any{"platform": "h1", "program": "acme"})
		if code != http.StatusOK || out["id"] == "" || out["created"] != (i == 0) {
			t.Fatalf("card %d: %d %v", i, code, out)
		}
	}
	rows = engagementList(t, r)
	if len(rows) != 3 {
		t.Fatalf("%d rows after the card was made, want 3", len(rows))
	}
	var id string
	for _, row := range rows {
		if row["program"] == "acme" {
			card, _ := row["card"].(map[string]any)
			if card == nil || row["key"] != card["id"] || row["cells"].(float64) != 3 {
				t.Fatalf("acme row with its card: %v", row)
			}
			id = card["id"].(string)
		}
	}

	// One step at a time: add (once), tick, untick, remove.
	for i := 0; i < 2; i++ {
		if code, out := coverageDo(t, r, http.MethodPost, "/api/engagements/step", map[string]any{"id": id, "text": "IDOR on /v2/invoices with two accounts"}); code != http.StatusOK {
			t.Fatalf("add step: %d %v", code, out)
		}
	}
	list, _ := loadTasks()
	e := list[taskFind(list, id)]
	last := e.Checklist[len(e.Checklist)-1]
	if last.Text != "IDOR on /v2/invoices with two accounts" || len(e.Checklist) != len(taskDefaultChecklist)+1 {
		t.Fatalf("checklist: %+v", e.Checklist)
	}
	if code, out := coverageDo(t, r, http.MethodPost, "/api/engagements/step/check", map[string]any{"id": id, "item": last.ID}); code != http.StatusOK {
		t.Fatalf("tick: %d %v", code, out)
	}
	list, _ = loadTasks()
	if !list[taskFind(list, id)].Checklist[len(e.Checklist)-1].Done {
		t.Fatal("step not ticked")
	}
	if code, _ := coverageDo(t, r, http.MethodPost, "/api/engagements/step/check", map[string]any{"id": id, "item": "nope"}); code != http.StatusBadRequest {
		t.Fatalf("tick an unknown step: %d", code)
	}
	if code, out := coverageDo(t, r, http.MethodPost, "/api/engagements/step/delete", map[string]any{"id": id, "item": last.ID}); code != http.StatusOK {
		t.Fatalf("delete step: %d %v", code, out)
	}
	list, _ = loadTasks()
	if n := len(list[taskFind(list, id)].Checklist); n != len(taskDefaultChecklist) {
		t.Fatalf("%d steps after delete", n)
	}
	if code, _ := coverageDo(t, r, http.MethodPost, "/api/engagements/step", map[string]any{"id": id, "text": "  "}); code != http.StatusBadRequest {
		t.Fatalf("empty step: %d", code)
	}
	if code, _ := coverageDo(t, r, http.MethodPost, "/api/engagements/card", map[string]any{"platform": "h1"}); code != http.StatusBadRequest {
		t.Fatalf("card without a program: %d", code)
	}
}

// An agent in another session continues an engagement from its id: get
// returns the card, its checklist and the coverage still open; add_step,
// note and check take the id or platform|program.
func TestMCPContinueAnEngagement(t *testing.T) {
	withTestDB(t)
	seedCoverage(t)
	text := func(res map[string]any) string {
		content, _ := res["content"].([]map[string]any)
		if len(content) == 0 {
			return ""
		}
		s, _ := content[0]["text"].(string)
		return s
	}
	call := func(args map[string]any) map[string]any {
		t.Helper()
		res := mcpCallTool("engagements", args)
		if res["isError"] == true {
			t.Fatalf("%v: %s", args, text(res))
		}
		out := map[string]any{}
		if err := json.Unmarshal([]byte(text(res)), &out); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return out
	}

	// No card yet: get still shows the coverage, and says how to make one.
	out := call(map[string]any{"action": "get", "id": "h1|acme"})
	if out["card"] != nil || out["coverage"] == nil {
		t.Fatalf("get before a card: %v", out)
	}
	cov := out["coverage"].(map[string]any)
	open, _ := cov["open_cells"].([]any)
	if len(open) != 2 || open[0].(map[string]any)["result"] != "blocked" {
		t.Fatalf("open cells (blocked first, then in progress): %v", open)
	}
	if res := mcpCallTool("engagements", map[string]any{"action": "check", "id": "h1|acme", "item": "1"}); res["isError"] != true {
		t.Fatal("check on a program with no card should fail")
	}

	// add_step makes the card and appends, skipping a step it already has.
	out = call(map[string]any{"action": "add_step", "id": "h1|acme", "checklist": []any{"IDOR on pay with two accounts", "XSS in the app search"}})
	id := out["id"].(string)
	if out["added"].(float64) != 2 {
		t.Fatalf("add_step: %v", out)
	}
	out = call(map[string]any{"action": "add_step", "id": id, "text": "idor on pay with two accounts"})
	if out["added"].(float64) != 0 {
		t.Fatalf("a step it has was added again: %v", out)
	}
	n := len(taskDefaultChecklist) + 2
	call(map[string]any{"action": "check", "id": "h1|acme", "item": float64(n)})
	call(map[string]any{"action": "note", "id": "h1|acme", "text": "pay needs a second account"})

	// get by id: the card's fields at the top level, plus the coverage.
	out = call(map[string]any{"action": "get", "id": id})
	if out["id"] != id || out["coverage"] == nil {
		t.Fatalf("get: %v", out)
	}
	steps := out["checklist"].([]any)
	if len(steps) != n || steps[n-1].(map[string]any)["done"] != true {
		t.Fatalf("checklist: %v", steps)
	}
	if out["notes"].(float64) != 1 {
		t.Fatalf("notes: %v", out["notes"])
	}
	if res := mcpCallTool("engagements", map[string]any{"action": "get", "id": "h1|nobody"}); res["isError"] != true {
		t.Fatal("get on an unknown program should fail")
	}
}

// Cells an agent recorded without a platform fold into the program's row, and
// Remove deletes the card and the program's cells (all spellings) but no other
// program's.
func TestEngagementRemoveAndPlatformlessFold(t *testing.T) {
	withTestDB(t)
	seedCoverage(t) // h1|acme: three cells
	for _, c := range []db.HuntCoverage{
		{Host: "www.acme-corp.com", Class: "xss", Result: db.CoverageClean, Program: "acme"},                   // no platform
		{Host: "shop.acme-corp.com", Class: "sqli", Result: db.CoverageClean, Program: "ACME", Platform: "h1"}, // another spelling
		{Host: "api.other.example", Class: "idor", Result: db.CoverageClean, Program: "other", Platform: "bc"},
		{Host: "x.lone.example", Class: "xss", Result: db.CoverageClean, Program: "lone"}, // no platform anywhere
	} {
		c.Source = "mcp"
		if _, _, err := db.RecordHuntCoverage(c); err != nil {
			t.Fatal(err)
		}
	}
	r := engagementsRouter("member")
	r.POST("/api/engagements/remove", apiRemoveEngagement)
	byKey := map[string]map[string]any{}
	for _, row := range engagementList(t, r) {
		byKey[row["key"].(string)] = row
	}
	if len(byKey) != 3 || byKey["h1|acme"] == nil || byKey["h1|acme"]["cells"].(float64) != 5 {
		t.Fatalf("rows: want h1|acme (5 cells, the platformless one folded in), bc|other and |lone: %v", byKey)
	}
	if byKey["|lone"] == nil {
		t.Fatalf("a program with no platform anywhere keeps its own row: %v", byKey)
	}

	if _, _, err := engagementEnsureCard("h1", "acme"); err != nil {
		t.Fatal(err)
	}
	var key string
	for _, row := range engagementList(t, r) {
		if p, _ := row["program"].(string); strings.EqualFold(p, "acme") { // the spelling of the newest cell
			key = row["key"].(string)
		}
	}
	code, out := coverageDo(t, r, http.MethodPost, "/api/engagements/remove", map[string]any{"key": key})
	if code != http.StatusOK || out["removed_card"] != true || out["removed_cells"].(float64) != 5 {
		t.Fatalf("remove: %d %v", code, out)
	}
	rows := engagementList(t, r)
	if len(rows) != 2 {
		t.Fatalf("%d rows after remove, want bc|other and |lone: %v", len(rows), rows)
	}
	if list, _ := loadTasks(); len(list) != 0 {
		t.Fatalf("card still there: %+v", list)
	}
	if left, n, _ := db.ListHuntCoverage(db.HuntCoverageFilter{Program: "other"}); n != 1 || len(left) != 1 {
		t.Fatalf("another program's cells were touched: %d", n)
	}
	if code, _ := coverageDo(t, r, http.MethodPost, "/api/engagements/remove", map[string]any{"key": key}); code != http.StatusNotFound {
		t.Fatalf("remove twice: %d", code)
	}
	if code, _ := coverageDo(t, r, http.MethodPost, "/api/engagements/remove", map[string]any{}); code != http.StatusBadRequest {
		t.Fatalf("remove without a key: %d", code)
	}
}

// The list sends a summary of each card (counts, no checklist, notes or
// findings); GET /api/engagements/card sends the whole card.
func TestEngagementListIsLightAndCardLoadsWhole(t *testing.T) {
	withTestDB(t)
	name, plat := "Gamma", "h1"
	e, err := taskCreate(taskPatch{Name: &name, Platform: &plat})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := taskAddNote(e.ID, "second account is in Test accounts"); err != nil {
		t.Fatal(err)
	}
	r := engagementsRouter("admin")
	rows := engagementList(t, r)
	if len(rows) != 1 {
		t.Fatalf("rows: %v", rows)
	}
	card := rows[0]["card"].(map[string]any)
	for _, heavy := range []string{"checklist", "entries", "findings", "finding_ids"} {
		if _, ok := card[heavy]; ok {
			t.Fatalf("the list sends %q: %v", heavy, card)
		}
	}
	if card["checklist_total"].(float64) != float64(len(taskDefaultChecklist)) || card["notes"].(float64) != 1 || card["findings_count"].(float64) != 0 {
		t.Fatalf("summary counts: %v", card)
	}
	code, out := coverageDo(t, r, http.MethodGet, "/api/engagements/card?id="+e.ID, nil)
	whole, _ := out["card"].(map[string]any)
	if code != http.StatusOK || whole == nil {
		t.Fatalf("card: %d %v", code, out)
	}
	if steps, _ := whole["checklist"].([]any); len(steps) != len(taskDefaultChecklist) {
		t.Fatalf("whole card checklist: %v", whole["checklist"])
	}
	if entries, _ := whole["entries"].([]any); len(entries) == 0 {
		t.Fatalf("whole card has no timeline: %v", whole)
	}
	if code, _ := coverageDo(t, r, http.MethodGet, "/api/engagements/card?id=nope", nil); code != http.StatusNotFound {
		t.Fatalf("unknown card: %d", code)
	}
}
