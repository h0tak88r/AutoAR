package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func engagementFactsRouter(role string) *gin.Engine {
	r := engagementsRouter(role)
	r.GET("/api/engagements/facts", apiListEngagementFacts)
	r.POST("/api/engagements/fact", apiAddEngagementFact)
	r.POST("/api/engagements/fact/update", apiUpdateEngagementFact)
	r.POST("/api/engagements/fact/delete", apiDeleteEngagementFact)
	r.POST("/api/engagements/remove", apiRemoveEngagement)
	return r
}

func engagementFactRows(t *testing.T, r *gin.Engine, id string) []db.EngagementFact {
	t.Helper()
	code, out := coverageDo(t, r, http.MethodGet, "/api/engagements/facts?id="+strings.ReplaceAll(id, "|", "%7C"), nil)
	if code != http.StatusOK {
		t.Fatalf("facts of %s: %d %v", id, code, out)
	}
	var rows []db.EngagementFact
	b, _ := json.Marshal(out["facts"])
	_ = json.Unmarshal(b, &rows)
	return rows
}

func factOf(t *testing.T, out map[string]any) db.EngagementFact {
	t.Helper()
	var f db.EngagementFact
	b, _ := json.Marshal(out["fact"])
	if err := json.Unmarshal(b, &f); err != nil || f.ID == 0 {
		t.Fatalf("no fact in %v", out)
	}
	return f
}

// An observation is one row however often it is reported, turns into a fact
// when it is proven, and counts on its engagement only.
func TestEngagementObservationsAndFacts(t *testing.T) {
	withTestDB(t)
	seedCoverage(t) // h1|acme, without a card
	r := engagementFactsRouter("member")
	add := func(id, kind, text, host string) (db.EngagementFact, bool) {
		t.Helper()
		code, out := coverageDo(t, r, http.MethodPost, "/api/engagements/fact", map[string]any{"id": id, "kind": kind, "text": text, "host": host})
		if code != http.StatusOK {
			t.Fatalf("add %s %q: %d %v", kind, text, code, out)
		}
		return factOf(t, out), out["new"] == true
	}
	if code, _ := coverageDo(t, r, http.MethodPost, "/api/engagements/fact", map[string]any{"id": "h1|typo", "kind": "observation", "text": " "}); code != http.StatusBadRequest {
		t.Fatalf("nothing said = %d, want 400", code)
	}
	seen, created := add("h1|acme", "observation", "The export takes a raw account id", "https://api.acme-corp.com/v2/export?x=1")
	if !created || seen.Host != "api.acme-corp.com" || seen.Agent != "alice" || seen.Kind != "observation" {
		t.Fatalf("observation: %+v new=%v", seen, created)
	}
	list, _ := loadTasks()
	if len(list) != 1 {
		t.Fatalf("the first observation makes the program's card: %d cards", len(list))
	}
	id := list[0].ID
	if again, created := add(id, "observation", " the export takes a RAW account id ", ""); created || again.ID != seen.ID || again.Host != seen.Host {
		t.Fatalf("the same text is the same row: %+v new=%v", again, created)
	}
	if proven, created := add(id, "fact", "The export takes a raw account id", ""); created || proven.ID != seen.ID || proven.Kind != "fact" {
		t.Fatalf("an observation reported as a fact is one: %+v new=%v", proven, created)
	}
	if still, _ := add(id, "observation", "The export takes a raw account id", ""); still.Kind != "fact" {
		t.Fatalf("a fact stays one: %+v", still)
	}
	second, _ := add(id, "observation", "Invites skip the seat check", "")

	row := engagementList(t, r)[0]
	if row["observations"] != float64(1) || row["facts"] != float64(1) || row["facts_at"].(float64) == 0 {
		t.Fatalf("counts on the row: %v", row)
	}
	name, plat, url := "Beta corp", "ywh", "https://yeswehack.com/programs/beta-bbp"
	beta, err := taskCreate(taskPatch{Name: &name, Platform: &plat, ProgramURL: &url})
	if err != nil {
		t.Fatal(err)
	}
	if rows := engagementFactRows(t, r, beta.ID); len(rows) != 0 {
		t.Fatalf("another engagement has none of them: %+v", rows)
	}
	for path, body := range map[string]map[string]any{
		"/api/engagements/fact/update": {"id": beta.ID, "fact": second.ID, "kind": "fact"},
		"/api/engagements/fact/delete": {"id": beta.ID, "fact": second.ID},
	} {
		if code, _ := coverageDo(t, r, http.MethodPost, path, body); code != http.StatusBadRequest {
			t.Errorf("%s through another engagement = %d, want 400", path, code)
		}
	}

	if code, out := coverageDo(t, r, http.MethodPost, "/api/engagements/fact/update", map[string]any{"id": id, "fact": second.ID, "kind": "fact"}); code != http.StatusOK || factOf(t, out).Kind != "fact" {
		t.Fatalf("make it a fact: %d %v", code, out)
	}
	if code, out := coverageDo(t, r, http.MethodPost, "/api/engagements/fact/delete", map[string]any{"id": "h1|acme", "fact": second.ID}); code != http.StatusOK {
		t.Fatalf("delete: %d %v", code, out)
	}
	if rows := engagementFactRows(t, r, id); len(rows) != 1 || rows[0].ID != seen.ID {
		t.Fatalf("left after the delete: %+v", rows)
	}
	for _, bad := range []map[string]any{
		{"id": id, "kind": "observation", "text": "  "},
		{"id": id, "kind": "guess", "text": "x"},
		{"id": id, "kind": "fact", "text": strings.Repeat("é", 2001)},
		{"kind": "fact", "text": "x"},
	} {
		if code, _ := coverageDo(t, r, http.MethodPost, "/api/engagements/fact", bad); code != http.StatusBadRequest {
			t.Errorf("add %.60v = %d, want 400", bad, code)
		}
	}
	if code, _ := coverageDo(t, r, http.MethodPost, "/api/engagements/fact", map[string]any{"id": "0123456789abcdef", "kind": "fact", "text": "x"}); code != http.StatusNotFound {
		t.Errorf("add to a card that is gone = %d, want 404", code)
	}
}

// What was learned about a program outlives its card; what belongs to no
// program goes with the card.
func TestEngagementFactsOutliveTheCard(t *testing.T) {
	withTestDB(t)
	r := engagementFactsRouter("member")
	name := "Private app"
	alone, err := taskCreate(taskPatch{Name: &name})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"h1|acme", alone.ID} {
		if code, out := coverageDo(t, r, http.MethodPost, "/api/engagements/fact", map[string]any{"id": id, "kind": "fact", "text": "Sessions survive a password change"}); code != http.StatusOK {
			t.Fatalf("add to %s: %d %v", id, code, out)
		}
	}
	// This one gets its program after the first observation.
	later, err := taskCreate(taskPatch{Name: &name})
	if err != nil {
		t.Fatal(err)
	}
	if code, out := coverageDo(t, r, http.MethodPost, "/api/engagements/fact", map[string]any{"id": later.ID, "kind": "observation", "text": "Login is shared with the shop"}); code != http.StatusOK {
		t.Fatalf("add before the program: %d %v", code, out)
	}
	plat, url := "ywh", "https://yeswehack.com/programs/beta-bbp"
	if _, err := taskUpdate(later.ID, taskPatch{Platform: &plat, ProgramURL: &url}); err != nil {
		t.Fatal(err)
	}
	for _, row := range engagementList(t, r) {
		if code, out := coverageDo(t, r, http.MethodPost, "/api/engagements/remove", map[string]any{"key": row["key"]}); code != http.StatusOK {
			t.Fatalf("remove %v: %d %v", row["key"], code, out)
		}
	}
	stats, err := db.EngagementFactStats()
	if err != nil || len(stats) != 2 {
		t.Fatalf("left after all were removed, want acme and beta-bbp: %+v %v", stats, err)
	}
	for plat, prog := range map[string]string{"h1": "ACME", "ywh": "beta-bbp"} {
		e, _, err := engagementEnsureCard(plat, prog)
		if err != nil {
			t.Fatal(err)
		}
		if rows := engagementFactRows(t, r, e.ID); len(rows) != 1 {
			t.Fatalf("the next card of %s has them again: %+v", prog, rows)
		}
	}
}

// A member sees no finding of a private scan on a fact, and no password in it.
func TestEngagementFactsForMembers(t *testing.T) {
	withTestDB(t)
	pub := &db.Finding{Title: "shared", Host: "a.example.com", ScanID: "scan-shared"}
	priv := &db.Finding{Title: "private", Host: "b.example.com", ScanID: "scan-private"}
	for _, f := range []*db.Finding{pub, priv} {
		if err := db.CreateFinding(f); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetScanPrivate("scan-private", "adm", true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.SaveTargetTestAccount(db.TargetTestAccount{Host: "a.example.com", Login: "attacker@example.com", Secret: "Tr0ub4dor-example"}); err != nil {
		t.Fatal(err)
	}
	args := func() map[string]any {
		return map[string]any{"action": "fact", "id": "h1|acme", "text": "attacker@example.com signs in with Tr0ub4dor-example", "finding_ids": []any{float64(pub.ID), float64(priv.ID)}}
	}
	if text, isErr := mcpToolText(t, mcpCallTool("engagements", args())); isErr || !strings.Contains(text, "Tr0ub4dor-example") {
		t.Fatalf("admin: %s", text)
	}
	admin := engagementFactRows(t, engagementFactsRouter("admin"), "h1|acme")
	if len(admin) != 1 || !slices.Equal(admin[0].Findings, []int64{pub.ID, priv.ID}) {
		t.Fatalf("admin sees %+v", admin)
	}
	member := engagementFactRows(t, engagementFactsRouter("member"), "h1|acme")
	if len(member) != 1 || !slices.Equal(member[0].Findings, []int64{pub.ID}) || strings.Contains(member[0].Text, "Tr0ub4dor-example") {
		t.Fatalf("member sees %+v", member)
	}
	text, _ := mcpToolText(t, mcpCallToolRole(mcpRoleMember, "engagements", map[string]any{"action": "get", "id": "h1|acme"}))
	if strings.Contains(text, "Tr0ub4dor-example") || !strings.Contains(text, "signs in with") {
		t.Fatalf("member's get: %s", text)
	}
	if res := mcpCallToolRole(mcpRoleMember, "engagements", args()); res["isError"] != true {
		t.Fatal("a member names a private finding")
	}
}

// One tool works an engagement: the id names the program for the tests too.
func TestMCPEngagementsTool(t *testing.T) {
	withTestDB(t)
	blocked := seedCoverage(t)
	call := func(tool string, args map[string]any) map[string]any {
		t.Helper()
		out := map[string]any{}
		mcpToolJSON(t, tool, args, &out)
		return out
	}
	out := call("engagements", map[string]any{"action": "observe", "id": "h1|acme", "text": "Invoices load by number", "host": "api.acme-corp.com", "agent": "model-a", "session": "s1"})
	seen, _ := out["observation"].(map[string]any)
	if out["new"] != true || seen["agent"] != "model-a" || seen["session"] != "s1" {
		t.Fatalf("observe: %v", out)
	}
	id := engagementList(t, engagementsRouter("admin"))[0]["key"].(string)
	call("engagements", map[string]any{"action": "observe", "id": id, "text": "Rate limits differ per host"})
	bug := &db.Finding{Title: "IDOR in invoices", Host: "api.acme-corp.com"}
	if err := db.CreateFinding(bug); err != nil {
		t.Fatal(err)
	}
	out = call("engagements", map[string]any{"action": "fact", "id": id, "observation": seen["id"], "text": "Any member reads any invoice by number", "finding_ids": []any{float64(bug.ID)}})
	if f, _ := out["fact"].(map[string]any); len(f["finding_ids"].([]any)) != 1 || f["id"] != seen["id"] || f["kind"] != "fact" || f["text"] != "Any member reads any invoice by number" {
		t.Fatalf("fact from an observation: %v", out)
	}
	out = call("engagements", map[string]any{"action": "get", "id": id})
	if facts, obs := out["facts"].([]any), out["observations"].([]any); len(facts) != 1 || len(obs) != 1 || out["coverage"] == nil {
		t.Fatalf("get: %v", out)
	}
	if out = call("engagements", map[string]any{"action": "facts", "id": id, "kind": "observation"}); out["total"] != float64(1) {
		t.Fatalf("facts kind=observation: %v", out)
	}

	// record takes the program from the id, and agent for every row.
	call("engagements", map[string]any{"action": "record", "id": id, "agent": "model-a",
		"rows": []any{map[string]any{"host": "new.example.net", "class": "race", "result": "clean"}}})
	cells, _, err := db.ListHuntCoverage(db.HuntCoverageFilter{Host: "new.example.net"})
	if err != nil || len(cells) != 1 || cells[0].Program != "acme" || cells[0].Platform != "h1" || cells[0].Agent != "model-a" {
		t.Fatalf("recorded: %+v %v", cells, err)
	}
	if text, isErr := mcpToolText(t, mcpCallTool("engagements", map[string]any{"action": "todo", "id": id})); isErr || !strings.HasPrefix(text, "2 cell(s)") {
		t.Fatalf("todo: %s", text)
	}
	if text, isErr := mcpToolText(t, mcpCallTool("engagements", map[string]any{"action": "resolve", "cell": float64(blocked), "note": "second org added"})); isErr {
		t.Fatalf("resolve: %s", text)
	}
	if cell, _ := db.GetHuntCoverage(blocked); cell.Result != db.CoverageRetry {
		t.Fatalf("cell after resolve: %+v", cell)
	}
	name := "Private app"
	alone, err := taskCreate(taskPatch{Name: &name})
	if err != nil {
		t.Fatal(err)
	}
	if text, isErr := mcpToolText(t, mcpCallTool("engagements", map[string]any{"action": "record", "id": alone.ID,
		"rows": []any{map[string]any{"host": "new.example.net", "class": "xss", "result": "clean"}}})); !isErr || !strings.Contains(text, "program_url") {
		t.Fatalf("record on an engagement without a program: %s", text)
	}

	// The tools it replaces are off the list and still answer, a cell by the
	// number in id included.
	for i := range mcpTools {
		if mcpRetiredTools[mcpTools[i].Name] != "" {
			t.Errorf("%s is still advertised", mcpTools[i].Name)
		}
	}
	args := map[string]any{"action": "skip", "id": float64(blocked), "note": "out of budget"}
	if err := mcpFitArgs("coverage", args); err != nil {
		t.Fatal(err)
	}
	if text, isErr := mcpToolText(t, mcpCallTool("coverage", args)); isErr {
		t.Fatalf("coverage skip: %s", text)
	}
	if out = call("tasks", map[string]any{"action": "get", "id": id}); out["id"] != id {
		t.Fatalf("tasks get: %v", out)
	}
}
