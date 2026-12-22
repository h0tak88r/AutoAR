package db

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"
)

// likeLiteralCases pairs a keyword holding a LIKE special character with a text
// that contains it and one that only matches when the character is not literal.
var likeLiteralCases = []struct{ name, q, hit, decoy string }{
	{"underscore", "user_id", "param USER_ID=7", "param user-id=7"},
	{"percent", "%2e%2e", "GET /%2e%2e/etc/passwd", "GET /a2eb2e/etc/passwd"},
	{"backslash", `CORP\admin`, `login as corp\admin`, "login as CORPadmin"},
	{"trailing backslash", `C:\`, `found C:\ share`, "found C: share"},
	{"quotes", `name="csrf"`, `field NAME="csrf" found`, "field name=csrf found"},
	{"backslash and quote", `x\"admin`, `payload x\"admin`, `payload x"admin`},
	// The decoy ends in a backslash: in JSON text its closing quote follows it.
	{"trailing backslash and quote", `x\"`, `payload x\" end`, `payload x\`},
}

func likeLiteralStore(t *testing.T) (*DB, *ExplorationStore, int64) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	// Registered first so it runs last, after the row cleanups.
	t.Cleanup(func() { d.Close() })
	expID, err := d.CreateExploration("like literal", "like literal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM explorations WHERE id=$1`, expID) })
	return d, d.Exploration(expID), expID
}

func TestWorkerTraceSearchMatchesKeywordLiterally(t *testing.T) {
	for _, c := range likeLiteralCases {
		t.Run(c.name, func(t *testing.T) {
			_, s, _ := likeLiteralStore(t)
			intent, err := s.AddIntent(map[string]any{"summary": "probe"}, 1, nil, "planner")
			if err != nil {
				t.Fatal(err)
			}
			add := func(a Activity) int64 {
				t.Helper()
				a.NodeID, a.Worker, a.Kind, a.Tool = &intent, "worker", "tool_result", "Bash"
				id, err := s.AppendActivity(a)
				if err != nil {
					t.Fatal(err)
				}
				return id
			}
			// The decoys come first and fill the limit, so a wildcard match
			// would also push the real steps out of the result.
			const limit = 2
			for range limit {
				add(Activity{Summary: c.decoy, Detail: c.decoy})
			}
			want := []int64{
				add(Activity{Summary: c.hit}),
				add(Activity{Summary: "full output only", Detail: c.hit}),
			}
			if err := s.SetIntentState(intent, "done"); err != nil {
				t.Fatal(err)
			}
			for name, search := range map[string]func() ([]Activity, error){
				"one intent":               func() ([]Activity, error) { return s.ActivityTraceSearch(&intent, c.q, limit) },
				"all intents":              func() ([]Activity, error) { return s.ActivityTraceSearch(nil, c.q, limit) },
				"excluding another intent": func() ([]Activity, error) { return s.ActivityTraceSearchExcluding(intent+1, c.q, limit) },
				"inherited intent":         func() ([]Activity, error) { return s.ActivityTraceSearchForTerminalIntent(intent, c.q, limit) },
				"all inherited intents":    func() ([]Activity, error) { return s.ActivityTraceSearchTerminalIntents(c.q, limit) },
			} {
				acts, err := search()
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				got := []int64{}
				for _, a := range acts {
					got = append(got, a.ID)
				}
				if !slices.Equal(got, want) {
					t.Errorf("%s: q=%q got steps %v, want %v", name, c.q, got, want)
				}
			}
		})
	}
}

func TestNodeSearchesMatchKeywordLiterally(t *testing.T) {
	for _, c := range likeLiteralCases {
		t.Run(c.name, func(t *testing.T) {
			_, s, _ := likeLiteralStore(t)
			add := func(text, origin string) int64 {
				t.Helper()
				id, err := s.AddNode("fact", map[string]any{"summary": text, "outcome": "incomplete", "checkpoint": "resume"}, 0, "confirmed", origin, nil)
				if err != nil {
					t.Fatal(err)
				}
				return id
			}
			want := add(c.hit, "worker")
			add(c.decoy, "worker")
			byOrigin := add("no keyword here", c.hit)
			add("no keyword here", c.decoy)

			check := func(name string, nodes []*Node, total int, err error, want ...int64) {
				t.Helper()
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				got := []int64{}
				for _, n := range nodes {
					got = append(got, n.ID)
				}
				if !slices.Equal(got, want) || total != len(want) {
					t.Errorf("%s: q=%q got nodes %v total %d, want %v", name, c.q, got, total, want)
				}
			}
			nodes, err := s.listByKindPageFiltered("fact", 0, 10, c.q)
			if err != nil {
				t.Fatal(err)
			}
			total, err := s.countByKindFiltered("fact", c.q)
			check("facts by summary", nodes, total, err, want)
			nodes, total, err = s.NodesPage(NodeFilter{Query: c.q, Asc: true}, 1, 10)
			check("nodes page", nodes, total, err, want, byOrigin)
			nodes, total, _, err = s.PlanningContinuations(context.Background(), 0, 10, c.q)
			check("planning continuations", nodes, total, err, want)
		})
	}
}

// The searches over payload::text also find a fragment of the JSON itself.
func TestNodeSearchesFindJSONFragment(t *testing.T) {
	_, s, _ := likeLiteralStore(t)
	for _, c := range []struct{ name, checkpoint, other, query string }{
		{"plain", "resume", "other", `"checkpoint": "resume"`},
		{"backslash", `C:\tmp`, "C:tmp", `"checkpoint": "C:\tmp"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			var want int64
			for _, checkpoint := range []string{c.other, c.checkpoint} {
				id, err := s.AddNode("fact", map[string]any{"summary": "x", "outcome": "incomplete", "checkpoint": checkpoint}, 0, "confirmed", "worker", nil)
				if err != nil {
					t.Fatal(err)
				}
				want = id
			}
			nodes, total, err := s.NodesPage(NodeFilter{Query: c.query}, 1, 10)
			if err != nil {
				t.Fatal(err)
			}
			if total != 1 || len(nodes) != 1 || nodes[0].ID != want {
				t.Errorf("nodes page: got %+v total %d, want only node %d", nodes, total, want)
			}
			nodes, total, _, err = s.PlanningContinuations(context.Background(), 0, 10, c.query)
			if err != nil {
				t.Fatal(err)
			}
			if total != 1 || len(nodes) != 1 || nodes[0].ID != want {
				t.Errorf("planning continuations: got %+v total %d, want only node %d", nodes, total, want)
			}
		})
	}
}

func TestPanelSearchesMatchKeywordLiterally(t *testing.T) {
	for _, c := range likeLiteralCases {
		t.Run(c.name, func(t *testing.T) {
			d, s, expID := likeLiteralStore(t)
			for i, text := range []string{c.hit, c.decoy} {
				if _, err := s.AppendActivity(Activity{Worker: "worker", Kind: "tool_use", Tool: "Bash", ToolUseID: fmt.Sprintf("like-%d-%d", expID, i), Detail: text}); err != nil {
					t.Fatal(err)
				}
			}
			cmds, total, err := d.ListCommands(&expID, c.q, 0, 10)
			if err != nil {
				t.Fatal(err)
			}
			if total != 1 || len(cmds) != 1 || cmds[0].Command != c.hit {
				t.Errorf("commands: q=%q got %+v total %d, want only %q", c.q, cmds, total, c.hit)
			}
			stats, err := d.ToolStats(&expID, c.q)
			if err != nil {
				t.Fatal(err)
			}
			if len(stats) != 1 || stats[0].Total != 1 {
				t.Errorf("tool stats: q=%q got %+v, want one execution", c.q, stats)
			}

			model := fmt.Sprintf("like-%d", time.Now().UnixNano())
			t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM llm_records WHERE model=$1`, model) })
			for _, session := range []string{c.hit, c.decoy} {
				if err := d.InsertLLMRecord(&LLMRecord{Model: model, SessionID: session, Status: "ok"}); err != nil {
					t.Fatal(err)
				}
			}
			records, total, err := d.ListLLMRecords(model, c.q, "", 0, 10)
			if err != nil {
				t.Fatal(err)
			}
			if total != 1 || len(records) != 1 || records[0].SessionID != c.hit {
				t.Errorf("LLM records: q=%q got %+v total %d, want only session %q", c.q, records, total, c.hit)
			}

			var want []int64
			for _, a := range []struct{ name, description string }{{c.hit, ""}, {"archived", c.hit}, {c.decoy, c.decoy}} {
				task, err := d.CreateTask("like literal", "goal", nil, 0, 0)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
				if _, err := d.Exec(`INSERT INTO task_archives(task_id,task_name,task_description) VALUES ($1,$2,$3)`, task.ID, a.name, a.description); err != nil {
					t.Fatal(err)
				}
				if a.name != c.decoy {
					want = append(want, task.ID)
				}
			}
			archives, err := d.ListTaskArchives(c.q, "", 1, 10)
			if err != nil {
				t.Fatal(err)
			}
			got := []int64{}
			for _, a := range archives.Items {
				got = append(got, a.TaskID)
			}
			slices.Sort(got)
			if !slices.Equal(got, want) || archives.Total != len(want) {
				t.Errorf("task archives: q=%q got tasks %v total %d, want %v", c.q, got, archives.Total, want)
			}

			var company int64
			for _, name := range []string{c.decoy, c.hit} {
				if err := d.QueryRow(`INSERT INTO companies(name,nkey) VALUES ($1,$2) RETURNING id`, name, fmt.Sprintf("like-%d", time.Now().UnixNano())).Scan(&company); err != nil {
					t.Fatal(err)
				}
				id := company
				t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM companies WHERE id=$1`, id) })
			}
			mentions, err := d.SearchChatMentions(context.Background(), "company", c.q)
			if err != nil {
				t.Fatal(err)
			}
			if len(mentions) != 1 || mentions[0].ID != company {
				t.Errorf("chat mentions: q=%q got %+v, want only company %d", c.q, mentions, company)
			}
		})
	}
}
