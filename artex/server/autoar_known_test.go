package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// A worker asks once for a host and gets what this hunt has recorded about it, by whatever
// check, and what AutoAR has from before. What AutoAR cannot answer hides none of it.
func TestAutoARRecordsKnown(t *testing.T) {
	g := newGateServer(t)
	hunt, task := g.linkedHunt(t, shopScope)
	other, second := g.linkedHunt(t, shopScope)
	_ = other
	down := false
	var asked []string
	autoar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		switch in["action"] {
		case nil:
			_, _ = w.Write([]byte(`{"open":true}`))
			return
		case "findings":
			if down {
				w.WriteHeader(500)
				_, _ = w.Write([]byte(`{"error":"AutoAR could not read its records."}`))
				return
			}
			rows := []string{`{"id":90,"title":"Of this hunt","found_by":"this hunt"}`}
			for i := range 19 {
				rows = append(rows, fmt.Sprintf(`{"id":%d,"title":"Old bug %d <b>&amp;</b> %s","found_by":"hunt 1"}`, 70-i, i, strings.Repeat("w", 400)))
			}
			beside := strings.Repeat(`{"id":5,"title":"`+strings.Repeat("o", 300)+`"},`, 19) + `{"id":4}`
			_, _ = w.Write([]byte(`{"findings":[` + strings.Join(rows, ",") + `],"total":60,"next_offset":20,"without_host":3,"note":"These are records.",` +
				`"other_programs":{"rows":[` + beside + `],"total":31,"note":"Leads."}}`))
		case "tests":
			_, _ = w.Write([]byte(`{"tests":[{"host":"app.acme.test","class":"idor","result":"negative"}],"total":1,"note":"These are records."}`))
		default:
			t.Errorf("AutoAR was asked for %v", in["action"])
		}
		asked = append(asked, fmt.Sprint(in["action"], " ", in["host"], " ", in["text"], " ", in["offset"]))
	}))
	defer autoar.Close()
	g.s.autoar = testAutoARMode(autoar.URL)

	add := func(s *db.ExplorationStore, kind string, payload map[string]any, anchors []int64, links ...db.NodeLink) int64 {
		t.Helper()
		state := "confirmed"
		if kind == db.KindIntent {
			state = "done"
		}
		id, err := s.AddNodeWithLinks(kind, payload, 5, state, "worker-1", anchors, links...)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	asset, err := g.m.Assets().UpsertSubdomain(db.UpsertSubdomainReq{Domain: "app.acme.test", TaskID: hunt})
	if err != nil {
		t.Fatal(err)
	}
	check := add(task.Store, db.KindIntent, map[string]any{"summary": "Read the orders of https://app.acme.test/orders as another buyer"}, nil)
	elsewhere := add(task.Store, db.KindIntent, map[string]any{"summary": "Read the news of https://news.acme.test"}, nil)
	facts := map[string]int64{
		"by its check":   add(task.Store, db.KindFact, map[string]any{"summary": "The order list has a page size of 50"}, nil, db.NodeLink{From: check, Rel: "yields"}),
		"by its details": add(task.Store, db.KindFact, map[string]any{"summary": "The login sends a cookie for every shop", "evidence": "Set-Cookie: sid=1; Domain=app.acme.test"}, nil),
		"by its asset":   add(task.Store, db.KindFact, map[string]any{"summary": "The server is an old one"}, []int64{asset}),
		"by its name":    add(task.Store, db.KindFact, map[string]any{"summary": "GET https://app.acme.test/orders/7?a=1&b=2 answers 403 to another buyer"}, nil),
		"below it":       add(task.Store, db.KindFact, map[string]any{"summary": "GET https://eu.app.acme.test/ answers 200"}, nil),
	}
	for name, payload := range map[string]map[string]any{
		"another host":        {"summary": "GET https://news.acme.test/ answers 200"},
		"a name that ends so": {"summary": "GET https://myapp.acme.test/ answers 200"},
		"a longer name":       {"summary": "GET https://app.acme.test.example.com/ answers 200"},
	} {
		facts[name] = add(task.Store, db.KindFact, payload, nil, db.NodeLink{From: elsewhere, Rel: "yields"})
	}
	bug := add(task.Store, db.KindFinding, map[string]any{"name": "Orders of another buyer can be read", "severity": "high", "summary": "https://app.acme.test/orders/7"}, nil)
	add(task.Store, db.KindFinding, map[string]any{"name": "News can be deleted", "severity": "low", "summary": "https://news.acme.test/1"}, nil)
	add(second.Store, db.KindFact, map[string]any{"summary": "https://app.acme.test/ of the other hunt"}, nil)

	worker := agent.RunInfo{TaskID: hunt, IntentID: 7}
	type list struct {
		Findings []struct {
			ID    int64  `json:"id"`
			Title string `json:"title"`
		} `json:"findings"`
		Tests []map[string]any `json:"tests"`
		Total int              `json:"total"`
		Next  int              `json:"next_offset"`
		Error string           `json:"error"`
		Other struct {
			Rows  []map[string]any `json:"rows"`
			Total int              `json:"total"`
			Note  string           `json:"note"`
		} `json:"other_programs"`
		Left int `json:"without_host"`
	}
	type answer struct {
		Task struct {
			Facts []struct {
				ID      int64  `json:"id"`
				Summary string `json:"summary"`
				Date    string `json:"date"`
			} `json:"facts"`
			Total    int      `json:"total_facts"`
			Next     int      `json:"next_offset"`
			Findings []string `json:"findings"`
			Left     int      `json:"findings_left_out"`
		} `json:"this_task"`
		Before, Tests list
		Note          string
	}
	call := func(args string) (answer, string, bool) {
		t.Helper()
		ctx := agent.WithRunInfo(context.Background(), worker)
		tools, _, done := agent.AugmentTools(ctx, "worker", nil)
		defer done()
		for _, tool := range tools {
			if tool.Name() != "autoar_records" {
				continue
			}
			res, err := tool.Call(ctx, json.RawMessage(args), &actool.ToolContext{})
			if err != nil {
				t.Fatal(err)
			}
			var a answer
			if !res.IsError {
				if err := json.Unmarshal([]byte(res.Flatten()), &a); err != nil {
					t.Fatalf("%v: %s", err, res.Flatten())
				}
			}
			return a, res.Flatten(), res.IsError
		}
		t.Fatal("no autoar_records")
		return answer{}, "", true
	}
	order := func(a answer) string {
		var out []string
		for _, f := range a.Task.Facts {
			for name, id := range facts {
				if id == f.ID {
					out = append(out, name)
				}
			}
		}
		return strings.Join(out, ", ")
	}

	a, raw, bad := call(`{"action":"known","host":"https://App.acme.test/orders"}`)
	if bad || order(a) != "below it, by its name, by its asset, by its details, by its check" || a.Task.Total != 5 || a.Task.Facts[0].Date == "" {
		t.Errorf("facts: %s of %d\n%s", order(a), a.Task.Total, raw)
	}
	if want := fmt.Sprintf("#%d high: Orders of another buyer can be read (app.acme.test)", bug); len(a.Task.Findings) != 1 || a.Task.Findings[0] != want {
		t.Errorf("findings: %q", a.Task.Findings)
	}
	if f := a.Before.Findings; len(f) == 0 || len(f) > 12 || f[0].ID != 70 || !strings.HasPrefix(f[0].Title, "Old bug 0 <b>&amp;</b>") || a.Before.Next != len(f)+1 || a.Before.Total != 60 || a.Before.Left != 3 ||
		len(a.Before.Other.Rows) != 6 || a.Before.Other.Total != 31 || a.Before.Other.Note != "Leads." {
		t.Errorf("from before: %d rows, %+v", len(f), a.Before)
	}
	if len(a.Tests.Tests) != 1 || a.Note != "These are records." || strings.Count(raw, "These are records.") != 1 || !strings.Contains(raw, "a=1&b=2") || len(raw) > 29000 {
		t.Errorf("%d bytes: %s", len(raw), raw)
	}
	if want := []string{"findings app.acme.test  0", "tests app.acme.test  0"}; fmt.Sprint(asked) != fmt.Sprint(want) {
		t.Errorf("AutoAR was asked %q", asked)
	}

	asked = nil
	if a, raw, bad = call(`{"action":"known","text":"BUYER orders"}`); bad || order(a) != "by its name" || len(a.Task.Findings) != 1 || a.Tests.Tests != nil || fmt.Sprint(asked) != "[findings  BUYER orders 0]" {
		t.Errorf("by words: %s, asked %q\n%s", order(a), asked, raw)
	}
	down = true
	if a, raw, bad = call(`{"action":"known","host":"app.acme.test"}`); bad || a.Task.Total != 5 || a.Before.Error != "AutoAR could not read its records" || len(a.Tests.Tests) != 1 {
		t.Errorf("while AutoAR has a problem: %s", raw)
	}
	for args, want := range map[string]string{`{"action":"known"}`: "needs a host or a text", `{"action":"known","host":"two hosts"}`: "host is one host"} {
		if _, raw, bad := call(args); !bad || !strings.Contains(raw, want) {
			t.Errorf("%s: %s", args, raw)
		}
	}

	// A hunt that knows a lot: the facts come in pages that the library does not cut.
	down = false
	for i := range 60 {
		text := fmt.Sprintf("https://app.acme.test/%d ", i) + strings.Repeat("ü", 900)
		add(task.Store, db.KindFact, map[string]any{"summary": text}, nil)
		add(task.Store, db.KindFinding, map[string]any{"name": text, "severity": "low", "summary": text}, nil)
	}
	seen, pages := map[int64]bool{}, 0
	for next := 0; pages == 0 || next > 0; pages++ {
		a, raw, bad := call(fmt.Sprintf(`{"action":"known","host":"app.acme.test","offset":%d}`, next))
		if bad || len(raw) > 29000 || a.Task.Total != 65 || next > 0 && (a.Before.Total > 0 || a.Task.Findings != nil) || pages > 20 {
			t.Fatalf("page %d from %d: %d bytes, %.300s", pages, next, len(raw), raw)
		}
		if next == 0 && (len(a.Task.Facts) < 8 || len(a.Task.Findings) < 8 || a.Task.Left+len(a.Task.Findings) != 61 || len(a.Before.Findings) == 0 || len(a.Tests.Tests) == 0) {
			t.Errorf("first page of a hunt that knows a lot: %s", raw)
		}
		for _, f := range a.Task.Facts {
			if seen[f.ID] {
				t.Errorf("#%d comes twice", f.ID)
			}
			seen[f.ID] = true
		}
		next = a.Task.Next
	}
	if len(seen) != 65 {
		t.Errorf("%d facts in %d pages", len(seen), pages)
	}
}
