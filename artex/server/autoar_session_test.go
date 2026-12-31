package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

// linkedHunt creates a task with a scope and returns its number.
func (g *gateServer) linkedHunt(t *testing.T, scope string, rules ...string) (int64, *Task) {
	t.Helper()
	code, made := g.do(t, "POST", "/api/tasks", `{"name":"Linked","description":"linked browser","goal":"`+gateTestGoal+`","scope":[`+scope+`]}`)
	id, _ := made["id"].(string)
	if code != 201 || id == "" {
		t.Fatalf("create: %d %v", code, made)
	}
	g.cleanupTask(t, id)
	for _, r := range rules {
		if code, out := g.do(t, "POST", "/api/tasks/"+id+"/intercept-rules", r); code >= 300 {
			t.Fatalf("rule %s: %d %v", r, code, out)
		}
	}
	n, _ := strconv.ParseInt(id, 10, 64)
	task, ok := g.m.Task(id)
	if !ok {
		t.Fatal("no task")
	}
	return n, task
}

// fromAutoAR calls a handler as AutoAR itself does.
func fromAutoAR(h http.HandlerFunc, body string) (int, map[string]any) {
	rec := httptest.NewRecorder()
	h(rec, byAutoAR(httptest.NewRequest("POST", "/api/autoar/browser", strings.NewReader(body))))
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

const shopScope = `{"kind":"subdomain","value":"acme.test","reason":"program"},{"kind":"subdomain","value":"only.shop.test","reason":"program"},{"kind":"cidr","value":"192.0.2.0/30","reason":"program"}`

// A browser may send what the scope guard lets a command of the hunt reach, whether the hunt
// runs right now or not.
func TestBrowserScope(t *testing.T) {
	g := newGateServer(t)
	hunt, task := g.linkedHunt(t, shopScope, `{"enabled":true,"action":"allow","kind":"exact_domain","pattern":"only.shop.test"}`,
		`{"enabled":true,"action":"block","kind":"exact_domain","pattern":"careers.acme.test"}`, `{"enabled":true,"action":"block","kind":"fuzzy_url","pattern":"://acme.test/"}`)
	want := map[string]bool{"www.acme.test": true, "WWW.Acme.Test": true, "a.b.acme.test": true, "only.shop.test": true, "192.0.2.1": true,
		"acme.test": false, "careers.acme.test": false, "notacme.test": false, "acme.test.evil.test": false, "acme-test": false, "shop.test": false, "x.only.shop.test": false,
		"192.0.2.9": false, "127.0.0.1": false, "::1": false, "localhost": false, "": false}
	var hosts []string
	for h := range want {
		hosts = append(hosts, h)
	}
	body, _ := json.Marshal(map[string]any{"task": hunt, "hosts": hosts})
	ask := func(state string) {
		t.Helper()
		code, out := fromAutoAR(g.s.autoarBrowserScope, string(body))
		if code != 200 || out["state"] != state || out["name"] != "Linked" || out["created"] != float64(task.CreatedAt) {
			t.Fatalf("%s: %d %v", state, code, out)
		}
		in := out["in"].([]any)
		for i, h := range hosts {
			if in[i] != want[h] {
				t.Errorf("%s, %q: %v, want %v", state, h, in[i], want[h])
			}
		}
		if sites := fmt.Sprint(out["sites"]); sites != "[*.acme.test only.shop.test 192.0.2.0 192.0.2.1 192.0.2.2 192.0.2.3]" {
			t.Errorf("sites: %s", sites)
		}
	}
	ask("running")
	g.s.engine.paused.Store(task.ID, true)
	ask("paused")
	g.s.engine.paused.Delete(task.ID)
	if err := g.m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	ask("over")

	// Without a scope there is nothing a browser may send.
	none, _ := g.linkedHunt(t, "")
	if code, out := fromAutoAR(g.s.autoarBrowserScope, fmt.Sprintf(`{"task":%d,"hosts":["www.acme.test"]}`, none)); code != 200 || fmt.Sprint(out["sites"], out["in"]) != "[] [false]" {
		t.Errorf("no scope: %d %v", code, out)
	}
	if code, _ := fromAutoAR(g.s.autoarBrowserScope, `{"task":999999999}`); code != 404 {
		t.Errorf("no such hunt: %d", code)
	}
	for _, path := range []string{"browser-scope", "browser-hint"} { // an admin's browser gets neither
		if code, out := g.do(t, "POST", "/api/autoar/"+path, string(body)); code != 403 {
			t.Errorf("%s for a person: %d %v", path, code, out)
		}
	}
}

// The hint reaches the planner like one the operator gives. It wakes no hunt that is paused
// or over.
func TestBrowserHint(t *testing.T) {
	g := newGateServer(t)
	hunt, task := g.linkedHunt(t, shopScope)
	hint := func(created int64) int {
		code, _ := fromAutoAR(g.s.autoarBrowserHint, fmt.Sprintf(`{"task":%d,"created":%d,"site":"www.acme.test","account":"attacker"}`, hunt, created))
		return code
	}
	hints := func() []*db.Node {
		t.Helper()
		list, err := task.Store.ListByKind(db.KindHint, 10)
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	if code := hint(task.CreatedAt - 1); code != 409 || len(hints()) != 0 {
		t.Errorf("for another hunt with this number: %d", code)
	}
	g.s.engine.paused.Store(task.ID, true)
	task.drainTriggers()
	if code := hint(task.CreatedAt); code != 200 {
		t.Fatalf("hint: %d", code)
	}
	list := hints()
	if len(list) != 1 || !strings.Contains(string(list[0].Payload), "www.acme.test") || !strings.Contains(string(list[0].Payload), "attacker") || !strings.Contains(string(list[0].Payload), "browser_session") {
		t.Fatalf("hints: %+v", list)
	}
	if got := task.drainTriggers(); len(got) != 1 || got[0].Kind != "hint" || got[0].HintOrigin != "human" {
		t.Errorf("the planner is told %+v", got)
	}
	if !g.s.engine.IsPaused(task.ID) || g.s.engine.Started(task.ID) {
		t.Error("the hint started a paused hunt")
	}
	g.s.engine.paused.Delete(task.ID)
	if err := g.m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if code := hint(task.CreatedAt); code != 409 || len(hints()) != 1 || g.m.TaskStatus(task.ID) != "done" {
		t.Errorf("the hunt is over: %d, %d hints, %s", code, len(hints()), g.m.TaskStatus(task.ID))
	}
}

// The workers of every hunt have the tool, also before a browser is linked: a run keeps the
// tools it started with. It asks for hosts in scope alone, and what it shows is hidden from
// members from then on, as a password is.
func TestBrowserSession(t *testing.T) {
	g := newGateServer(t)
	hunt, task := g.linkedHunt(t, shopScope)
	other, _ := g.linkedHunt(t, shopScope)
	t.Cleanup(func() { _, _ = g.m.pg.Exec(`DELETE FROM task_credential_history WHERE task_id=$1`, hunt) })

	const answer = `{"sessions":[{"account":"attacker","cookie":"sid=fake-session-value-1&x; lang=english","cookies":[{"name":"sid","value":"fake-session-value-1&x"},{"name":"lang","value":"english"},{"name":"n","value":"12345678"}],"authorization":"Bearer fake-bearer-value-1"}]}`
	var asked []string
	status, reply := 200, answer
	autoar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Task, Created int64
			Host, Account string
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if r.URL.Path == recordsPath {
			_, _ = w.Write([]byte(`{"open":false}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+engineTokenVector || r.URL.Path != browserSessionsPath {
			t.Errorf("AutoAR cannot tell who asks: %s %v", r.URL.Path, r.Header)
		}
		if in.Task == other {
			_, _ = w.Write([]byte(`{"linked":[],"sessions":[]}`))
			return
		}
		asked = append(asked, fmt.Sprint(in.Task == hunt, in.Created == task.CreatedAt, " ", in.Host, " ", in.Account))
		w.WriteHeader(status)
		_, _ = w.Write([]byte(reply))
	}))
	defer autoar.Close()

	toolOf := func(run agent.RunInfo) actool.CoreTool {
		t.Helper()
		tools, _, done := agent.AugmentTools(agent.WithRunInfo(context.Background(), run), "worker", nil)
		defer done()
		i := slices.IndexFunc(tools, func(tool actool.CoreTool) bool { return tool.Name() == "browser_session" })
		if i < 0 {
			return nil
		}
		return tools[i]
	}
	worker := agent.RunInfo{TaskID: hunt, IntentID: 7}
	if toolOf(worker) != nil {
		t.Error("an engine without AutoAR has the tool")
	}
	g.s.autoar = testAutoARMode(autoar.URL)
	for name, run := range map[string]agent.RunInfo{"the planner": {TaskID: hunt}, "a hunt that is gone": {TaskID: 987654321, IntentID: 7}, "a chat": {SessionID: "conv-1"}} {
		if toolOf(run) != nil {
			t.Errorf("%s has the tool", name)
		}
	}
	tool := toolOf(worker)
	if tool == nil {
		t.Fatal("the worker does not have the tool")
	}
	call := func(args string) (string, bool) {
		t.Helper()
		res, err := tool.Call(agent.WithRunInfo(context.Background(), worker), json.RawMessage(args), &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}
	kept := func() (n int) {
		t.Helper()
		if err := g.m.pg.QueryRow(`SELECT count(*) FROM task_credential_history WHERE task_id=$1 AND password LIKE 'enc:v1:%'`, hunt).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, args := range []string{`{}`, `{"host":""}`, `{"host":"*.acme.test"}`, `{"host":"evil.test"}`, `{"host":"notacme.test"}`, `{"host":"https://www.acme.test@evil.test/"}`, `{"host":"192.0.2.9"}`, `{"host":7}`} {
		if out, bad := call(args); !bad || len(asked) != 0 || strings.Contains(out, "fake-") {
			t.Errorf("%s: %s, asked %q", args, out, asked)
		}
	}
	if kept() != 0 {
		t.Error("values are kept before anybody saw one")
	}
	for _, args := range []string{`{"host":"https://WWW.acme.test:8443/login"}`, `{"host":"www.acme.test.","account":"attacker"}`, `{"host":"192.0.2.1:80"}`} {
		if out, bad := call(args); bad || out != answer {
			t.Errorf("%s: %s", args, out)
		}
	}
	if want := []string{"true true www.acme.test ", "true true www.acme.test attacker", "true true 192.0.2.1 "}; !slices.Equal(asked, want) {
		t.Errorf("AutoAR was asked %q", asked)
	}
	if n := kept(); n != 2 { // the cookie and the token, once each
		t.Errorf("%d values are kept", n)
	}
	mask, err := g.s.membersMask(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	ran := `{"command":"curl -b 'sid=fake-session-value-1&x' -H 'Authorization: Bearer ` + "fake-bearer-value-1" + `' https://www.acme.test/?lang=english&id=12345678"}`
	if got := mask.Replace(ran); strings.Contains(got, "fake-") || !strings.Contains(got, "lang=english&id=12345678") {
		t.Errorf("a member reads %s", got)
	}
	if secrets := g.s.bridgeTaskSecrets(task.ID); !slices.ContainsFunc(secrets, func(s db.TaskSecret) bool { return s.Value == "fake-bearer-value-1" }) {
		t.Errorf("a chat bridge hides %q", secrets)
	}

	status, reply = 500, `{"error":"AutoAR could not read or save the link."}`
	if out, bad := call(`{"host":"www.acme.test"}`); !bad || out != "browser_session: AutoAR could not read or save the link" {
		t.Errorf("refused: %s", out)
	}
	status, reply = 200, `{"linked":[{"account":"attacker","sites":["www.acme.test"]}],"sessions":[]}`
	if out, bad := call(`{"host":"192.0.2.1"}`); bad || out != reply {
		t.Errorf("a browser signed in to another site: %s", out)
	}
	worker = agent.RunInfo{TaskID: other, IntentID: 7}
	if tool = toolOf(worker); tool == nil {
		t.Fatal("a hunt whose browser can still be linked does not have the tool")
	}
	if out, bad := call(`{"host":"www.acme.test"}`); bad || !strings.HasPrefix(out, "No browser is linked to this hunt now.") {
		t.Errorf("without a browser: %s", out)
	}
}

// noteToolOf is a tool that keeps what it was called with.
func noteToolOf(name string, got *[]string) actool.CoreTool {
	return wrTool(name, "", objSchema(map[string]any{}), func(_ context.Context, in json.RawMessage) (actool.Result, error) {
		*got = append(*got, string(in))
		return actool.Text("recorded"), nil
	})
}

// A check that a bot challenge stopped is recorded as blocked only when the lent browser was
// tried on that host, by the same work. Without a lent browser, and for every other result,
// nothing changes.
func TestChallengeGoesToTheLentBrowserFirst(t *testing.T) {
	g := newGateServer(t)
	hunt, _ := g.linkedHunt(t, shopScope, `{"enabled":true,"action":"block","kind":"exact_domain","pattern":"careers.acme.test"}`)
	lent := true
	autoar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Step struct{ Do, URL string } }
		_ = json.NewDecoder(r.Body).Decode(&in)
		switch {
		case r.URL.Path == browserDrivePath && in.Step.Do == "lent":
			_ = json.NewEncoder(w).Encode(map[string]any{"lent": lent})
		case r.URL.Path == browserDrivePath:
			_, _ = w.Write([]byte(`{"host":"login.acme.test","page":{"url":"https://login.acme.test/","checks":[]}}`))
		default:
			_, _ = w.Write([]byte(`{"open":false}`))
		}
	}))
	defer autoar.Close()
	g.s.autoar = testAutoARMode(autoar.URL)
	g.s.lentBrowserFirst()
	var got []string
	call := func(intent int64, name, args string) string {
		t.Helper()
		run := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: hunt, IntentID: intent})
		tools, _, done := agent.AugmentTools(run, "worker", []actool.CoreTool{noteToolOf("record_fact", &got), noteToolOf("record_coverage", &got)})
		defer done()
		i := slices.IndexFunc(tools, func(tool actool.CoreTool) bool { return tool.Name() == name })
		if i < 0 {
			t.Fatalf("no %s", name)
		}
		res, err := tools[i].Call(run, json.RawMessage(args), &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}
	blocked := func(host, why string) string {
		return `{"facts":[{"summary":"ok","outcome":"verified"},{"summary":"GET https://` + host + `/login: ` + why + `","outcome":"blocked"}]}`
	}
	const cf = "403 with cf-mitigated: challenge"
	refused := map[string][2]string{
		"a fact":                 {"record_fact", blocked("www.acme.test", cf)},
		"an interactive one":     {"record_fact", blocked("www.acme.test", "a Cloudflare managed challenge")},
		"a coverage cell":        {"record_coverage", `{"surface":"https://www.acme.test/login","risk_area":"authn_authz","outcome":"not_applicable","reason":"Vercel bot-mitigation checkpoint"}`},
		"a cell to come back to": {"record_coverage", `{"surface":"https://www.acme.test/login","risk_area":"authn_authz","outcome":"needs_follow_up","reason":"cf-mitigated"}`},
	}
	for what, c := range refused {
		if out := call(7, c[0], c[1]); !strings.Contains(out, "Open https://www.acme.test/") || !strings.Contains(out, "operator_browser") || len(got) != 0 {
			t.Errorf("%s: %s, recorded %v", what, out, got)
		}
	}
	for what, args := range map[string]string{
		"another reason":     blocked("www.acme.test", "403 from the application, needs a paid plan"),
		"a host outside":     blocked("evil.test", cf),
		"a closed host":      blocked("careers.acme.test", cf),
		"a verified result":  `{"facts":[{"summary":"https://www.acme.test/ answers with cf-mitigated: challenge","outcome":"verified"}]}`,
		"not what it wanted": `{"facts":"x"}`,
	} {
		if got = nil; call(7, "record_fact", args) != "recorded" || len(got) != 1 || got[0] != args {
			t.Errorf("%s is not recorded: %v", what, got)
		}
	}
	lent = false
	if got = nil; call(7, "record_fact", refused["a fact"][1]) != "recorded" {
		t.Error("without a lent browser a check that is blocked cannot be recorded")
	}
	lent = true
	call(7, "operator_browser", `{"do":"goto","url":"https://www.acme.test/login"}`)
	if got = nil; call(7, "record_fact", refused["a fact"][1]) != "recorded" || call(7, "record_coverage", refused["a coverage cell"][1]) != "recorded" {
		t.Error("the browser was tried, and the result is refused still")
	}
	if call(7, "record_fact", blocked("login.acme.test", cf)) != "recorded" {
		t.Error("the host that the page led to counts as untried")
	}
	if out := call(8, "record_fact", refused["a fact"][1]); out == "recorded" {
		t.Error("another work does not have to try")
	}
}

// The workers have the tool for a lent browser too. It opens hosts in scope alone, says what a
// page needs a person for, and a picture lands in the directory of the work.
func TestOperatorBrowser(t *testing.T) {
	g := newGateServer(t)
	hunt, task := g.linkedHunt(t, shopScope, `{"enabled":true,"action":"block","kind":"exact_domain","pattern":"careers.acme.test"}`)
	var asked []map[string]any
	reply := `{"host":"www.acme.test","page":{"url":"https://www.acme.test/","text":"Hello","checks":[]}}`
	status := 200
	autoar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != browserDrivePath {
			_, _ = w.Write([]byte(`{"open":false}`))
			return
		}
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		if r.Header.Get("Authorization") != "Bearer "+engineTokenVector || in["task"] != float64(hunt) || in["created"] != float64(task.CreatedAt) {
			t.Errorf("AutoAR cannot tell who asks: %v", in)
		}
		asked = append(asked, in)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(reply))
	}))
	defer autoar.Close()
	g.s.autoar = testAutoARMode(autoar.URL)
	run := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: hunt, IntentID: 7})
	tools, _, done := agent.AugmentTools(run, "worker", nil)
	defer done()
	i := slices.IndexFunc(tools, func(tool actool.CoreTool) bool { return tool.Name() == "operator_browser" })
	if i < 0 {
		t.Fatal("the worker does not have the tool")
	}
	call := func(args string) (string, bool) {
		t.Helper()
		res, err := tools[i].Call(run, json.RawMessage(args), &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}
	for args, why := range map[string]string{
		`{"do":"goto","url":"https://evil.test/"}`: "not in the scope", `{"do":"goto","url":"https://careers.acme.test/"}`: "not in the scope", `{"do":"goto","url":"https://www.acme.test@evil.test/"}`: "full address",
		`{"do":"goto","url":"file:///etc/passwd"}`: "full address", `{"do":"goto","url":"www.acme.test"}`: "full address", `{"do":"goto","url":"http://127.0.0.1/"}`: "not in the scope",
		`{"do":"click"}`: "`ref`", `{"do":"hover"}`: "`ref`", `{"do":"switch"}`: "`tab`", `{"do":"key"}`: "`key`", `{"do":"dance"}`: "one of goto", `{}`: "one of goto", `{"do":7}`: "not valid",
	} {
		if out, bad := call(args); !bad || !strings.Contains(out, why) || len(asked) != 0 {
			t.Errorf("%s: %s, asked %v", args, out, asked)
		}
	}
	for args, want := range map[string]string{
		`{"do":"goto","url":"https://www.acme.test/a?b=1&c=2","account":"attacker"}`: `{"accept":false,"do":"goto","url":"https://www.acme.test/a?b=1\u0026c=2","work":7}`,
		`{"do":"click","ref":0,"accept":true}`:                                       `{"accept":true,"do":"click","ref":0,"text":"","work":7}`,
		`{"do":"fill","ref":3,"text":"a@evil.test"}`:                                 `{"accept":false,"do":"fill","ref":3,"text":"a@evil.test","work":7}`,
		`{"do":"scroll","up":true}`:                                                  `{"accept":false,"do":"scroll","down":false,"work":7}`,
		`{"do":"read"}`:                                                              `{"accept":false,"do":"read","work":7}`,
		`{"do":"goto","url":"https://www.acme.test/","new_tab":true}`:                `{"accept":false,"do":"goto","new_tab":true,"url":"https://www.acme.test/","work":7}`,
		`{"do":"switch","tab":12}`:                                                   `{"accept":false,"do":"switch","tab":12,"work":7}`,
	} {
		asked = nil
		out, bad := call(args)
		if bad || out != `{"url":"https://www.acme.test/","text":"Hello","checks":[]}` || len(asked) != 1 {
			t.Errorf("%s: %s, asked %v", args, out, asked)
			continue
		}
		if step, _ := json.Marshal(asked[0]["step"]); string(step) != want {
			t.Errorf("%s is sent as %s", args, step)
		}
	}
	reply = `{"host":"www.acme.test","page":{"url":"https://www.acme.test/login","checks":["hCaptcha"]},"dialogs":[{"type":"alert","message":"Hi"}]}`
	if out, bad := call(`{"do":"read"}`); bad || !strings.Contains(out, "(hCaptcha). Do not try to pass it: ask the operator with ask_operator to solve it on www.acme.test") || !strings.Contains(out, `"message":"Hi"`) {
		t.Errorf("a check for people: %s", out)
	}
	reply = `{"host":"www.acme.test","page":{"url":"https://www.acme.test/login","checks":["Cloudflare"]},"shown":"AutoAR: Acme"}`
	if out, bad := call(`{"do":"read"}`); bad || !strings.Contains(out, `the tab group "AutoAR: Acme", where this tab is in front`) {
		t.Errorf("where the check is: %s", out)
	}
	reply = `{"tabs":[{"tab":5,"url":"https://www.acme.test/"}],"outside":1}`
	if out, bad := call(`{"do":"tabs"}`); bad || !strings.HasPrefix(out, `The tabs in scope: [{"tab":5`) || !strings.Contains(out, "you cannot use: 1.") {
		t.Errorf("the tabs: %s", out)
	}
	if out, bad := call(`{"do":"click","ref":1}`); bad || !strings.HasPrefix(out, "The page opened another tab.") {
		t.Errorf("a tab that a page opened: %s", out)
	}
	reply = `{}`
	if out, bad := call(`{"do":"tabs"}`); bad || out != "The tabs in scope: []" {
		t.Errorf("no tabs: %s", out)
	}
	if out, bad := call(`{"do":"close"}`); bad || out != "Your tab is closed." {
		t.Errorf("close: %s", out)
	}
	picture := "\xff\xd8\xff\xe0 a picture"
	reply = `{"host":"www.acme.test","screenshot":"` + base64.StdEncoding.EncodeToString([]byte(picture)) + `"}`
	for _, name := range []string{"operator-browser-1.jpg", "operator-browser-2.jpg"} {
		out, bad := call(`{"do":"screenshot"}`)
		saved, err := os.ReadFile(filepath.Join(g.m.dir, "tasks", task.ID, "i7", name))
		if bad || !strings.Contains(out, name) || err != nil || string(saved) != picture {
			t.Errorf("a picture: %s, %v", out, err)
		}
		if att, err := stageAskOperatorImage(g.m.dir, hunt, 7, name); err != nil || len(att) != 1 {
			t.Errorf("ask_operator does not take it: %v", err)
		}
	}
	reply = `{"host":"www.acme.test","screenshot":"PHNjcmlwdD4="}`
	if out, bad := call(`{"do":"screenshot"}`); !bad {
		t.Errorf("not a picture: %s", out)
	}
	status, reply = 409, `{"error":"No browser is lent to this hunt right now."}`
	if out, bad := call(`{"do":"read"}`); !bad || out != "operator_browser: No browser is lent to this hunt right now" {
		t.Errorf("not lent: %s", out)
	}

	// The guard reads the address it opens, and nothing it types.
	if targets := intercept.ExtractTargets("operator_browser", []byte(`{"do":"goto","url":"https://www.acme.test/"}`)); len(targets) != 1 {
		t.Errorf("targets: %v", targets)
	}
	if targets := intercept.ExtractTargets("operator_browser", []byte(`{"do":"fill","ref":1,"text":"https://other.test/ 10.0.0.1:80"}`)); len(targets) != 0 {
		t.Errorf("targets of typed text: %v", targets)
	}

	code, _ := fromAutoAR(g.s.autoarBrowserHint, fmt.Sprintf(`{"task":%d,"created":%d,"account":"attacker","lent":true}`, hunt, task.CreatedAt))
	list, err := task.Store.ListByKind(db.KindHint, 10)
	if code != 200 || err != nil || len(list) != 1 || !strings.Contains(string(list[0].Payload), "operator_browser") {
		t.Errorf("the hint: %d %v %+v", code, err, list)
	}
}

// What it is asked for is a host, and nothing connects to it.
func TestBrowserSessionNamesNoTarget(t *testing.T) {
	if targets := intercept.ExtractTargets("browser_session", []byte(`{"host":"https://www.acme.test/"}`)); len(targets) != 0 {
		t.Errorf("targets: %v", targets)
	}
}

// The cookies and the Authorization header of a tab that a linked browser records are hidden
// from members, as what an agent reads. Only AutoAR can say so.
func TestRecordedSignInIsHidden(t *testing.T) {
	s, request := ingestServer(t)
	const hunt = 987654321
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM task_credential_history WHERE task_id=$1`, hunt) })
	record := func(headers, answers string) string {
		return `{"task":987654321,"account":"attacker","exchanges":[{"method":"GET","url":"https://www.acme.test/","status":200,"requestHeaders":{` + headers + `},"responseHeaders":{` + answers + `},"responseBody":"ok"}]}`
	}
	ingest := func(body string) {
		t.Helper()
		if code, out := fromAutoAR(s.ingestTraffic, body); code != 200 || out["ingested"] != 1.0 {
			t.Fatalf("ingest: %d %v", code, out)
		}
	}
	mask := func(text string) string {
		t.Helper()
		m, err := s.membersMask(t.Context(), "")
		if err != nil {
			t.Fatal(err)
		}
		return m.Replace(text)
	}
	if w := request("POST", "/api/traffic/ingest", record(`"Cookie":"sid=fake-of-a-person-1"`, "")); w.Code != 200 || mask("fake-of-a-person-1") != "fake-of-a-person-1" {
		t.Errorf("a person hides texts from members: %d", w.Code)
	}

	of := func(task string) string { return request("GET", "/api/traffic?task_id="+task, "").Body.String() }
	if out := of("987654321"); strings.Contains(out, "www.acme.test") {
		t.Errorf("a person puts requests into the traffic of a hunt: %s", out)
	}

	ingest(record(`"Cookie":"sid=fake-recorded-1; lang=english; at=https://www.acme.test; jwt=\"fake.recorded=2\"","Authorization":"Bearer fake-recorded-3"`,
		`"set-cookie":"sid=fake-recorded-4; Expires=Wed, 21 Oct 2037 07:28:00 GMT; HttpOnly, csrf=fake-recorded-5, k=fake,recorded-6; Path=/\nlines=fake-recorded-9; Path=/"`))
	if out := of("987654321"); !strings.Contains(out, "www.acme.test") || strings.Contains(of("987654322"), "www.acme.test") {
		t.Errorf("the hunt it was recorded for does not have it alone: %s", out)
	}
	for _, v := range []string{"fake-recorded-9", "fake-recorded-1", "fake.recorded=2", "fake-recorded-3", "fake-recorded-4", "fake-recorded-5", "fake,recorded-6"} {
		if got := mask("x " + v + " y"); strings.Contains(got, "recorded") {
			t.Errorf("a member reads %s", got)
		}
	}
	if text := "https://www.acme.test/ english 21 Oct 2037 07:28:00 GMT HttpOnly"; mask(text) != text {
		t.Errorf("ordinary words are hidden: %s", mask(text))
	}

	// A site with a new cookie in every answer: at some point the headers go without them.
	var many []string
	for i := range recordedSecretsMax - 7 {
		many = append(many, fmt.Sprintf("fake-rotated-%d", i))
	}
	if err := s.m.pg.HideTaskSecrets(t.Context(), hunt, "attacker", many, 0); err != nil {
		t.Fatal(err)
	}
	ingest(record(`"cookie":"sid=fake-recorded-1"`, "")) // known already
	ingest(record(`"cookie":"sid=fake-recorded-7; lang=english"`, `"set-cookie":"sid=fake-recorded-8; HttpOnly"`))
	kept := 0
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_credential_history WHERE task_id=$1`, hunt).Scan(&kept); err != nil || kept != recordedSecretsMax {
		t.Errorf("%d values are kept, %v", kept, err)
	}
	list := request("GET", "/api/traffic", "").Body.String()
	var page struct {
		Exchanges []struct {
			ID string `json:"id"`
		} `json:"exchanges"`
	}
	if err := json.Unmarshal([]byte(list), &page); err != nil {
		t.Fatal(err)
	}
	var all string
	for _, e := range page.Exchanges {
		all += request("GET", "/api/traffic/exchange?id="+e.ID, "").Body.String()
	}
	if strings.Contains(all, "fake-recorded-7") || strings.Contains(all, "fake-recorded-8") || !strings.Contains(all, "sid="+secretMask+"; lang=english") || !strings.Contains(all, "fake-recorded-4") {
		t.Errorf("the recorded traffic: %s", all)
	}
}
