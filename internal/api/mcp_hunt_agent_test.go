package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// huntScript is the pretended engine with answers of a test's own: one after the other for
// the same request, the last one stays. An answer can begin with its status, "409 {...}".
type huntScript struct {
	mu      sync.Mutex
	engine  http.Handler
	answers map[string][]string
	sent    []string // the changes: role, request and body
	read    []string
}

func newHuntScript(t *testing.T, engine http.Handler) *huntScript {
	t.Helper()
	x := &huntScript{engine: engine, answers: map[string][]string{}}
	srv := httptest.NewServer(x)
	t.Cleanup(srv.Close)
	t.Setenv(huntengine.URLEnv, srv.URL)
	return x
}

func (x *huntScript) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	at := r.Method + " " + r.URL.Path
	x.mu.Lock()
	if r.Method == http.MethodGet {
		x.read = append(x.read, at+"?"+r.URL.RawQuery)
	} else {
		x.sent = append(x.sent, r.Header.Get(huntengine.HeaderRole)+" "+at+" "+string(raw))
	}
	answers := x.answers[at]
	if len(answers) > 1 {
		x.answers[at] = answers[1:]
	}
	x.mu.Unlock()
	if len(answers) == 0 {
		r.Body = io.NopCloser(bytes.NewReader(raw))
		x.engine.ServeHTTP(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	answer := answers[0]
	if status, err := strconv.Atoi(answer[:3]); err == nil {
		answer = answer[4:]
		w.WriteHeader(status)
	}
	fmt.Fprint(w, answer)
}

// begin forgets what was asked, for the next case.
func (x *huntScript) begin(answers map[string][]string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.answers, x.sent, x.read = answers, nil, nil
}

// An agent has all of a hunt over MCP, as an admin and as a member: the whole New hunt form,
// the hunt read back, what it waits for, and its end.
func TestHuntFromStartToEndOverMCP(t *testing.T) {
	x := newSignupTest(t)
	r, admin := mcpTestEngine(t)
	_, member := mcpMemberIssue(t, "team")
	call := huntMCPCaller(t, r)
	script := newHuntScript(t, x.e)
	pass := "Fixture-" + strings.Repeat("k", 6)
	if text, isErr := call(admin, "test_accounts", map[string]any{"action": "add", "host": "shop.example", "login": "saved@example.com", "secret": pass + "-saved", "role": "victim"}); isErr {
		t.Fatal(text)
	}
	for role, tok := range map[string]string{huntengine.RoleAdmin: admin, huntengine.RoleMember: member} {
		text, isErr := call(tok, "hunt_runs", map[string]any{"action": "accounts", "handle": "acme"})
		if isErr || !strings.Contains(text, "saved@example.com") || strings.Contains(text, pass) {
			t.Fatalf("%s: accounts: %s", role, text)
		}
		text, isErr = call(tok, "hunt_runs", map[string]any{"action": "create", "hunt": map[string]any{
			"platform": "h1", "handle": "acme", "name": "Acme exports", "goal": "Read an export of another user", "description": "The export was rebuilt last week.",
			"instructions": "Look at the invoices first.", "limits": []any{"No load tests."}, "targets": []any{"shop.example"}, "workers": 4, "timeout_minutes": 0, "turbo": false, "blind": true,
			"credentials":      []any{map[string]any{"domain": "shop.example", "username": "typed@example.com", "password": pass, "note": "owner"}, map[string]any{"domain": "shop.example", "username": 4711.0}},
			"test_account_ids": []any{"1"}, "signups": true,
			"intercept_rules": []any{map[string]any{"action": "block", "kind": "exact_domain", "pattern": "pay.acme.example", "note": "real money"}}}})
		if isErr || strings.Contains(text, pass) || !strings.Contains(text, `"page"`) {
			t.Fatalf("%s: create: %s", role, text)
		}
		made := x.e.created[len(x.e.created)-1]
		task := x.e.tasks[len(x.e.tasks)-1]
		id := task["id"].(string)
		sent := mcpJSON(made)
		for _, want := range []string{`"workers": 4`, "typed@example.com", `"4711"`, "saved@example.com", pass + "-saved", "signup_grant", "pay.acme.example", "Look at the invoices first.", "No load tests.", `"started_by_role": "` + role + `"`} {
			if !strings.Contains(sent, want) {
				t.Errorf("%s: the hunt lacks %s: %s", role, want, sent)
			}
		}
		if made["timeout_seconds"] != nil && made["timeout_seconds"] != 0.0 {
			t.Errorf("%s: a hunt without a time limit has %v", role, made["timeout_seconds"])
		}

		// The engine keeps what it was sent, and an agent reads all of it.
		x.e.mu.Lock()
		for _, k := range []string{"description", "goal", "turbo", "auto_open_hosts", "bug_hunt", "no_accounts"} {
			task[k] = made[k]
		}
		task["timeout_seconds"] = 0
		x.e.constraints = nil
		for _, c := range made["constraints"].([]any) {
			x.e.constraints = append(x.e.constraints, c.(map[string]any))
		}
		for _, c := range made["credentials"].([]any) {
			x.e.posts[id+"/credentials"] = append(x.e.posts[id+"/credentials"], c.(map[string]any))
		}
		x.e.mu.Unlock()
		text, isErr = call(tok, "hunt_runs", map[string]any{"action": "status", "id": id})
		for _, want := range []string{"Acme exports", "The export was rebuilt last week.", "Read an export of another user", "Look at the invoices first.", "No load tests.", `"timeout_minutes": 0`,
			`"platform": "h1"`, `"handle": "acme"`, `"shop.example"`, `"turbo": false`} {
			if isErr || !strings.Contains(text, want) {
				t.Errorf("%s: the status lacks %s: %s", role, want, text)
			}
		}
		text, isErr = call(tok, "hunt_runs", map[string]any{"action": "credentials", "id": id})
		if isErr || !strings.Contains(text, "typed@example.com") || !strings.Contains(text, "saved@example.com") || strings.Contains(text, pass) {
			t.Errorf("%s: credentials: %s", role, text)
		}

		// What it waits for, by the ids that blockers gives, and its end.
		at := "/api/tasks/" + id
		script.begin(map[string][]string{
			"GET " + at + "/blockers": {`{"items":[{"id":"41","kind":"question","text":"Which plan has the export?"},
				{"id":"52","kind":"fact","text":"the payment page could not be read","host":"pay.example.org"},{"id":"8","kind":"host","text":"the form sends its data there","host":"id.example.net"}]}`},
			"POST " + at + "/blockers/41":          {`{"id":"41","saved":false}`},
			"POST " + at + "/blockers/52":          {`{"id":"52","saved":false,"closed":{"pay.example.org":"it is excluded"}}`},
			"POST /api/intercept/pending/8/decide": {`{"ok":true}`},
			"POST /api/intercept/pending/9/decide": {`409 {"error":"the request is decided already"}`},
			"POST " + at + "/target-pins/3/revoke": {`{"ok":true}`},
			"GET /api/intercept/pending":           {`{"pending":[{"id":8,"task_id":3}]}`},
			"GET " + at + "/target-pins":           {`{"pins":[{"id":3,"host":"pay.example.org"}]}`},
		})
		for _, c := range []struct {
			tool string
			args map[string]any
			says string
		}{
			{"hunt_runs", map[string]any{"action": "blockers", "id": id}, `"id": "41"`},
			{"hunt_approvals", map[string]any{"action": "answer", "id": id, "item": "41", "text": "The Pro plan"}, `"saved": false`},
			{"hunt_approvals", map[string]any{"action": "open_host", "id": id, "item": "52", "host": "pay.example.org"}, "it is excluded"},
			{"hunt_approvals", map[string]any{"action": "deny", "item": "8"}, "done"},
			{"hunt_approvals", map[string]any{"action": "decide", "item": "8", "decision": "denied"}, "done"},
			{"hunt_runs", map[string]any{"action": "pause", "id": id}, "done"},
			{"hunt_runs", map[string]any{"action": "resume", "id": id}, "done"},
			{"hunt_runs", map[string]any{"action": "stop", "id": id}, "done"},
		} {
			if text, isErr := call(tok, c.tool, c.args); isErr || !strings.Contains(text, c.says) {
				t.Errorf("%s: %v: %s", role, c.args, text)
			}
		}
		want := []string{at + `/blockers/41 {"answer":"The Pro plan"}`, at + `/blockers/52 {"open":"pay.example.org"}`, `/api/intercept/pending/8/decide {"decision":"denied"}`, `/api/intercept/pending/8/decide {"decision":"denied"}`,
			at + `/control {"action":"pause"}`, at + `/control {"action":"resume"}`, at + `/control {"action":"pause"}`}
		for i := range want {
			want[i] = role + " POST " + want[i]
		}
		if !slices.Equal(script.sent, want) {
			t.Errorf("%s sent\n%s\nwant\n%s", role, strings.Join(script.sent, "\n"), strings.Join(want, "\n"))
		}
		for _, c := range []struct {
			args map[string]any
			says string
		}{
			{map[string]any{"action": "approve", "item": "9"}, "decided already"},
			{map[string]any{"action": "deny", "item": "8", "decision": "allowed"}, "nothing was decided"},
			{map[string]any{"action": "decide", "item": "8"}, "decide needs decision. It takes: decide item decision [allow_egress]"},
			{map[string]any{"action": "answer", "id": id, "item": "41"}, "answer needs text"},
		} {
			if text, isErr := call(tok, "hunt_approvals", c.args); !isErr || !strings.Contains(text, c.says) {
				t.Errorf("%s: %v: %s", role, c.args, text)
			}
		}
		script.begin(map[string][]string{})
	}
}

// A form that the request would read as something else, or drop in part, is refused with the
// field that is wrong. No password is repeated.
func TestHuntFormOverMCPNamesTheWrongField(t *testing.T) {
	r, admin := mcpTestSetup(t)
	huntTestPrograms(t)
	e := newFakeEngine(t)
	call := huntMCPCaller(t, r)
	pass := "Fixture-" + strings.Repeat("w", 6)
	account := func(more ...any) []any {
		a := map[string]any{"domain": "shop.example", "username": "a@example.com", "password": pass}
		for i := 0; i < len(more); i += 2 {
			a[more[i].(string)] = more[i+1]
		}
		return []any{map[string]any{"domain": "shop.example", "username": "b@example.com"}, a}
	}
	rule := map[string]any{"action": "block", "kind": "exact_domain"}
	for _, c := range []struct {
		field string
		value any
		says  string
	}{
		{"credentials", account("host", "shop.example"), `hunt.credentials[1] does not have "host". It has: domain, note, password, username`},
		{"credentials", account("domain", ""), "hunt.credentials[1] needs domain"},
		{"credentials", account("username", nil), "hunt.credentials[1] needs username"},
		{"credentials", account("note", []any{"x"}), "hunt.credentials[1].note must be a text"},
		{"credentials", []any{"a@example.com:" + pass}, "hunt.credentials[0] must be an object"},
		{"credentials", map[string]any{"username": "a@example.com", "password": pass}, "hunt.credentials must be a list"},
		{"intercept_rules", []any{rule}, "hunt.intercept_rules[0] needs pattern"},
		{"intercept_rules", []any{map[string]any{"do": "block"}}, `hunt.intercept_rules[0] does not have "do". It has: action, enabled, kind, note, pattern`},
		{"goal", []any{"one", "two"}, "hunt.goal must be a text"},
		{"workers", 2.5, "hunt.workers must be a whole number"},
		{"workers", "many", "workers must be of type integer"},
		{"workers", 21, "Workers must be between 1 and 20"},
		{"targets", []any{[]any{"shop.example"}}, "hunt.targets[0] must be a text"},
		{"blind", 1, "hunt.blind must be true or false"},
		{"instruction", "x", `hunt does not have "instruction"`},
	} {
		text, isErr := call(admin, "hunt_runs", map[string]any{"action": "create", "hunt": map[string]any{"platform": "h1", "handle": "acme", c.field: c.value}})
		if !isErr || !strings.Contains(text, c.says) || strings.Contains(text, pass) {
			t.Errorf("%s %v: %s, want %s", c.field, c.value, strings.ReplaceAll(text, pass, "THE PASSWORD"), c.says)
		}
	}
	if len(e.created) != 0 {
		t.Errorf("%d hunts were started", len(e.created))
	}
}

// Only a person's wish for a hunt in AutoAR starts one, and the tool says how all goes on.
func TestHuntHelpOverMCP(t *testing.T) {
	for _, h := range huntTools {
		if h.tool == huntRunsTool && (!strings.Contains(h.about, "When you are told to hunt a program, or to do a local hunt, test it yourself with your own tools and start nothing here") || !strings.Contains(h.about, "it costs money") || !strings.Contains(h.about, "Bug hunt or Pentest") || !strings.Contains(h.about, "AutoAR Agent")) {
			t.Errorf("an agent that is told to hunt can start a hunt by mistake: %s", h.about)
		}
	}
	r, admin := mcpTestSetup(t)
	newFakeEngine(t)
	call := huntMCPCaller(t, r)
	for tool, says := range map[string][]string{
		"hunt_runs": {"create hunt: starts an AutoAi run on a program: hunt.bug_hunt is the mode, hunt.targets what it focuses on. Gives its id", "message id text [seg] [wait]: ", "ask id text [wait]: ", "browser_code [id] [platform] [handle] [name]: ", "My agent may use this", "the switch is off",
			"wait=60 brings the answer", "the instructions and the limits are among the rules"},
		"hunt_approvals": {"decide item decision [allow_egress]: ", "answer id item text: ", "saved=true"},
		"hunt_setup":     {"chat_send id message [wait]: "},
	} {
		text, isErr := call(admin, tool, map[string]any{"action": "help"})
		for _, want := range says {
			if isErr || !strings.Contains(text, want) {
				t.Errorf("the help of %s lacks %q: %s", tool, want, text)
			}
		}
	}
}

// A message and a side question bring their answer in the same call when they may wait, and
// say where it will be when not. They go out once, whatever happens then.
func TestHuntMessageOverMCPWaitsForItsAnswer(t *testing.T) {
	r, admin := mcpTestSetup(t)
	_, member := mcpMemberIssue(t, "team")
	script := newHuntScript(t, newFakeEngine(t))
	call := huntMCPCaller(t, r)
	was := huntTalkPoll
	huntTalkPoll = 5 * time.Millisecond
	t.Cleanup(func() { huntTalkPoll = was })

	const (
		history = "GET /api/exploration/activity/history"
		status  = "GET /api/tasks/3/chat/status"
		side    = "GET /api/tasks/3/chat/side-questions"
		old     = `{"seq":20,"kind":"user","summary":"Hello"},{"seq":21,"kind":"result","summary":"The old answer"}`
	)
	accepted := []string{`202 {"status":"accepted","mode":"llm"}`}
	works, idle := `{"running":true}`, `{"running":false}`
	send := map[string]any{"action": "message", "id": "3", "text": "What is open?"}
	ask := map[string]any{"action": "ask", "id": "3", "text": "What is open?"}
	chat := map[string]any{"action": "chat_send", "id": "7", "fields": map[string]any{"message": "What is open?"}}
	for name, c := range map[string]struct {
		tool    string
		args    map[string]any
		wait    any
		answers map[string][]string
		says    []string
		failed  bool
		sent    int
	}{
		"the answer": {"hunt_runs", send, 30, map[string][]string{"POST /api/chat": accepted, status: {works, works, idle},
			history:                            {`{"items":[` + old + `]}`, `{"items":[` + old + `,{"seq":22,"kind":"user","summary":"What is open?"},{"seq":23,"kind":"tool_result","is_error":true,"summary":"no such file"},{"seq":24,"kind":"result","summary":"Two checks"}]}`},
			"GET /api/exploration/activity/24": {`{"detail":"Two checks:\nthe export\nthe invoices"}`}},
			[]string{"Answer of the main agent:\nTwo checks:\nthe export\nthe invoices"}, false, 1},
		"its last entry comes late": {"hunt_runs", send, "30", map[string][]string{"POST /api/chat": accepted, status: {idle},
			history: {`{"items":[` + old + `]}`, `{"items":[` + old + `]}`, `{"items":[` + old + `,{"seq":24,"kind":"result","summary":"Two checks"}]}`}},
			[]string{"Answer of the main agent:\nTwo checks"}, false, 1},
		"no wait": {"hunt_runs", send, nil, map[string][]string{"POST /api/chat": accepted}, []string{"The answer comes later", "action=activity id=3 session=main ", "entry=<its seq>", "action=messages_state id=3"}, false, 1},
		"too slow": {"hunt_runs", send, 1, map[string][]string{"POST /api/chat": accepted, status: {works}, history: {`{"items":[` + old + `]}`}},
			[]string{"No answer yet after 1 s", "Do not send it again", "action=activity id=3"}, false, 1},
		"the agent fails": {"hunt_runs", send, 30, map[string][]string{"POST /api/chat": accepted, status: {idle},
			history: {`{"items":[` + old + `]}`, `{"items":[` + old + `,{"seq":24,"kind":"result","is_error":true,"summary":"execution error: no credit"}]}`}},
			[]string{"the main agent could not answer: execution error: no credit"}, false, 1},
		"it is stopped": {"hunt_runs", send, 30, map[string][]string{"POST /api/chat": accepted, status: {idle}, history: {`{"items":[` + old + `]}`}},
			[]string{"stopped without an answer", "action=activity"}, false, 1},
		"without a model":        {"hunt_runs", send, 30, map[string][]string{"POST /api/chat": {`{"mode":"rule","reply":"Hint recorded"}`}, history: {`{"items":[]}`}}, []string{"done\nHint recorded"}, false, 1},
		"it is busy":             {"hunt_runs", send, 30, map[string][]string{"POST /api/chat": {`409 {"error":"the main agent is still processing the previous message, please wait"}`}, history: {`{"items":[]}`}}, []string{"still processing"}, true, 1},
		"no such hunt":           {"hunt_runs", send, 30, map[string][]string{history: {`404 {"error":"task not found"}`}}, []string{"task not found"}, true, 0},
		"too long":               {"hunt_runs", send, 121, nil, []string{"from 0 to 120"}, true, 0},
		"no number":              {"hunt_runs", ask, -1, nil, []string{"from 0 to 120"}, true, 0},
		"a side question":        {"hunt_runs", ask, 30, map[string][]string{"POST /api/tasks/3/chat/side-questions": {`202 {"id":"q2","status":"running"}`}, side: {`{"items":[{"id":"q1","status":"completed","answer":"Old"},{"id":"q2","status":"running","answer":"Two"}]}`, `{"items":[{"id":"q2","status":"completed","answer":"Two checks are open"}]}`}}, []string{"Answer of the main agent:\nTwo checks are open"}, false, 1},
		"a side question fails":  {"hunt_runs", ask, 30, map[string][]string{"POST /api/tasks/3/chat/side-questions": {`202 {"id":"q2","status":"running"}`}, side: {`{"items":[{"id":"q2","status":"failed","error":"no credit"}]}`}}, []string{"could not answer: no credit"}, false, 1},
		"a side question, later": {"hunt_runs", ask, 0, map[string][]string{"POST /api/tasks/3/chat/side-questions": {`202 {"id":"q2","status":"running"}`}}, []string{"The answer comes later", "action=asked id=3"}, false, 1},
		"a chat": {"hunt_setup", chat, 30, map[string][]string{"POST /api/conversations/7/messages": {`202 {"status":"accepted"}`},
			"GET /api/conversations/7/messages": {`{"items":[` + old + `]}`, `{"items":[` + old + `],"running":true}`, `{"items":[` + old + `,{"seq":25,"kind":"result","summary":"Hi"}],"running":false}`}, "GET /api/conversations/7/messages/25": {`{"detail":"Hi there"}`}},
			[]string{"Answer of the agent:\nHi there"}, false, 1},
	} {
		for _, tok := range []string{admin, member} {
			answers := map[string][]string{}
			for k, v := range c.answers {
				answers[k] = v
			}
			script.begin(answers)
			args := map[string]any{}
			for k, v := range c.args {
				args[k] = v
			}
			if c.wait != nil {
				if fields, _ := args["fields"].(map[string]any); fields != nil {
					args["fields"] = map[string]any{"message": fields["message"], "wait": c.wait}
				} else {
					args["wait"] = c.wait
				}
			}
			text, isErr := call(tok, c.tool, args)
			for _, want := range c.says {
				if isErr != c.failed || !strings.Contains(text, want) {
					t.Errorf("%s: %s, want %q", name, text, want)
				}
			}
			if strings.Contains(text, "old answer") || len(script.sent) != c.sent || strings.Contains(strings.Join(script.sent, ""), "wait") {
				t.Errorf("%s: sent %q, says %s", name, script.sent, text)
			}
			if c.wait == nil && len(script.read) != 0 {
				t.Errorf("%s: reads %q", name, script.read)
			}
		}
	}

	// An older talk is read where it is.
	script.begin(map[string][]string{"POST /api/chat": accepted, status: {idle}, history: {`{"items":[]}`, `{"items":[{"seq":5,"kind":"result","summary":"Yes"}]}`}})
	if text, isErr := call(member, "hunt_runs", map[string]any{"action": "message", "id": "3", "text": "And?", "seg": "2", "wait": 5}); isErr || !strings.Contains(text, "\nYes") {
		t.Error(text)
	}
	if !strings.Contains(strings.Join(script.read, " "), "session=main%3A2") || !strings.Contains(strings.Join(script.sent, " "), `"seg":2`) {
		t.Errorf("read %q, sent %q", script.read, script.sent)
	}
}

// The person's own browser: an agent prepares the link, for a hunt that is there and for one
// that it starts later, and the code reaches the browser only with the person.
func TestBrowserLinkOverMCP(t *testing.T) {
	x := newLinkTest(t)
	r, admin := mcpTestEngine(t)
	_, member := mcpMemberIssue(t, "team")
	call := huntMCPCaller(t, r)
	t.Setenv(publicURLEnv, "https://example.com") // the proxy in front of it does not say that it speaks TLS
	code := func(tok string, args map[string]any, name string) string {
		t.Helper()
		args["action"] = "browser_code"
		text, isErr := call(tok, "hunt_runs", args)
		if isErr {
			t.Fatalf("%v: %s", args, text)
		}
		made := map[string]string{}
		for _, line := range strings.Split(text, "\n") {
			if k, v, ok := strings.Cut(strings.Trim(line, " ,"), ": "); ok {
				made[strings.Trim(k, `"`)] = strings.ReplaceAll(strings.Trim(v, `"`), `\u0026`, "&")
			}
		}
		u, err := url.Parse(made["link"])
		if err != nil || u.Scheme != "https" || u.Host != "example.com" || u.Path != "/browser-link" || u.RawQuery != "" || made["path"] != "" {
			t.Fatalf("link: %v in %s", err, text)
		}
		q, _ := url.ParseQuery(u.EscapedFragment())
		until, _ := strconv.ParseInt(q.Get("until"), 10, 64)
		if left := time.Until(time.Unix(until, 0)); made["code"] == "" || q.Get("browser-link") != made["code"] || q.Get("name") != name || made["name"] != name || left < 9*time.Minute || left > 10*time.Minute {
			t.Fatalf("the link has %v, the answer %v", q, made)
		}
		return made["code"]
	}
	claim := func(code, name string) (int, map[string]any) {
		return x.do("", "POST", "/api/browser-link/claim", map[string]any{"code": code, "name": name, "browser": "Chrome 140"})
	}
	acme := func(more ...string) map[string]any {
		args := map[string]any{"platform": "h1", "handle": "acme"}
		if len(more) > 0 {
			args["name"] = more[0]
		}
		return args
	}

	// Before the hunt.
	first := code(member, acme(), "attacker")
	if status, out := claim(first, "attacker"); status != http.StatusCreated {
		t.Fatalf("claim: %d %v", status, out)
	}
	if status, _ := claim(first, "attacker"); status != http.StatusNotFound {
		t.Errorf("a code works twice: %d", status)
	}
	text, isErr := call(member, "hunt_runs", map[string]any{"action": "browsers", "platform": "h1", "handle": "acme"})
	if isErr || !strings.Contains(text, `"attacker"`) {
		t.Errorf("browsers before the hunt: %s", text)
	}
	second := code(member, acme(), "victim")
	if text, isErr = call(member, "hunt_runs", map[string]any{"action": "create", "hunt": acme()}); isErr {
		t.Fatal(text)
	}
	task := x.e.tasks[len(x.e.tasks)-1]["id"].(string)
	if text, isErr = call(member, "hunt_runs", map[string]any{"action": "browsers", "id": task}); isErr || !strings.Contains(text, `"attacker"`) {
		t.Errorf("the hunt did not take the browser over: %s", text)
	}
	if status, out := claim(second, "victim"); status != http.StatusCreated || !strings.Contains(fmt.Sprint(out["hunt"]), "id:"+task) {
		t.Errorf("a code from before the start: %d %v", status, out)
	}

	// While it runs, with the rights of either role, and with a name of the agent's.
	code(member, map[string]any{"id": task}, "account 3")
	code(admin, map[string]any{"id": 12, "name": "org 7 & co = #1"}, "org 7 & co = #1")
	code(admin, map[string]any{"id": "12", "name": strings.Repeat("ñ", 40)}, strings.Repeat("ñ", 40))
	if text, isErr := call(admin, "hunt_runs", map[string]any{"action": "browser_code", "id": "12", "name": strings.Repeat("n", 41)}); !isErr || !strings.Contains(text, "40 characters at most") {
		t.Errorf("a long name: %s", text)
	}

	for _, action := range []string{"browser_code", "browsers"} {
		for _, args := range []map[string]any{{}, {"platform": "h1"}, {"handle": "acme"}, {"id": "12", "platform": "h1", "handle": "acme"}, {"id": "12", "handle": "acme"}} {
			args["action"] = action
			if text, isErr := call(admin, "hunt_runs", args); !isErr || !strings.Contains(text, "either id") {
				t.Errorf("%v: %s", args, text)
			}
		}
	}
	if text, isErr := call(admin, "hunt_runs", map[string]any{"action": "browser_code", "id": "99"}); !isErr || !strings.Contains(text, "This AutoAi run does not exist") {
		t.Errorf("no such hunt: %s", text)
	}
	if log := strings.Join(x.audited(""), "\n") + x.logs.String(); strings.Contains(log, first) || strings.Contains(log, second) {
		t.Error("a log holds a code")
	}
}

// The page behind the link is the same for everybody, and it loads and sends nothing.
func TestBrowserLinkPage(t *testing.T) {
	x := newLinkTest(t)
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		x.r.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		return w
	}
	for path, want := range map[string]struct{ kind, has string }{
		"/browser-link":          {"text/html", `<script src="/browser-link/page.js">`},
		"/browser-link/page.js":  {"javascript", "history.replaceState"},
		"/browser-link/page.css": {"text/css", "color-scheme"},
	} {
		w := get(path)
		if w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Content-Type"), want.kind) || !strings.Contains(w.Body.String(), want.has) {
			t.Errorf("%s: %d %s", path, w.Code, w.Header().Get("Content-Type"))
		}
		csp := w.Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "unsafe") || w.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("%s: %v", path, w.Header())
		}
	}
	for _, path := range []string{"/browser-link/nothing.js", "/browser-link/..%2Fextension%2Fpopup.js", "/browser-link/%2e%2e"} {
		if w := get(path); w.Code == http.StatusOK {
			t.Errorf("%s: %d %s", path, w.Code, w.Body.String())
		}
	}
	// The extension reads the page's address and title: both halves must agree on them.
	popup, err := os.ReadFile("../browserlink/extension/tab.js")
	if err != nil || !strings.Contains(string(popup), "'"+browserLinkPagePath+"'") || !strings.Contains(get("/browser-link").Body.String(), "<title>AutoAR Browser Link</title>") {
		t.Errorf("the popup does not know the page: %v", err)
	}
}

// An agent that stays with one hunt hears of each need once, with the call that settles it, and
// that the hunt is over.
func TestHuntWatchOverMCP(t *testing.T) {
	r, admin := mcpTestSetup(t)
	_, member := mcpMemberIssue(t, "team")
	script := newHuntScript(t, newFakeEngine(t))
	call := huntMCPCaller(t, r)
	was := huntWatchPoll
	huntWatchPoll = 5 * time.Millisecond
	t.Cleanup(func() { huntWatchPoll = was })

	const (
		hunt     = "GET /api/tasks/3"
		blockers = "GET /api/tasks/3/blockers"
		pending  = "GET /api/intercept/pending"
		runs     = `{"id":"3","status":"running"}`
		none     = `{"items":[]}`
		quiet    = `{"pending":[]}`
		captcha  = `{"id":"41","kind":"question","text":"Solve the CAPTCHA on shop.example.com/signup","since":"2026-01-02T03:04:05Z","until":"2026-01-02T03:34:05Z","same":["44"]}`
		host     = `{"id":"8","kind":"host","text":"the sign-up form sends its data there","since":"2026-01-02T03:04:05Z","host":"id.example.net"}`
		hosts    = `{"id":"8","task_id":"3","tool_name":"network_access","created_at":"2026-01-02T03:04:05Z","tool_input":{"host":"id.example.net"}}`
		command  = `{"id":9,"task_id":"3","agent_name":"work#1","tool_name":"Bash","reason":"it loads a pickle","created_at":"2026-01-02T03:04:05Z","tool_input":{"command":"python3 load.py"}}`
		other    = `{"id":10,"task_id":"4","tool_name":"Bash","reason":"of another hunt","created_at":"2026-01-02T03:04:05Z"}`
	)
	fresh := `{"id":11,"task_id":"3","tool_name":"Bash","reason":"Turbo settles this one","created_at":"` + time.Now().Add(time.Minute).UTC().Format(time.RFC3339) + `"}`
	type answer struct {
		Status, Seen, Next string
		New                []huntNeed
		Open               int
		Over               bool
	}
	for name, c := range map[string]struct {
		seen, wait any
		answers    map[string][]string
		want       []string // kind and id
		seenAfter  string
		over       bool
		says       []string
	}{
		"what is open now": {nil, nil, map[string][]string{hunt: {runs}, blockers: {`{"items":[` + captcha + `,` + host + `]}`}, pending: {`{"pending":[` + hosts + `,` + command + `,` + other + `,` + fresh + `]}`}},
			[]string{"question 41", "host 8", "command 9"}, "running b41.t87v6t b44 a8 a9", false,
			[]string{"action=answer id=3 item=41", "action=approve item=8", "action=deny item=9", "python3 load.py", "work#1", "2026-01-02T03:34:05Z"}},
		"it comes while the call waits": {"running a8", 30, map[string][]string{hunt: {runs}, blockers: {`{"items":[` + host + `]}`, `{"items":[` + host + `]}`, `{"items":[` + captcha + `,` + host + `]}`}, pending: {quiet}},
			[]string{"question 41"}, "running b41.t87v6t b44 a8", false, []string{"Settle what is new"}},
		"nothing new": {"running b41.t87v6t b44 a8", 0, map[string][]string{hunt: {runs}, blockers: {`{"items":[` + captcha + `,` + host + `]}`}, pending: {quiet}},
			nil, "running b41.t87v6t b44 a8", false, []string{"Nothing new", `seen=\"running b41`}},
		"another check with the same need": {"running b41.t87v6t", 0, map[string][]string{hunt: {runs}, blockers: {`{"items":[{"id":"50","kind":"question","text":"Solve it","since":"2026-01-02T04:04:05Z","same":["41"]}]}`}, pending: {quiet}},
			nil, "running b50.t87xyt b41", false, nil},
		"the check asks again": {"running b41.t87v6t", 0, map[string][]string{hunt: {runs}, blockers: {`{"items":[{"id":"41","kind":"question","text":"The code, please","since":"2026-01-02T04:04:05Z"}]}`}, pending: {quiet}},
			[]string{"question 41"}, "running b41.t87xyt", false, nil},
		"it is paused": {"running", 30, map[string][]string{hunt: {runs, `{"id":"3","status":"running","paused":true}`}, blockers: {none}, pending: {quiet}}, nil, "paused", false, nil},
		"it has ended": {"running", 30, map[string][]string{hunt: {runs, `{"id":"3","status":"done"}`}, blockers: {none}, pending: {quiet}}, nil, "done", true, []string{"stop watching"}},
		"the engine is away for a moment": {"running", 30, map[string][]string{hunt: {runs, `502 {"error":"away"}`, runs}, blockers: {none, `{"items":[` + captcha + `]}`}, pending: {quiet}},
			[]string{"question 41"}, "running b41.t87v6t b44", false, nil},
		"hosts and an account": {nil, 0, map[string][]string{hunt: {runs}, blockers: {`{"items":[{"id":"52","kind":"fact","text":"no order list","needs":"open pay.example.org","since":"2026-01-02T03:04:05Z","host":"pay.example.org"},
			{"id":"53","kind":"fact","text":"no account","since":"2026-01-02T03:04:05Z","account":true}]}`}, pending: {quiet}},
			[]string{"fact 52", "fact 53"}, "running b52.t87v6t b53.t87v6t", false, []string{"action=open_host id=3 item=52", `"on_the_scope_list": false`, "action=saved_accounts id=3", "action=not_needed"}},
	} {
		for _, tok := range []string{admin, member} {
			answers := map[string][]string{}
			for k, v := range c.answers {
				answers[k] = v
			}
			script.begin(answers)
			args := map[string]any{"action": "watch", "id": "3"}
			if c.seen != nil {
				args["seen"] = c.seen
			}
			if c.wait != nil {
				args["wait"] = c.wait
			}
			text, isErr := call(tok, "hunt_approvals", args)
			var got answer
			if err := json.Unmarshal([]byte(text), &got); isErr || err != nil {
				t.Errorf("%s: %s", name, text)
				continue
			}
			var needs []string
			for _, n := range got.New {
				needs = append(needs, n.Kind+" "+n.ID)
			}
			if !slices.Equal(needs, c.want) || got.Seen != c.seenAfter || got.Over != c.over {
				t.Errorf("%s: new %q, seen %q, over %t, want %q, %q, %t", name, needs, got.Seen, got.Over, c.want, c.seenAfter, c.over)
			}
			for _, want := range c.says {
				if !strings.Contains(text, want) {
					t.Errorf("%s lacks %q: %s", name, want, text)
				}
			}
			if len(script.sent) != 0 {
				t.Errorf("%s: a look changes something: %q", name, script.sent)
			}
		}
	}

	script.begin(map[string][]string{hunt: {`404 {"error":"task not found"}`}})
	for want, args := range map[string]map[string]any{"task not found": {"id": "3"}, "from 0 to 120": {"id": "3", "wait": 121}, "watch needs id": {}} {
		args["action"] = "watch"
		if text, isErr := call(member, "hunt_approvals", args); !isErr || !strings.Contains(text, want) {
			t.Errorf("%v: %s, want %q", args, text, want)
		}
	}
}
