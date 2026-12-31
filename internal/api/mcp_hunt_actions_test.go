package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// huntClosed are the engine's routes that members do not have (closedToMembers in
// artex/server/autoar_identity.go).
var huntClosed = regexp.MustCompile(` /api/(?:mcp|autoar)(?:/|$)| /api/sync/scopesentry/datasource$`)

// huntWire is an engine that notes what it is asked and lets members and readers in where
// the real one does (routeClasses in artex/server).
type huntWire struct {
	mu     sync.Mutex
	asked  []huntAsk
	answer map[string]string // "GET /api/tools" → JSON
	refuse map[string]int
	routes map[string]*regexp.Regexp // "GET /api/tasks/{id}" → what matches it
	admin  map[string]bool
}

type huntAsk struct {
	Method, Path, Query, User, Role string
	Body                            map[string]any
	Raw                             string
}

func newHuntWire(t *testing.T) *huntWire {
	t.Helper()
	e := &huntWire{answer: map[string]string{}, refuse: map[string]int{}, routes: map[string]*regexp.Regexp{}, admin: map[string]bool{}}
	src, err := os.ReadFile("../../artex/server/autoar_routes_test.go")
	if err != nil {
		t.Fatal(err)
	}
	class := ""
	for _, line := range strings.Split(string(src), "\n") {
		if m := regexp.MustCompile(`^\tperm\.(\w+): \{`).FindStringSubmatch(line); m != nil {
			class = m[1]
		}
		for _, m := range regexp.MustCompile(`"([A-Z]+ /api/[^"]*)",`).FindAllStringSubmatch(line, -1) {
			shape := regexp.MustCompile(`\\\{\w+\\\.\\\.\\\.\\\}`).ReplaceAllString(regexp.QuoteMeta(m[1]), `.+`)
			e.routes[m[1]] = regexp.MustCompile(`^` + regexp.MustCompile(`\\\{\w+\\\}`).ReplaceAllString(shape, `[^/]+`) + `$`)
			e.admin[m[1]] = class == "Admin"
		}
	}
	srv := httptest.NewServer(e)
	t.Cleanup(srv.Close)
	newFakeEngine(t) // the environment
	t.Setenv(huntengine.URLEnv, srv.URL)
	return e
}

// route is the engine's route for a request, the most exact one.
func (e *huntWire) route(request string) string {
	best := ""
	for r, re := range e.routes {
		if re.MatchString(request) && (best == "" || strings.Count(r, "{") < strings.Count(best, "{")) {
			best = r
		}
	}
	return best
}

func (e *huntWire) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	defer e.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	a := huntAsk{Method: r.Method, Path: r.URL.EscapedPath(), Query: r.URL.Query().Encode(), User: r.Header.Get(huntengine.HeaderUser), Role: r.Header.Get(huntengine.HeaderRole), Raw: string(raw)}
	_ = json.Unmarshal(raw, &a.Body)
	e.asked = append(e.asked, a)
	at := r.Method + " " + r.URL.Path
	w.Header().Set("Content-Type", "application/json")
	switch route := e.route(at); {
	case route == "":
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"error":"no such route"}`)
	case e.admin[route] && a.Role == huntengine.RoleReader, huntClosed.MatchString(route) && a.Role == huntengine.RoleMember:
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"error":"this needs an administrator"}`)
	case e.refuse[at] != 0:
		w.WriteHeader(e.refuse[at])
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "refused " + string(raw)})
	case e.answer[at] != "":
		fmt.Fprint(w, e.answer[at])
	case r.Method == http.MethodGet:
		fmt.Fprint(w, `{"rows":[{"id":7,"name":"old","pattern":"kept","enabled":false,"priority":40}]}`)
	default:
		fmt.Fprint(w, `{"ok":true}`)
	}
}

// changes are the requests that were not reads.
func (e *huntWire) changes() []huntAsk {
	return slices.DeleteFunc(slices.Clone(e.asked), func(a huntAsk) bool { return a.Method == http.MethodGet })
}

// huntMCPCaller calls a tool through /mcp with a token.
func huntMCPCaller(t *testing.T, r *gin.Engine) func(tok, tool string, args map[string]any) (string, bool) {
	return func(tok, tool string, args map[string]any) (string, bool) {
		t.Helper()
		code, out := mcpCall(t, r, tok, "tools/call", map[string]any{"name": tool, "arguments": args}, 1)
		if code != http.StatusOK {
			t.Fatalf("/mcp answers %d", code)
		}
		return mcpRPCText(t, out)
	}
}

// huntSampleArgs are arguments an action accepts.
func huntSampleArgs(h *huntTool, a huntAction) map[string]any {
	args := map[string]any{"action": a.Name}
	must, _ := h.takes(a)
	if a.Name == "open_host" { // one of host and hosts
		must = append(must, "host")
	}
	for _, name := range must {
		args[name] = any("7")
		if name == "id" || name == "item" || name == "host" {
			continue
		}
		kind := ""
		for _, arg := range a.args() {
			if arg.Name == name {
				kind = arg.Type
			}
		}
		prop, _ := h.props[name].(map[string]any)
		switch {
		case name == "hunt":
			args[name] = map[string]any{"description": "sample", "goal": "sample"}
		case kind == "spread" || prop["type"] == "object":
			args[name] = map[string]any{"name": "sample"}
		case kind == "ints":
			args[name] = []any{1.0}
		case prop["type"] == "integer":
			args[name] = 3.0
		case prop["type"] == "boolean":
			args[name] = true
		case prop["type"] == "array":
			args[name] = []any{map[string]any{"value": "x"}}
		}
	}
	return args
}

// Every action over the real endpoint: it sends the request of the page, in the name and with
// the role of the token's owner, and what is for an admin on the page stays so.
func TestHuntActionsAskTheEngineAsTheCaller(t *testing.T) {
	r, admin := mcpTestSetup(t)
	_, member := mcpMemberIssue(t, "team")
	e := newHuntWire(t)
	call := huntMCPCaller(t, r)
	forAdmins := 0
	for _, h := range huntTools {
		for _, a := range h.tool.actions {
			if a.Name == "" || strings.Contains(a.Route, huntOwnAPI) || h.tool == huntRunsTool && slices.Contains(huntOwnReads, a.Name) {
				continue
			}
			if m, p, _ := strings.Cut(a.Route, " "); huntRemovesAssets.MatchString(m + " " + strings.NewReplacer("{id}", "7", "{item}", "7").Replace(p)) {
				continue // TestHuntDeleteOverMCP
			}
			who := h.tool.name + " " + a.Name
			for _, tok := range []string{admin, member} {
				e.asked = nil
				text, isErr := call(tok, h.tool.name, huntSampleArgs(h.tool, a))
				if len(e.asked) == 0 {
					t.Fatalf("%s asked nothing: %s", who, text)
				}
				last := e.asked[len(e.asked)-1]
				route := e.route(last.Method + " " + last.Path)
				shapes := strings.Split(a.Route, " + ")
				if !slices.ContainsFunc(shapes, func(s string) bool { return huntRouteShape(s) == huntRouteShape(route) }) && !(isErr && huntKeeps[h.tool.name+"."+a.Name].list != "") {
					t.Errorf("%s asked %s %s, a request for %q", who, last.Method, last.Path, route)
				}
				if tok == admin {
					if isErr || last.User != "mcp-admin" {
						t.Errorf("%s as admin (%s): %s", who, last.User, text)
					}
					continue
				}
				for _, asked := range e.asked {
					reads := asked.Role == huntengine.RoleReader && huntHidesKeys(h.tool.name, a.Name)
					if asked.Role != huntengine.RoleMember && !reads || asked.User != "mcp-member:team" {
						t.Errorf("%s as a member asks as %s, %s", who, asked.User, asked.Role)
					}
				}
				if huntClosed.MatchString(route) {
					forAdmins++
					if len(shapes) == 1 && (!isErr || !strings.Contains(text, "only an admin may do this")) {
						t.Errorf("%s as a member: %s", who, text)
					}
				} else if isErr {
					t.Errorf("%s as a member: %s", who, text)
				}
			}
		}
	}
	if forAdmins < 5 {
		t.Errorf("only %d actions are for an admin: the test does not see the roles", forAdmins)
	}
}

// What the pages send, field for field.
func TestHuntActionsSendWhatThePagesSend(t *testing.T) {
	r, admin := mcpTestSetup(t)
	e := newHuntWire(t)
	call := huntMCPCaller(t, r)
	e.answer["GET /api/tools"] = `{"tools":[{"key":"curl","description":"old","schema":{"a":1},"agents":["worker"],"enabled":true,"kind":"http","exec":{"url":"https://example.com","headers":{"X-Key":"__masked__"}},"calls":4}],"note":"x"}`
	e.answer["GET /api/mcp"] = `{"servers":[{"id":5,"name":"web","transport":"http","url":"https://mcp.example.com/mcp","enabled":true,"env":{"Authorization":"__masked__"},"ask":false}]}`
	e.answer["GET /api/tasks/3/goals"] = `{"goals":[{"id":"9","text":"Find one","vulnclass":"idor","state":"open"}]}`
	e.answer["GET /api/tasks/3/dreamer/settings"] = `{"enabled":false,"revision":"12"}`
	e.answer["GET /api/agents/worker/visibility"] = `{"mcp":[4],"skill":[]}`
	e.answer["GET /api/llm/profiles"] = `{"profiles":[{"id":"2","name":"main","format":"openai","base_url":"https://models.example.com/v1","proxy":"__masked__","proxy_set":true,"model":"large","api_key_hint":"…1234",` +
		`"context_window_k":128,"streaming":false,"user_agent":"acme","priority":3,"retry":{"connect":{"attempts":2}},"extra_body":"{}","is_default":true}]}`
	for _, c := range []struct {
		tool string
		args map[string]any
		want string // method, path and body
	}{
		{"hunt_runs", map[string]any{"action": "pause", "id": "3"}, `POST /api/tasks/3/control {"action":"pause"}`},
		{"hunt_runs", map[string]any{"action": "stop", "id": 3}, `POST /api/tasks/3/control {"action":"pause"}`},
		{"hunt_runs", map[string]any{"action": "create_free", "hunt": map[string]any{"description": "app.example.com is mine", "goal": "Find an IDOR", "timeout_minutes": 60}}, `POST /api/tasks {"bug_hunt":true,"description":"app.example.com is mine","goal":"Find an IDOR","target_gate":true,"timeout_seconds":3600,"turbo":false}`},
		{"hunt_runs", map[string]any{"action": "create_free", "hunt": map[string]any{"description": "app.example.com is mine", "goal": "Find an IDOR", "target_gate": false, "bug_hunt": false}}, `POST /api/tasks {"bug_hunt":false,"description":"app.example.com is mine","goal":"Find an IDOR","target_gate":false,"turbo":false}`},
		{"hunt_runs", map[string]any{"action": "extend", "id": "3", "minutes": "90"}, `POST /api/tasks/3/extend {"seconds":5400}`},
		{"hunt_runs", map[string]any{"action": "retarget", "id": "3", "value": "old.example.com", "url": "https://new.example.com"}, `POST /api/tasks/3/retarget {"new_base_url":"https://new.example.com","old_host":"old.example.com"}`},
		{"hunt_runs", map[string]any{"action": "edit", "id": "3", "turbo": false, "name": "Acme web"}, `PATCH /api/tasks/3 {"name":"Acme web","turbo":false}`},
		{"hunt_runs", map[string]any{"action": "category", "id": "3", "item": "0"}, `PATCH /api/tasks/3/category {"category_id":null}`},
		{"hunt_runs", map[string]any{"action": "goal_waive", "id": "3", "item": "9", "reason": "done by hand"}, `PATCH /api/tasks/3/goals/9 {"reason":"done by hand","state":"abandoned"}`},
		{"hunt_runs", map[string]any{"action": "host_rule_add", "id": "3", "do": "block", "kind": "exact_domain", "value": "pay.example.com"}, `POST /api/tasks/3/intercept-rules {"action":"block","enabled":true,"kind":"exact_domain","pattern":"pay.example.com"}`},
		{"hunt_runs", map[string]any{"action": "message", "id": "3", "text": "Look at the export"}, `POST /api/chat {"message":"Look at the export"}`},
		{"hunt_runs", map[string]any{"action": "check_stop", "id": "3", "item": "41", "reason": "stop now"}, `POST /api/tasks/3/intents/41/control {"action":"cancel","mode":"soft","reason":"stop now"}`},
		{"hunt_runs", map[string]any{"action": "check_delete", "id": "3", "item": "41", "reason": "wrong host", "confirm": 41}, `POST /api/tasks/3/intents/41/control {"action":"cancel","mode":"hard","reason":"wrong host"}`},
		{"hunt_runs", map[string]any{"action": "template_add", "name": "Web", "goal": "Find an IDOR", "platform": "h1", "handle": "acme"}, `POST /api/task-templates {"goal":"Find an IDOR","name":"Web","program":{"handle":"acme","platform":"h1"}}`},
		{"hunt_runs", map[string]any{"action": "models", "id": "3", "profiles": []any{"2", 1}, "rotate": true}, `PUT /api/tasks/3/llm {"llm_profile_ids":[2,1],"llm_rotate":true}`},
		{"hunt_approvals", map[string]any{"action": "decide", "item": "8", "decision": "allowed"}, `POST /api/intercept/pending/8/decide {"decision":"allowed"}`},
		{"hunt_approvals", map[string]any{"action": "decide_many", "ids": []any{"8", "9"}, "decision": "denied"}, `POST /api/intercept/pending/batch-decide {"decision":"denied","ids":[8,9]}`},
		{"hunt_approvals", map[string]any{"action": "answer", "id": "3", "item": "41", "text": "The Pro plan"}, `POST /api/tasks/3/blockers/41 {"answer":"The Pro plan"}`},
		{"hunt_approvals", map[string]any{"action": "not_needed", "id": "3", "item": "41"}, `POST /api/tasks/3/blockers/41 {"not_needed":true}`},
		{"hunt_approvals", map[string]any{"action": "reopen", "id": "3", "item": "41"}, `POST /api/tasks/3/blockers/41 {"reopen":true}`},
		{"hunt_approvals", map[string]any{"action": "reopen", "id": "3", "item": "41", "text": "The Free plan"}, `POST /api/tasks/3/blockers/41 {"answer":"The Free plan","reopen":true}`},
		{"hunt_approvals", map[string]any{"action": "open_host", "id": "3", "item": "41", "host": "pay.example.org"}, `POST /api/tasks/3/blockers/41 {"open":"pay.example.org"}`},
		{"hunt_approvals", map[string]any{"action": "open_host", "id": "3", "item": "41", "hosts": []any{"pay.example.org", "id.example.net"}, "text": "The rest is not theirs"}, `POST /api/tasks/3/blockers/41 {"answer":"The rest is not theirs","open_hosts":["pay.example.org","id.example.net"]}`},
		{"hunt_runs", map[string]any{"action": "edit", "id": "3", "auto_open_hosts": true}, `PATCH /api/tasks/3 {"auto_open_hosts":true}`},
		{"hunt_runs", map[string]any{"action": "edit", "id": "3", "bug_hunt": "false"}, `PATCH /api/tasks/3 {"bug_hunt":false}`},
		{"hunt_runs", map[string]any{"action": "edit", "id": "3", "no_accounts": true}, `PATCH /api/tasks/3 {"no_accounts":true}`},
		{"hunt_traffic", map[string]any{"action": "host_delete", "host": "api.example.com", "confirm": "api.example.com"}, `DELETE /api/traffic/hosts {"hosts":["api.example.com"]}`},
		// What is left out of a change stays as it is, and only the request's own fields go back.
		{"hunt_setup", map[string]any{"action": "rule_edit", "id": "7", "fields": map[string]any{"do": "ask"}}, `PUT /api/intercept/rules/7 {"action":"ask","enabled":false,"name":"old","pattern":"kept","priority":40}`},
		{"hunt_runs", map[string]any{"action": "goal_edit", "id": "3", "item": "9", "text": "Find two"}, `PATCH /api/tasks/3/goals/9 {"text":"Find two","vulnclass":"idor"}`},
		{"hunt_runs", map[string]any{"action": "dreamer_set", "id": "3", "enabled": true}, `PUT /api/tasks/3/dreamer/settings {"enabled":true,"revision":"12"}`},
		{"hunt_setup", map[string]any{"action": "agent_sees", "id": "worker", "fields": map[string]any{"skill": []any{"notes"}}}, `PUT /api/agents/worker/visibility {"mcp":[4],"skill":["notes"]}`},
		// The engine reads this one as text, and its lists show it as a number.
		{"hunt_setup", map[string]any{"action": "skill_show", "id": "notes", "fields": map[string]any{"agent_id": 3, "visible": true}}, `POST /api/visibility/skill/toggle {"agent_id":"3","skill_name":"notes","visible":true}`},
		{"hunt_setup", map[string]any{"action": "mcp_server_show", "id": "5", "fields": map[string]any{"agent_id": "3", "visible": false}}, `POST /api/visibility/toggle {"agent_id":"3","kind":"mcp","resource_id":5,"visible":false}`},
		{"hunt_setup", map[string]any{"action": "tool_edit", "id": "curl", "fields": map[string]any{"enabled": false}}, `PUT /api/tools/curl {"agents":["worker"],"description":"old","enabled":false,"schema":{"a":1}}`},
		{"hunt_setup", map[string]any{"action": "mcp_server_save", "id": "5", "fields": map[string]any{"enabled": false}}, `POST /api/mcp {"ask":false,"enabled":false,"env":{"Authorization":"__masked__"},"id":5,"name":"web","transport":"http","url":"https://mcp.example.com/mcp"}`},
		{"hunt_setup", map[string]any{"action": "model_edit", "id": "2", "fields": map[string]any{"context_window_k": 200, "rate_per_second": 0.5}}, `POST /api/llm/profiles {"base_url":"https://models.example.com/v1","context_window_k":200,"format":"openai","id":2,"model":"large","name":"main","priority":3,"proxy":"__masked__","rate_per_second":0.5,"retry":{"connect":{"attempts":2}},"streaming":false,"user_agent":"acme"}`},
		{"hunt_setup", map[string]any{"action": "skill_file_save", "id": "notes", "file": "docs/a b.md", "fields": map[string]any{"content": "x"}}, `PUT /api/skills/notes/files/docs/a%20b.md {"content":"x"}`},
		{"hunt_setup", map[string]any{"action": "settings_set", "fields": `{"workers":4}`}, `PUT /api/settings {"workers":4}`},
	} {
		e.asked = nil
		text, isErr := call(admin, c.tool, c.args)
		var got []string
		for _, a := range e.changes() {
			b, _ := json.Marshal(a.Body)
			got = append(got, a.Method+" "+a.Path+" "+string(b))
		}
		if isErr || len(got) != 1 || got[0] != c.want {
			t.Errorf("%s %v sent %q, want %q (%s)", c.tool, c.args, got, c.want, text)
		}
	}
}

// What a hunt waits for, over MCP as on the tab Broadcast: a question in Turbo mode with its
// end, a need of several checks, and a host, which is settled as an approval.
func TestHuntBlockersOverMCP(t *testing.T) {
	r, _ := mcpTestSetup(t)
	_, member := mcpMemberIssue(t, "team")
	e := newHuntWire(t)
	call := huntMCPCaller(t, r)
	e.answer["GET /api/tasks/3/blockers"] = `{"items":[
		{"id":"41","kind":"question","text":"Solve the CAPTCHA on shop.example.com/signup","since":"2026-01-02T03:04:05Z","until":"2026-01-02T03:34:05Z","intent_id":"41","same":["44","46"]},
		{"id":"8","kind":"host","text":"the sign-up form sends its data there","since":"2026-01-02T03:04:05Z","host":"id.example.net","listed":true},
		{"id":"52","kind":"fact","text":"the order list could not be read","needs":"the operator opens pay.example.org","since":"2026-01-02T03:04:05Z","host":"pay.example.org"}]}`
	for _, tool := range []string{"hunt_approvals", "hunt_runs"} {
		text, isErr := call(member, tool, map[string]any{"action": "blockers", "id": "3"})
		for _, want := range []string{"Solve the CAPTCHA", "2026-01-02T03:34:05Z", `"46"`, `"host"`, "id.example.net", `"listed"`, "pay.example.org"} {
			if isErr || !strings.Contains(text, want) {
				t.Errorf("%s lacks %q: %s", tool, want, text)
			}
		}
	}
	e.asked = nil
	for _, args := range []map[string]any{{"action": "answer", "id": "3", "item": "41", "text": "It is solved, go on"}, {"action": "decide", "item": "8", "decision": "allowed"},
		{"action": "open_host", "id": "3", "item": "52", "host": "pay.example.org"}} {
		if text, isErr := call(member, "hunt_approvals", args); isErr {
			t.Errorf("%v: %s", args, text)
		}
	}
	var sent []string
	for _, a := range e.changes() {
		sent = append(sent, a.Role+" "+a.Path)
	}
	if want := []string{huntengine.RoleMember + " /api/tasks/3/blockers/41", huntengine.RoleMember + " /api/intercept/pending/8/decide",
		huntengine.RoleMember + " /api/tasks/3/blockers/52"}; !slices.Equal(sent, want) {
		t.Errorf("sent %q, want %q", sent, want)
	}
	// The number of a host is none of a blocker that takes an answer, and an agent is told so.
	usage := huntApprovalsTool.text(false)
	for _, want := range []string{"kind=host is settled with decide", "also in Turbo mode", "it asks to open those, see open_host"} {
		if !strings.Contains(usage, want) {
			t.Errorf("the schema does not say %q: %s", want, usage)
		}
	}
	for _, args := range []map[string]any{{}, {"hosts": []any{}}, {"host": " "}, {"text": "go on"}} {
		args["action"], args["id"], args["item"] = "open_host", "3", "52"
		if text, isErr := call(member, "hunt_approvals", args); !isErr || !strings.Contains(text, "needs host") {
			t.Errorf("%v names no host: %s", args, text)
		}
	}
}

// A call that is not right changes nothing and says what would be.
func TestHuntActionsRefuse(t *testing.T) {
	r, admin := mcpTestSetup(t)
	e := newHuntWire(t)
	call := huntMCPCaller(t, r)
	const keys = "never set or read over MCP"
	for _, c := range []struct {
		tool string
		args map[string]any
		want string
	}{
		{"hunt_runs", map[string]any{"action": "nope"}, "action must be one of"},
		{"hunt_runs", map[string]any{"action": "pause"}, "pause needs id"},
		{"hunt_runs", map[string]any{"action": "pause", "id": "../settings"}, "there is no AutoAi run"},
		{"hunt_runs", map[string]any{"action": "goal_delete", "id": "3", "item": ".."}, "is not an id"},
		{"hunt_runs", map[string]any{"action": "goal_delete", "id": "3", "item": "9/../../../settings"}, "is not an id"},
		{"hunt_runs", map[string]any{"action": "extend", "id": "3", "minutes": 5, "limit": 9}, `does not take "limit". It takes: extend id minutes`},
		{"hunt_runs", map[string]any{"action": "create", "hunt": map[string]any{"platform": "h1", "program": "acme"}}, `hunt does not have "program"`},
		{"hunt_runs", map[string]any{"action": "create_free", "hunt": map[string]any{"description": "x", "goal": "y", "targets": []any{"a.example.com"}}}, "hunt.targets is for an AutoAi run on a program"},
		{"hunt_runs", map[string]any{"action": "create_free", "hunt": map[string]any{"goal": "y"}}, "needs hunt.description"},
		{"hunt_runs", map[string]any{"action": "delete", "id": "3"}, "delete needs confirm"},
		{"hunt_runs", map[string]any{"action": "delete", "id": "3", "confirm": "4"}, "delete is final"},
		{"hunt_runs", map[string]any{"action": "delete", "id": "3", "confirm": "3", "also": []any{"everything"}}, "also can have assets"},
		{"hunt_runs", map[string]any{"action": "check_stop", "id": "3", "item": "41", "reason": "stop now", "mode": "hard"}, `does not take "mode"`},
		{"hunt_runs", map[string]any{"action": "check_stop", "id": "3", "item": "41"}, "check_stop needs reason"},
		{"hunt_runs", map[string]any{"action": "check_delete", "id": "3", "item": "41", "reason": "x", "confirm": "3"}, "check_delete is final"},
		{"hunt_runs", map[string]any{"action": "answer", "id": "3", "item": "41", "text": "x"}, "hunt_approvals"},
		{"hunt_runs", map[string]any{"action": "browser_sign_ins", "id": "3"}, "only the AutoAi run uses them"},
		{"hunt_traffic", map[string]any{"action": "wipe"}, "only by a person"},
		{"hunt_traffic", map[string]any{"action": "delete_all"}, "only by a person"},
		{"hunt_traffic", map[string]any{"action": "host_delete", "host": "api.example.com", "confirm": "api"}, "host_delete is final"},
		{"hunt_runs", map[string]any{"action": "password", "id": "3"}, "credential_add"},
		{"hunt_setup", map[string]any{"action": "all_mail"}, "never over MCP"},
		{"hunt_setup", map[string]any{"action": "sensitive_tools"}, "never over MCP"},
		{"hunt_setup", map[string]any{"action": "model_add", "fields": map[string]any{"api_key": "sk-1"}}, "together with its key"},
		{"hunt_setup", map[string]any{"action": "model_edit", "id": "1", "fields": map[string]any{"api_key": "sk-1"}}, keys},
		{"hunt_setup", map[string]any{"action": "model_edit", "id": "1", "fields": map[string]any{"base_url": "https://models.example.com"}}, `does not take "base_url"`},
		{"hunt_setup", map[string]any{"action": "settings_set", "fields": map[string]any{"brave_search_api_key": "k"}}, keys},
		{"hunt_setup", map[string]any{"action": "mcp_server_save", "fields": map[string]any{"name": "web", "env": map[string]any{"Authorization": "Bearer k"}}}, keys},
		{"hunt_setup", map[string]any{"action": "custom_tool_add", "fields": map[string]any{"key": "x", "description": "x", "kind": "http", "exec": map[string]any{"headers": map[string]any{"X-Key": "k"}}}}, keys},
		{"hunt_setup", map[string]any{"action": "proxy_add", "fields": map[string]any{"label": "x", "address": "socks5://u:p@proxy.example.com:1080"}}, keys},
		{"hunt_setup", map[string]any{"action": "settings_set", "fields": map[string]any{"global_proxy": "u:p@proxy.example.com:1080"}}, keys},
		{"hunt_setup", map[string]any{"action": "mcp_server_save", "fields": map[string]any{"name": "me", "transport": "http", "url": "http://autoar:8000/mcp"}}, "AutoAR's own MCP server"},
		{"hunt_setup", map[string]any{"action": "agent_add", "fields": map[string]any{"key": "x", "nam": "y"}}, `does not take "nam"`},
	} {
		e.asked = nil
		text, isErr := call(admin, c.tool, c.args)
		if !isErr || !strings.Contains(text, c.want) || len(e.changes()) != 0 {
			t.Errorf("%s %v = %q, want %q; changes %v", c.tool, c.args, text, c.want, e.changes())
		}
	}
	// Prompts and texts with an address in them are no secrets.
	if text, isErr := call(admin, "hunt_setup", map[string]any{"action": "prompt_save", "id": "worker", "fields": map[string]any{"template": "Try https://good.example.com@evil.example.com too"}}); isErr {
		t.Error(text)
	}
	if text, isErr := call(admin, "hunt_setup", map[string]any{"action": "help", "q": "prompt"}); isErr || !strings.Contains(text, "prompt_save id template [note]") || strings.Contains(text, "proxy_add") {
		t.Errorf("help: %s", text)
	}
	t.Setenv(huntengine.URLEnv, "")
	for _, tool := range []string{"hunt_runs", "hunt_approvals"} {
		if text, isErr := call(admin, tool, map[string]any{"action": "list"}); !isErr || !strings.Contains(text, "not set up") {
			t.Errorf("without an engine, %s: %s", tool, text)
		}
	}
}

// Passwords go in and come out nowhere: not in an answer, an error or the activity log.
func TestHuntPasswordsStayInTheEngine(t *testing.T) {
	r, admin := mcpTestSetup(t)
	e := newHuntWire(t)
	call := huntMCPCaller(t, r)
	add := map[string]any{"action": "credential_add", "id": "3", "value": "shop.example", "username": "tester@example.com", "password": "Pa55-secret", "text": "the note"}
	if text, isErr := call(admin, "hunt_runs", add); isErr || strings.Contains(text, "Pa55") || e.changes()[0].Body["password"] != "Pa55-secret" {
		t.Errorf("%s, sent %v", text, e.changes())
	}
	e.refuse["POST /api/tasks/3/credentials"] = 400 // its error repeats the request
	add["action"] = "credential_add"
	if text, isErr := call(admin, "hunt_runs", add); !isErr || strings.Contains(text, "Pa55") {
		t.Error(text)
	}
	if _, isErr := call(admin, "hunt_approvals", map[string]any{"action": "answer", "id": "3", "item": "41", "text": "the code is 111222"}); isErr {
		t.Error("the answer was refused")
	}
	const key = "INVENTED0123456789abcdef"
	for _, args := range []map[string]any{
		{"action": "rewrite_rule_add", "rule": map[string]any{"name": "key", "actions": []any{map[string]any{"type": "set_header", "name": "X-Acme", "sensitive": true, "value": key}}}},
		{"action": "hook_test", "item": 4, "sample": map[string]any{"url": "https://shop.example.com/", "headers": map[string]any{"Authorization": []any{"Bearer " + key}}}},
		{"action": "replay", "method": "GET", "url": "https://tester:" + key + "@shop.example.com/orders?k=" + key},
		{"action": "evidence_add", "finding": "9", "refs": []any{map[string]any{"traffic_id": "7", "role": "proof", "note": "with the token " + key}}},
	} {
		if text, isErr := call(admin, "hunt_traffic", args); isErr {
			t.Errorf("%v: %s", args["action"], text)
		}
	}
	events, err := db.ListAuditEvents(50, "", "hunt.mcp")
	if err != nil || len(events) != 6 {
		t.Fatalf("activity log: %v, %v", events, err)
	}
	var log []string
	for _, ev := range events {
		if ev.Actor != "mcp-admin" || strings.Contains(ev.Detail, "Pa55") || strings.Contains(ev.Detail, "111222") || strings.Contains(ev.Detail, key) {
			t.Errorf("activity log: %+v", ev)
		}
		log = append(log, ev.Target+": "+ev.Detail)
	}
	slices.Sort(log)
	if want := []string{
		"4: hook_test item=4 sample",
		"hunt 3: answer item=41 text",
		"hunt 3: credential_add text username=tester@example.com value=shop.example",
		"hunt_traffic: evidence_add finding=9 refs",
		"hunt_traffic: replay method=GET url=https://(hidden)@shop.example.com/orders?…",
		"hunt_traffic: rewrite_rule_add rule",
	}; !slices.Equal(log, want) {
		t.Errorf("activity log %q\nwant %q", log, want)
	}
	// The admin's page shows these; an agent never needs them, so it asks for a text without them.
	for _, c := range [][2]string{{"hunt_runs", "credentials"}, {"hunt_traffic", "hooks"}, {"hunt_traffic", "rewrite_rules"}, {"hunt_setup", "logs"}} {
		e.asked = nil
		args := map[string]any{"action": c[1]}
		if c[1] == "credentials" {
			args["id"] = "3"
		}
		if text, isErr := call(admin, c[0], args); isErr || e.asked[0].Role != huntengine.RoleReader {
			t.Errorf("%v asked as %s: %s", c, e.asked[0].Role, text)
		}
	}
	// Nor does it get them back from a change.
	hook := `{"id":4,"name":"sign","enabled":false,"version":3,"source":"key = '` + key + `'","load_error":"line 2"}`
	e.answer["POST /api/traffic/hooks/4/toggle"], e.answer["POST /api/traffic/hooks/4/rollback"], e.answer["PUT /api/traffic/hooks/4"] = hook, hook, hook
	e.answer["GET /api/traffic/hooks"] = `{"hooks":[` + hook + `]}`
	e.answer["POST /api/traffic/rewrite-rules"] = `{"id":4,"name":"sign","enabled":false,"actions":[{"type":"set_header","name":"X-Acme","value":"` + key + `"}],"load_error":"line 2"}`
	for _, args := range []map[string]any{
		{"action": "hook_switch", "item": "4", "enabled": false},
		{"action": "hook_rollback", "item": "4", "version": 2},
		{"action": "hook_edit", "item": "4", "rule": map[string]any{"note": "x"}},
		{"action": "rewrite_rule_add", "rule": map[string]any{"name": "sign"}},
	} {
		if text, isErr := call(admin, "hunt_traffic", args); isErr || strings.Contains(text, key) || !strings.Contains(text, `"name": "sign"`) || !strings.Contains(text, "line 2") {
			t.Errorf("%v answers %s", args["action"], text)
		}
	}
	e.answer["GET /api/llm/profiles"] = `{"profiles":[{"id":1,"name":"main","api_key":"sk-should-not-be-here","key_set":true}]}`
	if text, isErr := call(admin, "hunt_setup", map[string]any{"action": "models"}); isErr || strings.Contains(text, "sk-should") || !strings.Contains(text, `"key_set": true`) {
		t.Error(text)
	}
}

// An answer is short, says what it leaves out, and names the number that the actions take.
func TestHuntAnswersAreShort(t *testing.T) {
	rows := []string{}
	for i := range 30 {
		rows = append(rows, fmt.Sprintf(`{"id":"%d","finding_id":"%d","name":"n","empty":"","none":null,"list":[]}`, 1000+i, i))
	}
	text := huntAgentText([]byte(`{"items":[`+strings.Join(rows, ",")+`],"about":"`+strings.Repeat("ä", 50)+`"}`), 20, 40)
	for _, want := range []string{`"node_id": "1000"`, `"finding_id": "19"`, "(10 more: raise limit", "(10 more characters)"} {
		if !strings.Contains(text, want) {
			t.Errorf("lacks %q: %s", want, text)
		}
	}
	if strings.Contains(text, `"empty"`) || strings.Contains(text, `"none"`) || strings.Contains(text, `"id"`) || strings.Contains(text, `"finding_id": "20"`) {
		t.Errorf("too much: %s", text)
	}
	// Nothing is an answer too, of one request and of several.
	for in, want := range map[string]string{
		`{"items":[],"next":""}`: `{"items":[]}`,
		`{"items":null}`:         `{"items":null}`,
		`{"goals":{"goals":[]},"rules":{"rules":[],"note":""}}`: `{"goals":{"goals":[]},"rules":{"rules":[]}}`,
		`{"items":[{"id":"1","list":[],"more":{"list":[]}}]}`:   `{"items":[{"id":"1"}]}`,
	} {
		if got := strings.Join(strings.Fields(huntAgentText([]byte(in), 20, 40)), ""); got != want {
			t.Errorf("%s becomes %s, want %s", in, got, want)
		}
	}
}

// The New hunt form over MCP goes through AutoAR's own route: the scope, the limits and the
// rights of the page.
func TestHuntCreateOverMCP(t *testing.T) {
	r, admin := mcpTestSetup(t)
	_, member := mcpMemberIssue(t, "team")
	huntTestPrograms(t)
	e := newFakeEngine(t)
	call := huntMCPCaller(t, r)
	hunt := map[string]any{"platform": "h1", "handle": "acme", "targets": []any{"shop.example"}, "goal": "Find an IDOR", "workers": "3", "turbo": "false", "auto_open_hosts": "true", "bug_hunt": "false", "no_accounts": "true",
		"intercept_rules": []any{map[string]any{"action": "block", "kind": "exact_domain", "pattern": "pay.acme.example"}}}
	text, isErr := call(member, "hunt_runs", map[string]any{"action": "create", "hunt": hunt})
	if isErr || len(e.created) != 1 || !strings.Contains(text, "/hunts/function/tasks/detail/?id=") {
		t.Fatalf("a member starts a hunt: %s", text)
	}
	made := mcpJSON(e.created[0])
	for _, want := range []string{`"started_by": "mcp-member:team"`, `"started_by_role": "member"`, `"workers": 3`, `"turbo": false`, `"auto_open_hosts": true`, `"bug_hunt": false`, `"no_accounts": true`, "covers these targets and nothing else", "pay.acme.example"} {
		if !strings.Contains(made, want) {
			t.Errorf("the hunt lacks %s: %s", want, made)
		}
	}
	for _, rule := range e.created[0]["intercept_rules"].([]any) {
		if rule.(map[string]any)["enabled"] != true {
			t.Errorf("a rule that is off: %v", rule)
		}
	}
	for _, c := range []struct {
		tok  string
		more map[string]any
		want string
	}{
		{member, map[string]any{"targets": []any{"other.example"}}, "other.example"},
		{admin, map[string]any{"handle": "nobody"}, "nobody"},
	} {
		in := map[string]any{"platform": "h1", "handle": "acme"}
		for k, v := range c.more {
			in[k] = v
		}
		if text, isErr := call(c.tok, "hunt_runs", map[string]any{"action": "create", "hunt": in}); !isErr || !strings.Contains(text, c.want) {
			t.Errorf("%v: %s", c.more, text)
		}
	}
	if len(e.created) != 1 {
		t.Errorf("%d hunts", len(e.created))
	}
	for _, args := range []map[string]any{{"action": "programs", "q": "acme"}, {"action": "program", "platform": "h1", "handle": "acme"}} {
		if text, isErr := call(member, "hunt_runs", args); isErr || !strings.Contains(text, "acme") {
			t.Errorf("%v: %s", args, text)
		}
	}
	// What the program hands out itself, in the hunt too, by the number that accounts gives.
	pass := "Fixture-" + strings.Repeat("h", 6)
	set, err := db.UpsertProgramCredential(db.ProgramCredential{Platform: "h1", ProgramSlug: "acme", PoolID: "1", PoolName: "shop.example", Status: db.CredStatusClaimed, Login: "buyer", Secret: pass})
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"action": "accounts", "handle": "acme", "platform": "h1"}
	for who, tok := range map[string]string{"admin": admin, "member": member} {
		if text, isErr := call(tok, "hunt_runs", args); isErr || !strings.Contains(text, "buyer") || !strings.Contains(text, fmt.Sprint(-set)) || strings.Contains(text, pass) {
			t.Errorf("listed for the %s: %s", who, text)
		}
	}
	give := map[string]any{"action": "create", "hunt": map[string]any{"platform": "h1", "handle": "acme", "test_account_ids": []any{float64(-set)}}}
	if text, isErr := call(admin, "hunt_runs", give); isErr || strings.Contains(text, pass) {
		t.Errorf("given: %s", text)
	}
	if got := fmt.Sprint(e.created[len(e.created)-1]["credentials"]); !strings.Contains(got, "username:buyer") || !strings.Contains(got, pass) {
		t.Errorf("the hunt got %s", got)
	}
}

// Before a hunt goes, AutoAR has its newest assets, as when the page deletes it.
func TestHuntDeleteOverMCP(t *testing.T) {
	r, admin := mcpTestSetup(t)
	e := newHuntWire(t)
	call := huntMCPCaller(t, r)
	args := map[string]any{"action": "delete", "id": "3", "confirm": 3, "also": []any{"files"}}
	e.refuse["GET /api/autoar/assets"] = 500
	if text, isErr := call(admin, "hunt_runs", args); !isErr || !strings.Contains(text, "nothing was removed") || len(e.changes()) != 0 {
		t.Fatalf("%s, sent %v", text, e.changes())
	}
	delete(e.refuse, "GET /api/autoar/assets")
	e.answer["GET /api/autoar/assets"] = `{"assets":[],"next":"","more":false}`
	args = map[string]any{"action": "delete", "id": "3", "confirm": "3", "also": []any{"files"}}
	if text, isErr := call(admin, "hunt_runs", args); isErr || len(e.changes()) != 1 || e.changes()[0].Raw != `{"delete_files":true}` {
		t.Fatalf("%s, sent %v", text, e.changes())
	}
	if text, isErr := call(admin, "hunt_runs", map[string]any{"action": "archive", "id": "3"}); isErr || len(e.changes()) != 2 {
		t.Errorf("%s, sent %v", text, e.changes())
	}
}

// The assistant inside AutoAR reads hunts and changes none: nobody approved what it does.
func TestTheAssistantInsideOnlyReadsHunts(t *testing.T) {
	mcpTestSetup(t)
	e := newHuntWire(t)
	for _, c := range []struct {
		tool string
		args map[string]any
	}{{"hunt_runs", map[string]any{"action": "pause", "id": "3"}}, {"hunt_approvals", map[string]any{"action": "decide", "item": "1", "decision": "allowed"}}} {
		if got := mcpErrText(mcpCallToolRole(mcpRoleMember, c.tool, c.args)); !strings.Contains(got, "only reads AutoAi runs") {
			t.Errorf("%v: %q", c.args, got)
		}
	}
	if text, isErr := mcpToolText(t, mcpCallToolRole(mcpRoleMember, "hunt_approvals", map[string]any{"action": "list"})); isErr || len(e.changes()) != 0 {
		t.Errorf("%s, sent %v", text, e.changes())
	}
}

// A hunt's agents must never reach /mcp: with it they would start, answer and approve hunts.
// The engine's token does not open it, no address that AutoAR gives the engine leads there,
// and a server for it is refused and switched off.
func TestHuntAgentsCannotReachMCP(t *testing.T) {
	r, _ := mcpTestSetup(t)
	e := newFakeEngine(t)
	t.Setenv("AUTOAR_PUBLIC_URL", "https://autoar.example.com")
	cfg, err := huntengine.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{cfg.EngineToken(), huntTestSecret, ""} {
		if code, _ := mcpCall(t, r, tok, "tools/list", nil, 1); code != http.StatusUnauthorized {
			t.Errorf("/mcp answers %d to what the engine holds", code)
		}
	}
	huntProvision(t)
	b, _ := json.Marshal([]any{e.profiles, e.settings, e.mcp, e.agents})
	if at := regexp.MustCompile(`(?i)(autoar:8000|autoar\.example\.com)[^"]*/mcp`).FindString(string(b)); at != "" {
		t.Errorf("the setup gives the engine %s", at)
	}
	e.mcp = []map[string]any{
		{"id": 60.0, "name": "own", "transport": "http", "url": "https://autoar.example.com/mcp", "enabled": true, "env": map[string]any{"Authorization": "Bearer ***"}},
		{"id": 61.0, "name": "bridge", "transport": "stdio", "command": "npx", "args": []any{"-y", "mcp-remote", "http://AutoAR:8000/mcp/"}, "env": map[string]any{}, "enabled": true},
		{"id": 62.0, "name": "docs", "transport": "http", "url": "https://docs.example.com/mcp?of=autoar.example.com", "enabled": true},
		{"id": 63.0, "name": "other", "transport": "http", "url": "https://autoar.example.com.evil.example.com/mcp", "enabled": true},
	}
	huntProvision(t)
	for name, on := range map[string]bool{"own": false, "bridge": false, "docs": true, "other": true} {
		if e.server(name) == nil || e.server(name)["enabled"] != on {
			t.Errorf("%s: %v, want enabled=%t", name, e.server(name), on)
		}
	}
}
