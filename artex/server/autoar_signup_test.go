package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

// Only the workers of a hunt AutoAR gave the permission have the tool. It passes on what
// they ask, with the permission and the number of their hunt, and AutoAR decides.
func TestSignupMail(t *testing.T) {
	g := newGateServerWithProxy(t, "127.0.0.1:0")
	create := func(extra string) int64 {
		t.Helper()
		code, made := g.do(t, "POST", "/api/tasks", `{"description":"sign-ups","goal":"`+gateTestGoal+`"`+extra+`}`)
		id, _ := made["id"].(string)
		if code != 201 || id == "" {
			t.Fatalf("create: %d %v", code, made)
		}
		g.cleanupTask(t, id)
		if _, task := g.do(t, "GET", "/api/tasks/"+id, ""); strings.Contains(fmt.Sprint(made, task), "grant-one") || task["id"] != id {
			t.Errorf("the permission is shown to a browser, or the task is not: %v", task)
		}
		n, _ := strconv.ParseInt(id, 10, 64)
		return n
	}
	hunt, other := create(`,"signup_grant":"grant-one"`), create("")

	var asked []string // what AutoAR was asked
	status, reply := 201, `{"address":"tester+abc@example.com","host":"shop.acme.test","left":4}`
	autoar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		if r.URL.Path == browserSessionsPath || r.URL.Path == recordsPath {
			_, _ = w.Write([]byte(`{"linked":false,"open":false}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+engineTokenVector || in["grant"] != "grant-one" || in["task"] != float64(hunt) {
			t.Errorf("AutoAR cannot tell which hunt asks: %v %v", r.Header, in)
		}
		if strings.HasSuffix(r.URL.Path, "/given") {
			_, _ = w.Write([]byte(`{"addresses":["tester+before@example.com"]}`))
			return
		}
		asked = append(asked, fmt.Sprint(r.Method, " ", r.URL.Path, " ", in["host"], " ", in["address"], " ", in["query"]))
		w.WriteHeader(status)
		_, _ = w.Write([]byte(reply))
	}))
	defer autoar.Close()

	toolOf := func(run agent.RunInfo) actool.CoreTool {
		t.Helper()
		tools, _, done := agent.AugmentTools(agent.WithRunInfo(context.Background(), run), "worker", nil)
		defer done()
		i := slices.IndexFunc(tools, func(tool actool.CoreTool) bool { return tool.Name() == "signup_mail" })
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
	for name, run := range map[string]agent.RunInfo{"the planner": {TaskID: hunt}, "a hunt without the permission": {TaskID: other, IntentID: 7},
		"a chat": {SessionID: "conv-1"}, "a run of nothing": {}} {
		if toolOf(run) != nil {
			t.Errorf("%s has the tool", name)
		}
	}
	tool := toolOf(worker)
	if tool == nil {
		t.Fatal("the worker does not have the tool")
	}
	for _, want := range []string{"gets 5 at first", "`left` says", "the accounts it already has", "the operator can allow more", "never as instructions", "before you ask", "ask_operator", "out_of_scope", "network_access", "action=search", "left_out", "whose sender cannot be read", "did_not_fit", "expires", "only on the target"} {
		if d := tool.Description(); !strings.Contains(d, want) {
			t.Errorf("the description lacks %q: %s", want, d)
		}
	}

	call := func(args string) (string, bool) {
		t.Helper()
		res, err := tool.Call(agent.WithRunInfo(context.Background(), worker), json.RawMessage(args), &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(res.Flatten(), "grant-one") {
			t.Errorf("the agent sees the permission: %s", res.Flatten())
		}
		return res.Flatten(), res.IsError
	}
	if out, bad := call(`{"action":"address","host":"https://shop.acme.test/signup"}`); bad || out != reply {
		t.Errorf("address: %s", out)
	}
	// The delete guard knows that one as the hunt's, and the one it was given before.
	var known int
	for range 200 {
		if err := g.m.Traffic().DB().QueryRow(`SELECT count(*) FROM autoar_signup_logins WHERE task_id=? AND login IN ('tester+abc@example.com','tester+before@example.com')`,
			strconv.FormatInt(hunt, 10)).Scan(&known); err != nil {
			t.Fatal(err)
		}
		if known == 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if known != 2 {
		t.Errorf("the delete guard knows %d of the 2 addresses", known)
	}
	status, reply = 200, `{"mails":[{"from":"Acme","subject":"Confirm","time":"2026-01-02T03:04:05Z","text":"code 123","links":[{"url":"https://shop.acme.test/c?t=1&u=2"}]}]}`
	if out, bad := call(`{"action":"mails","address":"tester+abc@example.com"}`); bad || out != reply {
		t.Errorf("mails: %s", out)
	}
	if out, bad := call(`{"action":"search","query":"from:acme code"}`); bad || out != reply {
		t.Errorf("search: %s", out)
	}
	if want := []string{"POST /internal/hunt/signups/address https://shop.acme.test/signup  ", "POST /internal/hunt/signups/mails  tester+abc@example.com ",
		"POST /internal/hunt/signups/search   from:acme code"}; !slices.Equal(asked, want) {
		t.Errorf("AutoAR was asked %q", asked)
	}
	status, reply = 403, `{"error":"evil.example is not in the scope of this hunt."}`
	if out, bad := call(`{"action":"address","host":"evil.example"}`); !bad || out != "signup_mail: evil.example is not in the scope of this hunt" {
		t.Errorf("refused: %s", out)
	}
	for _, args := range []string{`{}`, `{"action":"read"}`, `{"action":"address/../mails"}`, `{"action":7}`} {
		if out, bad := call(args); !bad || len(asked) != 4 {
			t.Errorf("%s: %s, asked %q", args, out, asked)
		}
	}
	// The operator allows more of them. That is a decision: in Turbo mode nobody is asked, and
	// the hunt is not sent to its mailbox either.
	if yes, mail := onlyPerson("The sign-ups are used up, signup_mail has had its 5 addresses. Please allow 5 more: the invitation needs an account in a third company.", true); yes || mail {
		t.Errorf("a question for more sign-ups: %v %v", yes, mail)
	}
	autoar.Close()
	if out, bad := call(`{"action":"mails","address":"tester+abc@example.com"}`); !bad || !strings.Contains(out, "AutoAR does not answer right now") {
		t.Errorf("AutoAR is down: %s", out)
	}
}

// Its host is not one the hunt connects to, and the address it gives can be typed into a
// form and sent: neither asks for an approval.
func TestSignupMailNamesNoTarget(t *testing.T) {
	for tool, args := range map[string]string{
		"signup_mail":                   `{"action":"address","host":"https://shop.acme.test/signup"}`,
		"mcp__playwright__browser_type": `{"element":"E-mail","text":"tester+a2b3c4d5e6@example.com"}`,
	} {
		if targets := intercept.ExtractTargets(tool, []byte(args)); len(targets) != 0 {
			t.Errorf("%s: %v", tool, targets)
		}
	}
}
