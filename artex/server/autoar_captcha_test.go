package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

// The workers of every hunt have the tool, also before any solver is set up. It asks
// AutoAR for the token of a challenge on a page in scope, and nothing else.
func TestCaptchaSolve(t *testing.T) {
	g := newGateServer(t)
	hunt, task := g.linkedHunt(t, shopScope)
	other, _ := g.linkedHunt(t, shopScope)

	var asked []string
	status, reply := 200, `{"token":"fake-captcha-token-1","backend":"2captcha","elapsed":"12s"}`
	autoar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Task      int64   `json:"task"`
			Created   int64   `json:"created"`
			Type      string  `json:"type"`
			SiteKey   string  `json:"site_key"`
			PageURL   string  `json:"page_url"`
			Action    string  `json:"action"`
			MinScore  float64 `json:"min_score"`
			Invisible bool    `json:"invisible"`
			ImageB64  string  `json:"image_b64"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Errorf("the request is not JSON: %v", err)
		}
		if r.URL.Path == recordsPath {
			_, _ = w.Write([]byte(`{"open":false}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+engineTokenVector || r.URL.Path != captchaSolvePath {
			t.Errorf("AutoAR cannot tell who asks: %s %v", r.URL.Path, r.Header)
		}
		if in.Task == other {
			w.WriteHeader(500)
			_, _ = w.Write([]byte(`{"error":"The solver gave no token: 2captcha says ERROR_WRONG_USER_KEY"}`))
			return
		}
		asked = append(asked, fmt.Sprint(in.Task == hunt, in.Created == task.CreatedAt, " ", in.Type, " ", in.SiteKey, " ", in.PageURL, " ", in.Action, " ", in.MinScore, " ", in.Invisible, " ", in.ImageB64))
		w.WriteHeader(status)
		_, _ = w.Write([]byte(reply))
	}))
	defer autoar.Close()

	toolOf := func(run agent.RunInfo) actool.CoreTool {
		t.Helper()
		tools, _, done := agent.AugmentTools(agent.WithRunInfo(context.Background(), run), "worker", nil)
		defer done()
		i := slices.IndexFunc(tools, func(tool actool.CoreTool) bool { return tool.Name() == "captcha_solve" })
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
	for _, args := range []string{`{}`, `{"type":"recaptcha_v2","site_key":"k","page_url":"https://app.acme.example/"}`, `{"type":"press_and_hold","site_key":"k","page_url":"https://app.acme.example/"}`, `{"type":"recaptcha_v2","site_key":"k","page_url":"https://evil.test/login"}`, `{"type":"recaptcha_v2","site_key":"k","page_url":"https://www.acme.test@evil.test/"}`, `{"type":"recaptcha_v2","site_key":"k","page_url":"javascript:alert(1)"}`, `{"type":"recaptcha_v2","page_url":"https://www.acme.test/login"}`, `{"type":"image","page_url":"https://www.acme.test/login"}`, `{"type":"recaptcha_v2","site_key":"k","page_url":"https://192.0.2.9/"}`} {
		if out, bad := call(args); !bad || len(asked) != 0 || strings.Contains(out, "fake-") {
			t.Errorf("%s: %s, asked %q", args, out, asked)
		}
	}
	if out, bad := call(`{"type":"recaptcha_v3","site_key":"6Lc-site-key","page_url":"https://WWW.acme.test:8443/register","action":"register","min_score":0.5,"invisible":true}`); bad || !strings.HasPrefix(out, "Token for recaptcha_v3 on www.acme.test: fake-captcha-token-1") || !strings.Contains(out, "2captcha") {
		t.Errorf("solve: %s", out)
	}
	if out, bad := call(`{"type":"image","page_url":"https://www.acme.test/captcha","image_b64":" ZmFrZS1pbWFnZQ== "}`); bad || !strings.HasPrefix(out, "Token for image on www.acme.test:") {
		t.Errorf("image: %s", out)
	}
	if want := []string{"true true recaptcha_v3 6Lc-site-key https://WWW.acme.test:8443/register register 0.5 true ", "true true image  https://www.acme.test/captcha  0 false ZmFrZS1pbWFnZQ=="}; !slices.Equal(asked, want) {
		t.Errorf("AutoAR was asked %q", asked)
	}

	// AutoAR's refusal reaches the worker as its reason, without the settings.
	status, reply = 502, `{"error":"The solver gave no token: 2captcha says ERROR_ZERO_BALANCE"}`
	if out, bad := call(`{"type":"hcaptcha","site_key":"h","page_url":"https://www.acme.test/"}`); !bad || !strings.Contains(out, "ERROR_ZERO_BALANCE") {
		t.Errorf("refused: %s", out)
	}
	status, reply = 200, `{"token":"","backend":"2captcha"}`
	if out, bad := call(`{"type":"hcaptcha","site_key":"h","page_url":"https://www.acme.test/"}`); !bad || strings.Contains(out, "fake-captcha-token") {
		t.Errorf("a token nobody got: %s", out)
	}

	// Another hunt is another task, and it is the one that is asked about.
	worker = agent.RunInfo{TaskID: other, IntentID: 7}
	if tool = toolOf(worker); tool == nil {
		t.Fatal("a second hunt does not have the tool")
	}
	if out, bad := call(`{"type":"hcaptcha","site_key":"h","page_url":"https://www.acme.test/"}`); !bad || !strings.Contains(out, "ERROR_WRONG_USER_KEY") {
		t.Errorf("the other hunt: %s", out)
	}
}

// What it is asked for is a page, and nothing connects to it.
func TestCaptchaSolveNamesNoTarget(t *testing.T) {
	if targets := intercept.ExtractTargets("captcha_solve", []byte(`{"type":"recaptcha_v2","site_key":"k","page_url":"https://www.acme.test/"}`)); len(targets) != 0 {
		t.Errorf("targets: %v", targets)
	}
}
