package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func mcpRPCText(t *testing.T, out map[string]any) (string, bool) {
	t.Helper()
	res, _ := out["result"].(map[string]any)
	isErr, _ := res["isError"].(bool)
	content, _ := res["content"].([]any)
	if len(content) == 0 {
		t.Fatalf("no content in %v", out)
	}
	text, _ := content[0].(map[string]any)["text"].(string)
	return text, isErr
}

func TestMCPBlindXSSRoles(t *testing.T) {
	r, adminTok := mcpTestSetup(t)
	_, memberTok := mcpMemberIssue(t, "bxss-member")
	call := func(tok string, args map[string]any, id int) (string, bool) {
		_, out := mcpCall(t, r, tok, "tools/call", map[string]any{"name": "blind_xss", "arguments": args}, id)
		return mcpRPCText(t, out)
	}

	// Member can create a payload and gets the injectable script URL.
	text, isErr := call(memberTok, map[string]any{"action": "create_payload", "name": "acme support form"}, 1)
	if isErr {
		t.Fatalf("member create_payload refused: %s", text)
	}
	var created struct {
		Created struct {
			ID        string   `json:"id"`
			ScriptURL string   `json:"script_url"`
			Snippets  []string `json:"snippets"`
		} `json:"created"`
	}
	if err := json.Unmarshal([]byte(text), &created); err != nil || created.Created.ID == "" {
		t.Fatalf("bad create response: %s", text)
	}
	if !strings.HasSuffix(created.Created.ScriptURL, "/bxss/p/"+created.Created.ID) || len(created.Created.Snippets) == 0 {
		t.Fatalf("missing script url/snippets: %s", text)
	}
	pid := created.Created.ID

	// A fire with live session material.
	const cookie = "session=SECRET_COOKIE_VALUE_7f2c91; csrftoken=abcdef123456"
	const local = `{"access_token":"eyJSECRET_LOCAL_TOKEN_aa91"}`
	const sess = `{"sid":"SECRET_SESSION_STORAGE_55"}`
	const extra = "SECRET_CUSTOM_JS_OUTPUT_31"
	rep := &db.BlindXSSReport{PayloadID: pid, PayloadName: "acme support form", URI: "https://admin.example.test/tickets/9",
		Origin: "https://admin.example.test", Cookies: cookie, LocalStorage: local, SessionStorage: sess, Extra: extra,
		DOM: "<html><body>ticket</body></html>", IP: "203.0.113.9"}
	if err := db.SaveBlindXSSReport(rep); err != nil {
		t.Fatal(err)
	}
	if rep.ID == "" {
		reps, _, _ := db.ListBlindXSSReports(pid, 5, 0)
		if len(reps) != 1 {
			t.Fatalf("report not saved")
		}
		rep.ID = reps[0].ID
	}
	secrets := []string{"SECRET_COOKIE_VALUE_7f2c91", "abcdef123456", "SECRET_LOCAL_TOKEN_aa91", "SECRET_SESSION_STORAGE_55", "SECRET_CUSTOM_JS_OUTPUT_31"}

	// The lists carry no captured text; the report itself has all of it, for members too.
	for i, args := range []map[string]any{{"action": "list_payloads"}, {"action": "list_reports"}, {"action": "list_reports", "payload_id": pid}} {
		if text, isErr := call(memberTok, args, 10+i); isErr {
			t.Errorf("member %v refused: %s", args, text)
		}
	}
	for i, tok := range []string{memberTok, adminTok} {
		text, isErr := call(tok, map[string]any{"action": "get_report", "id": rep.ID}, 20+i)
		if isErr || !strings.Contains(text, "admin.example.test/tickets/9") {
			t.Fatalf("get_report: %s", text)
		}
		for _, s := range secrets {
			if !strings.Contains(text, s) {
				t.Errorf("get_report %d misses %q", i, s)
			}
		}
	}
	// Members delete payloads and reports like the admin.
	if text, isErr := call(memberTok, map[string]any{"action": "delete_payload", "id": pid, "confirm": pid}, 51); isErr {
		t.Fatalf("member delete_payload: %s", text)
	}
	if _, found, _ := db.GetBlindXSSReport(rep.ID); found {
		t.Error("delete_payload left its reports")
	}

	// Bad ids are rejected before touching the DB.
	if _, isErr := call(adminTok, map[string]any{"action": "get_report", "id": "x' OR '1'='1"}, 52); !isErr {
		t.Error("invalid id accepted")
	}
}
