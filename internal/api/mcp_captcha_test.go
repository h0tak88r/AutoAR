package api

import (
	"strings"
	"testing"
)

// The tool is advertised, member-allowed, registered as a role tool, and its
// name carries no submission verb.
func TestMCPCaptchaRegistered(t *testing.T) {
	var found *mcpTool
	for i := range mcpTools {
		if mcpTools[i].Name == "captcha_bypass_test" {
			found = &mcpTools[i]
		}
	}
	if found == nil {
		t.Fatal("captcha_bypass_test is not advertised in mcpTools")
	}
	if !mcpMemberTools["captcha_bypass_test"] {
		t.Error("captcha_bypass_test must be member-allowed")
	}
	if _, admin := mcpAdminOnlyTools["captcha_bypass_test"]; admin {
		t.Error("captcha_bypass_test must not also be admin-only")
	}
	if mcpRoleTools["captcha_bypass_test"] == nil {
		t.Error("captcha_bypass_test must be registered as a role tool")
	}
	// Required args are declared.
	req, _ := found.InputSchema["required"].([]string)
	want := map[string]bool{"url": false, "token_param": false, "token_in": false}
	for _, r := range req {
		if _, ok := want[r]; ok {
			want[r] = true
		}
	}
	for k, ok := range want {
		if !ok {
			t.Errorf("schema missing required arg %q", k)
		}
	}
}

// Missing/invalid arguments are refused before anything is sent.
func TestMCPCaptchaArgValidation(t *testing.T) {
	cases := []map[string]any{
		{},                          // no url
		{"url": "https://x.test/a"}, // no token_param
		{"url": "https://x.test/a", "token_param": "c"},                       // no token_in
		{"url": "https://x.test/a", "token_param": "c", "token_in": "cookie"}, // bad token_in
		{"url": "::::", "token_param": "c", "token_in": "form"},               // bad url
	}
	for i, args := range cases {
		res := mcpCaptchaBypassTest(mcpRoleMember, "test", "", args)
		if res["isError"] != true {
			t.Errorf("case %d should be an error: %v", i, res)
		}
	}
}

// The scope gate refuses a host that is not in scope — no request is sent.
func TestMCPCaptchaScopeGate(t *testing.T) {
	withTestSQLite(t)
	// A host with no catalog match resolves to scope "unknown" → refused.
	res := mcpCaptchaBypassTest(mcpRoleMember, "test", "", map[string]any{
		"url":         "https://not-a-real-scope-example.test/login",
		"token_param": "g-recaptcha-response",
		"token_in":    "form",
		"body":        "g-recaptcha-response=x",
	})
	if res["isError"] != true {
		t.Fatalf("out-of-scope host must be refused, got %v", res)
	}
	txt := mcpErrText(res)
	if !strings.Contains(txt, "scope") || !strings.Contains(txt, "in-scope assets only") {
		t.Errorf("refusal should explain the scope gate: %q", txt)
	}
}

// mcpErrText pulls the text out of a tool result (error or not).
func mcpErrText(res map[string]any) string {
	content, _ := res["content"].([]map[string]any)
	if len(content) == 0 {
		return ""
	}
	s, _ := content[0]["text"].(string)
	return s
}
