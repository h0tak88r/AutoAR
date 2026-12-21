package api

import (
	"strings"
	"testing"
)

// kpCall runs the knowledge_pack tool through its handler and returns the text
// result (and whether the result was an error result).
func kpCall(t *testing.T, m map[string]any) (string, bool) {
	t.Helper()
	getStr, getInt := slArgs(m)
	res, handled := callKnowledgePackTool("knowledge_pack", getStr, getInt)
	if !handled {
		t.Fatalf("knowledge_pack not handled by callKnowledgePackTool")
	}
	content, _ := res["content"].([]map[string]any)
	if len(content) == 0 {
		t.Fatalf("knowledge_pack: empty content")
	}
	text, _ := content[0]["text"].(string)
	return text, res["isError"] == true
}

func TestKnowledgePackByClass(t *testing.T) {
	text, isErr := kpCall(t, map[string]any{"class": "idor"})
	if isErr {
		t.Fatalf("class=idor returned an error result: %s", text)
	}
	for _, want := range []string{"WSTG-ATHZ-04", "CWE-639", "T1190", "sibling"} {
		if !strings.Contains(text, want) {
			t.Errorf("class=idor result missing %q:\n%s", want, text)
		}
	}

	// An alias resolves to the canonical entry.
	if text, _ := kpCall(t, map[string]any{"class": "bola"}); !strings.Contains(text, "\"class\": \"idor\"") {
		t.Errorf("class=bola did not resolve to idor:\n%s", text)
	}
}

func TestKnowledgePackByCWE(t *testing.T) {
	// Spelled with and without the CWE- prefix.
	for _, spelling := range []string{"CWE-89", "89"} {
		text, isErr := kpCall(t, map[string]any{"cwe": spelling})
		if isErr {
			t.Fatalf("cwe=%s returned an error result: %s", spelling, text)
		}
		if !strings.Contains(text, "\"class\": \"sqli\"") {
			t.Errorf("cwe=%s did not return sqli:\n%s", spelling, text)
		}
	}
}

func TestKnowledgePackByTechnique(t *testing.T) {
	text, isErr := kpCall(t, map[string]any{"technique": "T1552.005"})
	if isErr {
		t.Fatalf("technique=T1552.005 returned an error result: %s", text)
	}
	if !strings.Contains(text, "\"class\": \"ssrf\"") {
		t.Errorf("technique=T1552.005 did not return ssrf:\n%s", text)
	}

	// Shared technique returns several classes.
	if text, _ := kpCall(t, map[string]any{"technique": "t1190"}); !strings.Contains(text, "class(es) reference") {
		t.Errorf("technique=t1190 did not list multiple classes:\n%s", text)
	}
}

func TestKnowledgePackUnknownReturnsNoEntry(t *testing.T) {
	cases := []map[string]any{
		{"class": "totally-made-up"},
		{"cwe": "CWE-0"},
		{"technique": "T9999"},
	}
	for _, args := range cases {
		text, _ := kpCall(t, args)
		if !strings.Contains(strings.ToLower(text), "no knowledge-pack entry") {
			t.Errorf("unknown lookup %v should report no entry, got:\n%s", args, text)
		}
	}
}

func TestKnowledgePackIndex(t *testing.T) {
	// No argument returns the class index.
	text, isErr := kpCall(t, map[string]any{})
	if isErr {
		t.Fatalf("index returned an error result: %s", text)
	}
	for _, want := range []string{"idor", "ssrf", "saml", "classes in the knowledge pack"} {
		if !strings.Contains(text, want) {
			t.Errorf("index missing %q:\n%s", want, text)
		}
	}
}

// The tool is advertised and member-reachable (it is a read-only reference
// library, like security_lab).
func TestKnowledgePackClassifiedForMembers(t *testing.T) {
	advertised := false
	for _, tl := range mcpTools {
		if tl.Name == "knowledge_pack" {
			advertised = true
		}
	}
	if !advertised {
		t.Fatal("knowledge_pack is not in mcpTools")
	}
	if !mcpMemberTools["knowledge_pack"] {
		t.Error("knowledge_pack must be on the member allowlist")
	}
	if _, admin := mcpAdminOnlyTools["knowledge_pack"]; admin {
		t.Error("knowledge_pack must not be admin-only")
	}
	if !mcpToolAllowed(mcpRoleMember, "knowledge_pack") {
		t.Error("member role should be allowed to call knowledge_pack")
	}
}
