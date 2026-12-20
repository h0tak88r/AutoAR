package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// identity_diff is classified member-allowed because it never emits a token or
// a value — only names, paths, counts, booleans and fingerprints.
func TestIdentityDiffClassification(t *testing.T) {
	if !mcpMemberTools["identity_diff"] {
		t.Error("identity_diff must be on the member allowlist (it leaks no values)")
	}
	if _, admin := mcpAdminOnlyTools["identity_diff"]; admin {
		t.Error("identity_diff must not also be admin-only")
	}
	if !mcpToolAllowed(mcpRoleMember, "identity_diff") {
		t.Error("member should be allowed to call identity_diff")
	}
}

const idDiffTokenA = "SECRET_BEARER_AAAA_do_not_leak_1111"
const idDiffTokenB = "SECRET_BEARER_BBBB_do_not_leak_2222"
const idDiffVictim = "victim.pii@private.example"

func idDiffReq(path, token string) string {
	return "GET " + path + " HTTP/1.1\r\nHost: acme.example\r\nAuthorization: Bearer " + token +
		"\r\nCookie: session=COOKIEVAL_" + token + "\r\n\r\n"
}

func idDiffVictimBody() string {
	return "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" +
		`{"id":77,"owner":"` + idDiffVictim + `","balance":"9000USD","tier":"gold","active":true}`
}

// A member can run identity_diff end to end and the result never contains a
// token, cookie, or response value — the member-safe guarantee, enforced over
// the wire.
func TestIdentityDiffMemberNoLeak(t *testing.T) {
	r, _ := mcpTestSetup(t)
	_, tok := mcpMemberIssue(t, "idor agent")

	args := map[string]any{
		"request_a": idDiffReq("/api/invoices/77", idDiffTokenA), "response_a": idDiffVictimBody(),
		"request_b": idDiffReq("/api/invoices/77", idDiffTokenB), "response_b": idDiffVictimBody(),
		"label_a": "attacker", "label_b": "victim",
	}
	code, out := mcpCall(t, r, tok, "tools/call", map[string]any{"name": "identity_diff", "arguments": args}, 7)
	if code != 200 {
		t.Fatalf("http %d", code)
	}
	res, _ := out["result"].(map[string]any)
	if res == nil || res["isError"] == true {
		t.Fatalf("identity_diff errored for member: %v", out)
	}
	text := mcpContentText(t, res)
	for _, secret := range []string{idDiffTokenA, idDiffTokenB, "COOKIEVAL_", idDiffVictim, "9000USD"} {
		if strings.Contains(text, secret) {
			t.Fatalf("identity_diff leaked %q:\n%s", secret, text)
		}
	}
	var rep map[string]any
	if err := json.Unmarshal([]byte(text), &rep); err != nil {
		t.Fatalf("result is not JSON: %v\n%s", err, text)
	}
	if rep["idor_signal"] != "likely" {
		t.Fatalf("expected likely verdict for cross-identity same-data read, got %v", rep["idor_signal"])
	}
}

// finding_a/finding_b pull captured traffic from stored findings; a member must
// not reach a private scan's finding this way.
func TestIdentityDiffFindingRefsAndPrivacy(t *testing.T) {
	r, admin := mcpTestSetup(t)

	// Two findings carrying captured request/response in the mcpTrafficEvidence
	// shape. fa belongs to a scan we will mark private.
	mkFinding := func(scanID, token string) int64 {
		ev := mcpTrafficEvidence(map[string]any{
			"request": idDiffReq("/api/invoices/77", token), "response": idDiffVictimBody()})
		f := &db.Finding{Title: "idor probe", Host: "acme.example", Platform: "other",
			Source: "mcp", ScanID: scanID, Evidence: ev}
		if err := db.CreateFinding(f); err != nil {
			t.Fatalf("create finding: %v", err)
		}
		return f.ID
	}
	fa := mkFinding("scan-private-xyz", idDiffTokenA)
	fb := mkFinding("scan-shared-abc", idDiffTokenB)

	// Admin diffs the two findings by id — works, and leaks nothing.
	_, out := mcpCall(t, r, admin, "tools/call", map[string]any{"name": "identity_diff",
		"arguments": map[string]any{"finding_a": float64(fa), "finding_b": float64(fb)}}, 200)
	res, _ := out["result"].(map[string]any)
	if res == nil || res["isError"] == true {
		t.Fatalf("admin finding diff errored: %v", out)
	}
	text := mcpContentText(t, res)
	for _, secret := range []string{idDiffTokenA, idDiffTokenB, idDiffVictim} {
		if strings.Contains(text, secret) {
			t.Fatalf("finding diff leaked %q", secret)
		}
	}

	// Mark fa's scan private, then a member must get "not found" for it.
	if err := db.SetScanPrivate("scan-private-xyz", "admin", true); err != nil {
		t.Fatalf("set scan private: %v", err)
	}
	if !db.FindingIsPrivate(fa) {
		t.Fatalf("finding %d should be private", fa)
	}
	_, mtok := mcpMemberIssue(t, "member agent")
	_, out = mcpCall(t, r, mtok, "tools/call", map[string]any{"name": "identity_diff",
		"arguments": map[string]any{"finding_a": float64(fa), "finding_b": float64(fb)}}, 201)
	res, _ = out["result"].(map[string]any)
	b, _ := json.Marshal(out)
	if res == nil || res["isError"] != true || !strings.Contains(string(b), "not found") {
		t.Fatalf("member must be denied the private finding, got: %s", b)
	}
}

func mcpContentText(t *testing.T, res map[string]any) string {
	t.Helper()
	content, _ := res["content"].([]any)
	if len(content) == 0 {
		t.Fatalf("no content in result: %v", res)
	}
	first, _ := content[0].(map[string]any)
	s, _ := first["text"].(string)
	return s
}
