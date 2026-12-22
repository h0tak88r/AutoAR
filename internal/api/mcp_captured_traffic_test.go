package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

const capturedTestToken = "Bearer SUPER-SECRET-TOKEN-should-never-leak-7f3a9c"

// seedExchange stores one exchange whose auth header and body both carry the
// secret, so a redaction test can assert the raw value never leaves.
func seedCapturedExchange(t *testing.T, url string) int64 {
	t.Helper()
	id, err := db.AddCapturedExchange(db.CapturedExchange{
		Source: "proxy", Method: "GET", URL: url,
		ReqHeaders:  map[string][]string{"Authorization": {capturedTestToken}, "User-Agent": {"hunter"}},
		ReqBody:     "token=" + capturedTestToken,
		Status:      200,
		RespHeaders: map[string][]string{"Set-Cookie": {"session=" + capturedTestToken}},
		RespBody:    "body-with-" + capturedTestToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestCapturedTrafficRedactionAndReveal(t *testing.T) {
	r, adminTok := mcpTestSetup(t)
	exID := seedCapturedExchange(t, "https://app.target.test/api/me")

	// list — redacted, raw secret absent.
	_, out := mcpCall(t, r, adminTok, "tools/call",
		map[string]any{"name": "captured_traffic", "arguments": map[string]any{"action": "list"}}, 1)
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), capturedTestToken) {
		t.Fatalf("list leaked the raw token: %s", b)
	}
	if !strings.Contains(string(b), "redacted") {
		t.Fatalf("list did not mark itself redacted: %s", b)
	}

	// get — redacted, raw secret absent.
	_, out = mcpCall(t, r, adminTok, "tools/call",
		map[string]any{"name": "captured_traffic", "arguments": map[string]any{"action": "get", "id": float64(exID)}}, 2)
	b, _ = json.Marshal(out)
	if strings.Contains(string(b), capturedTestToken) {
		t.Fatalf("get leaked the raw token: %s", b)
	}

	// reveal (admin) — raw secret present.
	_, out = mcpCall(t, r, adminTok, "tools/call",
		map[string]any{"name": "captured_traffic", "arguments": map[string]any{"action": "reveal", "id": float64(exID)}}, 3)
	b, _ = json.Marshal(out)
	if !strings.Contains(string(b), capturedTestToken) {
		t.Fatalf("admin reveal did not return the raw exchange: %s", b)
	}
}

func TestCapturedTrafficMemberCannotReveal(t *testing.T) {
	r, _ := mcpTestSetup(t)
	exID := seedCapturedExchange(t, "https://app.target.test/api/me")
	_, memberTok := mcpMemberIssue(t, "teammate")

	// Member list works but is redacted.
	_, out := mcpCall(t, r, memberTok, "tools/call",
		map[string]any{"name": "captured_traffic", "arguments": map[string]any{"action": "list"}}, 1)
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), capturedTestToken) {
		t.Fatalf("member list leaked the raw token: %s", b)
	}

	// Member reveal is refused and never returns the secret.
	_, out = mcpCall(t, r, memberTok, "tools/call",
		map[string]any{"name": "captured_traffic", "arguments": map[string]any{"action": "reveal", "id": float64(exID)}}, 2)
	b, _ = json.Marshal(out)
	if !strings.Contains(string(b), "not available to this MCP token") {
		t.Fatalf("member reveal not refused: %s", b)
	}
	if strings.Contains(string(b), capturedTestToken) {
		t.Fatalf("member reveal leaked the secret: %s", b)
	}

	// Attaching it to a finding of their own shows no more of it.
	f := &db.Finding{Title: "their own", Platform: "other", Source: "test"}
	if err := db.CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	full, err := db.AddCapturedExchange(db.CapturedExchange{Method: "POST", URL: "https://app.target.test/login",
		ReqHeaders: map[string][]string{"X-Team-Key": {"typed-key-0001"}}, ReqBody: `{"password":"typed-password-0001"}`,
		Status: 200, RespHeaders: map[string][]string{"X-Session": {"new-session-0001"}}, RespBody: `{"access_token":"new-token-0001"}`})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = mcpCall(t, r, memberTok, "tools/call",
		map[string]any{"name": "captured_traffic", "arguments": map[string]any{"action": "attach", "id": full, "finding_id": f.ID}}, 4)
	got, err := db.GetFinding(f.ID)
	if err != nil || !strings.Contains(got.Evidence, "https://app.target.test/login") {
		t.Fatalf("member attach: %+v, %v", got, err)
	}
	for _, secret := range []string{"typed-key-0001", "typed-password-0001", "new-session-0001", "new-token-0001"} {
		if strings.Contains(got.Evidence, secret) {
			t.Errorf("member attach revealed %s: %s", secret, got.Evidence)
		}
	}

	// Member delete is refused too.
	_, out = mcpCall(t, r, memberTok, "tools/call",
		map[string]any{"name": "captured_traffic", "arguments": map[string]any{"action": "delete", "id": float64(exID)}}, 3)
	b, _ = json.Marshal(out)
	if !strings.Contains(string(b), "not available to this MCP token") {
		t.Fatalf("member delete not refused: %s", b)
	}
}

func TestCapturedTrafficReplay(t *testing.T) {
	r, adminTok := mcpTestSetup(t)

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		w.Header().Set("X-Replayed", "yes")
		w.WriteHeader(http.StatusTeapot)
		_, _ = io.WriteString(w, "replayed:"+string(body))
	}))
	defer backend.Close()

	id, err := db.AddCapturedExchange(db.CapturedExchange{
		Source: "proxy", Method: "POST", URL: backend.URL + "/ep",
		ReqHeaders: map[string][]string{"Authorization": {capturedTestToken}},
		ReqBody:    "ping", Status: 200,
	})
	if err != nil {
		t.Fatal(err)
	}

	_, out := mcpCall(t, r, adminTok, "tools/call",
		map[string]any{"name": "captured_traffic", "arguments": map[string]any{"action": "replay", "id": float64(id)}}, 1)
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), capturedTestToken) {
		t.Fatalf("replay result leaked the token: %s", b)
	}
	if !strings.Contains(string(b), "418") {
		t.Fatalf("replay did not record upstream status: %s", b)
	}

	// A second, replay-tagged exchange exists with the real upstream response.
	rows, _, err := db.ListCapturedTraffic(db.CapturedTrafficFilter{})
	if err != nil {
		t.Fatal(err)
	}
	var replay *db.CapturedExchange
	for _, e := range rows {
		if e.ReplayOf == id {
			replay = e
		}
	}
	if replay == nil {
		t.Fatal("no replay exchange stored")
	}
	if replay.Status != http.StatusTeapot || !strings.Contains(replay.RespBody, "replayed:ping") {
		t.Fatalf("replay exchange wrong: status=%d body=%q", replay.Status, replay.RespBody)
	}
}

func TestCapturedTrafficAttachRedactsAuth(t *testing.T) {
	r, adminTok := mcpTestSetup(t)

	f := &db.Finding{Title: "manual finding", Platform: "other", Source: "test"}
	if err := db.CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	exID := seedCapturedExchange(t, "https://app.target.test/api/me")

	_, out := mcpCall(t, r, adminTok, "tools/call",
		map[string]any{"name": "captured_traffic", "arguments": map[string]any{
			"action": "attach", "id": float64(exID), "finding_id": float64(f.ID)}}, 1)
	b, _ := json.Marshal(out)
	if isErr, _ := out["result"].(map[string]any)["isError"].(bool); isErr {
		t.Fatalf("attach failed: %s", b)
	}

	got, err := db.GetFinding(f.ID)
	if err != nil {
		t.Fatal(err)
	}
	// The PoC request/response are now on the finding's evidence, but the auth
	// token is redacted — no live token is written into evidence.
	if !strings.Contains(got.Evidence, "/api/me") {
		t.Fatalf("attach did not fold the request into evidence: %q", got.Evidence)
	}
	if strings.Contains(got.Evidence, capturedTestToken) {
		t.Fatalf("attach wrote a live auth token into evidence: %q", got.Evidence)
	}

	// The exchange is linked to the finding.
	linked, _, err := db.ListCapturedTraffic(db.CapturedTrafficFilter{FindingID: f.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(linked) != 1 {
		t.Fatalf("exchange not linked to finding: %d rows", len(linked))
	}
}
