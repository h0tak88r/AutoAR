package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server"
)

func TestMain(m *testing.M) {
	db.SuffixTestDatabase("mcpserver")
	// Fixed test key via env so server.NewManager's InitSecrets never writes a
	// keys/secret.key file into the package working directory.
	if strings.TrimSpace(os.Getenv("ARTEX_SECRET_KEY")) == "" {
		_ = os.Setenv("ARTEX_SECRET_KEY", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	}
	os.Exit(m.Run())
}

// End-to-end API + PostgreSQL test exercising artex_list_finding_retests and
// artex_list_active_retests against the real ARTEX HTTP handlers and database.
// Skipped when ARTEX_PG_DSN is unset.
func TestMCPFindingRetestListingPG(t *testing.T) {
	if strings.TrimSpace(os.Getenv("ARTEX_PG_DSN")) == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	t.Setenv("ARTEX_SANDBOX", "")

	mgr, err := server.NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("NewManager with ARTEX_PG_DSN set: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Close() })

	pg := mgr.PG()
	if pg == nil {
		t.Fatal("PG store is nil with ARTEX_PG_DSN set")
	}

	sfx := strconv.FormatInt(time.Now().UnixNano(), 36)
	const testPassword = "mcp-finding-retest-list-password-1234"
	hash, err := bcrypt.GenerateFromPassword([]byte(testPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	testUser, err := pg.CreateUser(db.NewUser{
		Username:     "mcp-retest-" + sfx,
		PasswordHash: string(hash),
	})
	if err != nil || testUser == nil {
		t.Fatalf("CreateUser: user=%v err=%v", testUser, err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM users WHERE id=$1`, testUser.ID) })

	// Pre-cancel ctx so background loops exit immediately without running task engines.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	apiSrv := server.New(ctx, mgr, t.TempDir(), t.TempDir(), t.TempDir())
	// Drain server goroutines before mgr.Close() closes the DB pool (LIFO cleanup).
	t.Cleanup(func() {
		drainCtx, drainCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer drainCancel()
		_ = apiSrv.Wait(drainCtx)
		apiSrv.FlushLLMHealth()
	})
	ts := httptest.NewServer(apiSrv.Handler())
	t.Cleanup(ts.Close)

	token := loginForTestToken(t, ts.URL, testUser.Username, testPassword)
	client, err := newAPIClient(ts.URL, token)
	if err != nil {
		t.Fatalf("newAPIClient: %v", err)
	}
	mcpSrv := newMCPServer(client)

	bgCtx := context.Background()
	tk1, err := pg.CreateTaskWithOptions("mcp-retests-a-"+sfx, "verify retest listing task 1", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions tk1: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(tk1.ID) })

	tk2, err := pg.CreateTaskWithOptions("mcp-retests-b-"+sfx, "verify retest listing task 2", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions tk2: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(tk2.ID) })

	cleanupFinding := func(findingID int64) {
		t.Cleanup(func() {
			_, _ = pg.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, findingID)
			_, _ = pg.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, findingID)
			_, _ = pg.Exec(`DELETE FROM rsi_lessons WHERE id IN (
				SELECT lesson_id FROM rsi_lesson_evidence
				WHERE (source_kind='finding' AND source_id=$1)
				   OR (source_kind='retest' AND source_id IN (SELECT id FROM finding_retests WHERE finding_id=$1))
			)`, findingID)
			_, _ = pg.DeleteFinding(findingID)
		})
	}

	targetRec, err := pg.Exploration(tk1.ExplorationID).RecordFinding(bgCtx, db.RecordFindingInput{
		TaskID:        tk1.ID,
		ExplorationID: tk1.ExplorationID,
		VulnClass:     "misconfiguration",
		Name:          "target finding " + sfx,
		Severity:      "low",
		Summary:       "target summary " + sfx,
		Worker:        "worker-1",
	})
	if err != nil {
		t.Fatalf("RecordFinding target: %v", err)
	}
	cleanupFinding(targetRec.FindingID)

	otherRec, err := pg.Exploration(tk2.ExplorationID).RecordFinding(bgCtx, db.RecordFindingInput{
		TaskID:        tk2.ID,
		ExplorationID: tk2.ExplorationID,
		VulnClass:     "misconfiguration",
		Name:          "other finding " + sfx,
		Severity:      "low",
		Summary:       "other summary " + sfx,
		Worker:        "worker-1",
	})
	if err != nil {
		t.Fatalf("RecordFinding other: %v", err)
	}
	cleanupFinding(otherRec.FindingID)

	targetIDStr := strconv.FormatInt(targetRec.FindingID, 10)
	otherIDStr := strconv.FormatInt(otherRec.FindingID, 10)

	// 1. Before any retest exists: history is empty [] and neither finding appears in active retests.
	raw := callMCPToolOK(t, mcpSrv, "artex_list_finding_retests", map[string]any{"finding_id": targetIDStr})
	assertFindingRetestsShape(t, raw)
	if got := decodeFindingRetests(t, raw); len(got) != 0 {
		t.Fatalf("initial retests = %+v, want empty", got)
	}
	rawActive := callMCPToolOK(t, mcpSrv, "artex_list_active_retests", map[string]any{})
	assertActiveRetestsCompactShape(t, rawActive)
	if got := filterActiveRetests(decodeActiveRetests(t, rawActive), targetRec.FindingID, otherRec.FindingID); len(got) != 0 {
		t.Fatalf("initial active retests = %+v, want empty", got)
	}

	// 2. Create retest #1 (pending): appears in both active and per-finding history without snapshot.
	r1, c1, created, err := pg.CreateFindingRetest(bgCtx, targetRec.FindingID, "check server header")
	if err != nil || !created || r1 == nil || c1 == nil {
		t.Fatalf("CreateFindingRetest r1: r=%v c=%v created=%v err=%v", r1, c1, created, err)
	}
	rawActive = callMCPToolOK(t, mcpSrv, "artex_list_active_retests", map[string]any{})
	assertActiveRetestsCompactShape(t, rawActive)
	active := filterActiveRetests(decodeActiveRetests(t, rawActive), targetRec.FindingID, otherRec.FindingID)
	if len(active) != 1 || active[0].ID != r1.ID || active[0].FindingID != targetRec.FindingID || active[0].ConversationID != c1.ID || active[0].Status != "pending" {
		t.Fatalf("pending active retests = %+v, want [{ID:%d FindingID:%d Conv:%d Status:pending}]", active, r1.ID, targetRec.FindingID, c1.ID)
	}
	raw = callMCPToolOK(t, mcpSrv, "artex_list_finding_retests", map[string]any{"finding_id": targetIDStr})
	assertFindingRetestsShape(t, raw)
	retests := decodeFindingRetests(t, raw)
	if len(retests) != 1 || retests[0].ID != r1.ID || retests[0].Status != "pending" || retests[0].Notes != "check server header" || retests[0].ConversationID == nil || *retests[0].ConversationID != c1.ID {
		t.Fatalf("pending finding retests = %+v, want single pending retest %d", retests, r1.ID)
	}

	// 3. Start retest #1 and stage verdict: still listed as running in active retests until finished.
	if started, err := pg.StartFindingRetest(bgCtx, r1.ID); err != nil || !started {
		t.Fatalf("StartFindingRetest r1: started=%v err=%v", started, err)
	}
	if err := pg.RecordFindingRetestResult(bgCtx, c1.ID, "fixed", "header removed", "curl -I showed no version", "baseline route returned 200"); err != nil {
		t.Fatalf("RecordFindingRetestResult r1: %v", err)
	}
	rawActive = callMCPToolOK(t, mcpSrv, "artex_list_active_retests", map[string]any{})
	assertActiveRetestsCompactShape(t, rawActive)
	active = filterActiveRetests(decodeActiveRetests(t, rawActive), targetRec.FindingID, otherRec.FindingID)
	if len(active) != 1 || active[0].ID != r1.ID || active[0].Status != "running" {
		t.Fatalf("running active retests = %+v, want r1 running", active)
	}

	// 4. Finish retest #1 (completed/fixed): leaves active list and shows full verdict/evidence in history.
	if err := pg.FinishFindingRetest(r1.ID, "completed", ""); err != nil {
		t.Fatalf("FinishFindingRetest r1: %v", err)
	}
	rawActive = callMCPToolOK(t, mcpSrv, "artex_list_active_retests", map[string]any{})
	assertActiveRetestsCompactShape(t, rawActive)
	if got := filterActiveRetests(decodeActiveRetests(t, rawActive), targetRec.FindingID, otherRec.FindingID); len(got) != 0 {
		t.Fatalf("active retests after completion = %+v, want empty", got)
	}
	raw = callMCPToolOK(t, mcpSrv, "artex_list_finding_retests", map[string]any{"finding_id": targetIDStr})
	assertFindingRetestsShape(t, raw)
	retests = decodeFindingRetests(t, raw)
	if len(retests) != 1 || retests[0].ID != r1.ID || retests[0].Status != "completed" || retests[0].Verdict != "fixed" || retests[0].Summary != "header removed" {
		t.Fatalf("completed retests = %+v, want r1 completed/fixed", retests)
	}
	if !strings.Contains(retests[0].Evidence, "curl -I showed no version") || !strings.Contains(retests[0].Evidence, "baseline route returned 200") {
		t.Fatalf("completed retest evidence = %q, want proof and negative control", retests[0].Evidence)
	}
	if retests[0].StartedAt == nil || retests[0].FinishedAt == nil {
		t.Fatalf("completed retest timestamps missing: started=%v finished=%v", retests[0].StartedAt, retests[0].FinishedAt)
	}

	// 5. Create failed retest #2 on target (task 1) + two active retests across task 2 and task 1:
	//    - per-finding history returns target's retests newest-first (id DESC) and isolates otherRec;
	//    - active retests spans multiple tasks and returns pending/running rows ascending (id ASC).
	r2, _, created, err := pg.CreateFindingRetest(bgCtx, targetRec.FindingID, "second pass")
	if err != nil || !created || r2 == nil {
		t.Fatalf("CreateFindingRetest r2: r=%v created=%v err=%v", r2, created, err)
	}
	if err := pg.FinishFindingRetest(r2.ID, "failed", "target unreachable"); err != nil {
		t.Fatalf("FinishFindingRetest r2: %v", err)
	}
	rOther, cOther, created, err := pg.CreateFindingRetest(bgCtx, otherRec.FindingID, "other task finding note")
	if err != nil || !created || rOther == nil || cOther == nil {
		t.Fatalf("CreateFindingRetest rOther: r=%v c=%v created=%v err=%v", rOther, cOther, created, err)
	}
	r3, c3, created, err := pg.CreateFindingRetest(bgCtx, targetRec.FindingID, "third active pass")
	if err != nil || !created || r3 == nil || c3 == nil {
		t.Fatalf("CreateFindingRetest r3: r=%v c=%v created=%v err=%v", r3, c3, created, err)
	}

	raw = callMCPToolOK(t, mcpSrv, "artex_list_finding_retests", map[string]any{"finding_id": targetIDStr})
	assertFindingRetestsShape(t, raw)
	retests = decodeFindingRetests(t, raw)
	if len(retests) != 3 || retests[0].ID != r3.ID || retests[1].ID != r2.ID || retests[2].ID != r1.ID {
		t.Fatalf("target retests order = %+v, want newest-first [%d, %d, %d]", retests, r3.ID, r2.ID, r1.ID)
	}
	if retests[0].Status != "pending" || retests[1].Status != "failed" || retests[1].Error != "target unreachable" || retests[2].Status != "completed" {
		t.Fatalf("target retests statuses/errors unexpected: %+v", retests)
	}
	for _, rt := range retests {
		if rt.FindingID != targetRec.FindingID {
			t.Fatalf("target retests leaked finding_id=%d (want %d)", rt.FindingID, targetRec.FindingID)
		}
	}

	rawActive = callMCPToolOK(t, mcpSrv, "artex_list_active_retests", map[string]any{})
	assertActiveRetestsCompactShape(t, rawActive)
	active = filterActiveRetests(decodeActiveRetests(t, rawActive), targetRec.FindingID, otherRec.FindingID)
	if len(active) != 2 || active[0].ID != rOther.ID || active[1].ID != r3.ID {
		t.Fatalf("active retests = %+v, want ascending [%d (other), %d (target)]", active, rOther.ID, r3.ID)
	}
	if active[0].FindingID != otherRec.FindingID || active[0].ConversationID != cOther.ID || active[1].FindingID != targetRec.FindingID || active[1].ConversationID != c3.ID {
		t.Fatalf("active retests metadata mismatch: %+v", active)
	}

	// Verify otherRec's own per-finding history only contains rOther.
	rawOther := callMCPToolOK(t, mcpSrv, "artex_list_finding_retests", map[string]any{"finding_id": otherIDStr})
	assertFindingRetestsShape(t, rawOther)
	otherRetests := decodeFindingRetests(t, rawOther)
	if len(otherRetests) != 1 || otherRetests[0].ID != rOther.ID {
		t.Fatalf("other finding retests = %+v, want [%d]", otherRetests, rOther.ID)
	}

	// 6. Deleting r3's conversation stops the active retest (trg_conversation_retest_delete sets
	//    status='stopped'; FK ON DELETE SET NULL clears conversation_id): r3 leaves
	//    artex_list_active_retests while staying in history.
	if _, err := pg.Exec(`DELETE FROM conversations WHERE id=$1`, c3.ID); err != nil {
		t.Fatalf("delete r3 conversation: %v", err)
	}
	rawActive = callMCPToolOK(t, mcpSrv, "artex_list_active_retests", map[string]any{})
	assertActiveRetestsCompactShape(t, rawActive)
	active = filterActiveRetests(decodeActiveRetests(t, rawActive), targetRec.FindingID, otherRec.FindingID)
	if len(active) != 1 || active[0].ID != rOther.ID {
		t.Fatalf("active retests after deleting r3 conversation = %+v, want only [%d]", active, rOther.ID)
	}
	raw = callMCPToolOK(t, mcpSrv, "artex_list_finding_retests", map[string]any{"finding_id": targetIDStr})
	assertFindingRetestsShape(t, raw)
	retests = decodeFindingRetests(t, raw)
	if len(retests) != 3 || retests[0].ID != r3.ID || retests[0].Status != "stopped" || retests[0].ConversationID != nil || retests[0].Error != "retest session deleted" {
		t.Fatalf("stopped r3 in history = %+v, want status=stopped conversation_id=nil", retests)
	}

	// 7. Missing finding ID returns HTTP 404.
	errText := callMCPToolErr(t, mcpSrv, "artex_list_finding_retests", map[string]any{"finding_id": "999999999"})
	if !strings.Contains(errText, "HTTP 404") {
		t.Fatalf("missing finding error = %q, want HTTP 404", errText)
	}

	// 8. Unknown arguments are rejected client-side.
	errText = callMCPToolErr(t, mcpSrv, "artex_list_finding_retests", map[string]any{
		"finding_id": targetIDStr,
		"extra":      "nope",
	})
	if !strings.Contains(errText, "unknown field") {
		t.Fatalf("extra field error on list_finding_retests = %q, want unknown field", errText)
	}
	errText = callMCPToolErr(t, mcpSrv, "artex_list_active_retests", map[string]any{"task_id": "1"})
	if !strings.Contains(errText, "unknown field") {
		t.Fatalf("extra field error on list_active_retests = %q, want unknown field", errText)
	}

	// 9. Unauthenticated client receives HTTP 401 on both endpoints.
	unauthClient, err := newAPIClient(ts.URL, "")
	if err != nil {
		t.Fatalf("newAPIClient unauth: %v", err)
	}
	unauthSrv := newMCPServer(unauthClient)
	errText = callMCPToolErr(t, unauthSrv, "artex_list_finding_retests", map[string]any{"finding_id": targetIDStr})
	if !strings.Contains(errText, "HTTP 401") {
		t.Fatalf("unauthenticated list_finding_retests error = %q, want HTTP 401", errText)
	}
	errText = callMCPToolErr(t, unauthSrv, "artex_list_active_retests", map[string]any{})
	if !strings.Contains(errText, "HTTP 401") {
		t.Fatalf("unauthenticated list_active_retests error = %q, want HTTP 401", errText)
	}
}

func decodeFindingRetests(t *testing.T, raw string) []db.FindingRetest {
	t.Helper()
	var body struct {
		Retests []db.FindingRetest `json:"retests"`
	}
	if err := json.Unmarshal([]byte(raw), &body); err != nil {
		t.Fatalf("decode finding retests: %v (raw=%s)", err, raw)
	}
	if body.Retests == nil {
		t.Fatalf("retests field was nil/missing in response: %s", raw)
	}
	return body.Retests
}

func decodeActiveRetests(t *testing.T, raw string) []db.ActiveFindingRetest {
	t.Helper()
	var body struct {
		Retests []db.ActiveFindingRetest `json:"retests"`
	}
	if err := json.Unmarshal([]byte(raw), &body); err != nil {
		t.Fatalf("decode active retests: %v (raw=%s)", err, raw)
	}
	if body.Retests == nil {
		t.Fatalf("active retests field was nil/missing in response: %s", raw)
	}
	return body.Retests
}

func assertFindingRetestsShape(t *testing.T, raw string) {
	t.Helper()
	var body struct {
		Retests []map[string]any `json:"retests"`
	}
	if err := json.Unmarshal([]byte(raw), &body); err != nil {
		t.Fatalf("decode raw finding retests: %v (raw=%s)", err, raw)
	}
	if body.Retests == nil {
		t.Fatalf("retests field was nil/missing in response: %s", raw)
	}
	for i, item := range body.Retests {
		if _, leaked := item["snapshot"]; leaked {
			t.Fatalf("retests[%d] leaked internal snapshot key: %v", i, item)
		}
		if _, ok := item["finding_id"].(float64); !ok {
			t.Fatalf("retests[%d].finding_id = %T (%v), want JSON number", i, item["finding_id"], item["finding_id"])
		}
	}
}

func assertActiveRetestsCompactShape(t *testing.T, raw string) {
	t.Helper()
	var body struct {
		Retests []map[string]any `json:"retests"`
	}
	if err := json.Unmarshal([]byte(raw), &body); err != nil {
		t.Fatalf("decode raw active retests: %v (raw=%s)", err, raw)
	}
	if body.Retests == nil {
		t.Fatalf("active retests field was nil/missing in response: %s", raw)
	}
	wantKeys := []string{"conversation_id", "finding_id", "id", "status"}
	for i, item := range body.Retests {
		keys := make([]string, 0, len(item))
		for k := range item {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		if !slices.Equal(keys, wantKeys) {
			t.Fatalf("active retests[%d] keys = %v, want exact compact set %v (item=%v)", i, keys, wantKeys, item)
		}
		if _, ok := item["finding_id"].(string); !ok {
			t.Fatalf("active retests[%d].finding_id = %T (%v), want JSON string", i, item["finding_id"], item["finding_id"])
		}
		if _, ok := item["id"].(float64); !ok {
			t.Fatalf("active retests[%d].id = %T (%v), want JSON number", i, item["id"], item["id"])
		}
		if _, ok := item["conversation_id"].(float64); !ok {
			t.Fatalf("active retests[%d].conversation_id = %T (%v), want JSON number", i, item["conversation_id"], item["conversation_id"])
		}
	}
}

func filterActiveRetests(items []db.ActiveFindingRetest, findingIDs ...int64) []db.ActiveFindingRetest {
	allowed := make(map[int64]bool, len(findingIDs))
	for _, id := range findingIDs {
		allowed[id] = true
	}
	var out []db.ActiveFindingRetest
	for _, item := range items {
		if allowed[item.FindingID] {
			out = append(out, item)
		}
	}
	return out
}

func callMCPTool(t *testing.T, srv *mcpServer, name string, args map[string]any) (text string, isErr bool) {
	t.Helper()
	reqLine, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      name,
			"arguments": args,
		},
	})
	if err != nil {
		t.Fatalf("marshal RPC request: %v", err)
	}
	var out bytes.Buffer
	if err := srv.serve(context.Background(), bytes.NewReader(append(reqLine, '\n')), &out); err != nil {
		t.Fatalf("serve %s: %v", name, err)
	}
	var env struct {
		Result struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
		Error *rpcError `json:"error"`
	}
	if err := json.Unmarshal(out.Bytes(), &env); err != nil {
		t.Fatalf("decode RPC response for %s: %v (raw=%s)", name, err, out.String())
	}
	if env.Error != nil {
		t.Fatalf("RPC error for %s: %+v", name, env.Error)
	}
	if len(env.Result.Content) == 0 {
		t.Fatalf("tool %s returned empty content: %s", name, out.String())
	}
	return env.Result.Content[0].Text, env.Result.IsError
}

func callMCPToolOK(t *testing.T, srv *mcpServer, name string, args map[string]any) string {
	t.Helper()
	text, isErr := callMCPTool(t, srv, name, args)
	if isErr {
		t.Fatalf("tool %s returned unexpected error: %s", name, text)
	}
	return text
}

func callMCPToolErr(t *testing.T, srv *mcpServer, name string, args map[string]any) string {
	t.Helper()
	text, isErr := callMCPTool(t, srv, name, args)
	if !isErr {
		t.Fatalf("tool %s succeeded unexpectedly: %s", name, text)
	}
	return text
}

func loginForTestToken(t *testing.T, baseURL, username, password string) string {
	t.Helper()
	body, err := json.Marshal(map[string]string{
		"username": username,
		"password": password,
	})
	if err != nil {
		t.Fatalf("marshal login body: %v", err)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, baseURL+"/api/auth/login", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("new login request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	httpClient := &http.Client{Timeout: 10 * time.Second}
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("POST /api/auth/login: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/auth/login status = %d, want 200", resp.StatusCode)
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || strings.TrimSpace(out.Token) == "" {
		t.Fatalf("decode login token: token=%q err=%v", out.Token, err)
	}
	return out.Token
}

// TestMaxTaskCompanyCountMatchesDB guards against drift between the standalone
// MCP binary's maxTaskCompanyCount constant and db.MaxTaskCompanyCount without
// importing db into production main.go.
func TestMaxTaskCompanyCountMatchesDB(t *testing.T) {
	t.Parallel()
	if maxTaskCompanyCount != db.MaxTaskCompanyCount {
		t.Fatalf("maxTaskCompanyCount = %d, want db.MaxTaskCompanyCount = %d", maxTaskCompanyCount, db.MaxTaskCompanyCount)
	}
}

// End-to-end API + PostgreSQL test exercising company discovery, task filtering,
// and artex_create_task turbo/company_ids behavior against the real ARTEX HTTP
// handlers and database. Skipped when ARTEX_PG_DSN is unset.
func TestMCPCreateTaskTurboDefaultAndScopeApprovalPG(t *testing.T) {
	if strings.TrimSpace(os.Getenv("ARTEX_PG_DSN")) == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	t.Setenv("ARTEX_SANDBOX", "")

	mgr, err := server.NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("NewManager with ARTEX_PG_DSN set: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Close() })

	pg := mgr.PG()
	if pg == nil {
		t.Fatal("PG store is nil with ARTEX_PG_DSN set")
	}

	sfx := strconv.FormatInt(time.Now().UnixNano(), 36)
	const testPassword = "mcp-integration-test-password-1234"
	hash, err := bcrypt.GenerateFromPassword([]byte(testPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	testUser, err := pg.CreateUser(db.NewUser{
		Username:     "mcp-company-" + sfx,
		PasswordHash: string(hash),
	})
	if err != nil || testUser == nil {
		t.Fatalf("CreateUser: user=%v err=%v", testUser, err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM users WHERE id=$1`, testUser.ID) })

	// Pre-cancel server ctx so POST /api/tasks creates DB/manager state without launching background engines.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	apiSrv := server.New(ctx, mgr, t.TempDir(), t.TempDir(), t.TempDir())
	// Drain server goroutines before mgr.Close() closes the DB pool (LIFO cleanup).
	t.Cleanup(func() {
		drainCtx, drainCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer drainCancel()
		_ = apiSrv.Wait(drainCtx)
		apiSrv.FlushLLMHealth()
	})
	ts := httptest.NewServer(apiSrv.Handler())
	t.Cleanup(ts.Close)

	token := loginForTestToken(t, ts.URL, testUser.Username, testPassword)
	client, err := newAPIClient(ts.URL, token)
	if err != nil {
		t.Fatalf("newAPIClient: %v", err)
	}
	mcpSrv := newMCPServer(client)

	domain := "mcp-" + sfx + ".example.test"
	companyID, added, _, invalid, validationErrs, err := pg.Companies().CreateCompanyWithScope(
		"MCPCo-"+sfx,
		"",
		[]db.ScopeInput{{Kind: "domain", Value: domain}},
		"operator company scope",
		true,
	)
	if err != nil || added != 1 || invalid != 0 || len(validationErrs) != 0 {
		t.Fatalf("CreateCompanyWithScope: id=%d added=%d invalid=%d errs=%v err=%v", companyID, added, invalid, validationErrs, err)
	}
	t.Cleanup(func() { _ = pg.Companies().DeleteCompany(companyID) })

	// 1. artex_list_companies discovers the newly created company with its name, scope, and asset count.
	listCompaniesOut := callMCPToolOK(t, mcpSrv, "artex_list_companies", map[string]any{})
	var companies []struct {
		ID         int64  `json:"id"`
		Name       string `json:"name"`
		AssetCount int    `json:"asset_count"`
		Scope      []struct {
			Kind   string `json:"kind"`
			Domain string `json:"domain"`
			Raw    string `json:"raw"`
		} `json:"scope"`
	}
	if err := json.Unmarshal([]byte(listCompaniesOut), &companies); err != nil {
		t.Fatalf("decode artex_list_companies response: %v (raw=%s)", err, listCompaniesOut)
	}
	foundCompany := false
	for _, c := range companies {
		if c.ID == companyID {
			if c.Name != "MCPCo-"+sfx {
				t.Fatalf("company %d name = %q, want %q", companyID, c.Name, "MCPCo-"+sfx)
			}
			if c.AssetCount != 0 || len(c.Scope) != 1 || c.Scope[0].Kind != "domain" || c.Scope[0].Domain != domain {
				t.Fatalf("company %d scope/asset_count = (assets=%d scope=%+v), want 0 assets and 1 domain scope %q", companyID, c.AssetCount, c.Scope, domain)
			}
			foundCompany = true
			break
		}
	}
	if !foundCompany {
		t.Fatalf("company %d not found in artex_list_companies: %s", companyID, listCompaniesOut)
	}

	const goal = "Probe the lab target at http://127.0.0.1:9/v1 for unauthenticated data exposure; record one record as evidence and stop."

	// 2. Default artex_create_task with company_ids (turbo omitted) -> turbo=false, target_gate=true.
	defaultResp := createTaskViaMCP(t, mcpSrv, pg, map[string]any{
		"name":        "mcp-default-" + sfx,
		"description": "MCP default turbo=false test",
		"goal":        goal,
		"company_ids": []int64{companyID},
	})
	if defaultResp.Turbo {
		t.Fatalf("default create response turbo = true, want false (raw=%s)", defaultResp.Raw)
	}
	if !defaultResp.TargetGate {
		t.Fatalf("default create response target_gate = false, want true (raw=%s)", defaultResp.Raw)
	}
	if !slices.Equal(defaultResp.CompanyIDs, []int64{companyID}) {
		t.Fatalf("default create response company_ids = %v, want [%d]", defaultResp.CompanyIDs, companyID)
	}

	storedDefault, err := pg.GetTask(defaultResp.TaskID)
	if err != nil || storedDefault == nil {
		t.Fatalf("GetTask(%d): task=%v err=%v", defaultResp.TaskID, storedDefault, err)
	}
	if storedDefault.Turbo || !storedDefault.TargetGate {
		t.Fatalf("stored default task turbo=%v target_gate=%v, want turbo=false target_gate=true", storedDefault.Turbo, storedDefault.TargetGate)
	}
	if count := countTurboChangedActivity(t, pg, storedDefault.ExplorationID); count != 0 {
		t.Fatalf("default task turbo_changed activity count = %d, want 0", count)
	}
	// POST /api/tasks records the operator-linked company scope (source='manual', approved_by_operator=true).
	verifyCompanyScopeRow(t, pg, defaultResp.TaskID, companyID)

	// Because turbo=false by default, agent-discovered scope rows within the company domain must NOT be auto-promoted.
	agentSubdomain := "api." + domain
	agentScopeDefault, err := pg.Assets().AddAgentScope(defaultResp.TaskID, "subdomain", agentSubdomain, "agent discovery", "agent")
	if err != nil {
		t.Fatalf("AddAgentScope (default task): %v", err)
	}
	if agentScopeDefault.ApprovedByOperator || agentScopeDefault.Source != "agent" {
		t.Fatalf("default task AddAgentScope = %+v, want approved_by_operator=false source=agent", agentScopeDefault)
	}

	// 3. Explicit turbo:true opts in to Turbo mode and promotes in-scope agent rows.
	turboResp := createTaskViaMCP(t, mcpSrv, pg, map[string]any{
		"name":        "mcp-turbo-" + sfx,
		"description": "MCP explicit turbo=true test",
		"goal":        goal,
		"company_ids": []int64{companyID},
		"turbo":       true,
	})
	if !turboResp.Turbo || !turboResp.TargetGate {
		t.Fatalf("explicit turbo create response turbo=%v target_gate=%v, want true/true (raw=%s)", turboResp.Turbo, turboResp.TargetGate, turboResp.Raw)
	}
	if !slices.Equal(turboResp.CompanyIDs, []int64{companyID}) {
		t.Fatalf("explicit turbo create response company_ids = %v, want [%d]", turboResp.CompanyIDs, companyID)
	}
	storedTurbo, err := pg.GetTask(turboResp.TaskID)
	if err != nil || storedTurbo == nil {
		t.Fatalf("GetTask(%d): task=%v err=%v", turboResp.TaskID, storedTurbo, err)
	}
	if !storedTurbo.Turbo || !storedTurbo.TargetGate {
		t.Fatalf("stored turbo task turbo=%v target_gate=%v, want true/true", storedTurbo.Turbo, storedTurbo.TargetGate)
	}
	if count := countTurboChangedActivity(t, pg, storedTurbo.ExplorationID); count != 1 {
		t.Fatalf("turbo task turbo_changed activity count = %d, want 1", count)
	}
	agentScopeTurbo, err := pg.Assets().AddAgentScope(turboResp.TaskID, "subdomain", agentSubdomain, "agent discovery", "agent")
	if err != nil {
		t.Fatalf("AddAgentScope (turbo task): %v", err)
	}
	if !agentScopeTurbo.ApprovedByOperator || agentScopeTurbo.Source != db.DecidedByTurbo {
		t.Fatalf("turbo task AddAgentScope = %+v, want approved_by_operator=true source=%q", agentScopeTurbo, db.DecidedByTurbo)
	}

	// 4. Unlinked control task (no company_ids, default turbo=false) verifies company filtering excludes unlinked tasks.
	unlinkedResp := createTaskViaMCP(t, mcpSrv, pg, map[string]any{
		"name":        "mcp-unlinked-" + sfx,
		"description": "MCP unlinked control task",
		"goal":        goal,
	})
	if unlinkedResp.Turbo || unlinkedResp.TargetGate || len(unlinkedResp.CompanyIDs) != 0 {
		t.Fatalf("unlinked create response turbo=%v target_gate=%v company_ids=%v, want false/false/empty (raw=%s)",
			unlinkedResp.Turbo, unlinkedResp.TargetGate, unlinkedResp.CompanyIDs, unlinkedResp.Raw)
	}

	// 5. artex_list_tasks filtered by company_id returns both linked tasks and excludes the unlinked control task.
	listTasksOut := callMCPToolOK(t, mcpSrv, "artex_list_tasks", map[string]any{
		"company_id": strconv.FormatInt(companyID, 10),
	})
	var listed struct {
		Tasks []struct {
			ID string `json:"id"`
		} `json:"tasks"`
	}
	if err := json.Unmarshal([]byte(listTasksOut), &listed); err != nil {
		t.Fatalf("decode artex_list_tasks response: %v (raw=%s)", err, listTasksOut)
	}
	gotIDs := make([]string, 0, len(listed.Tasks))
	for _, item := range listed.Tasks {
		gotIDs = append(gotIDs, item.ID)
	}
	wantDefaultID := strconv.FormatInt(defaultResp.TaskID, 10)
	wantTurboID := strconv.FormatInt(turboResp.TaskID, 10)
	wantUnlinkedID := strconv.FormatInt(unlinkedResp.TaskID, 10)
	if !slices.Contains(gotIDs, wantDefaultID) || !slices.Contains(gotIDs, wantTurboID) {
		t.Fatalf("filtered artex_list_tasks ids = %v, want both %s and %s", gotIDs, wantDefaultID, wantTurboID)
	}
	if slices.Contains(gotIDs, wantUnlinkedID) {
		t.Fatalf("filtered artex_list_tasks ids = %v, unexpectedly included unlinked task %s", gotIDs, wantUnlinkedID)
	}

	// Unfiltered artex_list_tasks includes the unlinked control task as well.
	allTasksOut := callMCPToolOK(t, mcpSrv, "artex_list_tasks", map[string]any{})
	var allListed struct {
		Tasks []struct {
			ID string `json:"id"`
		} `json:"tasks"`
	}
	if err := json.Unmarshal([]byte(allTasksOut), &allListed); err != nil {
		t.Fatalf("decode unfiltered artex_list_tasks response: %v (raw=%s)", err, allTasksOut)
	}
	allIDs := make([]string, 0, len(allListed.Tasks))
	for _, item := range allListed.Tasks {
		allIDs = append(allIDs, item.ID)
	}
	if !slices.Contains(allIDs, wantUnlinkedID) {
		t.Fatalf("unfiltered artex_list_tasks ids = %v, want unlinked control task %s", allIDs, wantUnlinkedID)
	}

	// 6. Unknown filter/argument properties are rejected client-side and do not reach the server.
	if errText := callMCPToolErr(t, mcpSrv, "artex_list_tasks", map[string]any{"company": strconv.FormatInt(companyID, 10)}); !strings.Contains(errText, "unknown field") {
		t.Fatalf("unknown filter on artex_list_tasks = %q, want unknown field", errText)
	}
	if errText := callMCPToolErr(t, mcpSrv, "artex_list_companies", map[string]any{"company_id": strconv.FormatInt(companyID, 10)}); !strings.Contains(errText, "unknown field") {
		t.Fatalf("unknown arg on artex_list_companies = %q, want unknown field", errText)
	}
	if errText := callMCPToolErr(t, mcpSrv, "artex_create_task", map[string]any{
		"description": "should not be created",
		"goal":        goal,
		"company_id":  []int64{companyID},
	}); !strings.Contains(errText, "unknown field") {
		t.Fatalf("unknown arg on artex_create_task = %q, want unknown field", errText)
	}

	// 7. Unauthenticated client receives HTTP 401 on company listing, task listing, and task creation.
	unauthClient, err := newAPIClient(ts.URL, "")
	if err != nil {
		t.Fatalf("newAPIClient unauth: %v", err)
	}
	unauthSrv := newMCPServer(unauthClient)
	if errText := callMCPToolErr(t, unauthSrv, "artex_list_companies", map[string]any{}); !strings.Contains(errText, "HTTP 401") {
		t.Fatalf("unauthenticated artex_list_companies = %q, want HTTP 401", errText)
	}
	if errText := callMCPToolErr(t, unauthSrv, "artex_list_tasks", map[string]any{"company_id": strconv.FormatInt(companyID, 10)}); !strings.Contains(errText, "HTTP 401") {
		t.Fatalf("unauthenticated artex_list_tasks = %q, want HTTP 401", errText)
	}
	if errText := callMCPToolErr(t, unauthSrv, "artex_create_task", map[string]any{
		"description": "unauth create",
		"goal":        goal,
		"company_ids": []int64{companyID},
	}); !strings.Contains(errText, "HTTP 401") {
		t.Fatalf("unauthenticated artex_create_task = %q, want HTTP 401", errText)
	}
}

type createdTaskResp struct {
	ID         string  `json:"id"`
	TaskID     int64   `json:"-"`
	CompanyIDs []int64 `json:"company_ids"`
	TargetGate bool    `json:"target_gate"`
	Turbo      bool    `json:"turbo"`
	Raw        string  `json:"-"`
}

func createTaskViaMCP(t *testing.T, srv *mcpServer, pg *db.DB, args map[string]any) createdTaskResp {
	t.Helper()
	raw := callMCPToolOK(t, srv, "artex_create_task", args)
	var out createdTaskResp
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("decode artex_create_task response: %v (raw=%s)", err, raw)
	}
	id, err := strconv.ParseInt(out.ID, 10, 64)
	if err != nil || id <= 0 {
		t.Fatalf("invalid created task id %q (raw=%s)", out.ID, raw)
	}
	out.TaskID = id
	out.Raw = raw
	t.Cleanup(func() { _ = pg.DeleteTask(id) })
	return out
}

func countTurboChangedActivity(t *testing.T, pg *db.DB, expID int64) int {
	t.Helper()
	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND kind='turbo_changed'`, expID).Scan(&n); err != nil {
		t.Fatalf("count turbo_changed activity: %v", err)
	}
	return n
}

func verifyCompanyScopeRow(t *testing.T, pg *db.DB, taskID, companyID int64) {
	t.Helper()
	var source string
	var approved bool
	err := pg.QueryRow(
		`SELECT source, approved_by_operator FROM task_scope WHERE task_id=$1 AND kind='company' AND company_id=$2`,
		taskID, companyID,
	).Scan(&source, &approved)
	if err != nil {
		t.Fatalf("query company task_scope row for task=%d company=%d: %v", taskID, companyID, err)
	}
	if source != "manual" || !approved {
		t.Fatalf("company task_scope row = (source=%q, approved_by_operator=%v), want (\"manual\", true)", source, approved)
	}
	// Sanity check: company egress snapshot row exists for the linked company domain.
	entries, err := pg.CompanyEgressForTask(taskID, companyID)
	if err != nil {
		t.Fatalf("CompanyEgressForTask(%d, %d): %v", taskID, companyID, err)
	}
	if len(entries) == 0 {
		t.Fatalf("expected frozen company egress snapshot entries for task=%d company=%d, got none (%s)", taskID, companyID, fmt.Sprint(entries))
	}
}

// TestValidFindingStatusesMatchDB guards against drift (additions or removals)
// between the standalone MCP binary's validFindingStatuses slice and
// db.FindingStatuses() (the single source of truth used by db.ValidFindingStatus)
// without importing db into production main.go.
func TestValidFindingStatusesMatchDB(t *testing.T) {
	t.Parallel()
	want := db.FindingStatuses()
	if !slices.Equal(validFindingStatuses, want) {
		t.Fatalf("validFindingStatuses = %v, want %v", validFindingStatuses, want)
	}
	for _, s := range validFindingStatuses {
		if !db.ValidFindingStatus(s) {
			t.Errorf("db.ValidFindingStatus(%q) = false, want true", s)
		}
	}
	// Verify FindingStatuses returns a defensive copy that cannot mutate db validation.
	want[0] = "mutated_status"
	if !db.ValidFindingStatus(db.FindingPending) || db.ValidFindingStatus("mutated_status") {
		t.Fatal("mutating db.FindingStatuses() affected db.ValidFindingStatus")
	}
}

// End-to-end API + PostgreSQL test exercising artex_set_finding_status against
// the real ARTEX HTTP handler and database. Skipped when ARTEX_PG_DSN is unset.
func TestMCPSetFindingStatusPG(t *testing.T) {
	if strings.TrimSpace(os.Getenv("ARTEX_PG_DSN")) == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	t.Setenv("ARTEX_SANDBOX", "")

	mgr, err := server.NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("NewManager with ARTEX_PG_DSN set: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Close() })

	pg := mgr.PG()
	if pg == nil {
		t.Fatal("PG store is nil with ARTEX_PG_DSN set")
	}

	sfx := strconv.FormatInt(time.Now().UnixNano(), 36)
	const testPassword = "mcp-finding-status-test-password-1234"
	hash, err := bcrypt.GenerateFromPassword([]byte(testPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	testUser, err := pg.CreateUser(db.NewUser{
		Username:     "mcp-status-" + sfx,
		PasswordHash: string(hash),
	})
	if err != nil || testUser == nil {
		t.Fatalf("CreateUser: user=%v err=%v", testUser, err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM users WHERE id=$1`, testUser.ID) })

	// Pre-cancel ctx so background loops exit immediately without running task engines.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	apiSrv := server.New(ctx, mgr, t.TempDir(), t.TempDir(), t.TempDir())
	// Drain server goroutines before mgr.Close() closes the DB pool (LIFO cleanup).
	t.Cleanup(func() {
		drainCtx, drainCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer drainCancel()
		_ = apiSrv.Wait(drainCtx)
		apiSrv.FlushLLMHealth()
	})
	ts := httptest.NewServer(apiSrv.Handler())
	t.Cleanup(ts.Close)

	token := loginForTestToken(t, ts.URL, testUser.Username, testPassword)
	client, err := newAPIClient(ts.URL, token)
	if err != nil {
		t.Fatalf("newAPIClient: %v", err)
	}
	mcpSrv := newMCPServer(client)

	tk, err := pg.CreateTaskWithOptions("mcp-status-"+sfx, "verify finding status via MCP", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(tk.ID) })

	es := pg.Exploration(tk.ExplorationID)
	goalID, err := es.AddNode(db.KindGoal, map[string]any{"text": "prove finding " + sfx}, 0, "open", "goals", nil)
	if err != nil {
		t.Fatalf("AddNode goal: %v", err)
	}

	cleanupFinding := func(findingID int64) {
		t.Cleanup(func() {
			_, _ = pg.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, findingID)
			_, _ = pg.Exec(`DELETE FROM rsi_lessons WHERE id IN (SELECT lesson_id FROM rsi_lesson_evidence WHERE source_kind='finding' AND source_id=$1)`, findingID)
			_, _ = pg.DeleteFinding(findingID)
		})
	}

	bgCtx := context.Background()
	targetRec, err := es.RecordFinding(bgCtx, db.RecordFindingInput{
		TaskID:        tk.ID,
		ExplorationID: tk.ExplorationID,
		VulnClass:     "misconfiguration",
		Name:          "target finding " + sfx,
		Severity:      "low",
		Summary:       "target summary " + sfx,
		Worker:        "worker-1",
	})
	if err != nil {
		t.Fatalf("RecordFinding target: %v", err)
	}
	cleanupFinding(targetRec.FindingID)
	controlRec, err := es.RecordFinding(bgCtx, db.RecordFindingInput{
		TaskID:        tk.ID,
		ExplorationID: tk.ExplorationID,
		VulnClass:     "misconfiguration",
		Name:          "control finding " + sfx,
		Severity:      "low",
		Summary:       "control summary " + sfx,
		Worker:        "worker-1",
	})
	if err != nil {
		t.Fatalf("RecordFinding control: %v", err)
	}
	cleanupFinding(controlRec.FindingID)

	if err := es.Link(targetRec.NodeID, db.RelProves, goalID); err != nil {
		t.Fatalf("Link proves: %v", err)
	}
	if err := es.SetNodeState(goalID, "met"); err != nil {
		t.Fatalf("SetNodeState met: %v", err)
	}

	targetIDStr := strconv.FormatInt(targetRec.FindingID, 10)

	// 1. risk_accepted: persists to DB + node mirror, keeps goal met, leaves control untouched.
	respText := callMCPToolOK(t, mcpSrv, "artex_set_finding_status", map[string]any{
		"finding_id": targetIDStr,
		"status":     db.FindingRiskAccepted,
	})
	assertFindingDTOStatus(t, respText, targetRec.FindingID, db.FindingRiskAccepted)
	assertStoredFindingAndNodeStatus(t, pg, targetRec.FindingID, targetRec.NodeID, db.FindingRiskAccepted, db.FindingRiskAccepted)
	assertGoalNodeState(t, es, goalID, "met")
	assertStoredFindingAndNodeStatus(t, pg, controlRec.FindingID, controlRec.NodeID, db.FindingPending, "")

	// 2. fixed while goal is still met: persists to DB + node mirror, keeps goal met, leaves control untouched.
	respText = callMCPToolOK(t, mcpSrv, "artex_set_finding_status", map[string]any{
		"finding_id": targetIDStr,
		"status":     db.FindingFixed,
	})
	assertFindingDTOStatus(t, respText, targetRec.FindingID, db.FindingFixed)
	assertStoredFindingAndNodeStatus(t, pg, targetRec.FindingID, targetRec.NodeID, db.FindingFixed, db.FindingFixed)
	assertGoalNodeState(t, es, goalID, "met")
	assertStoredFindingAndNodeStatus(t, pg, controlRec.FindingID, controlRec.NodeID, db.FindingPending, "")

	// 3. Invalidating statuses (false_positive, duplicate, ignored) persist to DB + node mirror
	//    and reopen a met goal proved solely by this finding while leaving control untouched.
	for _, invalidating := range []string{db.FindingFalsePositive, db.FindingDuplicate, db.FindingIgnored} {
		if err := es.SetNodeState(goalID, "met"); err != nil {
			t.Fatalf("SetNodeState met before %s: %v", invalidating, err)
		}
		respText = callMCPToolOK(t, mcpSrv, "artex_set_finding_status", map[string]any{
			"finding_id": targetIDStr,
			"status":     invalidating,
		})
		assertFindingDTOStatus(t, respText, targetRec.FindingID, invalidating)
		assertStoredFindingAndNodeStatus(t, pg, targetRec.FindingID, targetRec.NodeID, invalidating, invalidating)
		assertGoalNodeState(t, es, goalID, "open")
		assertStoredFindingAndNodeStatus(t, pg, controlRec.FindingID, controlRec.NodeID, db.FindingPending, "")
	}

	// 4. Transition back to fixed so final stored state is distinct from the rejected probes below.
	respText = callMCPToolOK(t, mcpSrv, "artex_set_finding_status", map[string]any{
		"finding_id": targetIDStr,
		"status":     db.FindingFixed,
	})
	assertFindingDTOStatus(t, respText, targetRec.FindingID, db.FindingFixed)
	assertStoredFindingAndNodeStatus(t, pg, targetRec.FindingID, targetRec.NodeID, db.FindingFixed, db.FindingFixed)

	// 5. Missing finding ID returns isError:true with HTTP 404 and leaves target/control untouched.
	errText := callMCPToolErr(t, mcpSrv, "artex_set_finding_status", map[string]any{
		"finding_id": "999999999",
		"status":     db.FindingFixed,
	})
	if !strings.Contains(errText, "HTTP 404") {
		t.Fatalf("missing finding error = %q, want HTTP 404", errText)
	}

	// 6. Invalid status, unsupported extra fields, and case-variant keys are rejected client-side and do not mutate DB.
	errText = callMCPToolErr(t, mcpSrv, "artex_set_finding_status", map[string]any{
		"finding_id": targetIDStr,
		"status":     "not_a_status",
	})
	if !strings.Contains(errText, "invalid status") {
		t.Fatalf("invalid status error = %q, want invalid status", errText)
	}
	errText = callMCPToolErr(t, mcpSrv, "artex_set_finding_status", map[string]any{
		"finding_id": targetIDStr,
		"status":     db.FindingConfirmed,
		"note":       "unsupported field",
	})
	if !strings.Contains(errText, "unknown field") {
		t.Fatalf("extra field error = %q, want unknown field", errText)
	}
	errText = callMCPToolErr(t, mcpSrv, "artex_set_finding_status", map[string]any{
		"Finding_ID": targetIDStr,
		"Status":     db.FindingConfirmed,
	})
	if !strings.Contains(errText, "unknown field") {
		t.Fatalf("case-variant key error = %q, want unknown field", errText)
	}

	// 7. Unauthenticated MCP client receives HTTP 401 and cannot mutate finding status.
	unauthClient, err := newAPIClient(ts.URL, "")
	if err != nil {
		t.Fatalf("newAPIClient unauth: %v", err)
	}
	unauthSrv := newMCPServer(unauthClient)
	errText = callMCPToolErr(t, unauthSrv, "artex_set_finding_status", map[string]any{
		"finding_id": targetIDStr,
		"status":     db.FindingIgnored,
	})
	if !strings.Contains(errText, "HTTP 401") {
		t.Fatalf("unauthenticated error = %q, want HTTP 401", errText)
	}
	assertStoredFindingAndNodeStatus(t, pg, targetRec.FindingID, targetRec.NodeID, db.FindingFixed, db.FindingFixed)
	assertStoredFindingAndNodeStatus(t, pg, controlRec.FindingID, controlRec.NodeID, db.FindingPending, "")
}

func assertFindingDTOStatus(t *testing.T, raw string, wantID int64, wantStatus string) {
	t.Helper()
	var dto struct {
		ID        string `json:"id"`
		FindingID string `json:"finding_id"`
		Status    string `json:"status"`
	}
	if err := json.Unmarshal([]byte(raw), &dto); err != nil {
		t.Fatalf("decode finding response: %v (raw=%s)", err, raw)
	}
	wantIDStr := strconv.FormatInt(wantID, 10)
	if dto.FindingID != wantIDStr || dto.ID != wantIDStr {
		t.Fatalf("response id=%q finding_id=%q, want both %q (raw=%s)", dto.ID, dto.FindingID, wantIDStr, raw)
	}
	if dto.Status != wantStatus {
		t.Fatalf("response status = %q, want %q (raw=%s)", dto.Status, wantStatus, raw)
	}
}

func assertStoredFindingAndNodeStatus(t *testing.T, pg *db.DB, findingID, nodeID int64, wantStatus, wantNodeStatus string) {
	t.Helper()
	f, err := pg.GetFinding(findingID)
	if err != nil || f == nil {
		t.Fatalf("GetFinding(%d): f=%v err=%v", findingID, f, err)
	}
	if f.Status != wantStatus {
		t.Fatalf("findings[%d].status = %q, want %q", findingID, f.Status, wantStatus)
	}
	var payload []byte
	if err := pg.QueryRow(`SELECT payload FROM exploration_nodes WHERE id=$1`, nodeID).Scan(&payload); err != nil {
		t.Fatalf("query exploration_nodes[%d]: %v", nodeID, err)
	}
	var p map[string]any
	if err := json.Unmarshal(payload, &p); err != nil {
		t.Fatalf("unmarshal node payload: %v", err)
	}
	if got, _ := p["status"].(string); got != wantNodeStatus {
		t.Fatalf("exploration_nodes[%d].payload.status = %q, want %q (payload=%s)", nodeID, got, wantNodeStatus, payload)
	}
}

func assertGoalNodeState(t *testing.T, es *db.ExplorationStore, goalID int64, wantState string) {
	t.Helper()
	n, err := es.GetNode(goalID)
	if err != nil || n == nil {
		t.Fatalf("GetNode(%d): node=%v err=%v", goalID, n, err)
	}
	if n.State != wantState {
		t.Fatalf("goal %d state = %q, want %q", goalID, n.State, wantState)
	}
}

func TestValidPoCBundleFormatsMatchServer(t *testing.T) {
	t.Parallel()
	want := server.PoCBundleTextFormats()
	if !slices.Equal(validPoCBundleFormats, want) {
		t.Fatalf("validPoCBundleFormats = %v, want %v", validPoCBundleFormats, want)
	}
	for _, f := range validPoCBundleFormats {
		if !server.ValidPoCBundleFormat(f) {
			t.Errorf("server.ValidPoCBundleFormat(%q) = false, want true", f)
		}
	}
	if !server.ValidPoCBundleFormat("zip") || slices.Contains(validPoCBundleFormats, "zip") {
		t.Fatalf("zip must be server-valid yet excluded from MCP text formats: %v", validPoCBundleFormats)
	}
	// Verify PoCBundleTextFormats returns a defensive copy that cannot mutate server validation.
	want[0] = "mutated_format"
	if !server.ValidPoCBundleFormat("json") || server.ValidPoCBundleFormat("mutated_format") {
		t.Fatal("mutating server.PoCBundleTextFormats() affected server.ValidPoCBundleFormat")
	}
}

// End-to-end API + PostgreSQL test exercising artex_get_finding and
// artex_get_finding_poc_bundle against the real ARTEX HTTP handlers and database.
// Skipped when ARTEX_PG_DSN is unset.
func TestMCPFindingGetAndPoCBundlePG(t *testing.T) {
	if strings.TrimSpace(os.Getenv("ARTEX_PG_DSN")) == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	t.Setenv("ARTEX_SANDBOX", "")

	mgr, err := server.NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("NewManager with ARTEX_PG_DSN set: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Close() })

	pg := mgr.PG()
	if pg == nil {
		t.Fatal("PG store is nil with ARTEX_PG_DSN set")
	}

	sfx := strconv.FormatInt(time.Now().UnixNano(), 36)
	const testPassword = "mcp-finding-poc-test-password-1234"
	hash, err := bcrypt.GenerateFromPassword([]byte(testPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	testUser, err := pg.CreateUser(db.NewUser{
		Username:     "mcp-poc-" + sfx,
		PasswordHash: string(hash),
	})
	if err != nil || testUser == nil {
		t.Fatalf("CreateUser: user=%v err=%v", testUser, err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM users WHERE id=$1`, testUser.ID) })

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	apiSrv := server.New(ctx, mgr, t.TempDir(), t.TempDir(), t.TempDir())
	t.Cleanup(func() {
		drainCtx, drainCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer drainCancel()
		_ = apiSrv.Wait(drainCtx)
		apiSrv.FlushLLMHealth()
	})
	ts := httptest.NewServer(apiSrv.Handler())
	t.Cleanup(ts.Close)

	token := loginForTestToken(t, ts.URL, testUser.Username, testPassword)
	client, err := newAPIClient(ts.URL, token)
	if err != nil {
		t.Fatalf("newAPIClient: %v", err)
	}
	mcpSrv := newMCPServer(client)

	tk1, err := mgr.CreateTaskWithOptions("mcp-poc-a-"+sfx, "verify poc bundle task 1", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions tk1: %v", err)
	}
	t.Cleanup(func() { _, _ = mgr.DeleteTask(tk1.ID, server.DeleteTaskOptions{}) })

	tk2, err := mgr.CreateTaskWithOptions("mcp-poc-b-"+sfx, "verify poc bundle task 2", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions tk2: %v", err)
	}
	t.Cleanup(func() { _, _ = mgr.DeleteTask(tk2.ID, server.DeleteTaskOptions{}) })

	tk1NumID, err := strconv.ParseInt(tk1.ID, 10, 64)
	if err != nil {
		t.Fatalf("ParseInt tk1.ID (%q): %v", tk1.ID, err)
	}
	rec, err := pg.Exploration(tk1.ExpID).RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID:        tk1NumID,
		ExplorationID: tk1.ExpID,
		VulnClass:     "misconfiguration",
		Name:          "poc finding " + sfx,
		Severity:      "medium",
		Summary:       "poc summary " + sfx,
		Worker:        "worker-1",
	})
	if err != nil {
		t.Fatalf("RecordFinding: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, rec.FindingID)
		_, _ = pg.DeleteFinding(rec.FindingID)
	})

	findingIDStr := strconv.FormatInt(rec.FindingID, 10)
	tk1IDStr := tk1.ID
	tk2IDStr := tk2.ID

	// 1. artex_get_finding returns the finding DTO directly and with matching context_task.
	out := callMCPToolOK(t, mcpSrv, "artex_get_finding", map[string]any{"finding_id": findingIDStr})
	assertFindingDTOStatus(t, out, rec.FindingID, db.FindingPending)

	out = callMCPToolOK(t, mcpSrv, "artex_get_finding", map[string]any{
		"finding_id":   findingIDStr,
		"context_task": tk1IDStr,
	})
	assertFindingDTOStatus(t, out, rec.FindingID, db.FindingPending)
	var ctxDTO struct {
		Inherited bool `json:"inherited"`
	}
	if err := json.Unmarshal([]byte(out), &ctxDTO); err != nil {
		t.Fatalf("decode context_task finding DTO: %v", err)
	}
	if ctxDTO.Inherited {
		t.Fatalf("expected inherited=false for finding in its own task, got true (%s)", out)
	}

	// 2. Unrelated context_task or unknown finding_id returns HTTP 404.
	if errText := callMCPToolErr(t, mcpSrv, "artex_get_finding", map[string]any{
		"finding_id":   findingIDStr,
		"context_task": tk2IDStr,
	}); !strings.Contains(errText, "HTTP 404") {
		t.Fatalf("unrelated context_task error = %q, want HTTP 404", errText)
	}
	if errText := callMCPToolErr(t, mcpSrv, "artex_get_finding", map[string]any{
		"finding_id": "999999999",
	}); !strings.Contains(errText, "HTTP 404") {
		t.Fatalf("missing finding error = %q, want HTTP 404", errText)
	}

	// 3. artex_get_finding_poc_bundle returns json, python, and shell formats, and enforces context_task.
	pocJSON := callMCPToolOK(t, mcpSrv, "artex_get_finding_poc_bundle", map[string]any{
		"finding_id":   findingIDStr,
		"context_task": tk1IDStr,
	})
	var pocResp struct {
		Bundle struct {
			Schema       string `json:"schema"`
			FindingID    int64  `json:"finding_id"`
			Completeness string `json:"completeness"`
		} `json:"bundle"`
		ReproPY string `json:"repro_py"`
		ReproSH string `json:"repro_sh"`
	}
	if err := json.Unmarshal([]byte(pocJSON), &pocResp); err != nil {
		t.Fatalf("decode poc-bundle JSON: %v (raw=%s)", err, pocJSON)
	}
	if pocResp.Bundle.Schema != "artex.poc_bundle.v1" || pocResp.Bundle.FindingID != rec.FindingID || pocResp.Bundle.Completeness != "narrative_only" {
		t.Fatalf("unexpected poc bundle metadata: %+v", pocResp.Bundle)
	}
	if !strings.Contains(pocResp.ReproPY, "python3") || !strings.Contains(pocResp.ReproSH, "#!/") {
		t.Fatalf("expected repro_py and repro_sh scripts in JSON response")
	}

	pyOut := callMCPToolOK(t, mcpSrv, "artex_get_finding_poc_bundle", map[string]any{
		"finding_id": findingIDStr,
		"format":     "python",
	})
	if !strings.Contains(pyOut, "python3") {
		t.Fatalf("unexpected python output: %q", pyOut)
	}
	shOut := callMCPToolOK(t, mcpSrv, "artex_get_finding_poc_bundle", map[string]any{
		"finding_id": findingIDStr,
		"format":     "shell",
	})
	if !strings.Contains(shOut, "#!/") {
		t.Fatalf("unexpected shell output: %q", shOut)
	}

	if errText := callMCPToolErr(t, mcpSrv, "artex_get_finding_poc_bundle", map[string]any{
		"finding_id":   findingIDStr,
		"context_task": tk2IDStr,
	}); !strings.Contains(errText, "HTTP 404") {
		t.Fatalf("unrelated poc context_task error = %q, want HTTP 404", errText)
	}
	if errText := callMCPToolErr(t, mcpSrv, "artex_get_finding_poc_bundle", map[string]any{
		"finding_id": findingIDStr,
		"format":     "zip",
	}); !strings.Contains(errText, "invalid format") {
		t.Fatalf("zip format error = %q, want invalid format", errText)
	}

	// 4. Unauthenticated MCP client receives HTTP 401.
	unauthClient, err := newAPIClient(ts.URL, "")
	if err != nil {
		t.Fatalf("newAPIClient unauth: %v", err)
	}
	unauthSrv := newMCPServer(unauthClient)
	if errText := callMCPToolErr(t, unauthSrv, "artex_get_finding", map[string]any{
		"finding_id": findingIDStr,
	}); !strings.Contains(errText, "HTTP 401") {
		t.Fatalf("unauthenticated artex_get_finding error = %q, want HTTP 401", errText)
	}
	if errText := callMCPToolErr(t, unauthSrv, "artex_get_finding_poc_bundle", map[string]any{
		"finding_id": findingIDStr,
	}); !strings.Contains(errText, "HTTP 401") {
		t.Fatalf("unauthenticated error = %q, want HTTP 401", errText)
	}
}
