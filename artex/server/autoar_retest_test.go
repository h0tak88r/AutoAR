package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/llm"
)

// retestOf creates a hunt with a finding and a retest of it. It returns the id of
// the hunt and the retest's conversation.
func (g *gateServer) retestOf(t *testing.T) (int64, *db.Conversation) {
	t.Helper()
	on := true
	n := taskRef(t, g.newTask(t, db.TaskCreateOptions{TargetGate: &on})).TaskID
	fid, err := g.m.pg.AddFinding(n, 0, "idor", "another account's order", "high", "", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, conv, _, err := g.m.pg.CreateFindingRetest(t.Context(), fid, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.m.pg.DeleteConversation(conv.ID); _, _ = g.m.pg.DeleteFinding(fid) })
	return n, conv
}

// chatTool calls one tool of the conversation's agent, as its chat has it.
func chatTool(t *testing.T, conv *db.Conversation, name, input string) (string, bool) {
	t.Helper()
	ctx := intercept.WithConvID(t.Context(), conv.ID)
	tools, _, cleanup := agent.AugmentTools(ctx, conv.AgentKey, nil)
	defer cleanup()
	for _, tool := range tools {
		if tool.Name() == name {
			return callTool(t, tool, ctx, input, nil)
		}
	}
	return conv.AgentKey + " has no tool " + name, true
}

// A retest has the test accounts and sign-ins of the hunt that found the bug, and
// saves a new sign-in for the next one, as a worker of that hunt does.
func TestRetestHasTheAccountsOfItsHunt(t *testing.T) {
	g := newGateServer(t)
	hunt, conv := g.retestOf(t)
	pg := g.m.pg
	for _, c := range []db.TaskCredentialInput{
		{Domain: "shop.acme.test", Username: "alice@acme.test", Password: "al-1", Source: "user", Note: "attacker"},
		{Domain: "shop.acme.test", Username: "session:alice@acme.test", Password: "tok-old", Source: "agent", Note: "Authorization: Bearer"},
	} {
		if _, err := pg.UpsertTaskCredential(hunt, c); err != nil {
			t.Fatal(err)
		}
	}
	if got, failed := chatTool(t, conv, "list_task_credentials", `{}`); failed || !strings.Contains(got, `"al-1"`) || !strings.Contains(got, `"session:alice@acme.test"`) || !strings.Contains(got, `"tok-old"`) {
		t.Errorf("list: failed=%v %s", failed, got)
	}
	if got, failed := chatTool(t, conv, "save_task_credential", `{"domain":"shop.acme.test","username":"session:alice@acme.test","password":"tok-new"}`); failed {
		t.Errorf("save: %s", got)
	}
	creds, err := pg.TaskCredentials(hunt)
	if err != nil || len(creds) != 2 || creds[1].Password != "tok-new" || creds[1].Note != "Authorization: Bearer" {
		t.Errorf("the hunt's accounts afterwards: %+v %v", creds, err)
	}

	// No other chat has them.
	chat, err := pg.CreateConversation(db.FindingRetestAgentKey, "no retest", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteConversation(chat.ID) })
	if got, failed := chatTool(t, chat, "list_task_credentials", `{}`); !failed || strings.Contains(got, "al-1") || !strings.Contains(got, "hunt") {
		t.Errorf("a chat that retests nothing: failed=%v %s", failed, got)
	}
	// They go with the hunt.
	if err := pg.DeleteTask(hunt); err != nil {
		t.Fatal(err)
	}
	if got, failed := chatTool(t, conv, "list_task_credentials", `{}`); !failed || strings.Contains(got, "al-1") {
		t.Errorf("after the hunt was deleted: failed=%v %s", failed, got)
	}
	if got := g.s.retestAccounts(intercept.WithConvID(t.Context(), conv.ID)); got != "" {
		t.Errorf("accounts after the hunt was deleted: %s", got)
	}
}

// The model reads the accounts in its first message, as a worker does. The answer of
// a tool is kept as an activity, so no password is in one.
func TestRetestReadsTheAccountsInItsFirstMessage(t *testing.T) {
	g := newGateServer(t)
	hunt, conv := g.retestOf(t)
	for _, c := range []db.TaskCredentialInput{
		{Domain: "shop.acme.test", Username: "alice@acme.test", Password: "al-pw-1", Source: "user"},
		{Domain: "shop.acme.test", Username: "session:alice@acme.test", Password: "tok-old-1", Source: "agent"},
	} {
		if _, err := g.m.pg.UpsertTaskCredential(hunt, c); err != nil {
			t.Fatal(err)
		}
	}
	var asked []string
	setRetestProvider(g.s, retestProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		raw, _ := json.Marshal(req.Messages)
		if asked = append(asked, string(raw)); len(asked) == 1 {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "c1", Name: "get_finding_retest_context", Input: json.RawMessage(`{}`)}}}, "tool_use", llm.Usage{}, nil
		}
		return llm.Message{}, "", llm.Usage{}, errors.New("enough")
	}})
	ctx, cancel := context.WithCancelCause(intercept.WithConvID(t.Context(), conv.ID))
	g.s.runConversationTurn(ctx, cancel, conv, "Please retest", g.s.convBusyKey(conv.ID))
	if len(asked) < 2 || !strings.Contains(asked[0], "al-pw-1") || !strings.Contains(asked[0], "session:alice@acme.test") || !strings.Contains(asked[0], "tok-old-1") {
		t.Errorf("first message to the model (%d calls): %.1500s", len(asked), append(asked, "")[0])
	}
	var steps, shown int
	if err := g.m.pg.QueryRow(`SELECT count(*), count(*) FILTER (WHERE concat(summary,detail) ~ 'al-pw-1|tok-old-1') FROM conversation_activities WHERE conversation_id=$1`, conv.ID).Scan(&steps, &shown); err != nil || steps < 3 || shown != 0 {
		t.Errorf("%d of %d activities hold a password (%v)", shown, steps, err)
	}
}

// What a retest did shows a member no password that the hunt's own pages hide.
func TestRetestMessagesHideTheHuntsPasswords(t *testing.T) {
	g := newGateServer(t)
	g.s.autoar = testAutoARMode("")
	hunt, conv := g.retestOf(t)
	secret := fmt.Sprintf("q%03d", time.Now().UnixMicro()%1000) // short ones are hidden in their own hunt only
	if _, err := g.m.pg.UpsertTaskCredential(hunt, db.TaskCredentialInput{Domain: "shop.acme.test", Username: "alice", Password: secret, Source: "user"}); err != nil {
		t.Fatal(err)
	}
	step, err := g.m.pg.AppendConvActivity(conv.ID, db.Activity{Kind: "tool_use", Tool: "Bash", Summary: "curl -d pw=" + secret, Detail: "curl -d pw=" + secret})
	if err != nil {
		t.Fatal(err)
	}
	ask, err := g.m.pg.CreateInterceptPending(0, conv.ID, "", conv.AgentKey, "Bash", []byte(`{"command":"curl -d pw=`+secret+`"}`), "a rule asks", nil)
	if err != nil {
		t.Fatal(err)
	}
	base := "/api/conversations/" + strconv.FormatInt(conv.ID, 10) + "/messages"
	for _, path := range []string{base, base + "?since=0", base + "/" + strconv.FormatInt(step, 10),
		"/api/intercept/pending/" + strconv.FormatInt(ask, 10), "/api/intercept/history/" + strconv.FormatInt(ask, 10)} {
		for role, want := range map[string]bool{"admin": true, "member": false} {
			w := httptest.NewRecorder()
			g.s.Handler().ServeHTTP(w, signAs(httptest.NewRequest("GET", path, nil).WithContext(context.Background()), "bob", role, time.Now()))
			if got := strings.Contains(w.Body.String(), secret); w.Code != 200 || got != want {
				t.Errorf("%s %s: %d, password shown = %v, want %v: %.300s", role, path, w.Code, got, want, w.Body)
			}
		}
	}
}

// When a retest is over, nobody waits for what it asked a person to approve.
func TestEndedRetestLeavesNoRequestOpen(t *testing.T) {
	s, fid := newRetestServer(t)
	s.m.interceptor = intercept.New(s.m.pg)
	asked := make(chan int64, 1)
	setRetestProvider(s, retestProvider{complete: func(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		asked <- openTargetRow(t, s.m.pg, db.TargetScopeRef{ConversationID: intercept.ConvIDFromContext(ctx)}, "shop.acme.test", "203.0.113.7")
		return llm.Message{}, "", llm.Usage{}, errors.New("no model answers")
	}})
	if w := retestRequest(s.startFindingRetest, "POST", fid, `{}`); w.Code != 202 {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	id := <-asked
	waitRetestIdle(t, s)
	row, err := s.m.pg.GetInterceptDetail(id)
	if err != nil || row == nil || row.Status != "denied" || row.DecidedBy != "system" || !strings.Contains(row.Audit.DecisionReason, "retest") {
		t.Fatalf("the request of an ended retest: %+v %v", row, err)
	}
}

// The pages say what a running retest waits for: the host, or the tool a rule asks about.
func TestRetestSaysWhatItWaitsFor(t *testing.T) {
	s, fid := newRetestServer(t)
	pg := s.m.pg
	r, conv, _, err := pg.CreateFindingRetest(t.Context(), fid, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.StartFindingRetest(t.Context(), r.ID); err != nil {
		t.Fatal(err)
	}
	waits := func(want string) {
		t.Helper()
		for name, body := range map[string]string{
			"this finding": retestRequest(s.listFindingRetests, "GET", fid, "").Body.String(),
			"all running":  retestRequest(s.listActiveFindingRetests, "GET", 0, "").Body.String(),
		} {
			if got := strings.Contains(body, `"waits_for"`); got != (want != "") || !strings.Contains(body, want) {
				t.Errorf("%s: want %s in %s", name, want, body)
			}
		}
	}
	waits("")
	openTargetRow(t, pg, db.TargetScopeRef{ConversationID: conv.ID}, "shop.acme.test", "203.0.113.7")
	if _, err := pg.CreateInterceptPending(0, conv.ID, "", conv.AgentKey, "Bash", []byte(`{"command":"curl -d pw=s3cret"}`), "a rule asks", nil); err != nil {
		t.Fatal(err)
	}
	waits(`"waits_for":["shop.acme.test:443","the tool Bash"]`)
	if err := pg.CloseRetestRequests(conv.ID); err != nil {
		t.Fatal(err)
	}
	waits("")
}

// A retest changes an account of its hunt only when no worker does, and the other way
// round. It gives everything back when its turn ends, also when it is stopped.
func TestRetestTakesTurnsWithItsHunt(t *testing.T) {
	g := newGateServer(t)
	intercept.SetHuntLeases(true)
	t.Cleanup(func() { intercept.SetHuntLeases(false) })
	hunt, conv := g.retestOf(t)
	id := strconv.FormatInt(hunt, 10)
	for _, login := range []string{"maya@acme.test", "tomas@acme.test"} {
		if _, err := g.m.pg.UpsertTaskCredential(hunt, db.TaskCredentialInput{Domain: "shop.acme.test", Username: login, Password: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	sg := g.s.engine.statefulGuardForTask()
	sg.RecordBaseline(id, "shop.acme.test")
	change := func(ctx context.Context) error {
		short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		return intercept.CheckStatefulTool(short, "Bash", json.RawMessage(`{"command":"curl -X POST https://shop.acme.test/api/me -d name=x"}`), "", "")
	}
	worker := func(intent int64, text string) context.Context {
		return g.s.engine.withHuntAccounts(intercept.WithStatefulActor(intercept.WithStatefulGuard(t.Context(), sg), id, intent), id, text)
	}
	if err := change(worker(1, "as maya change the name")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancelCause(intercept.WithConvID(t.Context(), conv.ID))
	var held, free, blocked error
	setRetestProvider(g.s, retestProvider{complete: func(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		held = change(ctx)
		sg.ReleaseIntent(id, 1)
		free = change(ctx)
		blocked = change(worker(2, "as tomas change the name"))
		if st := sg.LeaseStatuses(id, ""); len(st) != 2 || !st[0].Retest || st[0].HolderIntentID != 0 {
			t.Errorf("the planner reads of the retest: %+v", st)
		}
		cancel(agent.AbortChatStoppedByUser)
		return llm.Message{}, "", llm.Usage{}, ctx.Err()
	}})
	g.s.runConversationTurn(ctx, cancel, conv, "Please retest", g.s.convBusyKey(conv.ID))
	if held == nil || !strings.Contains(held.Error(), "held by intent #1") {
		t.Errorf("the retest changes maya while a worker does: %v", held)
	}
	if free != nil {
		t.Errorf("the retest gets no turn on a free account: %v", free)
	}
	if blocked == nil || !strings.Contains(blocked.Error(), "a retest of a finding") {
		t.Errorf("a worker changes tomas while the retest does: %v", blocked)
	}
	if st := sg.LeaseStatuses(id, ""); len(st) != 0 {
		t.Errorf("a stopped retest still holds %+v", st)
	}
	if err := change(worker(2, "as tomas change the name")); err != nil {
		t.Errorf("after the retest: %v", err)
	}
	var status string
	if err := g.m.pg.QueryRow(`SELECT status FROM finding_retests WHERE conversation_id=$1`, conv.ID).Scan(&status); err != nil || status != "stopped" {
		t.Errorf("status %q %v", status, err)
	}
}
