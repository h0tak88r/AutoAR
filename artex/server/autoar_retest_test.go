package server

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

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
