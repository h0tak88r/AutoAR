package server

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
	"github.com/Autumn-27/norma/llm"
)

const (
	replayLanding = "https://evil.example/landing"
	replayQuotes  = `,"poe_level":3,"evidence_quotes":["Location: https://evil.example/landing"]`
)

// replayTarget redirects to the value of next and keeps what it was asked.
type replayTarget struct {
	*httptest.Server
	mu     sync.Mutex
	asked  []string
	answer func(n int, w http.ResponseWriter, r *http.Request) // nil redirects
}

func (rt *replayTarget) requests() []string {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return slices.Clone(rt.asked)
}

func newReplayTarget(t *testing.T) *replayTarget {
	t.Helper()
	rt := &replayTarget{}
	rt.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rt.mu.Lock()
		rt.asked = append(rt.asked, r.Method+" "+r.URL.RequestURI()+" "+r.UserAgent())
		n, answer := len(rt.asked), rt.answer
		rt.mu.Unlock()
		if answer != nil {
			answer(n, w, r)
			return
		}
		w.Header().Set("Location", r.URL.Query().Get("next"))
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(rt.Close)
	return rt
}

type replayFixture struct {
	s      *Server
	f      *db.RecordedFinding
	tid    int64
	target *replayTarget
	model  *atomic.Int32
	header string // one more header line of the recorded requests
}

// newReplayFixture is a high open redirect in the scope of its task, with one
// bound baseline and one bound proof. A model call, if there is one, finds the
// retest as a session finds it that starts without a replay.
func newReplayFixture(t *testing.T) *replayFixture {
	t.Helper()
	fx := &replayFixture{target: newReplayTarget(t), model: &atomic.Int32{}}
	fx.s, fx.f = cleanRoomFixture(t, func(s *Server, call int32, _ llm.CompletionRequest) (string, string) {
		fx.model.Add(1)
		if call == 1 {
			var status, verdict, summary, note string
			var steps int
			if err := s.m.pg.QueryRow(`SELECT r.status,r.verdict,r.summary,f.verification_note,(SELECT count(*) FROM conversation_activities a WHERE a.conversation_id=r.conversation_id AND a.summary LIKE '%without a model%')
				FROM finding_retests r JOIN findings f ON f.id=r.finding_id WHERE f.id=$1`, fx.f.FindingID).Scan(&status, &verdict, &summary, &note, &steps); err != nil {
				t.Error(err)
			}
			if status != "running" || verdict != "" || summary != "" || steps != 0 || !strings.HasPrefix(note, "clean-room re-verification requested") {
				t.Errorf("the replay left something behind: %s %q %q %q %d", status, verdict, summary, note, steps)
			}
		}
		return "", ""
	})
	fx.tid = findingTaskID(t, fx.s, fx.f.FindingID)
	fx.exec(t, `UPDATE findings SET vulnclass='open_redirect',name='Open redirect in next' WHERE id=$1`, fx.f.FindingID)
	fx.exec(t, `DELETE FROM finding_traffic_bindings WHERE finding_id=$1`, fx.f.FindingID)
	fx.exec(t, `INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1, 'ip', '127.0.0.1/32', 'manual', true)`, fx.tid)
	fx.bind(t, "base", "baseline", "GET", "/go?next=/home", 302, "Location: /home", "")
	fx.bind(t, "proof", "proof", "GET", "/go?next="+replayLanding, 302, "Location: "+replayLanding, "")
	return fx
}

func (fx *replayFixture) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := fx.s.m.pg.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

// bind records an exchange with the target and binds it to the finding.
func (fx *replayFixture) bind(t *testing.T, id, role, method, path string, status int, header, body string) {
	t.Helper()
	host := strings.TrimPrefix(fx.target.URL, "http://")
	if _, err := fx.s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id) VALUES(?,?,'127.0.0.1',?,'/go',?,?,'text/html',0,?,'',?)`,
		id, time.Now().Unix(), method, fx.target.URL+path, status, len(body), strconv.FormatInt(fx.tid, 10)); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.s.m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,?,?,?,?)`, id,
		method+" "+path+" HTTP/1.1\nHost: "+host+"\nUser-Agent: topsecret"+fx.header, fmt.Sprintf("HTTP/1.1 %d X\n%s", status, header), []byte{}, []byte(body)); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.s.evidenceStore().Bind(t.Context(), fx.f.FindingID, []db.TrafficRef{{TrafficID: id, Role: role}}); err != nil {
		t.Fatal(err)
	}
}

// openNetworkOnly replaces the scope by an allow rule. It opens the network to the
// host and leaves the approval of the host to the target gate.
func (fx *replayFixture) openNetworkOnly(t *testing.T) {
	t.Helper()
	fx.exec(t, `DELETE FROM task_scope WHERE task_id=$1`, fx.tid)
	fx.exec(t, `INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note) VALUES ($1, true, 'allow', 'exact_ip', '127.0.0.1', 'test')`, fx.tid)
}

func (fx *replayFixture) report(t *testing.T, extra string) {
	t.Helper()
	if msg, isErr := updateReport(t, fx.s, fx.f.NodeID, extra); isErr || !strings.Contains(msg, "clean-room re-verification requested") {
		t.Fatalf("report: %t %q", isErr, msg)
	}
}

// replays counts what the replay recorded. The store keeps an exchange without a
// complete answer without its owner.
func (fx *replayFixture) replays(t *testing.T) (n int) {
	t.Helper()
	if err := fx.s.m.traffic.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE task_id LIKE 'cleanroom-replay-%' OR incomplete=1`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// ranModel checks that the session decided, and that it did not confirm.
func (fx *replayFixture) ranModel(t *testing.T, sent int) {
	t.Helper()
	fx.s.conversationWG.Wait()
	if n := fx.model.Load(); n == 0 {
		t.Error("no session ran")
	}
	if got := fx.target.requests(); len(got) != sent {
		t.Errorf("requests %q, want %d", got, sent)
	}
	if status, _, note, _ := storedVerification(t, fx.s, fx.f.FindingID); status != db.VerificationUnverified || !strings.Contains(note, "did not confirm") {
		t.Errorf("stored: %s %q", status, note)
	}
}

func TestCleanRoomReplayConfirmsWithoutAModel(t *testing.T) {
	fx := newReplayFixture(t)
	s := fx.s
	task, _ := s.m.Task(strconv.FormatInt(fx.tid, 10))
	task.targetGate.Store(true) // the scope of the task covers the target
	// Both places of the sessions are taken: the replay waits for none.
	cleanRoomSlots <- struct{}{}
	cleanRoomSlots <- struct{}{}
	fx.report(t, replayQuotes)
	done := make(chan struct{})
	go func() { s.conversationWG.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Error("the retest waits for a place of the sessions")
	}
	<-cleanRoomSlots
	<-cleanRoomSlots
	<-done
	waitRetestIdle(t, s)

	s.chatMu.Lock()
	if len(s.chatBusy) != 0 || len(s.chatCancel) != 0 {
		t.Errorf("the conversation is still held: %v, %d cancels", s.chatBusy, len(s.chatCancel))
	}
	s.chatMu.Unlock()
	if n := fx.model.Load(); n != 0 {
		t.Errorf("%d model calls", n)
	}
	want := []string{"GET /go?next=/home topsecret", "GET /go?next=" + replayLanding + " topsecret", "GET /go?next=/home topsecret"}
	if got := fx.target.requests(); !slices.Equal(got, want) {
		t.Errorf("requests %q", got)
	}
	status, poe, note, _ := storedVerification(t, s, fx.f.FindingID)
	if status != db.VerificationVerified || poe != 3 || !strings.HasPrefix(note, "confirmed by clean-room retest #") || !strings.HasSuffix(note, "(deterministic HTTP replay, no model)") {
		t.Fatalf("stored: %s L%d %q", status, poe, note)
	}
	runs, err := s.m.pg.CleanRoomRuns(t.Context(), fx.f.FindingID)
	if err != nil || len(runs) != 1 || runs[0].Status != "completed" || runs[0].Record.Outcome != db.CleanRoomPassed {
		t.Fatalf("runs %+v %v", runs, err)
	}
	var convID, steps int64
	var verdict, evidence, detail string
	if err := s.m.pg.QueryRow(`SELECT conversation_id,verdict,evidence FROM finding_retests WHERE id=$1`, runs[0].RetestID).Scan(&convID, &verdict, &evidence); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*),max(detail) FROM conversation_activities WHERE conversation_id=$1 AND kind='text'`, convID).Scan(&steps, &detail); err != nil || steps != 1 {
		t.Errorf("%d activities %v", steps, err)
	}
	var touched bool
	if err := s.m.pg.QueryRow(`SELECT updated_at>=(SELECT max(created_at) FROM conversation_activities WHERE conversation_id=c.id) FROM conversations c WHERE id=$1`, convID).Scan(&touched); err != nil || !touched {
		t.Errorf("the conversation keeps its old time: %v", err)
	}
	for _, text := range []string{evidence, detail} {
		if strings.Contains(text, "topsecret") || !strings.Contains(text, "- proof: exchange proof sent again as ") || !strings.Contains(text, "status 302 (recorded 302)") ||
			!strings.Contains(text, "- `Location: "+replayLanding+"`\n") || strings.Count(text, "- baseline: exchange base sent again as ") != 2 {
			t.Errorf("text %q", text)
		}
	}
	// The requests are recorded, belong to no session and to no task, and are not
	// evidence of the finding.
	if fx.replays(t) != 3 || verdict != "reproduced" {
		t.Errorf("%d replays recorded, verdict %q", fx.replays(t), verdict)
	}
	if sent, err := s.m.traffic.ReplayCaptured(t.Context(), "GET", fx.target.URL+"/go", fmt.Sprintf("retest-%d", convID), time.Now().Add(-time.Hour)); sent || err != nil {
		t.Errorf("the replay counts as a request of a session: %t %v", sent, err)
	}
	if list, err := s.m.pg.GetFindingTraffic(t.Context(), fx.f.FindingID); err != nil || len(list.Bindings) != 2 {
		t.Errorf("bindings %+v %v", list, err)
	}
	if got, err := s.m.pg.GetFinding(fx.f.FindingID); err != nil || got.Status != db.FindingPending {
		t.Errorf("the handling status changed: %+v %v", got, err)
	}
	// A verified finding is not sent again by its next report.
	if msg, _ := updateReport(t, s, fx.f.NodeID, replayQuotes); !strings.Contains(msg, "verification: verified") || len(fx.target.requests()) != 3 {
		t.Errorf("second report: %q", msg)
	}
}

// Every doubt leaves the retest to the session, which finds it untouched.
func TestCleanRoomReplayLeavesDoubtToTheSession(t *testing.T) {
	redirect := func(to string) func(int, http.ResponseWriter, *http.Request) {
		return func(_ int, w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", to)
			w.WriteHeader(http.StatusFound)
		}
	}
	block := func(pattern string) func(*testing.T, *replayFixture) {
		return func(t *testing.T, fx *replayFixture) {
			rule, err := fx.s.m.pg.CreateAssetInterceptRule("exact_url", fx.target.URL+pattern, "", true)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = fx.s.m.pg.DeleteAssetInterceptRule(rule.ID) })
		}
	}
	for name, tc := range map[string]struct {
		change func(t *testing.T, fx *replayFixture)
		sent   int
	}{
		"no baseline": {func(t *testing.T, fx *replayFixture) {
			fx.exec(t, `DELETE FROM finding_traffic_bindings WHERE finding_id=$1 AND role='baseline'`, fx.f.FindingID)
		}, 0},
		"a proof that writes": {func(t *testing.T, fx *replayFixture) {
			fx.bind(t, "post", "verification", "POST", "/go", 302, "Location: "+replayLanding, "")
		}, 0},
		"class that is not judged": {func(t *testing.T, fx *replayFixture) {
			fx.exec(t, `UPDATE findings SET vulnclass='sql injection',name='Injection' WHERE id=$1`, fx.f.FindingID)
		}, 0},
		"claim about time": {func(t *testing.T, fx *replayFixture) {
			fx.exec(t, `UPDATE findings SET vulnclass='race_condition' WHERE id=$1`, fx.f.FindingID)
		}, 0},
		"script in a page": {func(t *testing.T, fx *replayFixture) {
			fx.exec(t, `UPDATE findings SET summary='open redirect that ends in xss' WHERE id=$1`, fx.f.FindingID)
		}, 0},
		"out of scope": {func(t *testing.T, fx *replayFixture) {
			fx.exec(t, `DELETE FROM task_scope WHERE task_id=$1`, fx.tid)
		}, 0},
		"approval pending": {func(t *testing.T, fx *replayFixture) {
			task, _ := fx.s.m.Task(strconv.FormatInt(fx.tid, 10))
			fx.openNetworkOnly(t)
			task.targetGate.Store(true)
		}, 0},
		"block rule on the baseline": {block("/go?next=/home"), 0},
		"block rule on the proof":    {block("/go?next=" + replayLanding), 1},
		"changed prohibition": {func(t *testing.T, fx *replayFixture) {
			task, _ := fx.s.m.Task(strconv.FormatInt(fx.tid, 10))
			if _, err := task.Store.AddConstraint("deny", "do not call /go", "human"); err != nil {
				t.Fatal(err)
			}
			fx.exec(t, `UPDATE task_constraints SET created_at=now()-interval '1 hour',updated_at=now()+interval '1 second'`)
		}, 0},
		"banned host": {func(t *testing.T, fx *replayFixture) {
			fx.s.m.stagnation = &stagnationLink{health: traffic.NewTargetHealthTracker()}
			t.Cleanup(func() { fx.s.conversationWG.Wait(); fx.s.m.stagnation = nil })
			for _, route := range []string{"/a", "/b", "/c"} {
				fx.s.m.stagnation.health.Observe(traffic.TargetHealthSample{TaskID: strconv.FormatInt(fx.tid, 10), Host: strings.TrimPrefix(fx.target.URL, "http://"),
					Method: "GET", Template: route, Path: route, StatusCode: 429, Header: http.Header{"Retry-After": {"3600"}}, At: time.Now()})
			}
			if bans, _ := fx.s.m.stagnation.health.Bans(strconv.FormatInt(fx.tid, 10)); len(bans) != 1 {
				t.Fatalf("bans %+v", bans)
			}
		}, 0},
		"call under review": {func(t *testing.T, fx *replayFixture) {
			fx.s.m.interceptor.SetRulesForTest([]db.InterceptRule{{Name: "ask", Enabled: true, Action: "ask", MatchTarget: "tool_input", MatchType: "regex", Pattern: "/go"}}, "RawHTTP")
		}, 0},
		"judge on": {func(t *testing.T, fx *replayFixture) {
			ic := fx.s.m.interceptor
			old := ic.GetJudgeConfig()
			cfg := old
			cfg.Enabled = true
			if err := ic.SetJudgeConfig(cfg); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ic.SetJudgeConfig(old) })
			ic.SetRulesForTest(nil, "RawHTTP")
		}, 0},
		"capture off": {func(_ *testing.T, fx *replayFixture) {
			fx.s.m.mu.Lock()
			fx.s.m.trafficOn = false
			fx.s.m.mu.Unlock()
		}, 0},
		"quote in the baseline too": {func(_ *testing.T, fx *replayFixture) { fx.target.answer = redirect(replayLanding) }, 3},
		"fixed":                     {func(_ *testing.T, fx *replayFixture) { fx.target.answer = redirect("/home") }, 3},
		"another status": {func(_ *testing.T, fx *replayFixture) {
			fx.target.answer = func(_ int, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }
		}, 1},
		"answer that is cut off": {func(_ *testing.T, fx *replayFixture) {
			fx.target.answer = func(_ int, w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", r.URL.Query().Get("next"))
				w.Header().Set("Content-Length", "100")
				w.WriteHeader(http.StatusFound)
				_, _ = w.Write([]byte("short"))
			}
		}, 1},
		"answer that a strict client refuses": {func(_ *testing.T, fx *replayFixture) {
			fx.target.answer = func(_ int, w http.ResponseWriter, r *http.Request) {
				conn, _, err := http.NewResponseController(w).Hijack()
				if err != nil {
					return
				}
				defer conn.Close()
				fmt.Fprintf(conn, "HTTP/1.1 302 X\r\nLocation: %s\r\nTransfer-Encoding: chunked\r\n\r\n3 \r\nabc\r\n0\r\n\r\n", r.URL.Query().Get("next"))
			}
		}, 1},
		"baseline that changes": {func(_ *testing.T, fx *replayFixture) {
			fx.target.answer = func(n int, w http.ResponseWriter, r *http.Request) {
				to := r.URL.Query().Get("next")
				if n == 3 {
					to = "/login"
				}
				redirect(to)(n, w, r)
			}
		}, 3},
		"no answer in time": {func(t *testing.T, fx *replayFixture) {
			old := cleanRoomReplayRequestTimeout
			cleanRoomReplayRequestTimeout = 300 * time.Millisecond
			t.Cleanup(func() { fx.s.conversationWG.Wait(); cleanRoomReplayRequestTimeout = old })
			fx.target.answer = func(_ int, _ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
		}, 1},
		"over the whole time": {func(t *testing.T, fx *replayFixture) {
			old := cleanRoomReplayTimeout
			cleanRoomReplayTimeout = 2 * time.Second
			t.Cleanup(func() { fx.s.conversationWG.Wait(); cleanRoomReplayTimeout = old })
			fx.target.answer = func(n int, w http.ResponseWriter, r *http.Request) {
				if n == 2 {
					<-r.Context().Done()
				}
				redirect(r.URL.Query().Get("next"))(n, w, r)
			}
		}, 2},
	} {
		t.Run(name, func(t *testing.T) {
			fx := newReplayFixture(t)
			tc.change(t, fx)
			began := time.Now()
			fx.report(t, replayQuotes)
			fx.ranModel(t, tc.sent)
			// Less than the ten seconds of one request.
			if took := time.Since(began); took > 8*time.Second {
				t.Errorf("the replay took %s", took)
			}
			if n := fx.replays(t); n != tc.sent {
				t.Errorf("%d requests recorded, want %d", n, tc.sent)
			}
			var asks int
			if err := fx.s.m.pg.QueryRow(`SELECT count(*) FROM intercept_pending WHERE status='pending'`).Scan(&asks); err != nil || asks != 0 {
				t.Errorf("%d approval requests %v", asks, err)
			}
		})
	}
}

// The state is read again before each request, so what changes during the replay
// ends it.
func TestCleanRoomReplayStopsWhenTheScopeIsWithdrawn(t *testing.T) {
	fx := newReplayFixture(t)
	fx.target.answer = func(n int, w http.ResponseWriter, r *http.Request) {
		if n == 1 {
			if _, err := fx.s.m.pg.Exec(`DELETE FROM task_scope WHERE task_id=$1`, fx.tid); err != nil {
				t.Error(err)
			}
		}
		w.Header().Set("Location", r.URL.Query().Get("next"))
		w.WriteHeader(http.StatusFound)
	}
	fx.report(t, replayQuotes)
	fx.ranModel(t, 1)
}

func TestCleanRoomReplayIsStoppedWithTheConversation(t *testing.T) {
	fx := newReplayFixture(t)
	reached := make(chan struct{})
	fx.target.answer = func(n int, _ http.ResponseWriter, r *http.Request) {
		if n == 1 {
			close(reached)
		}
		<-r.Context().Done()
	}
	fx.report(t, replayQuotes)
	select {
	case <-reached:
	case <-time.After(20 * time.Second):
		t.Fatal("nothing was sent")
	}
	fx.s.chatMu.Lock()
	for _, cancel := range fx.s.chatCancel {
		cancel(agent.AbortChatStoppedByUser)
	}
	fx.s.chatMu.Unlock()
	began := time.Now()
	fx.s.conversationWG.Wait()
	if waited := time.Since(began); waited > 5*time.Second {
		t.Errorf("the stop took %s", waited)
	}
	waitRetestIdle(t, fx.s)
	runs, err := fx.s.m.pg.CleanRoomRuns(t.Context(), fx.f.FindingID)
	if err != nil || len(runs) != 1 || runs[0].Status != "stopped" || runs[0].Record.Outcome == "" || runs[0].Record.Outcome == db.CleanRoomPassed {
		t.Errorf("runs %+v %v", runs, err)
	}
	if fx.model.Load() != 0 || len(fx.target.requests()) != 1 {
		t.Errorf("%d model calls, requests %q", fx.model.Load(), fx.target.requests())
	}
	if len(cleanRoomReplaySlots) != 0 {
		t.Error("the place of the replay was not given back")
	}
}

// A stop while other replays hold both places leaves the seal to the session path.
func TestCleanRoomReplayWaitsForAPlaceOnlyUntilTheStop(t *testing.T) {
	fx := newReplayFixture(t)
	cleanRoomReplaySlots <- struct{}{}
	cleanRoomReplaySlots <- struct{}{}
	defer func() { <-cleanRoomReplaySlots; <-cleanRoomReplaySlots }()
	fx.report(t, replayQuotes)
	time.Sleep(100 * time.Millisecond)
	if fx.model.Load() != 0 || len(fx.target.requests()) != 0 {
		t.Error("the replay did not wait")
	}
	fx.s.chatMu.Lock()
	for _, cancel := range fx.s.chatCancel {
		cancel(agent.AbortChatStoppedByUser)
	}
	fx.s.chatMu.Unlock()
	fx.s.conversationWG.Wait()
	if runs, err := fx.s.m.pg.CleanRoomRuns(t.Context(), fx.f.FindingID); err != nil || len(runs) != 1 || runs[0].Status != "stopped" {
		t.Errorf("runs %+v %v", runs, err)
	}
}

func TestCleanRoomReplayIsOffWithTheSwitch(t *testing.T) {
	fx := newReplayFixture(t)
	t.Setenv("ARTEX_CLEAN_ROOM_RETEST", "")
	if msg, isErr := updateReport(t, fx.s, fx.f.NodeID, replayQuotes); isErr || !strings.Contains(msg, "verification: verified (POE L3)") {
		t.Fatalf("report: %q", msg)
	}
	fx.s.conversationWG.Wait()
	if len(fx.target.requests()) != 0 || fx.model.Load() != 0 {
		t.Errorf("requests %q, %d model calls", fx.target.requests(), fx.model.Load())
	}
}

// reserve creates the pending retest of a report without launching it.
func (fx *replayFixture) reserve(t *testing.T) (*db.FindingRetest, *db.Conversation) {
	t.Helper()
	list, err := fx.s.m.pg.GetFindingTraffic(t.Context(), fx.f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	retest, conv, created, err := fx.s.m.pg.CreateCleanRoomRetest(t.Context(), fx.f.FindingID, db.CleanRoomRecord{EvidenceVersion: list.Version, PoELevel: 3, Quotes: []string{"Location: " + replayLanding}})
	if err != nil || !created {
		t.Fatal(created, err)
	}
	return retest, conv
}

// A run reads the state of the finding, the task and its rules for itself.
func TestCleanRoomReplayReadsTheCurrentState(t *testing.T) {
	fx := newReplayFixture(t)
	s, id := fx.s, fx.f.FindingID
	retest, conv := fx.reserve(t)
	run := func(name string, ok bool, sent int) {
		t.Helper()
		before := len(fx.target.requests())
		if _, _, err := s.runCleanRoomReplay(t.Context(), retest.ID, conv.ID); (err == nil) != ok {
			t.Errorf("%s: %v", name, err)
		}
		if n := len(fx.target.requests()) - before; n != sent {
			t.Errorf("%s: %d requests, want %d", name, n, sent)
		}
	}
	run("as reported", true, 3)
	for _, status := range []string{db.FindingFixed, db.FindingResolved, db.GoalInvalidatingFindingStatuses[0]} {
		fx.exec(t, `UPDATE findings SET status=$2 WHERE id=$1`, id, status)
		run(status, false, 0)
	}
	fx.exec(t, `UPDATE findings SET status=$2 WHERE id=$1`, id, db.FindingPending)
	fx.exec(t, `UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1`, id)
	run("newer evidence", false, 0)
	fx.exec(t, `UPDATE findings SET evidence_version=evidence_version-1 WHERE id=$1`, id)
	fx.exec(t, `UPDATE findings SET task_id=NULL WHERE id=$1`, id)
	run("no task", false, 0)
	fx.exec(t, `UPDATE findings SET task_id=$2 WHERE id=$1`, id, fx.tid)

	fx.exec(t, `UPDATE finding_retests SET snapshot=jsonb_set(snapshot,'{clean_room,outcome}','"superseded"') WHERE id=$1`, retest.ID)
	run("overtaken by a later report", false, 0)
	fx.exec(t, `UPDATE finding_retests SET snapshot=snapshot #- '{clean_room,outcome}' WHERE id=$1`, retest.ID)
	fx.exec(t, `UPDATE finding_retests SET snapshot=jsonb_set(snapshot,'{clean_room,quotes}','[]') WHERE id=$1`, retest.ID)
	run("no quote", false, 0)
	fx.exec(t, `UPDATE finding_retests SET snapshot=jsonb_set(snapshot,'{clean_room,quotes}','["Location: `+replayLanding+`"]') WHERE id=$1`, retest.ID)

	taskID := strconv.FormatInt(fx.tid, 10)
	s.engine.deleting.Store(taskID, struct{}{})
	run("task in deletion", false, 0)
	s.engine.deleting.Delete(taskID)

	// Constraints of the time of the evidence, and permissions, do not matter,
	// provided request-start provenance proves every deny predated request start.
	task, _ := s.m.Task(taskID)
	denyID, err := task.Store.AddConstraint("deny", "deny text", "human")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AddConstraint("allow", "allow text", "human"); err != nil {
		t.Fatal(err)
	}
	// Unprovenanced exchanges fail closed when any deny constraint exists.
	fx.exec(t, `UPDATE task_constraints SET updated_at=CASE WHEN kind='deny' THEN now()-interval '1 hour' ELSE now()+interval '1 hour' END`)
	run("prohibition without request-start provenance", false, 0)

	// Exchanges captured with request-start provenance after the older deny
	// constraint committed are allowed, even alongside a newer allow constraint.
	bindWire := func(role, path string, status int, header, body string, start db.ConstraintPolicySnapshot) {
		t.Helper()
		host := strings.TrimPrefix(fx.target.URL, "http://")
		wireID, err := s.m.traffic.RecordWireExchange(traffic.WireExchange{
			TaskID:       taskID,
			PolicyStart:  &start,
			Method:       "GET",
			URL:          fx.target.URL + path,
			Status:       status,
			RequestHead:  []byte("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: topsecret" + fx.header + "\r\n\r\n"),
			ResponseHead: []byte(fmt.Sprintf("HTTP/1.1 %d X\r\n%s\r\n\r\n", status, header)),
			ResponseBody: []byte(body),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.evidenceStore().Bind(t.Context(), id, []db.TrafficRef{{TrafficID: wireID, Role: role}}); err != nil {
			t.Fatal(err)
		}
	}
	fx.exec(t, `DELETE FROM finding_traffic_bindings WHERE finding_id=$1`, id)
	afterDenyStart := s.m.traffic.CapturePolicyStart(taskID)
	bindWire("baseline", "/go?next=/home", 302, "Location: /home", "", afterDenyStart)
	bindWire("proof", "/go?next="+replayLanding, 302, "Location: "+replayLanding, "", afterDenyStart)
	fx.exec(t, `UPDATE finding_retests SET snapshot=jsonb_set(snapshot,'{clean_room,evidence_version}',(SELECT to_jsonb(evidence_version) FROM findings WHERE id=$2)) WHERE id=$1`, retest.ID, id)
	run("older prohibition, newer permission", true, 3)

	// Updating the deny constraint after request start blocks replay even if an
	// in-flight request finishes and is recorded afterward.
	inFlightStart := s.m.traffic.CapturePolicyStart(taskID)
	if err := task.Store.UpdateConstraint(denyID, "deny", "updated deny text"); err != nil {
		t.Fatal(err)
	}
	run("updated prohibition", false, 0)
	fx.exec(t, `DELETE FROM finding_traffic_bindings WHERE finding_id=$1`, id)
	bindWire("baseline", "/go?next=/home", 302, "Location: /home", "", inFlightStart)
	bindWire("proof", "/go?next="+replayLanding, 302, "Location: "+replayLanding, "", inFlightStart)
	fx.exec(t, `UPDATE finding_retests SET snapshot=jsonb_set(snapshot,'{clean_room,evidence_version}',(SELECT to_jsonb(evidence_version) FROM findings WHERE id=$2)) WHERE id=$1`, retest.ID, id)
	run("prohibition updated while request was in flight", false, 0)
	fx.exec(t, `DELETE FROM task_constraints WHERE exploration_id=$1`, task.ExpID)

	// What single requests cannot show stands in the name or in the class.
	for _, word := range []string{"Race", "time", "timing", "blind", "out of band", "OOB", "callbacks", "chained", "multi-step", "second order", "stored", "persistent"} {
		fx.exec(t, `UPDATE findings SET name=$2 WHERE id=$1`, id, "Open redirect, "+word)
		run(word, false, 0)
	}
	fx.exec(t, `UPDATE findings SET vulnclass='blind_open_redirect',name='next' WHERE id=$1`, id)
	run("blind in the class", false, 0)
	fx.exec(t, `UPDATE findings SET vulnclass='open_redirect' WHERE id=$1`, id)

	fx.exec(t, `INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note) VALUES ($1, true, 'block', 'exact_url', $2, 'test')`, fx.tid, fx.target.URL+"/go?next=/home")
	run("block rule of the task", false, 0)
	fx.exec(t, `DELETE FROM task_intercept_rules WHERE task_id=$1`, fx.tid)

	// A rule for the tool comes before the model that reviews calls.
	ic := s.m.interceptor
	old := ic.GetJudgeConfig()
	cfg := old
	cfg.Enabled = true
	if err := ic.SetJudgeConfig(cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ic.SetJudgeConfig(old) })
	for action, sent := range map[string]int{"allow": 3, "deny": 0} {
		ic.SetRulesForTest([]db.InterceptRule{{Name: action, Enabled: true, Action: action, MatchTarget: "tool_input", MatchType: "regex", Pattern: "/go"}}, "RawHTTP")
		run("rule of the tool: "+action, sent > 0, sent)
	}
	ic.SetRulesForTest(nil, "Bash")
	run("tool without a review", true, 3)

	// The account of a login may be close to its lock.
	s.m.traffic.SetTaskLogins(func(int64) ([]traffic.TaskLogin, error) {
		return []traffic.TaskLogin{{Username: "alice", Password: "right", Predefined: true}}, nil
	})
	const failed = "ORA-01756: quoted string not properly terminated"
	fx.target.answer = func(_ int, w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Query().Get("next"), "'") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(failed))
		}
	}
	fx.header = "\nAuthorization: Basic YWxpY2U6cmlnaHQ=" // alice:right
	fx.exec(t, `UPDATE findings SET vulnclass='sql injection',name='SQL injection in next',summary='' WHERE id=$1`, id)
	fx.exec(t, `DELETE FROM finding_traffic_bindings WHERE finding_id=$1`, id)
	fx.bind(t, "base2", "baseline", "GET", "/go?next=1", 200, "", "")
	fx.bind(t, "proof2", "proof", "GET", "/go?next=1%27", 500, "", failed)
	fx.bind(t, "base3", "baseline", "GET", "/go?next=3", 200, "", "")
	fx.exec(t, `UPDATE finding_retests SET snapshot=jsonb_set(jsonb_set(snapshot,'{clean_room,quotes}','["`+failed+`"]'),'{clean_room,evidence_version}',(SELECT to_jsonb(evidence_version) FROM findings WHERE id=$2)) WHERE id=$1`, retest.ID, id)
	run("login, and a second baseline", true, 4)
	// When previously accepted Basic credentials start returning 401 during
	// replay, each failure must be attributed to the real task ID so the login
	// guard clears acceptance and blocks after two failures.
	fx.target.answer = func(_ int, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}
	run("first replay 401 counts against task login guard", false, 1)
	run("second replay 401 exhausts task login guard", false, 1)
	run("third replay held by login guard after replay 401s", false, 0)
}

// The connection goes through the global proxy, and what is withdrawn while it is
// opened stops the request.
func TestCleanRoomReplayChecksAgainOnTheOpenConnection(t *testing.T) {
	fx := newReplayFixture(t)
	retest, conv := fx.reserve(t)
	var opened atomic.Int32
	var onConnect func()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		opened.Add(1)
		if onConnect != nil {
			onConnect()
		}
		up, err := net.Dial("tcp", r.Host)
		if err != nil {
			t.Error(err)
			return
		}
		defer up.Close()
		w.WriteHeader(http.StatusOK)
		down, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer down.Close()
		go func() { _, _ = io.Copy(up, buf); _ = up.(*net.TCPConn).CloseWrite() }()
		_, _ = io.Copy(down, up)
	}))
	defer proxy.Close()
	fx.s.m.mu.Lock()
	fx.s.m.globalProxy = proxy.URL
	fx.s.m.mu.Unlock()
	if _, _, err := fx.s.runCleanRoomReplay(t.Context(), retest.ID, conv.ID); err != nil || opened.Load() != 3 || len(fx.target.requests()) != 3 {
		t.Fatalf("%v, %d connections, requests %q", err, opened.Load(), fx.target.requests())
	}
	fx.openNetworkOnly(t)
	if _, _, err := fx.s.runCleanRoomReplay(t.Context(), retest.ID, conv.ID); err != nil {
		t.Fatalf("the egress policy refuses the host of the allow rule: %v", err)
	}
	task, _ := fx.s.m.Task(strconv.FormatInt(fx.tid, 10))
	for n, tc := range []struct {
		name             string
		withdraw, giveIt func()
	}{
		{"task", func() { fx.s.engine.deleting.Store(task.ID, struct{}{}) }, func() { fx.s.engine.deleting.Delete(task.ID) }},
		{"approval", func() { task.targetGate.Store(true) }, func() { task.targetGate.Store(false) }},
		{"network", func() { fx.exec(t, `DELETE FROM task_intercept_rules WHERE task_id=$1`, fx.tid) }, func() {}},
	} {
		onConnect = tc.withdraw
		// The second run finds it withdrawn and opens no connection.
		for range 2 {
			if _, _, err := fx.s.runCleanRoomReplay(t.Context(), retest.ID, conv.ID); err == nil || opened.Load() != int32(7+n) || len(fx.target.requests()) != 6 {
				t.Errorf("%s: %v, %d connections, requests %q", tc.name, err, opened.Load(), fx.target.requests())
			}
		}
		tc.giveIt()
	}
	if n := fx.replays(t); n != 6 {
		t.Errorf("%d requests recorded", n)
	}
}

// Blocking or de-scoping the pinned IP selected by targetProbeDial while DNS
// flips to another allowed IP must still stop transmission inside SendCheck.
func TestCleanRoomReplaySendCheckRechecksPinnedAddr(t *testing.T) {
	fx := newReplayFixture(t)
	targetURL, err := url.Parse(fx.target.URL)
	if err != nil {
		t.Fatal(err)
	}
	port := targetURL.Port()
	hostPort := "rebind.example.test:" + port
	baseURL := "http://" + hostPort

	fx.exec(t, `INSERT INTO task_scope(task_id, kind, domain, source, approved_by_operator) VALUES ($1, 'exact_host', 'rebind.example.test', 'manual', true)`, fx.tid)
	fx.exec(t, `DELETE FROM finding_traffic_bindings WHERE finding_id=$1`, fx.f.FindingID)

	bindHost := func(id, role, path, location string) {
		t.Helper()
		if _, err := fx.s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id) VALUES(?,?,'rebind.example.test','GET','/go',?,302,'text/html',0,0,'',?)`,
			id, time.Now().Unix(), baseURL+path, strconv.FormatInt(fx.tid, 10)); err != nil {
			t.Fatal(err)
		}
		if _, err := fx.s.m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,?,?,?,?)`, id,
			"GET "+path+" HTTP/1.1\nHost: "+hostPort+"\nUser-Agent: topsecret", "HTTP/1.1 302 X\nLocation: "+location, []byte{}, []byte{}); err != nil {
			t.Fatal(err)
		}
		if _, err := fx.s.evidenceStore().Bind(t.Context(), fx.f.FindingID, []db.TrafficRef{{TrafficID: id, Role: role}}); err != nil {
			t.Fatal(err)
		}
	}
	bindHost("hbase", "baseline", "/go?next=/home", "/home")
	bindHost("hproof", "proof", "/go?next="+replayLanding, replayLanding)
	retest, conv := fx.reserve(t)

	addrA := netip.MustParseAddr("127.0.0.1")
	addrB := netip.MustParseAddr("203.0.113.2")
	var (
		resMu    sync.Mutex
		resolved = addrA
	)
	setResolved := func(addr netip.Addr) {
		resMu.Lock()
		resolved = addr
		resMu.Unlock()
	}
	rctx := sandbox.WithResolver(t.Context(), func(_ context.Context, host string) ([]netip.Addr, error) {
		if strings.TrimSuffix(strings.ToLower(host), ".") == "rebind.example.test" {
			resMu.Lock()
			a := resolved
			resMu.Unlock()
			return []netip.Addr{a}, nil
		}
		return nil, fmt.Errorf("unexpected lookup %q", host)
	})

	var (
		opened    atomic.Int32
		connectMu sync.Mutex
		onConnect func()
	)
	setOnConnect := func(fn func()) {
		connectMu.Lock()
		onConnect = fn
		connectMu.Unlock()
	}
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		opened.Add(1)
		connectMu.Lock()
		fn := onConnect
		connectMu.Unlock()
		if fn != nil {
			fn()
		}
		up, err := net.Dial("tcp", r.Host)
		if err != nil {
			t.Error(err)
			return
		}
		defer up.Close()
		w.WriteHeader(http.StatusOK)
		down, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer down.Close()
		go func() { _, _ = io.Copy(up, buf); _ = up.(*net.TCPConn).CloseWrite() }()
		_, _ = io.Copy(down, up)
	}))
	defer proxy.Close()
	fx.s.m.mu.Lock()
	fx.s.m.globalProxy = proxy.URL
	fx.s.m.mu.Unlock()

	for _, tc := range []struct {
		name   string
		mutate func()
		revert func()
	}{
		{
			name: "exact_ip block on pinned A after DNS flips to B",
			mutate: func() {
				setResolved(addrB)
				if _, err := fx.s.m.pg.Exec(`INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note) VALUES ($1, true, 'block', 'exact_ip', '127.0.0.1', 'block A')`, fx.tid); err != nil {
					t.Error(err)
				}
			},
			revert: func() {
				fx.exec(t, `DELETE FROM task_intercept_rules WHERE task_id=$1`, fx.tid)
				setResolved(addrA)
			},
		},
		{
			name: "fuzzy_ip block on pinned A after DNS flips to B",
			mutate: func() {
				setResolved(addrB)
				if _, err := fx.s.m.pg.Exec(`INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note) VALUES ($1, true, 'block', 'fuzzy_ip', '127.0.0.', 'fuzzy block A')`, fx.tid); err != nil {
					t.Error(err)
				}
			},
			revert: func() {
				fx.exec(t, `DELETE FROM task_intercept_rules WHERE task_id=$1`, fx.tid)
				setResolved(addrA)
			},
		},
		{
			name: "scope CIDR for pinned A withdrawn after DNS flips to public B",
			mutate: func() {
				setResolved(addrB)
				if _, err := fx.s.m.pg.Exec(`DELETE FROM task_scope WHERE task_id=$1 AND kind='ip'`, fx.tid); err != nil {
					t.Error(err)
				}
			},
			revert: func() {
				fx.exec(t, `INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1, 'ip', '127.0.0.1/32', 'manual', true)`, fx.tid)
				setResolved(addrA)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			beforeOpened := opened.Load()
			setOnConnect(tc.mutate)
			_, _, err := fx.s.runCleanRoomReplay(rctx, retest.ID, conv.ID)
			setOnConnect(nil)
			tc.revert()
			if err == nil {
				t.Fatalf("replay succeeded despite pinned destination A becoming disallowed")
			}
			if opened.Load() != beforeOpened+1 {
				t.Fatalf("connections opened = %d, want %d", opened.Load()-beforeOpened, 1)
			}
			if reqs := fx.target.requests(); len(reqs) != 0 {
				t.Fatalf("target received %q after pinned IP became disallowed", reqs)
			}
			if n := fx.replays(t); n != 0 {
				t.Fatalf("recorded %d replays, want 0", n)
			}
		})
	}

	// Control: with pinned A still allowed, the hostname replay completes.
	setOnConnect(nil)
	setResolved(addrA)
	if _, _, err := fx.s.runCleanRoomReplay(rctx, retest.ID, conv.ID); err != nil {
		t.Fatalf("control replay failed: %v", err)
	}
	if len(fx.target.requests()) != 3 {
		t.Fatalf("control target requests = %q, want 3", fx.target.requests())
	}
}

// The caller goes on with a session only when the replay did not end the retest.
func TestCleanRoomReplayTellsTheCaller(t *testing.T) {
	for _, over := range []bool{true, false} {
		fx := newReplayFixture(t)
		retest, conv := fx.reserve(t)
		if !over {
			if err := fx.s.m.pg.FinishFindingRetest(retest.ID, "stopped", ""); err != nil {
				t.Fatal(err)
			}
		}
		ctx, cancel := context.WithCancelCause(t.Context())
		if got := fx.s.replayCleanRoom(ctx, cancel, retest, conv, "k"); got != over || (context.Cause(ctx) == error(agent.AbortChatTurnFinished)) != over || len(fx.target.requests()) != 3 {
			t.Errorf("over %t: %t, %v, requests %q", over, got, context.Cause(ctx), fx.target.requests())
		}
		cancel(nil)
	}
}

// What changed between the answers and the writes is decided by the same
// transaction as for a session: never confirmed, never left running.
func TestSettleReplayedCleanRoom(t *testing.T) {
	check := func(t *testing.T, fx *replayFixture, status, outcome string) {
		t.Helper()
		runs, err := fx.s.m.pg.CleanRoomRuns(t.Context(), fx.f.FindingID)
		if err != nil || len(runs) != 1 || runs[0].Status != status || !strings.Contains(runs[0].Record.Outcome, outcome) || (outcome == "") != (runs[0].Record.Outcome == "") {
			t.Errorf("runs %+v %v, want %s %q", runs, err, status, outcome)
		}
		if got, _, note, _ := storedVerification(t, fx.s, fx.f.FindingID); got != db.VerificationUnverified {
			t.Errorf("stored: %s %q", got, note)
		}
	}
	quotes := []string{"Location: " + replayLanding}
	replies := []replayReply{{id: "1", replayExchange: replayExchange{role: "baseline"}}, {id: "2", replayExchange: replayExchange{role: "proof"}}}

	t.Run("evidence changed", func(t *testing.T) {
		fx := newReplayFixture(t)
		retest, conv := fx.reserve(t)
		fx.exec(t, `UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1`, fx.f.FindingID)
		if !fx.s.settleReplayedCleanRoom(t.Context(), retest, conv, quotes, replies) {
			t.Error("the retest was left open")
		}
		check(t, fx, "completed", "evidence of the finding changed")
	})
	t.Run("a write fails", func(t *testing.T) {
		fx := newReplayFixture(t)
		retest, conv := fx.reserve(t)
		if !fx.s.settleReplayedCleanRoom(t.Context(), retest, conv, []string{strings.Repeat("x", 9)}, slices.Repeat(replies, 5000)) {
			t.Error("the retest was left open")
		}
		check(t, fx, "failed", "could not be stored")
	})
	t.Run("started elsewhere", func(t *testing.T) {
		fx := newReplayFixture(t)
		retest, conv := fx.reserve(t)
		if err := fx.s.m.pg.FinishFindingRetest(retest.ID, "stopped", ""); err != nil {
			t.Fatal(err)
		}
		if fx.s.settleReplayedCleanRoom(t.Context(), retest, conv, quotes, replies) {
			t.Error("a retest that was not started here was taken over")
		}
		check(t, fx, "stopped", "")
	})
	t.Run("stopped after the answers", func(t *testing.T) {
		fx := newReplayFixture(t)
		retest, conv := fx.reserve(t)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if !fx.s.settleReplayedCleanRoom(ctx, retest, conv, quotes, replies) {
			t.Error("the writes depend on the run")
		}
		if runs, err := fx.s.m.pg.CleanRoomRuns(t.Context(), fx.f.FindingID); err != nil || len(runs) != 1 || runs[0].Record.Outcome != db.CleanRoomPassed {
			t.Errorf("runs %+v %v", runs, err)
		}
	})
}

// replayBinding is a suitable exchange; edit changes it before it is sealed.
func replayBinding(role, target, answer string, edit func(*db.TrafficEvidenceSnapshot)) db.FindingTrafficBinding {
	snap := db.TrafficEvidenceSnapshot{SourceTrafficID: "1", Method: "GET", URL: "https://t.local" + target, Status: 200, ContentType: "text/html",
		ReqHead: "GET " + target + " HTTP/1.1\r\nHost: t.local\r\nCookie: csrftoken=1; sid=2\r\nX-Test: a: b\r\n\r\n", RespHead: "HTTP/1.1 200 OK\r\n" + answer}
	if edit != nil {
		edit(&snap)
	}
	snap.ID = db.TrafficSnapshotID(snap)
	return db.FindingTrafficBinding{Role: role, SnapshotID: snap.ID, Snapshot: snap}
}

func TestReplayExchangeIsAPlainReadSentAsRecorded(t *testing.T) {
	t.Parallel()
	head := func(old, new string) func(*db.TrafficEvidenceSnapshot) {
		return func(s *db.TrafficEvidenceSnapshot) { s.ReqHead = strings.Replace(s.ReqHead, old, new, 1) }
	}
	line := func(text string) func(*db.TrafficEvidenceSnapshot) { return head("X-Test: a: b", text) }
	for name, tc := range map[string]struct {
		edit func(*db.TrafficEvidenceSnapshot)
		ok   bool
	}{
		"plain":                   {nil, true},
		"HTTP/2":                  {head("HTTP/1.1", "HTTP/2.0"), true},
		"line feeds only":         {func(s *db.TrafficEvidenceSnapshot) { s.ReqHead = strings.ReplaceAll(s.ReqHead, "\r\n", "\n") }, true},
		"HEAD":                    {func(s *db.TrafficEvidenceSnapshot) { s.Method = "HEAD"; s.ReqHead = "HEAD" + s.ReqHead[3:] }, true},
		"empty body announced":    {line("Content-Length: 0"), true},
		"status only in the head": {func(s *db.TrafficEvidenceSnapshot) { s.Status = 0 }, true},
		"credentials accepted":    {line("Authorization: Basic YTpi"), true},
		"unauthorized, anonymous": {func(s *db.TrafficEvidenceSnapshot) { s.Status = 401 }, true},
		"HTTP/1.0":                {head("HTTP/1.1", "HTTP/1.0"), false},
		"rewritten":               {func(s *db.TrafficEvidenceSnapshot) { s.Rewritten = true }, false},
		"rewritten by a rule":     {func(s *db.TrafficEvidenceSnapshot) { s.RewriteRuleIDs = []int64{1} }, false},
		"POST":                    {func(s *db.TrafficEvidenceSnapshot) { s.Method = "POST"; s.ReqHead = "POST" + s.ReqHead[3:] }, false},
		"OPTIONS":                 {func(s *db.TrafficEvidenceSnapshot) { s.Method = "OPTIONS"; s.ReqHead = "OPTIONS" + s.ReqHead[3:] }, false},
		"GET with a body":         {func(s *db.TrafficEvidenceSnapshot) { s.ReqLen = 1 }, false},
		"body announced":          {line("Content-Length: 5"), false},
		"upgraded":                {func(s *db.TrafficEvidenceSnapshot) { s.Status = 101 }, false},
		"no answer":               {func(s *db.TrafficEvidenceSnapshot) { s.Status = 0; s.RespHead = "" }, false},
		"websocket":               {func(s *db.TrafficEvidenceSnapshot) { s.ContentType = "websocket" }, false},
		"event stream":            {func(s *db.TrafficEvidenceSnapshot) { s.ContentType = "Text/Event-Stream; charset=utf-8" }, false},
		"another scheme":          {func(s *db.TrafficEvidenceSnapshot) { s.URL = strings.Replace(s.URL, "https", "ftp", 1) }, false},
		"no host":                 {func(s *db.TrafficEvidenceSnapshot) { s.URL = "https:///a?q=1" }, false},
		"no host at all": {func(s *db.TrafficEvidenceSnapshot) {
			s.URL = "https:///a?q=1"
			s.ReqHead = strings.Replace(s.ReqHead, "Host: t.local\r\n", "", 1)
		}, false},
		"another request line":     {head("GET /a?q=1", "GET /a?q=2"), false},
		"another method":           {head("GET", "PUT"), false},
		"text after the protocol":  {head("HTTP/1.1", "HTTP/1.1 x"), false},
		"raw spaces in the target": {head("/a?q=1", "/a?q=1 x"), false},
		"folded header":            {line("X-Test: a\r\n b: c"), false},
		"space before the colon":   {line("X-Test : a"), false},
		"not a header":             {line("[original request unavailable]"), false},
		"byte that was replaced":   {line("X-Test: " + string(rune(0xFFFD))), false},
		"upgrade":                  {line("Upgrade: h2c"), false},
		"chunked":                  {line("Transfer-Encoding: chunked"), false},
		"expect":                   {line("Expect: 100-continue"), false},
		"two hosts":                {line("host: t.local"), false},
		"host of another site":     {head("Host: t.local", "Host: u.local"), false},
		"quote in the host":        {head("Host: t.local", "Host: t.local/'"), false},
		"statement in the host":    {head("Host: t.local", "Host: t.local/drop"), false},
		"quote in a header":        {line("X-Test: O'Neil"), true},
		"another method inside":    {line("X-HTTP-Method-Override: DELETE"), false},
		"trailer":                  {line("Trailer: X-Sum"), false},
		"header without a name":    {line(": a"), false},
		"larger than is compared":  {line("X-Test: " + strings.Repeat("a", 64<<10+1)), false},
		"refused login":            {func(s *db.TrafficEvidenceSnapshot) { s.Status = 401; line("Authorization: Basic YTpi")(s) }, false},
		"single-use header":        {line("X-CSRF-Token: 1"), false},
		"one-time password":        {line("X-OTP: 1"), false},
		"cookie in the URL": {func(s *db.TrafficEvidenceSnapshot) {
			s.URL += "&s=0123456789abcdef"
			s.ReqHead = strings.Replace(strings.Replace(s.ReqHead, "/a?q=1", "/a?q=1&s=0123456789abcdef", 1), "sid=2", "sid=0123456789abcdef", 1)
		}, false},
	} {
		x, err := newReplayExchange(replayBinding("proof", "/a?q=1", "", tc.edit))
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
		if name == "plain" || name == "empty body announced" {
			want := []wire.Header{{Name: "Host", Value: "t.local"}, {Name: "Cookie", Value: "csrftoken=1; sid=2"}, {Name: "X-Test", Value: "a: b"}, {Name: "Connection", Value: "close"}}
			if name != "plain" {
				want = slices.Delete(want, 2, 3)
			}
			if !slices.Equal(x.req.Headers, want) || x.req.TimeoutMS != 10000 || x.req.Method != "GET" || x.req.URL != "https://t.local/a?q=1" || len(x.req.Body) != 0 {
				t.Errorf("%s: %+v", name, x.req)
			}
		}
	}
	for _, name := range []string{"X-Csrf", "X-Xsrf", "X-Nonce", "X-One-Time", "X-Onetime", "X-Ticket", "X-Signature", "DPoP", "Idempotency-Key", "X-TOTP", "OTP-Value"} {
		if _, err := newReplayExchange(replayBinding("proof", "/a", "", line(name+": 1"))); err == nil {
			t.Errorf("the single-use header %s was accepted", name)
		}
	}
	for target, ok := range map[string]bool{"/a?country=1": true, "/hotproducts?id=1": true, "/a?postcode=1": true, "/a?hotproducts=1": true, "/a?code=1": false, "/a?ticket=1": false, "/a?access_token=1": false, "/a?q=csrftoken": true,
		"/logout": false, "/user/delete?id=1": false, "/a?action=delete": false, "/orders/approve?id=1": false} {
		if _, err := newReplayExchange(replayBinding("proof", target, "", nil)); (err == nil) != ok {
			t.Errorf("%s: %v", target, err)
		}
	}
	// The server repeats no payload that can change the target.
	for value, ok := range map[string]bool{"1'": true, "-1 UNION SELECT 1234*4321": true, "../../etc/passwd": true, "{{1234*4321}}": true, "http://10.0.0.5/": true, "renewed": true,
		"1'; SELECT 1": false, "1' OR UpDate(1)": false, "1' UNION SELECT 1 INTO  OUTFILE '/a'": false, "-1 UNION SELECT lo_export(1,'/a')": false, "-1 UNION SELECT dblink_exec('a')": false,
		"preset": true, "-1 UNION SELECT 1 INTO DUMPFILE '/a'": false, "{{x.popen('id')}}": false, "${x.unlink('a')}": false, "<?php fwrite(1)": false, "gopher://10.0.0.5/a": false,
		"http://10.0.0.5/reset": false, "a;id": false,
		"1 REPLACE INTO a VALUES 1": false, "settings": true, "copyright": true, "1 set b=1": false, "1 COPY a": false, "1 attach 'a'": false, "a,b;c": false, "a:b(c": false, "1' AND sleep (5)": false,
		"1' | touch a": false, "1&touch a": false, "1\ntouch a": false, "http://127.0.0.1:9000/stop": false, "..%2f..%2fetc%2fpasswd": true, "100%": true, "%zz1%3BSELECT 1": false, "1%253BSELECT 1": false, "%" + strings.Repeat("25", 3) + "2f": true, "%" + strings.Repeat("25", 4) + "2f": false,
		"1' OR version()": false, "1' OR (1)": false, "<%= " + "\x60id\x60" + " %>": false, "1' CALL x": false, "callback": true} {
		if _, err := newReplayExchange(replayBinding("proof", "/a?q="+url.QueryEscape(value), "", nil)); (err == nil) != ok {
			t.Errorf("%s: %v", value, err)
		}
	}
	for _, word := range strings.Fields(`insert update delete drop alter create truncate rename grant merge remove destroy reset revoke cancel disable
		shutdown reboot restart stop quit kill purge flush install unlink file_put_contents fwrite exec xp_a lo_a pg_a dbms_a utl_a dblink_a popen system subprocess ProcessBuilder
		gopher: dict: expect:`) {
		if _, err := newReplayExchange(replayBinding("proof", "/a?q="+url.QueryEscape("1 "+word), "", nil)); err == nil {
			t.Errorf("a payload with %s was accepted", word)
		}
	}
	// Nor in the name of one.
	for name, ok := range map[string]bool{"a[0]": true, "a.b": true, "a[0;SELECT 1]": false, "a[x(1)]": false, "a[ (1)]": false, "a|b": false, "a&b": false, "1 DELETE": false, "a%3Bb": false} {
		if _, err := newReplayExchange(replayBinding("proof", "/a?"+url.QueryEscape(name)+"=1", "", nil)); (err == nil) != ok {
			t.Errorf("a parameter with the name %s: %v", name, err)
		}
	}
	if _, err := newReplayExchange(replayBinding("proof", "/a", "", line("Cookie: a'%3BDELETE FROM x=1"))); err == nil {
		t.Error("a statement in the name of a cookie was accepted")
	}
	if _, err := newReplayExchange(replayBinding("proof", "/a", "", line("X-Name: a (b); c"))); err != nil {
		t.Errorf("a header with parameters: %v", err)
	}
	for _, value := range []string{"X-Name: a; reboot", "X-Name: a(b)", "X-Name: 1' AND sleep (5) AND '1", "X-Name: 1'; SELECT 1", `X-Name: 1"; SELECT 1`,
		"Sec-CH-UA: x'; SELECT 1", "Sec-CH-UA: 1; DROP TABLE a", "Sec-Fetch-Mode: a(b)"} {
		if _, err := newReplayExchange(replayBinding("proof", "/a", "", line(value))); err == nil {
			t.Errorf("a header with a command was accepted: %s", value)
		}
	}
	browser := "Sec-CH-UA: \"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"\r\nSec-CH-UA-Platform: \"Linux\"\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko)\r\nAccept: text/html,*/*;q=0.8"
	if _, err := newReplayExchange(replayBinding("proof", "/a", "", line(browser))); err != nil {
		t.Errorf("the headers of a browser: %v", err)
	}
	x, _ := newReplayExchange(replayBinding("proof", "/a", "", line("Connection: Upgrade, close\r\nKeep-Alive: 5\r\nProxy-Connection: close\r\nTE: trailers")))
	if len(x.req.Headers) != 3 {
		t.Errorf("headers of the recorded connection are sent: %+v", x.req.Headers)
	}
	b := replayBinding("proof", "/a", "", nil)
	b.Snapshot.Status = 201
	if _, err := newReplayExchange(b); err == nil {
		t.Error("a changed snapshot was accepted")
	}
	b = replayBinding("proof", "/a", "", nil)
	b.SnapshotID = "x"
	if _, err := newReplayExchange(b); err == nil {
		t.Error("the snapshot of another binding was accepted")
	}
}

// asLink leaves the headers that a link sends.
func asLink(snap *db.TrafficEvidenceSnapshot) {
	snap.ReqHead = strings.Replace(snap.ReqHead, "Cookie: csrftoken=1; sid=2\r\nX-Test: a: b\r\n", "", 1)
}

func TestReplayExchangesAreBounded(t *testing.T) {
	t.Parallel()
	s := cleanRoomServer(t)
	f := &db.DBFinding{VulnClass: "open redirect"}
	redirect := func(role string, n int, to string) db.FindingTrafficBinding {
		return replayBinding(role, fmt.Sprintf("/v%d/go?next=%s", n, to), "Location: "+to, func(snap *db.TrafficEvidenceSnapshot) {
			asLink(snap)
			snap.Status = 302
			snap.RespHash, snap.RespLen = storeCleanRoomBody(t, s, "moved")
		})
	}
	var list []db.FindingTrafficBinding
	for n := range 5 {
		list = append(list, redirect("baseline", n, "/home"), redirect([]string{"proof", "verification"}[n%2], n+10, replayLanding))
	}
	post := redirect("supporting", 30, "/")
	post.Snapshot.Method = "POST" // supporting traffic is neither sent nor checked
	baselines, proofs, err := s.replayExchanges(f, append(list, post))
	if err != nil || len(baselines) != 3 || len(proofs) != 3 || !strings.Contains(baselines[2].snap.URL, "/v2/go?") || proofs[1].role != "verification" {
		t.Fatalf("%d baselines, %d proofs, %v", len(baselines), len(proofs), err)
	}
	if _, proofs, err = s.replayExchanges(f, []db.FindingTrafficBinding{list[0], post, list[1]}); err != nil || len(proofs) != 1 {
		t.Errorf("supporting traffic counts: %d proofs, %v", len(proofs), err)
	}
	unsaved := replayBinding("proof", "/go?next="+replayLanding, "", func(snap *db.TrafficEvidenceSnapshot) {
		asLink(snap)
		snap.Status, snap.RespHead = 0, "HTTP/1.1 302 Found\r\nLocation: "+replayLanding
		snap.RespHash, snap.RespLen = storeCleanRoomBody(t, s, "moved")
	})
	if _, _, err = s.replayExchanges(&db.DBFinding{VulnClass: "web", Name: "Open redirect"}, []db.FindingTrafficBinding{list[0], unsaved}); err != nil {
		t.Errorf("a status that only the head has, a class that only the name has: %v", err)
	}
	for name, bad := range map[string][]db.FindingTrafficBinding{
		"no proof":            {list[0]},
		"no baseline":         {list[1]},
		"nothing":             nil,
		"effect not recorded": {list[0], redirect("proof", 20, "/home")},
		"unsuitable":          {list[0], list[1], replayBinding("proof", "/logout", "", nil)},
		"folded header": {list[0], list[1], replayBinding("baseline", "/b", "X-Name: a\r\n b", func(snap *db.TrafficEvidenceSnapshot) {
			snap.RespHash, snap.RespLen = storeCleanRoomBody(t, s, "b")
		})},
		"body missing": {list[0], list[1], replayBinding("proof", "/b", "", func(snap *db.TrafficEvidenceSnapshot) {
			snap.RespHash, snap.RespLen = strings.Repeat("0", 64), 5
		})},
		"body too large": {list[0], list[1], replayBinding("proof", "/b", "", func(snap *db.TrafficEvidenceSnapshot) {
			snap.RespHash, snap.RespLen = storeCleanRoomBody(t, s, strings.Repeat("b", verificationReadCap+1))
		})},
	} {
		if _, _, err := s.replayExchanges(f, bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func freshReply(role, target string, status int, head, body string) (replayReply, error) {
	b := replayBinding(role, target, "", func(snap *db.TrafficEvidenceSnapshot) { asLink(snap); snap.Status = status })
	x, err := newReplayExchange(b)
	if err != nil {
		return replayReply{}, err
	}
	res := wire.RawHTTPResult{StatusCode: status, ResponseHead: []byte(fmt.Sprintf("HTTP/1.1 %d X\r\n%s\r\n\r\n", status, head)), ResponseBody: []byte(body)}
	for line := range strings.SplitSeq(head, "\r\n") {
		if name, value, ok := strings.Cut(line, ": "); ok {
			res.Headers = append(res.Headers, wire.Header{Name: name, Value: value})
		}
	}
	r := replayReply{replayExchange: x, id: "f"}
	return r, r.read(res)
}

func TestReplayReadsOnlyAnAnswerOfTheApplication(t *testing.T) {
	t.Parallel()
	r, err := freshReply("proof", "/a", 200, "X-Name: v\r\nTransfer-Encoding: chunked", "5\r\nhe  l\r\n0\r\n\r\n")
	if err != nil || r.body.text != "he l" || !slices.Contains(r.body.head, "X-Name: v") || r.body.status != 200 || r.body.reason != "X" || string(r.answer.Body) != "he  l" {
		t.Errorf("%+v %v", r.body, err)
	}
	for name, tc := range map[string]struct {
		status     int
		head, body string
	}{
		"rate limit":     {429, "Retry-After: 1", ""},
		"busy":           {503, "Retry-After: 1", ""},
		"NUL":            {200, "", "a\x00b"},
		"not text":       {200, "", "a\xffb"},
		"unknown coding": {200, "Content-Encoding: zz", "abc"},
	} {
		if _, err := freshReply("proof", "/a", tc.status, tc.head, tc.body); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	x, _ := freshReply("proof", "/a", 200, "", "a")
	if err := x.read(wire.RawHTTPResult{StatusCode: 204, ResponseHead: []byte("HTTP/1.1 204 X\r\n\r\n")}); err != nil {
		t.Errorf("same class: %v", err)
	}
	if err := x.read(wire.RawHTTPResult{StatusCode: 302, ResponseHead: []byte("HTTP/1.1 302 X\r\n\r\n")}); err == nil {
		t.Error("another class was accepted")
	}
}

func TestJudgeReplay(t *testing.T) {
	t.Parallel()
	type sent struct{ role, target, to, body string }
	base := sent{"baseline", "/go?next=1", "/home", "moved to the start page"}
	proof := sent{"proof", "/go?next=" + replayLanding, replayLanding, "moved to evil.example now"}
	location := "Location: " + replayLanding
	for name, tc := range map[string]struct {
		class  string
		quotes []string
		sent   []sent
		ok     bool
	}{
		"header":                     {"open redirect", []string{location}, []sent{base, proof, base}, true},
		"body":                       {"open redirect", []string{"evil.example   now"}, []sent{base, proof, base}, true},
		"both":                       {"open redirect", []string{location, "evil.example now"}, []sent{base, proof, base}, true},
		"one quote missing":          {"open redirect", []string{location, "evil.example then"}, []sent{base, proof, base}, false},
		"body quote in both":         {"open redirect", []string{location, "moved to"}, []sent{base, proof, base}, false},
		"body quote in both, spaced": {"open redirect", []string{location, "moved   to"}, []sent{base, proof, base}, false},
		"other header in both":       {"open redirect", []string{location, "X-Same: 1"}, []sent{{base.role, base.target, "/home\r\nX-Same: 1", base.body}, {proof.role, proof.target, proof.to + "\r\nX-Same: 1", proof.body}, {base.role, base.target, "/home\r\nX-Same: 1", base.body}}, false},
		"class in the name":          {"web: Open redirect", []string{location}, []sent{base, proof, base}, true},
		"header in both":             {"open redirect", []string{"evil.example now", location}, []sent{{base.role, base.target, replayLanding, base.body}, proof, {base.role, base.target, replayLanding, base.body}}, false},
		"second baseline":            {"open redirect", []string{"evil.example now"}, []sent{base, {"baseline", "/go?next=3", "/", "evil.example now"}, proof, base}, false},
		"two proofs":                 {"open redirect", []string{location, "second text"}, []sent{base, proof, {"verification", "/go?next=3", "/home", "second text"}, base}, true},
		"baseline moves":             {"open redirect", []string{location}, []sent{base, proof, {base.role, base.target, "/x", base.body}}, false},
		"baseline text moves":        {"open redirect", []string{location}, []sent{base, proof, {base.role, base.target, base.to, "quite another answer of the page"}}, false},
		"oracle silent":              {"sql injection", []string{location}, []sent{base, proof, base}, false},
		"no effect":                  {"open redirect", []string{"evil.example now"}, []sent{base, {proof.role, proof.target, "/home", proof.body}, base}, false},
		"not of the request":         {"open redirect", []string{location}, []sent{base, {proof.role, "/go?next=2", proof.to, proof.body}, base}, false},
		"receipt of callback":        {"open redirect", []string{"evil.example now"}, []sent{base, {"proof", "/callback?next=" + replayLanding, replayLanding, `{"received":true,"message":"evil.example now"}`}, base}, false},
	} {
		var replies []replayReply
		for _, a := range tc.sent {
			r, err := freshReply(a.role, a.target, 302, "Location: "+a.to, a.body)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			replies = append(replies, r)
		}
		class, title, _ := strings.Cut(tc.class, ": ")
		if err := judgeReplay(&db.DBFinding{VulnClass: class, Name: title}, tc.quotes, replies); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestReplayEvidenceIsBoundedAndHoldsNoSecret(t *testing.T) {
	t.Parallel()
	r := replayReply{replayExchange: replayExchange{role: "proof", snap: db.TrafficEvidenceSnapshot{SourceTrafficID: "old", Status: 200, ReqHead: "Cookie: sid=topsecret"}}, id: "new",
		answer: traffic.AccessAnswer{Status: 204, Body: []byte("topsecret")}}
	quotes := []string{"Set-Cookie: sid=topsecret; HttpOnly", "Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789", strings.Repeat("q", 100)}
	for n := range 9 {
		quotes = append(quotes, fmt.Sprintf("quote %d", n))
	}
	evidence, control := replayEvidence(quotes, []replayReply{{replayExchange: replayExchange{role: "baseline"}, id: "b1"}, r})
	for _, secret := range []string{"topsecret", "abcdefghijklmnop", strings.Repeat("q", 61), "quote 7"} {
		if strings.Contains(evidence+control, secret) {
			t.Errorf("%q stands in %q", secret, evidence)
		}
	}
	for _, want := range []string{"- proof: exchange old sent again as new, status 204 (recorded 200)", "- `quote 6`\n", "- and 2 more\n"} {
		if !strings.Contains(evidence, want) {
			t.Errorf("%q is missing in %q", want, evidence)
		}
	}
	if !strings.Contains(control, " sent again as b1,") || strings.Contains(control, "new") {
		t.Errorf("control %q", control)
	}
	if evidence, _ := replayEvidence(quotes[:cleanRoomReplayShownQuotes], nil); strings.Contains(evidence, "more") {
		t.Errorf("no quote is left out: %q", evidence)
	}
	// The target wrote the quote: it stays one piece of code on its line.
	if evidence, _ := replayEvidence([]string{"a `b`\n\n### Title\n![c](http://d.test/)"}, nil); evidence != "Found again in the proof:\n- `a 'b' ### Title ![c](http://d.test/)`\n" {
		t.Errorf("evidence %q", evidence)
	}
}
