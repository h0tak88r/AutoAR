package server

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type encryptedDNSLogStub struct {
	mu      sync.Mutex
	pubKeys map[string]*rsa.PublicKey
	queued  map[string][]json.RawMessage
	onPoll  func(id string)
	polls   atomic.Int32
	srv     *httptest.Server
}

func newEncryptedDNSLogStub(t *testing.T) (*encryptedDNSLogStub, dnslogConfigValue) {
	t.Helper()
	t.Setenv("ARTEX_DNSLOG_ALLOW_LOCAL", "1")
	st := &encryptedDNSLogStub{
		pubKeys: map[string]*rsa.PublicKey{},
		queued:  map[string][]json.RawMessage{},
	}
	st.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/register":
			var req struct {
				PublicKey     string `json:"public-key"`
				CorrelationID string `json:"correlation-id"`
			}
			if json.NewDecoder(r.Body).Decode(&req) != nil {
				w.WriteHeader(400)
				return
			}
			pemBytes, err := base64.StdEncoding.DecodeString(req.PublicKey)
			if err != nil {
				w.WriteHeader(400)
				return
			}
			block, _ := pem.Decode(pemBytes)
			pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				w.WriteHeader(400)
				return
			}
			st.mu.Lock()
			st.pubKeys[req.CorrelationID] = pubAny.(*rsa.PublicKey)
			st.mu.Unlock()
			_, _ = w.Write([]byte(`{"message":"registration successful"}`))
		case "/poll":
			st.polls.Add(1)
			id := r.URL.Query().Get("id")
			st.mu.Lock()
			hook := st.onPoll
			pub := st.pubKeys[id]
			events := st.queued[id]
			st.queued[id] = nil
			st.mu.Unlock()
			if hook != nil {
				hook(id)
			}
			if len(events) == 0 || pub == nil {
				_, _ = w.Write([]byte(`{"data":[]}`))
				return
			}
			aesKey := make([]byte, 32)
			_, _ = rand.Read(aesKey)
			encKey, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, aesKey, nil)
			if err != nil {
				w.WriteHeader(500)
				return
			}
			block, _ := aes.NewCipher(aesKey)
			data := make([]string, 0, len(events))
			for _, plain := range events {
				iv := make([]byte, aes.BlockSize)
				_, _ = rand.Read(iv)
				ct := make([]byte, len(plain))
				cipher.NewCTR(block, iv).XORKeyStream(ct, plain)
				buf := append(iv, ct...)
				data = append(data, base64.StdEncoding.EncodeToString(buf))
			}
			resp, _ := json.Marshal(map[string]any{
				"aes_key": base64.StdEncoding.EncodeToString(encKey),
				"data":    data,
			})
			_, _ = w.Write(resp)
		case "/deregister":
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(st.srv.Close)
	cfg := dnslogConfigValue{Enabled: true, Server: st.srv.URL, Domain: "callbacks.example"}
	return st, cfg
}

func (st *encryptedDNSLogStub) enqueue(corrID string, event map[string]any) {
	raw, _ := json.Marshal(event)
	st.mu.Lock()
	st.queued[corrID] = append(st.queued[corrID], raw)
	st.mu.Unlock()
}

func TestDNSLogPollIntervalParsing(t *testing.T) {
	t.Setenv(DNSLogPollIntervalEnv, "")
	if d, on := dnslogPollInterval(); !on || d != dnslogDefaultPollInterval {
		t.Fatalf("default = (%v, %v), want (%v, true)", d, on, dnslogDefaultPollInterval)
	}
	for _, off := range []string{"0", "off", "OFF", "false", "disabled"} {
		t.Setenv(DNSLogPollIntervalEnv, off)
		if d, on := dnslogPollInterval(); on || d != 0 {
			t.Fatalf("env=%q -> (%v, %v), want (0, false)", off, d, on)
		}
	}
	t.Setenv(DNSLogPollIntervalEnv, "100ms")
	if d, on := dnslogPollInterval(); !on || d != dnslogMinPollInterval {
		t.Fatalf("clamped = (%v, %v), want (%v, true)", d, on, dnslogMinPollInterval)
	}
	t.Setenv(DNSLogPollIntervalEnv, "30s")
	if d, on := dnslogPollInterval(); !on || d != 30*time.Second {
		t.Fatalf("30s = (%v, %v), want (30s, true)", d, on)
	}
}

func TestDNSLogBackgroundPollBuffersForManualPollAndDedupes(t *testing.T) {
	stub, cfg := newEncryptedDNSLogStub(t)
	var svc dnslogService

	alloc, err := svc.CreateWithAttribution(t.Context(), "task:42", cfg, dnslogAttribution{
		TaskID:       42,
		IntentID:     99,
		Target:       "https://api.example.com/webhooks",
		Param:        "callback_url",
		PayloadClass: "ssrf",
		Note:         "delayed webhook check",
	})
	if err != nil {
		t.Fatal(err)
	}
	if alloc.Target != "https://api.example.com/webhooks" || alloc.Param != "callback_url" || alloc.PayloadClass != "ssrf" {
		t.Fatalf("unexpected allocation attribution: %+v", alloc)
	}
	uid := strings.SplitN(alloc.Domain, ".", 2)[0]

	// Two identical DNS A retries + one HTTP hit + one foreign unique-id (must be ignored).
	stub.enqueue(alloc.ID, map[string]any{
		"protocol": "dns", "unique-id": uid, "q-type": "A",
		"remote-address": "198.51.100.10", "timestamp": "2026-12-14T18:00:00Z",
	})
	stub.enqueue(alloc.ID, map[string]any{
		"protocol": "dns", "unique-id": uid, "q-type": "A",
		"remote-address": "198.51.100.10", "timestamp": "2026-12-14T18:00:01Z",
	})
	stub.enqueue(alloc.ID, map[string]any{
		"protocol": "http", "unique-id": uid,
		"remote-address": "198.51.100.10", "timestamp": "2026-12-14T18:00:02Z",
		"raw-request": "GET /hit HTTP/1.1\r\nHost: " + alloc.Domain,
	})
	stub.enqueue(alloc.ID, map[string]any{
		"protocol": "dns", "unique-id": "other-allocation-uid",
		"remote-address": "198.51.100.99",
	})

	handle, novel, err := svc.PollBackground(t.Context(), "task:42", alloc.ID, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if handle.Attr.TaskID != 42 || handle.Attr.IntentID != 99 || handle.Attr.PayloadClass != "ssrf" {
		t.Fatalf("unexpected handle attr: %+v", handle)
	}
	// Duplicate DNS A retry collapsed; DNS + HTTP both reported; foreign uid dropped.
	if len(novel) != 2 {
		t.Fatalf("novel = %d, want 2 (1 deduped dns + 1 http)", len(novel))
	}

	// Another identical DNS A retry arrives later -> must NOT re-trigger async wakeup.
	stub.enqueue(alloc.ID, map[string]any{
		"protocol": "dns", "unique-id": uid, "q-type": "A",
		"remote-address": "198.51.100.10", "timestamp": "2026-12-14T18:00:10Z",
	})
	_, novel2, err := svc.PollBackground(t.Context(), "task:42", alloc.ID, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(novel2) != 0 {
		t.Fatalf("expected duplicate retry to be deduped, got %d novel events", len(novel2))
	}

	// Manual poll afterwards still receives all buffered events (never stolen by background poll).
	manual, err := svc.Poll(t.Context(), "task:42", alloc.ID, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(manual) != 4 {
		t.Fatalf("manual poll = %d events, want 4 buffered events", len(manual))
	}
	// Subsequent manual poll drains cleanly to 0.
	manual2, err := svc.Poll(t.Context(), "task:42", alloc.ID, cfg)
	if err != nil || len(manual2) != 0 {
		t.Fatalf("second manual poll = (%d, %v), want (0, nil)", len(manual2), err)
	}
}

func TestDNSLogOOBWakesActiveTaskPlannerAndSkipsPausedTasks(t *testing.T) {
	stub, cfg := newEncryptedDNSLogStub(t)
	task := &Task{
		ID:     "77",
		Status: "running",
		notify: make(chan struct{}, 1),
	}
	paused := &Task{
		ID:     "78",
		Status: "running",
		Paused: true,
		notify: make(chan struct{}, 1),
	}
	m := &Manager{tasks: map[string]*Task{"77": task, "78": paused}}
	s := &Server{
		m: m,
		dnslogCfgFn: func() (dnslogConfigValue, error) {
			return cfg, nil
		},
	}

	allocActive, err := s.dnslogService.CreateWithAttribution(t.Context(), "task:77", cfg, dnslogAttribution{
		TaskID:       77,
		IntentID:     314,
		Target:       "https://app.example.com/api/import",
		Param:        "xml_url",
		PayloadClass: "xxe",
	})
	if err != nil {
		t.Fatal(err)
	}
	allocPaused, err := s.dnslogService.CreateWithAttribution(t.Context(), "task:78", cfg, dnslogAttribution{
		TaskID: 78,
	})
	if err != nil {
		t.Fatal(err)
	}
	uidActive := strings.SplitN(allocActive.Domain, ".", 2)[0]
	stub.enqueue(allocActive.ID, map[string]any{
		"protocol":       "http",
		"unique-id":      uidActive,
		"full-id":        "xxe1." + uidActive,
		"remote-address": "203.0.113.42",
		"timestamp":      "2026-12-14T18:05:00Z",
		"raw-request":    "GET /xxe-probe HTTP/1.1\r\nHost: " + allocActive.Domain,
	})
	uidPaused := strings.SplitN(allocPaused.Domain, ".", 2)[0]
	stub.enqueue(allocPaused.ID, map[string]any{
		"protocol":       "dns",
		"unique-id":      uidPaused,
		"remote-address": "203.0.113.43",
	})

	// Run the real pollDNSLogOnce path: only active task 77 may be polled; paused task 78 must be skipped.
	woke := s.pollDNSLogOnce(t.Context())
	if woke != 1 {
		t.Fatalf("pollDNSLogOnce woke = %d, want 1", woke)
	}
	if stub.polls.Load() != 1 {
		t.Fatalf("polls = %d, want 1 (paused task must not be polled)", stub.polls.Load())
	}

	select {
	case <-task.notify:
	default:
		t.Fatal("planner notify channel was not signaled on OOB hit")
	}
	if !task.hasPendingOOB() {
		t.Fatal("expected hasPendingOOB()=true before triggers are drained")
	}
	trigs := task.drainTriggers()
	if task.hasPendingOOB() {
		t.Fatal("expected hasPendingOOB()=false after triggers are drained")
	}
	if len(trigs) != 1 {
		t.Fatalf("triggers = %+v, want 1", trigs)
	}
	if trigs[0].Kind != "oob_callback" || trigs[0].IntentID != 314 {
		t.Fatalf("unexpected trigger: %+v", trigs[0])
	}
	for _, want := range []string{"http", "203.0.113.42", "full_id=xxe1." + uidActive, "class=xxe", "param=xml_url", "app.example.com/api/import"} {
		if !strings.Contains(trigs[0].Detail, want) {
			t.Fatalf("trigger detail missing %q: %s", want, trigs[0].Detail)
		}
	}
}

func TestDNSLogOOBDedupeUsesFullIDAndStripsNULBytes(t *testing.T) {
	stub, cfg := newEncryptedDNSLogStub(t)
	var svc dnslogService

	alloc, err := svc.CreateWithAttribution(t.Context(), "task:88", cfg, dnslogAttribution{
		TaskID:       88,
		Target:       "https://app.example.com/\x00api",
		Param:        "url\x00",
		PayloadClass: "ssrf",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(alloc.Target, "\x00") || strings.Contains(alloc.Param, "\x00") {
		t.Fatalf("attribution retained NUL bytes: %+v", alloc)
	}
	uid := strings.SplitN(alloc.Domain, ".", 2)[0]

	// Two DNS hits from the SAME resolver with DIFFERENT full-id prefixes must both surface.
	stub.enqueue(alloc.ID, map[string]any{
		"protocol": "dns", "unique-id": uid, "full-id": "probe1." + uid, "q-type": "A",
		"remote-address": "198.51.100.50", "raw-request": "GET /\x00secret HTTP/1.1",
	})
	stub.enqueue(alloc.ID, map[string]any{
		"protocol": "dns", "unique-id": uid, "full-id": "probe2." + uid, "q-type": "A",
		"remote-address": "198.51.100.50", "raw-request": "GET /probe2 HTTP/1.1",
	})
	// Exact duplicate of probe1 must be deduped.
	stub.enqueue(alloc.ID, map[string]any{
		"protocol": "dns", "unique-id": uid, "full-id": "probe1." + uid, "q-type": "A",
		"remote-address": "198.51.100.50",
	})

	_, novel, err := svc.PollBackground(t.Context(), "task:88", alloc.ID, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(novel) != 2 {
		t.Fatalf("novel = %d, want 2 (distinct full-ids must not collide)", len(novel))
	}
	ev0 := parseDNSLogEvent(novel[0])
	rawJSON, _ := json.Marshal(ev0)
	if strings.Contains(string(rawJSON), `\u0000`) || strings.Contains(ev0.RawRequest, "\x00") {
		t.Fatalf("parsed event retained NUL byte: %s", rawJSON)
	}
	if ev0.FullID != "probe1."+uid {
		t.Fatalf("FullID = %q, want %q", ev0.FullID, "probe1."+uid)
	}
}

func TestDNSLogOOBRecordsFactAndWakesPlannerPG(t *testing.T) {
	stub, cfg := newEncryptedDNSLogStub(t)
	s, _, _ := trafficEvidenceServer(t)
	old, ok, err := s.m.pg.GetSetting(settingDNSLog)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if ok {
			_ = s.m.pg.SetSetting(settingDNSLog, old)
		} else {
			_, _ = s.m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingDNSLog)
		}
	})
	rawCfg, _ := json.Marshal(cfg)
	if err := s.m.pg.SetSetting(settingDNSLog, string(rawCfg)); err != nil {
		t.Fatal(err)
	}

	task, err := s.m.CreateTask("oob async test", "verify blind ssrf", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(tid) })
	intentID, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "test webhook ssrf"}, 1, "open", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}

	tool := s.dnslogTool()
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: tid, IntentID: intentID})
	res, err := tool.Call(ctx, json.RawMessage(`{"action":"create","target":"https://app.example.com/hooks","param":"url","payload_class":"ssrf"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("create failed: %v %s", err, res.Flatten())
	}
	var alloc dnslogAllocation
	if err := json.Unmarshal([]byte(res.Flatten()), &alloc); err != nil {
		t.Fatal(err)
	}
	uid := strings.SplitN(alloc.Domain, ".", 2)[0]
	stub.enqueue(alloc.ID, map[string]any{
		"protocol":       "dns",
		"unique-id":      uid,
		"q-type":         "A",
		"remote-address": "198.51.100.77",
		"timestamp":      "2026-12-14T18:10:00Z",
	})

	woke := s.pollDNSLogOnce(t.Context())
	if woke != 1 {
		t.Fatalf("pollDNSLogOnce woke = %d, want 1", woke)
	}
	facts, err := task.Store.ListByKind(db.KindFact, 50)
	if err != nil {
		t.Fatal(err)
	}
	foundFact := false
	for _, f := range facts {
		if f.Origin == "dnslog" {
			var p map[string]any
			_ = json.Unmarshal(f.Payload, &p)
			if p["source"] != "target_response" || p["provenance"] != "recorded_activity" || p["payload_class"] != "ssrf" || p["param"] != "url" {
				t.Fatalf("unexpected OOB fact payload: %+v", p)
			}
			foundFact = true
		}
	}
	if !foundFact {
		t.Fatal("expected server-recorded dnslog OOB fact")
	}
	acts, _, err := task.Store.ActivityList(nil, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	foundOOBAct := false
	for _, a := range acts {
		if a.Worker == "dnslog" {
			if a.Kind != "oob_callback" {
				t.Fatalf("dnslog OOB activity kind = %q, want %q", a.Kind, "oob_callback")
			}
			foundOOBAct = true
		}
	}
	if !foundOOBAct {
		t.Fatal("expected server-recorded dnslog oob_callback activity")
	}
	trigs := task.drainTriggers()
	if len(trigs) == 0 || trigs[len(trigs)-1].Kind != "oob_callback" || trigs[len(trigs)-1].IntentID != intentID {
		t.Fatalf("expected oob_callback trigger for intent %d, got %+v", intentID, trigs)
	}

	// Verify seedDNSLog upgrades an older pre-existing DB row to include the new attribution schema.
	_, _ = s.m.pg.Exec(`DELETE FROM settings WHERE key='tool_schema_refresh_v9_dnslog_oob_attr'`)
	_, _ = s.m.pg.Exec(`UPDATE tools SET schema='{"type":"object","properties":{"action":{"type":"string"},"id":{"type":"string"}}}'::jsonb WHERE key='dnslog'`)
	if err := s.seedDNSLog(); err != nil {
		t.Fatal(err)
	}
	upgraded, err := s.m.pg.GetTool("dnslog")
	if err != nil || upgraded == nil || !strings.Contains(string(upgraded.Schema), `"payload_class"`) || !strings.Contains(string(upgraded.Schema), `"target"`) {
		t.Fatalf("seedDNSLog did not upgrade existing dnslog schema: %+v, %v", upgraded, err)
	}

	// Verify a NUL byte in callback raw-request does not break PostgreSQL JSONB persistence.
	stub.enqueue(alloc.ID, map[string]any{
		"protocol":       "http",
		"unique-id":      uid,
		"full-id":        "nulprobe." + uid,
		"remote-address": "198.51.100.78",
		"raw-request":    "GET /a\x00b HTTP/1.1",
	})
	if woke2 := s.pollDNSLogOnce(t.Context()); woke2 != 1 {
		t.Fatalf("NUL callback pollDNSLogOnce woke = %d, want 1", woke2)
	}
}

// Under PlanQuietMode (the default), ordinary edge wake-ups are skipped while
// work is in flight and goals are unchanged, but an asynchronous oob_callback
// must still wake the real plannerLoop immediately.
func TestDNSLogOOBWakesPlannerLoopUnderQuietModePG(t *testing.T) {
	skipWithoutDSN(t)
	_, task, e := planningLoopFixture(t)
	task.updateLifecycle(func(state *taskLifecycleState) { state.PlanQuietMode = true })
	// Keep an open intent in flight so quietSkipEdge(task) evaluates to true.
	if _, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "in-flight probe"}, 1, "running", "planner", nil); err != nil {
		t.Fatal(err)
	}
	if fp, err := task.Store.OpenGoalFingerprint(); err == nil {
		e.goalFP.Store(task.ID, fp)
	}
	var sawOOB atomic.Bool
	provider := &planningLoopProvider{}
	provider.response = func(_ int, req llm.CompletionRequest) (llm.Message, string, error) {
		raw, _ := json.Marshal(req.Messages)
		if strings.Contains(string(raw), "oob_callback") && strings.Contains(string(raw), "198.51.100.88") {
			sawOOB.Store(true)
		}
		return planningText("acknowledged"), "end_turn", nil
	}
	p := agent.NewPlanner(provider, "fixture", t.TempDir(), nil, 100000, 2)
	p.SetNonStreaming(func() bool { return true })
	w, _ := fixtureWorker(t)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return p, w })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.Run(ctx, task)
	// First confirm an ordinary edge wake is skipped under quiet mode.
	task.NotifyDone(999999)
	time.Sleep(150 * time.Millisecond)
	if provider.calls.Load() != 0 {
		t.Fatalf("ordinary edge woke planner under quiet mode: calls=%d", provider.calls.Load())
	}
	// Now deliver an OOB callback: quiet mode must NOT suppress it.
	task.NotifyOOB(0, "OOB DNSLog callback (dns, 1 hit) remote=198.51.100.88")
	waitPlanning(t, 5*time.Second, func() bool { return sawOOB.Load() })
	e.StopTask(task.ID)
}

func TestDNSLogDrainTriggersIfNoOOBPreservesConcurrentOOB(t *testing.T) {
	t.Parallel()
	task := &Task{
		ID:     "901",
		notify: make(chan struct{}, 1),
	}

	// Ordinary triggers are drained when no OOB callback is queued.
	task.NotifyDone(10)
	if !task.drainTriggersIfNoOOB(1) {
		t.Fatal("expected drainTriggersIfNoOOB()=true when only done trigger is pending")
	}
	if got := task.drainTriggers(); len(got) != 0 {
		t.Fatalf("expected empty triggers after drain, got %+v", got)
	}

	// Presence of an oob_callback prevents draining and preserves all triggers.
	task.NotifyDone(11)
	task.NotifyOOB(12, "OOB DNSLog callback (dns, 1 hit)")
	if task.drainTriggersIfNoOOB(1) {
		t.Fatal("expected drainTriggersIfNoOOB()=false when oob_callback is pending")
	}
	got := task.drainTriggers()
	if len(got) != 2 || got[1].Kind != "oob_callback" || got[1].IntentID != 12 {
		t.Fatalf("expected triggers preserved intact, got %+v", got)
	}

	// Concurrent race check: an oob_callback arriving concurrently with
	// drainTriggersIfNoOOB must never be lost regardless of interleaving.
	for i := range 200 {
		task.NotifyDone(int64(i + 1))
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			task.NotifyOOB(int64(i+1), "concurrent OOB hit")
		}()
		go func() {
			defer wg.Done()
			<-start
			_ = task.drainTriggersIfNoOOB(0)
		}()
		close(start)
		wg.Wait()

		remaining := task.drainTriggers()
		foundOOB := false
		for _, ev := range remaining {
			if ev.Kind == "oob_callback" && ev.IntentID == int64(i+1) {
				foundOOB = true
				break
			}
		}
		if !foundOOB {
			t.Fatalf("iteration %d: concurrent oob_callback was dropped (remaining=%+v)", i, remaining)
		}
	}
}

func TestDNSLogOOBSkipsPausedAndDeletedTasksAfterPoll(t *testing.T) {
	t.Run("zero_active_tasks_skips_config_read", func(t *testing.T) {
		_, cfg := newEncryptedDNSLogStub(t)
		paused := &Task{
			ID:     "101",
			Status: "running",
			Paused: true,
			notify: make(chan struct{}, 1),
		}
		var cfgCalls atomic.Int32
		s := &Server{
			m: &Manager{tasks: map[string]*Task{"101": paused}},
			dnslogCfgFn: func() (dnslogConfigValue, error) {
				cfgCalls.Add(1)
				return cfg, nil
			},
		}
		if _, err := s.dnslogService.CreateWithAttribution(t.Context(), "task:101", cfg, dnslogAttribution{TaskID: 101}); err != nil {
			t.Fatal(err)
		}
		if woke := s.pollDNSLogOnce(t.Context()); woke != 0 {
			t.Fatalf("woke = %d, want 0", woke)
		}
		if cfgCalls.Load() != 0 {
			t.Fatalf("cfgCalls = %d, want 0 when no active task holds a session", cfgCalls.Load())
		}
	})

	t.Run("paused_mid_poll_skips_write", func(t *testing.T) {
		stub, cfg := newEncryptedDNSLogStub(t)
		task := &Task{
			ID:     "102",
			Status: "running",
			notify: make(chan struct{}, 1),
		}
		e := NewEngine(nil)
		s := &Server{
			m:      &Manager{tasks: map[string]*Task{"102": task}},
			engine: e,
			dnslogCfgFn: func() (dnslogConfigValue, error) {
				return cfg, nil
			},
		}
		alloc, err := s.dnslogService.CreateWithAttribution(t.Context(), "task:102", cfg, dnslogAttribution{TaskID: 102, IntentID: 5})
		if err != nil {
			t.Fatal(err)
		}
		uid := strings.SplitN(alloc.Domain, ".", 2)[0]
		stub.enqueue(alloc.ID, map[string]any{
			"protocol": "dns", "unique-id": uid, "remote-address": "198.51.100.12",
		})
		stub.mu.Lock()
		stub.onPoll = func(string) {
			task.updateLifecycle(func(st *taskLifecycleState) { st.Paused = true })
			e.Pause(task.ID, agent.AbortPausedByUser)
		}
		stub.mu.Unlock()

		if woke := s.pollDNSLogOnce(t.Context()); woke != 0 {
			t.Fatalf("woke = %d, want 0 for task paused mid-poll", woke)
		}
		if trigs := task.drainTriggers(); len(trigs) != 0 {
			t.Fatalf("expected no triggers for mid-poll paused task, got %+v", trigs)
		}
		select {
		case <-task.notify:
			t.Fatal("planner notify should not fire for task paused mid-poll")
		default:
		}
		if got := e.inflightCount(task.ID); got != 0 {
			t.Fatalf("inflight = %d, want 0", got)
		}
	})

	t.Run("deleting_mid_poll_skips_write", func(t *testing.T) {
		stub, cfg := newEncryptedDNSLogStub(t)
		task := &Task{
			ID:     "103",
			Status: "running",
			notify: make(chan struct{}, 1),
		}
		e := NewEngine(nil)
		s := &Server{
			m:      &Manager{tasks: map[string]*Task{"103": task}},
			engine: e,
			dnslogCfgFn: func() (dnslogConfigValue, error) {
				return cfg, nil
			},
		}
		alloc, err := s.dnslogService.CreateWithAttribution(t.Context(), "task:103", cfg, dnslogAttribution{TaskID: 103, IntentID: 6})
		if err != nil {
			t.Fatal(err)
		}
		uid := strings.SplitN(alloc.Domain, ".", 2)[0]
		stub.enqueue(alloc.ID, map[string]any{
			"protocol": "http", "unique-id": uid, "remote-address": "198.51.100.13",
		})
		stub.mu.Lock()
		stub.onPoll = func(string) {
			e.BeginDelete(task.ID)
		}
		stub.mu.Unlock()

		if woke := s.pollDNSLogOnce(t.Context()); woke != 0 {
			t.Fatalf("woke = %d, want 0 for task deleting mid-poll", woke)
		}
		if trigs := task.drainTriggers(); len(trigs) != 0 {
			t.Fatalf("expected no triggers for deleting task, got %+v", trigs)
		}
		select {
		case <-task.notify:
			t.Fatal("planner notify should not fire for deleting task")
		default:
		}
		if got := e.inflightCount(task.ID); got != 0 {
			t.Fatalf("inflight = %d, want 0", got)
		}
	})

	t.Run("deleted_and_unregistered_mid_poll_skips_write", func(t *testing.T) {
		stub, cfg := newEncryptedDNSLogStub(t)
		task := &Task{
			ID:     "104",
			Status: "running",
			notify: make(chan struct{}, 1),
		}
		m := &Manager{tasks: map[string]*Task{"104": task}}
		e := NewEngine(m)
		s := &Server{
			m:      m,
			engine: e,
			dnslogCfgFn: func() (dnslogConfigValue, error) {
				return cfg, nil
			},
		}
		alloc, err := s.dnslogService.CreateWithAttribution(t.Context(), "task:104", cfg, dnslogAttribution{TaskID: 104, IntentID: 7})
		if err != nil {
			t.Fatal(err)
		}
		uid := strings.SplitN(alloc.Domain, ".", 2)[0]
		stub.enqueue(alloc.ID, map[string]any{
			"protocol": "dns", "unique-id": uid, "remote-address": "198.51.100.14",
		})
		stub.mu.Lock()
		stub.onPoll = func(string) {
			e.BeginDelete(task.ID)
			m.mu.Lock()
			delete(m.tasks, task.ID)
			m.mu.Unlock()
			e.StopTask(task.ID)
		}
		stub.mu.Unlock()

		if woke := s.pollDNSLogOnce(t.Context()); woke != 0 {
			t.Fatalf("woke = %d, want 0 for task removed mid-poll", woke)
		}
		if trigs := task.drainTriggers(); len(trigs) != 0 {
			t.Fatalf("expected no triggers for removed task, got %+v", trigs)
		}
		select {
		case <-task.notify:
			t.Fatal("planner notify should not fire for removed task")
		default:
		}
	})
}

func TestDNSLogOOBMidPollPauseAndDeleteBlockPGWrites(t *testing.T) {
	stub, cfg := newEncryptedDNSLogStub(t)
	s, _, _ := trafficEvidenceServer(t)
	s.dnslogCfgFn = func() (dnslogConfigValue, error) { return cfg, nil }

	for _, mode := range []string{"pause", "delete"} {
		t.Run(mode, func(t *testing.T) {
			task, err := s.m.CreateTask("oob mid-poll "+mode, "verify no post-poll writes", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			tid, _ := strconv.ParseInt(task.ID, 10, 64)
			t.Cleanup(func() {
				s.engine.StopTask(task.ID)
				_ = s.m.pg.DeleteTask(tid)
			})
			intentID, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "probe"}, 1, "open", "planner", nil)
			if err != nil {
				t.Fatal(err)
			}
			alloc, err := s.dnslogService.CreateWithAttribution(t.Context(), "task:"+task.ID, cfg, dnslogAttribution{
				TaskID:       tid,
				IntentID:     intentID,
				PayloadClass: "ssrf",
			})
			if err != nil {
				t.Fatal(err)
			}
			uid := strings.SplitN(alloc.Domain, ".", 2)[0]
			stub.enqueue(alloc.ID, map[string]any{
				"protocol": "dns", "unique-id": uid, "remote-address": "198.51.100.66",
			})
			stub.mu.Lock()
			stub.onPoll = func(id string) {
				if id != alloc.ID {
					return
				}
				if mode == "pause" {
					task.updateLifecycle(func(st *taskLifecycleState) { st.Paused = true })
					s.engine.Pause(task.ID, agent.AbortPausedByUser)
				} else {
					s.engine.BeginDelete(task.ID)
				}
			}
			stub.mu.Unlock()

			if woke := s.pollDNSLogOnce(t.Context()); woke != 0 {
				t.Fatalf("woke = %d, want 0 after mid-poll %s", woke, mode)
			}
			facts, err := task.Store.ListByKind(db.KindFact, 50)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range facts {
				if f.Origin == "dnslog" {
					t.Fatalf("unexpected dnslog fact written after mid-poll %s: %+v", mode, f)
				}
			}
			acts, _, err := task.Store.ActivityList(nil, 0, 50)
			if err != nil {
				t.Fatal(err)
			}
			for _, a := range acts {
				if a.Worker == "dnslog" {
					t.Fatalf("unexpected dnslog activity written after mid-poll %s: %+v", mode, a)
				}
			}
			if trigs := task.drainTriggers(); len(trigs) != 0 {
				t.Fatalf("unexpected triggers after mid-poll %s: %+v", mode, trigs)
			}
		})
	}
}

func TestDNSLogFailedCreateClosesSessionForConcurrentPollWaiters(t *testing.T) {
	t.Setenv("ARTEX_DNSLOG_ALLOW_LOCAL", "1")
	registerEntered := make(chan struct{})
	releaseRegister := make(chan struct{})
	var registerOnce sync.Once
	var pollCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/register":
			registerOnce.Do(func() { close(registerEntered) })
			<-releaseRegister
			w.WriteHeader(http.StatusInternalServerError)
		case "/poll":
			pollCalls.Add(1)
			_, _ = w.Write([]byte(`{"data":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := dnslogConfigValue{Enabled: true, Server: srv.URL, Domain: "callbacks.example"}
	var svc dnslogService

	createErrCh := make(chan error, 1)
	go func() {
		_, err := svc.CreateWithAttribution(t.Context(), "task:555", cfg, dnslogAttribution{TaskID: 555})
		createErrCh <- err
	}()

	<-registerEntered

	sessions := svc.ActiveTaskSessions()
	if len(sessions) != 1 {
		close(releaseRegister)
		t.Fatalf("ActiveTaskSessions = %d, want 1 during in-flight registration", len(sessions))
	}
	sess := sessions[0]

	// Synchronously look up the reserved session before registration fails so
	// the waiter is guaranteed to block inside x.acquire(ctx) on x.gate.
	reserved, err := svc.lookup(sess.Owner, sess.ID, cfg)
	if err != nil {
		close(releaseRegister)
		t.Fatalf("lookup during registration failed: %v", err)
	}

	acquireErrCh := make(chan error, 1)
	go func() {
		acquireErrCh <- reserved.acquire(t.Context())
	}()

	pollErrCh := make(chan error, 1)
	go func() {
		_, _, err := svc.PollBackground(t.Context(), sess.Owner, sess.ID, cfg)
		pollErrCh <- err
	}()

	// Allow both waiters to park on x.gate before letting /register fail.
	time.Sleep(25 * time.Millisecond)
	close(releaseRegister)

	if err := <-createErrCh; err == nil {
		t.Fatal("expected CreateWithAttribution to fail on HTTP 500")
	}
	if err := <-acquireErrCh; err == nil {
		<-reserved.gate
		t.Fatal("expected blocked x.acquire waiter to see x.closed == true after failed registration")
	}
	if err := <-pollErrCh; err == nil {
		t.Fatal("expected concurrent PollBackground waiter to fail after failed registration")
	}
	if got := pollCalls.Load(); got != 0 {
		t.Fatalf("pollCalls = %d, want 0 for failed registration", got)
	}
	if rem := svc.ActiveTaskSessions(); len(rem) != 0 {
		t.Fatalf("ActiveTaskSessions after failed create = %d, want 0", len(rem))
	}
}

func TestDNSLogUTF8SafeTruncation(t *testing.T) {
	t.Parallel()
	// 3-byte CJK runes and 4-byte emoji straddling dnslogMaxAttrField (256 bytes).
	cjk := strings.Repeat("漢", 100) // 300 bytes
	gotAttr := sanitizeDNSLogAttrField(cjk)
	if !utf8.ValidString(gotAttr) {
		t.Fatalf("sanitizeDNSLogAttrField split multi-byte CJK rune: len=%d", len(gotAttr))
	}
	if len(gotAttr) > dnslogMaxAttrField || len(gotAttr) != 255 {
		t.Fatalf("sanitizeDNSLogAttrField CJK len = %d, want 255", len(gotAttr))
	}

	emoji := "a" + strings.Repeat("🔥", 70) // 1 + 280 bytes; byte 256 lands mid-emoji
	gotEmoji := sanitizeDNSLogAttrField(emoji)
	if !utf8.ValidString(gotEmoji) {
		t.Fatalf("sanitizeDNSLogAttrField split multi-byte emoji: len=%d", len(gotEmoji))
	}
	if len(gotEmoji) > dnslogMaxAttrField || len(gotEmoji) != 253 {
		t.Fatalf("sanitizeDNSLogAttrField emoji len = %d, want 253", len(gotEmoji))
	}

	// parseDNSLogEvent truncates raw-request (limit 512) and full-id (limit 256) on rune boundaries.
	rawEvent, _ := json.Marshal(map[string]any{
		"protocol":       "http",
		"unique-id":      "a" + strings.Repeat("é", 70),   // 1 + 140 bytes, byte 128 lands mid-rune -> 1 + 63*2 = 127
		"full-id":        "ab" + strings.Repeat("漢", 90),  // 2 + 270 bytes, byte 256 lands mid-rune -> 2 + 84*3 = 254
		"raw-request":    "ab" + strings.Repeat("🔥", 140), // 2 + 560 bytes, byte 512 lands mid-rune -> 2 + 127*4 = 510
		"remote-address": "198.51.100.1",
	})
	ev := parseDNSLogEvent(rawEvent)
	for name, val := range map[string]string{
		"UniqueID":   ev.UniqueID,
		"FullID":     ev.FullID,
		"RawRequest": ev.RawRequest,
	} {
		if !utf8.ValidString(val) {
			t.Fatalf("parseDNSLogEvent.%s is not valid UTF-8 (len=%d)", name, len(val))
		}
	}
	if len(ev.UniqueID) != 127 {
		t.Fatalf("UniqueID len = %d, want 127 (1 + 63*2)", len(ev.UniqueID))
	}
	if len(ev.FullID) != 254 {
		t.Fatalf("FullID len = %d, want 254 (2 + 84*3)", len(ev.FullID))
	}
	if len(ev.RawRequest) != 510 {
		t.Fatalf("RawRequest len = %d, want 510 (2 + 127*4)", len(ev.RawRequest))
	}
}

func TestDNSLogOOBPauseAndDeleteAfterAdmissionBlockAllWritesPG(t *testing.T) {
	_, cfg := newEncryptedDNSLogStub(t)
	s, _, _ := trafficEvidenceServer(t)
	s.dnslogCfgFn = func() (dnslogConfigValue, error) { return cfg, nil }

	for _, mode := range []string{"pause", "pause_sql_only", "delete"} {
		t.Run(mode, func(t *testing.T) {
			task, err := s.m.CreateTask("oob post-admission "+mode, "verify post-admission pause/delete blocks all writes", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			tid, _ := strconv.ParseInt(task.ID, 10, 64)
			t.Cleanup(func() {
				s.engine.StopTask(task.ID)
				_ = s.m.pg.DeleteTask(tid)
			})
			intentID, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "probe"}, 1, "open", "planner", nil)
			if err != nil {
				t.Fatal(err)
			}

			handle := dnslogSessionHandle{
				ID:     "alloc-" + mode,
				Owner:  "task:" + task.ID,
				Domain: "probe" + mode + ".callbacks.example",
				Attr: dnslogAttribution{
					TaskID:       tid,
					IntentID:     intentID,
					PayloadClass: "ssrf",
				},
			}
			rawEv, _ := json.Marshal(map[string]any{
				"protocol":       "http",
				"unique-id":      "probe" + mode,
				"remote-address": "198.51.100.91",
				"raw-request":    "GET /post-admission HTTP/1.1",
			})

			// Hold an EXCLUSIVE table lock on activity so recordDNSLogOOBHits
			// passes admission (beginTaskOperation + dnslogTaskActive) and then
			// stalls on the PostgreSQL INSERT INTO activity statement.
			lockTx, err := s.m.pg.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			lockReleased := false
			defer func() {
				if !lockReleased {
					_ = lockTx.Rollback()
				}
			}()
			if _, err := lockTx.ExecContext(t.Context(), `LOCK TABLE activity IN EXCLUSIVE MODE`); err != nil {
				t.Fatalf("LOCK TABLE activity failed: %v", err)
			}

			done := make(chan bool, 1)
			go func() {
				done <- s.recordDNSLogOOBHits(t.Context(), task, handle, []json.RawMessage{rawEv})
			}()

			// Wait deterministically until PostgreSQL reports the activity INSERT
			// waiting on the table lock (confirming admission already succeeded).
			deadline := time.Now().Add(5 * time.Second)
			blocked := false
			for time.Now().Before(deadline) {
				var waiting int
				qErr := s.m.pg.QueryRow(`SELECT COUNT(*) FROM pg_locks WHERE NOT granted AND relation = 'activity'::regclass`).Scan(&waiting)
				if qErr == nil && waiting > 0 && s.engine.inflightCount(task.ID) > 0 {
					blocked = true
					break
				}
				time.Sleep(15 * time.Millisecond)
			}
			if !blocked {
				_ = lockTx.Rollback()
				lockReleased = true
				t.Fatal("timed out waiting for admitted OOB write to block on activity lock")
			}

			// Transition task state AFTER admission while the SQL write is blocked.
			switch mode {
			case "pause":
				if _, err := s.applyTaskControl(task, "pause"); err != nil {
					_ = lockTx.Rollback()
					lockReleased = true
					t.Fatalf("applyTaskControl(pause) failed: %v", err)
				}
			case "pause_sql_only":
				// Pause directly in PostgreSQL without cancelling execCtx to prove
				// the transaction's pre-commit FOR SHARE guard also blocks commit.
				if err := s.m.ApplyTaskPause(task.ID); err != nil {
					_ = lockTx.Rollback()
					lockReleased = true
					t.Fatalf("ApplyTaskPause failed: %v", err)
				}
			case "delete":
				if !s.beginTaskDelete(task.ID) {
					_ = lockTx.Rollback()
					lockReleased = true
					t.Fatal("beginTaskDelete returned false")
				}
			}

			// Release the SQL lock and verify the admitted OOB operation committed
			// zero activities, zero facts, and zero notifications.
			if err := lockTx.Rollback(); err != nil {
				t.Fatalf("unlock activity table failed: %v", err)
			}
			lockReleased = true

			select {
			case recorded := <-done:
				if recorded {
					t.Fatalf("mode=%s: recordDNSLogOOBHits returned true, want false", mode)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("mode=%s: timed out waiting for recordDNSLogOOBHits to exit", mode)
			}

			if got := s.engine.inflightCount(task.ID); got != 0 {
				t.Fatalf("mode=%s: inflight = %d, want 0", mode, got)
			}
			acts, _, err := task.Store.ActivityList(nil, 0, 50)
			if err != nil {
				t.Fatal(err)
			}
			for _, a := range acts {
				if a.Worker == "dnslog" {
					t.Fatalf("mode=%s: unexpected dnslog activity committed after lock release: %+v", mode, a)
				}
			}
			facts, err := task.Store.ListByKind(db.KindFact, 50)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range facts {
				if f.Origin == "dnslog" {
					t.Fatalf("mode=%s: unexpected dnslog fact committed after lock release: %+v", mode, f)
				}
			}
			if trigs := task.drainTriggers(); len(trigs) != 0 {
				t.Fatalf("mode=%s: unexpected triggers after lock release: %+v", mode, trigs)
			}
			select {
			case <-task.notify:
				t.Fatalf("mode=%s: planner notify channel should not be signaled", mode)
			default:
			}
		})
	}
}

func TestDNSLogOOBActivityRejectedByAuthoritativeProvenanceChecksPG(t *testing.T) {
	stub, cfg := newEncryptedDNSLogStub(t)
	s, _, _ := trafficEvidenceServer(t)
	s.dnslogCfgFn = func() (dnslogConfigValue, error) { return cfg, nil }

	task, err := s.m.CreateTask("oob provenance server test", "verify oob receipt cannot pass tool_result provenance", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		s.engine.StopTask(task.ID)
		_ = s.m.pg.DeleteTask(tid)
	})
	intentID, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "test oob callback provenance"}, 1, "open", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}

	alloc, err := s.dnslogService.CreateWithAttribution(t.Context(), "task:"+task.ID, cfg, dnslogAttribution{
		TaskID:       tid,
		IntentID:     intentID,
		Target:       "https://app.example.com/hook",
		Param:        "callback",
		PayloadClass: "ssrf",
	})
	if err != nil {
		t.Fatal(err)
	}
	uid := strings.SplitN(alloc.Domain, ".", 2)[0]
	planted := "FLAG{planted_by_external_oob_callback_1479}"
	stub.enqueue(alloc.ID, map[string]any{
		"protocol":       "http",
		"unique-id":      uid,
		"remote-address": "198.51.100.201",
		"raw-request":    "GET / HTTP/1.1\r\nX-Planted: " + planted,
	})

	if woke := s.pollDNSLogOnce(t.Context()); woke != 1 {
		t.Fatalf("pollDNSLogOnce woke = %d, want 1", woke)
	}

	acts, _, err := task.Store.ActivityList(nil, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	var oobAct db.Activity
	for _, a := range acts {
		if a.Worker == "dnslog" {
			oobAct = a
			break
		}
	}
	if oobAct.ID == 0 {
		t.Fatal("expected dnslog OOB activity row")
	}
	if oobAct.Kind != "oob_callback" {
		t.Fatalf("dnslog OOB activity kind = %q, want oob_callback", oobAct.Kind)
	}

	checkThree := func(label string, actID int64, line string, want bool) {
		t.Helper()
		_, _, lookupOK, _, _, err := task.Store.ToolResultActivityContainingEvidence(intentID, []string{line}, []string{line})
		if err != nil {
			t.Fatalf("%s: ToolResultActivityContainingEvidence err: %v", label, err)
		}
		provOK, err := task.Store.ActivityMatchesProvenance(actID, false)
		if err != nil {
			t.Fatalf("%s: ActivityMatchesProvenance err: %v", label, err)
		}
		citeOK, err := task.Store.ToolResultContainsQuotedLines(actID, []string{line})
		if err != nil {
			t.Fatalf("%s: ToolResultContainsQuotedLines err: %v", label, err)
		}
		if lookupOK != want || provOK != want || citeOK != want {
			t.Fatalf("%s: provenance triple = (%v, %v, %v), want (%v, %v, %v)",
				label, lookupOK, provOK, citeOK, want, want, want)
		}
	}

	// Newly emitted OOB callback activity fails all 3 authoritative checks.
	checkThree("new_oob_callback", oobAct.ID, planted, false)

	// Legacy tool_result row from DNSLog OOB callback also fails all 3 checks.
	legacyLine := "dnslog_oob protocol=http remote=198.51.100.202 unique_id=legacy202"
	legacyID, err := task.Store.AppendActivity(db.Activity{
		NodeID:  &intentID,
		Worker:  "dnslog",
		Kind:    "tool_result",
		Tool:    "dnslog",
		Summary: "OOB DNSLog callback (http, 1 hit(s)) on legacy202.callbacks.example",
		Detail:  "OOB DNSLog callback (http, 1 hit(s))\n" + legacyLine,
	})
	if err != nil {
		t.Fatal(err)
	}
	checkThree("legacy_oob_tool_result", legacyID, legacyLine, false)

	// Normal worker tool_result still passes all 3 checks.
	workerLine := "200 OK server=internal-admin-panel-verified"
	workerActID, err := task.Store.AppendActivity(db.Activity{
		NodeID:  &intentID,
		Worker:  "worker-1",
		Kind:    "tool_result",
		Tool:    "Bash",
		Summary: "curl",
		Detail:  workerLine,
	})
	if err != nil {
		t.Fatal(err)
	}
	checkThree("normal_worker_tool_result", workerActID, workerLine, true)
}

func TestDNSLogOOBOwnerAttributionMismatchRefusesAllWritesPG(t *testing.T) {
	stub, cfg := newEncryptedDNSLogStub(t)
	s, _, _ := trafficEvidenceServer(t)
	s.dnslogCfgFn = func() (dnslogConfigValue, error) { return cfg, nil }

	taskA, err := s.m.CreateTask("oob owner mismatch A", "task A", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskB, err := s.m.CreateTask("oob owner mismatch B", "task B", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tidA, _ := strconv.ParseInt(taskA.ID, 10, 64)
	tidB, _ := strconv.ParseInt(taskB.ID, 10, 64)
	t.Cleanup(func() {
		s.engine.StopTask(taskA.ID)
		s.engine.StopTask(taskB.ID)
		_ = s.m.pg.DeleteTask(tidA)
		_ = s.m.pg.DeleteTask(tidB)
	})

	// CreateWithAttribution itself must reject mismatched owner/TaskID.
	if _, err := s.dnslogService.CreateWithAttribution(t.Context(), "task:"+taskB.ID, cfg, dnslogAttribution{TaskID: tidA}); err == nil {
		t.Fatal("CreateWithAttribution accepted mismatched owner and TaskID")
	}

	// Construct an in-memory mismatched session directly (owner="task:B", attr.TaskID=A)
	// to verify ActiveTaskSessions, PollBackground, pollDNSLogOnce, and recordDNSLogOOBHits
	// each independently refuse to persist anything.
	mismatchedID := "mismatchalloc0000001"
	mismatchedDomain := mismatchedID + "abcdefghijklm.callbacks.example"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s.dnslogService.mu.Lock()
	if s.dnslogService.sessions == nil {
		s.dnslogService.sessions = map[string]*dnslogSession{}
	}
	s.dnslogService.sessions[mismatchedID] = &dnslogSession{
		gate:     make(chan struct{}, 1),
		owner:    "task:" + taskB.ID,
		id:       mismatchedID,
		secret:   "secret00000000000000000000000001",
		domain:   mismatchedDomain,
		config:   cfg,
		key:      key,
		attr:     dnslogAttribution{TaskID: tidA},
		notified: map[string]bool{},
		expires:  time.Now().Add(time.Hour),
	}
	s.dnslogService.mu.Unlock()
	t.Cleanup(func() {
		s.dnslogService.mu.Lock()
		delete(s.dnslogService.sessions, mismatchedID)
		s.dnslogService.mu.Unlock()
	})

	stub.mu.Lock()
	stub.pubKeys[mismatchedID] = &key.PublicKey
	stub.mu.Unlock()
	uid := strings.SplitN(mismatchedDomain, ".", 2)[0]
	rawEv, _ := json.Marshal(map[string]any{
		"protocol":       "dns",
		"unique-id":      uid,
		"remote-address": "198.51.100.250",
	})
	stub.enqueue(mismatchedID, map[string]any{
		"protocol":       "dns",
		"unique-id":      uid,
		"remote-address": "198.51.100.250",
	})

	if active := s.dnslogService.ActiveTaskSessions(); len(active) != 0 {
		t.Fatalf("ActiveTaskSessions returned mismatched session: %+v", active)
	}
	if _, _, err := s.dnslogService.PollBackground(t.Context(), "task:"+taskB.ID, mismatchedID, cfg); err == nil {
		t.Fatal("PollBackground accepted mismatched owner and TaskID")
	}
	if woke := s.pollDNSLogOnce(t.Context()); woke != 0 {
		t.Fatalf("pollDNSLogOnce woke = %d, want 0 for mismatched session", woke)
	}
	if polls := stub.polls.Load(); polls != 0 {
		t.Fatalf("stub polls = %d, want 0 for mismatched session", polls)
	}

	mismatchedHandle := dnslogSessionHandle{
		ID:     mismatchedID,
		Owner:  "task:" + taskB.ID,
		Domain: mismatchedDomain,
		Attr:   dnslogAttribution{TaskID: tidA},
	}
	if s.recordDNSLogOOBHits(t.Context(), taskA, mismatchedHandle, []json.RawMessage{rawEv}) {
		t.Fatal("recordDNSLogOOBHits accepted owner=task:B with TaskID=A for taskA")
	}
	if s.recordDNSLogOOBHits(t.Context(), taskB, mismatchedHandle, []json.RawMessage{rawEv}) {
		t.Fatal("recordDNSLogOOBHits accepted owner=task:B with TaskID=A for taskB")
	}

	for label, task := range map[string]*Task{"taskA": taskA, "taskB": taskB} {
		acts, _, err := task.Store.ActivityList(nil, 0, 50)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range acts {
			if a.Worker == "dnslog" {
				t.Fatalf("%s: unexpected dnslog activity on owner/attribution mismatch: %+v", label, a)
			}
		}
		facts, err := task.Store.ListByKind(db.KindFact, 50)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range facts {
			if f.Origin == "dnslog" {
				t.Fatalf("%s: unexpected dnslog fact on owner/attribution mismatch: %+v", label, f)
			}
		}
		if trigs := task.drainTriggers(); len(trigs) != 0 {
			t.Fatalf("%s: unexpected triggers on owner/attribution mismatch: %+v", label, trigs)
		}
		select {
		case <-task.notify:
			t.Fatalf("%s: unexpected planner notify on owner/attribution mismatch", label)
		default:
		}
	}
}
