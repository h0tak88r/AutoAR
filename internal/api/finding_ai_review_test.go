package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/triage"
	"github.com/tidwall/gjson"
)

const (
	reviewConfirmedAnswer = `{"shown":true,"title":"Acme user list without a login","summary":"The users API answers GET /users without a login.","steps":["Send GET /users.","Read the account names."],"impact":"Anyone reads the account names."}`
	reviewNotThisAnswer   = `{"shown":false,"why_not":"It is an example key."}`
)

// failWriteupAI makes every report AI call fail, as a run with no AI does.
func failWriteupAI(t *testing.T, why string) {
	t.Helper()
	old := writeupBrain
	t.Cleanup(func() { writeupBrain = old })
	writeupBrain = func(context.Context, string, string) (string, error) { return "", errors.New(why) }
}

type findingsPosts struct {
	mu    sync.Mutex
	descs []string
}

func (p *findingsPosts) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.descs)
}

func (p *findingsPosts) join() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return strings.Join(p.descs, "\n---\n")
}

func captureFindingsWebhook(t *testing.T) *findingsPosts {
	t.Helper()
	t.Setenv("AUTOAR_PUBLIC_URL", "https://autoar.example.com")
	t.Setenv("MONITOR_WEBHOOK_URL", "")
	p := &findingsPosts{}
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		card := gjson.GetBytes(raw, "embeds.0")
		p.mu.Lock()
		p.descs = append(p.descs, card.Get("description").Str)
		p.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(hook.Close)
	t.Setenv("WEBHOOK_FINDINGS", hook.URL)
	return p
}

func reviewScan(t *testing.T, scanID string) {
	t.Helper()
	hitAnswers(t) // the control requests reach no host
	if err := db.CreateScan(&db.ScanRecord{ScanID: scanID, ScanType: "nuclei", Target: "acme.com", Status: "running", StartedAt: time.Now(), LastUpdate: time.Now()}); err != nil {
		t.Fatal(err)
	}
}

func reviewFinding(t *testing.T, scanID, key, severity, host, matched string, stored bool) *db.Finding {
	t.Helper()
	ev := triage.Finding{ScanID: scanID, TemplateID: "acme-users", Name: "Acme user list on " + host, Severity: severity, Host: host, MatchedAt: matched,
		Description: "GET /users returns the account list without a login.",
		Curl:        "curl -X 'GET' -H 'Host: " + host + "' '" + matched + "'"}
	if stored {
		ev.Request = "GET /users HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: Test\r\n\r\n"
		ev.Response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n[{\"username\":\"user01\"}]"
	}
	raw, _ := json.Marshal(ev)
	f := &db.Finding{Title: ev.Name, Host: host, Severity: severity, Source: "scan:" + scanID, Status: "discovered", FKey: scanID + "-" + key,
		ScanID: scanID, Module: "nuclei", TemplateID: ev.TemplateID, MatchedAt: matched, Evidence: string(raw)}
	created, err := db.RecordScanFinding(f)
	if err != nil || !created || f.ID == 0 {
		t.Fatalf("created %v, id %d, %v", created, f.ID, err)
	}
	return f
}

func storeAILook(t *testing.T, id int64, look string) {
	t.Helper()
	w, err := db.ClaimFindingWriteup(id, db.WriteupHit)
	if err != nil || w == nil {
		t.Fatalf("claim %d: %+v %v", id, w, err)
	}
	w.Look = look
	if err := db.SaveFindingWriteup(w, "", nil); err != nil {
		t.Fatalf("save look %d: %v", id, err)
	}
}

// The message of a finished scan is written after the AI looked at its hits, and
// each hit says what it said: valid or DP.
func TestNewFindingsAISaysValidAndDPBeforeDiscord(t *testing.T) {
	withTestDB(t)
	posts := captureFindingsWebhook(t)
	reviewScan(t, "scan-ai-1")
	valid := reviewFinding(t, "scan-ai-1", "valid", "high", "mail.acme.example", "https://mail.acme.example/users", true)
	dp := reviewFinding(t, "scan-ai-1", "dp", "medium", "files.acme.example", "https://files.acme.example/users", true)

	old := writeupBrain
	t.Cleanup(func() { writeupBrain = old })
	var mu sync.Mutex
	asked := 0
	writeupBrain = func(_ context.Context, system, user string) (string, error) {
		if !strings.Contains(system, "one hit of a scan") {
			return "", errors.New("unexpected prompt")
		}
		mu.Lock()
		asked++
		mu.Unlock()
		if strings.Contains(user, "mail.acme.example") {
			return reviewConfirmedAnswer, nil
		}
		return reviewNotThisAnswer, nil
	}

	sendNewFindings("scan-ai-1")
	if asked != 2 {
		t.Fatalf("asked %d times, want once per hit", asked)
	}
	if posts.count() != 1 {
		t.Fatalf("posts = %d: %s", posts.count(), posts.join())
	}
	got := posts.join()
	for _, want := range []string{
		"Acme user list on mail.acme.example",
		"Ai-Review: valid",
		"Acme user list on files.acme.example",
		"Ai-Review: DP",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("message has no %q:\n%s", want, got)
		}
	}
	if f := reportOf(t, valid.ID); f.AILook != db.LookConfirmed {
		t.Errorf("valid look = %q", f.AILook)
	}
	if f := reportOf(t, dp.ID); f.AILook != db.LookNotThisBug || f.AILookWhy != "It is an example key." {
		t.Errorf("dp look = %q (%q)", f.AILook, f.AILookWhy)
	}
}

// A hit whose look was kept already is not sent to the AI a second time.
func TestNewFindingsReuseStoredLookWithoutAI(t *testing.T) {
	withTestDB(t)
	posts := captureFindingsWebhook(t)
	reviewScan(t, "scan-ai-reuse")
	f := reviewFinding(t, "scan-ai-reuse", "kept", "high", "mail.acme.example", "https://mail.acme.example/users", true)
	storeAILook(t, f.ID, db.LookConfirmed)

	var calls atomic.Int32
	old := writeupBrain
	t.Cleanup(func() { writeupBrain = old })
	writeupBrain = func(context.Context, string, string) (string, error) {
		calls.Add(1)
		return "", errors.New("the AI must not be asked")
	}

	sendNewFindings("scan-ai-reuse")
	if calls.Load() != 0 {
		t.Fatalf("the AI was asked %d times for a kept look", calls.Load())
	}
	if got := posts.join(); !strings.Contains(got, "Ai-Review: valid") {
		t.Fatalf("message: %s", got)
	}
	if now := reportOf(t, f.ID); now.AILook != db.LookConfirmed {
		t.Errorf("look = %q", now.AILook)
	}
}

// The message waits until the AI has answered: nothing is sent before that.
func TestNewFindingsWaitForAIReviewBeforeSending(t *testing.T) {
	withTestDB(t)
	posts := captureFindingsWebhook(t)
	reviewScan(t, "scan-ai-wait")
	f := reviewFinding(t, "scan-ai-wait", "slow", "high", "mail.acme.example", "https://mail.acme.example/users", true)
	if f.ID == 0 {
		t.Fatal("no finding")
	}

	started, release := make(chan struct{}, 1), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	old := writeupBrain
	t.Cleanup(func() { writeupBrain = old })
	writeupBrain = func(ctx context.Context, system, user string) (string, error) {
		if !strings.Contains(system, "one hit of a scan") {
			return "", errors.New("unexpected prompt")
		}
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-release:
			return reviewNotThisAnswer, nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		sendNewFindings("scan-ai-wait")
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the AI was not asked")
	}
	time.Sleep(150 * time.Millisecond)
	if n := posts.count(); n != 0 {
		t.Fatalf("the message was sent before the AI answered: %s", posts.join())
	}
	unblock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("sendNewFindings did not return")
	}
	if got := posts.join(); !strings.Contains(got, "Ai-Review: DP") {
		t.Fatalf("message: %s", got)
	}
}

func TestNewFindingsAIReviewErrorIsNotSure(t *testing.T) {
	withTestDB(t)
	posts := captureFindingsWebhook(t)
	reviewScan(t, "scan-ai-error")
	f := reviewFinding(t, "scan-ai-error", "err", "high", "mail.acme.example", "https://mail.acme.example/users", true)
	failWriteupAI(t, "usage limit reached")

	sendNewFindings("scan-ai-error")
	if got := posts.join(); !strings.Contains(got, "Ai-Review: Not-Sure") {
		t.Fatalf("message: %s", got)
	}
	if now := reportOf(t, f.ID); now.AILook != "" {
		t.Errorf("look = %q", now.AILook)
	}
}

func TestNewFindingsAIReviewTimeoutIsNotSure(t *testing.T) {
	withTestDB(t)
	posts := captureFindingsWebhook(t)
	reviewScan(t, "scan-ai-timeout")
	f := reviewFinding(t, "scan-ai-timeout", "timeout", "high", "mail.acme.example", "https://mail.acme.example/users", true)
	oldTimeout := aiReviewTimeout
	aiReviewTimeout = 150 * time.Millisecond
	t.Cleanup(func() { aiReviewTimeout = oldTimeout })
	old := writeupBrain
	t.Cleanup(func() { writeupBrain = old })
	writeupBrain = func(ctx context.Context, system, user string) (string, error) {
		<-ctx.Done()
		return "", ctx.Err()
	}

	started := time.Now()
	sendNewFindings("scan-ai-timeout")
	if took := time.Since(started); took > 3*time.Second {
		t.Fatalf("the message waited %s", took)
	}
	if got := posts.join(); !strings.Contains(got, "Ai-Review: Not-Sure") {
		t.Fatalf("message: %s", got)
	}
	waitFor(t, "the finding to be back in the queue", func() bool {
		w, err := db.GetFindingWriteup(f.ID)
		return err == nil && w != nil && w.State == "queued" && w.Ask == db.WriteupHit
	})
}

// A large scan reviews only the hits that fit in the message and says how many
// it left out.
func TestNewFindingsReviewOnlyMessageRowsAndLogSkipped(t *testing.T) {
	withTestDB(t)
	posts := captureFindingsWebhook(t)
	reviewScan(t, "scan-ai-big")
	for i := range 25 {
		host := fmt.Sprintf("host%d.acme.example", i)
		f := reviewFinding(t, "scan-ai-big", fmt.Sprintf("high-%d", i), "high", host, "https://"+host+"/users", true)
		storeAILook(t, f.ID, db.LookConfirmed)
	}
	skipped := reviewFinding(t, "scan-ai-big", "medium-skipped", "medium", "last.acme.example", "https://last.acme.example/users", true)

	var calls atomic.Int32
	old := writeupBrain
	t.Cleanup(func() { writeupBrain = old })
	writeupBrain = func(context.Context, string, string) (string, error) {
		calls.Add(1)
		return "", errors.New("only the message rows have a kept look")
	}
	var logs bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(prev) })

	sendNewFindings("scan-ai-big")
	if calls.Load() != 0 {
		t.Fatalf("the AI was asked %d times; the 25 kept looks were enough for the message", calls.Load())
	}
	got := posts.join()
	if !strings.Contains(got, "Ai-Review: valid") {
		t.Fatalf("message: %s", got)
	}
	out := logs.String()
	for _, want := range []string{"ai-review skipped 1 of 26", "valid=25"} {
		if !strings.Contains(out, want) {
			t.Errorf("log has no %q:\n%s", want, out)
		}
	}
	if now := reportOf(t, skipped.ID); now.AILook != "" {
		t.Errorf("the skipped finding was reviewed: %q", now.AILook)
	}
	if w, err := db.GetFindingWriteup(skipped.ID); err != nil || w != nil {
		t.Errorf("the skipped finding got a writeup row: %+v %v", w, err)
	}
}
