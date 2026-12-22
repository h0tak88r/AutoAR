package brain

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestServedRecordsTheModelThatAnswered(t *testing.T) {
	reply := `{"model":"real-model-1","choices":[{"message":{"content":"hi"}}]}`
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if fail {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(reply))
	}))
	defer srv.Close()
	t.Setenv("SERVED_TEST_KEY", "k")
	p := Provider{ID: "fake", Name: "Fake", KeyEnv: "SERVED_TEST_KEY", DefaultModel: "asked-model", endpoint: srv.URL}

	ctx, served := WithServed(context.Background())
	if served.Label() != "" {
		t.Fatal("nothing answered yet")
	}
	fail = true
	if _, err := p.Chat(ctx, "s", []Message{{Role: "user", Content: "u"}}, Options{}); err == nil {
		t.Fatal("want an error")
	}
	if got := served.Label(); got != "" {
		t.Fatalf("a failed call was recorded: %q", got)
	}
	fail = false
	for range 2 { // the same model twice is one label
		if _, err := p.Chat(ctx, "s", []Message{{Role: "user", Content: "u"}}, Options{}); err != nil {
			t.Fatal(err)
		}
	}
	if got := served.Label(); got != "fake/real-model-1" {
		t.Fatalf("label = %q, want the model the reply names", got)
	}
	reply = `{"choices":[{"message":{"content":"hi"}}]}`
	if _, err := p.Chat(ctx, "s", []Message{{Role: "user", Content: "u"}}, Options{}); err != nil {
		t.Fatal(err)
	}
	if got := served.Label(); got != "fake/real-model-1 + fake/asked-model" {
		t.Fatalf("label = %q", got)
	}
	// Without a recorder nothing happens.
	NoteServed(context.Background(), "x", "y")
}

func TestServedClaudeCode(t *testing.T) {
	var r claudeCodeResult
	if err := json.Unmarshal([]byte(`{"type":"result","modelUsage":{"claude-real-9":{}}}`), &r); err != nil {
		t.Fatal(err)
	}
	if got := r.answeredModel("opus"); got != "claude-real-9" {
		t.Errorf("one model used: %q", got)
	}
	_ = json.Unmarshal([]byte(`{"type":"result","modelUsage":{"claude-real-9":{},"helper":{}}}`), &r)
	if got := r.answeredModel("opus"); got != "opus" {
		t.Errorf("several models used: %q, want the one asked for", got)
	}

	bin := filepath.Join(t.TempDir(), "claude")
	script := "#!/bin/sh\ncat >/dev/null\necho '{\"type\":\"result\",\"subtype\":\"success\",\"result\":\"ok\",\"modelUsage\":{\"claude-real-9\":{}}}'\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv(ClaudeCodeBinEnv, bin)
	t.Setenv(ClaudeCodeTokenEnv, "fixture")
	ctx, served := WithServed(WithAdmin(context.Background()))
	if _, err := claudeCodeProvider.Chat(ctx, "s", []Message{{Role: "user", Content: "u"}}, Options{}); err != nil {
		t.Fatal(err)
	}
	if got := served.Label(); got != ClaudeCodeID+"/claude-real-9" {
		t.Errorf("label = %q", got)
	}
}
