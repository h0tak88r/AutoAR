package llmrec

import (
	"context"
	"errors"
	"io"
	"iter"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

// answerProvider answers with a body the transport would hand to NoteModel.
type answerProvider struct {
	body   string
	status int
	during func()
	err    error
}

func (p answerProvider) read(ctx context.Context) {
	body := NoteModel(ctx, p.status, io.NopCloser(iotest.OneByteReader(strings.NewReader(p.body))))
	_, _ = io.Copy(io.Discard, body)
	if p.during != nil {
		p.during()
	}
}

func (p answerProvider) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.read(ctx)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, p.err)
	}
}

func (p answerProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.read(ctx)
	return llm.Message{}, "stop", llm.Usage{InputTokens: 1}, p.err
}

func TestAnsweredModel(t *testing.T) {
	long := strings.Repeat("x", 3*modelReaderTail)
	for name, c := range map[string]struct {
		body   string
		status int
		want   string
	}{
		"reply":              {`{"id":"1","model":"deepseek-v4.1-flash","choices":[]}`, 200, "deepseek-v4.1-flash"},
		"stream":             {"data: {\"id\":\"1\",\"model\" : \"deepseek/deepseek-v4.1-flash-1214\"}\n\ndata: {\"model\":\"later\"}\n\n", 200, "deepseek/deepseek-v4.1-flash-1214"},
		"after a long field": {`{"id":"` + long + `","model":"m1"}`, 200, "m1"},
		"text about a model": {`{"choices":[{"message":{"content":"{\"model\":\"fake\"}"}}],"model":"real"}`, 200, "real"},
		"none":               {`{"choices":[]}`, 200, ""},
		"error page":         {`{"model":"m1"}`, 500, ""},
	} {
		t.Run(name, func(t *testing.T) {
			task := "answered " + name
			r := Wrap(answerProvider{body: c.body, status: c.status}, nil, "configured", "", "", "", func() bool { return false })
			ctx := WithTaskID(transcript.WithSessionID(context.Background(), "exp7-planner"), task)
			if _, _, _, err := r.Complete(ctx, llm.CompletionRequest{}); err != nil {
				t.Fatal(err)
			}
			got := LiveCalls(task)
			if len(got) != 1 || got[0].Model != c.want || got[0].Asked != "configured" || got[0].Worker != "planner" ||
				got[0].Session != "exp7-planner" || got[0].Running != 0 {
				t.Fatalf("live = %+v, want model %q", got, c.want)
			}
		})
	}
	// Without a recorder on the context the body is left alone.
	body := io.NopCloser(strings.NewReader("x"))
	if NoteModel(context.Background(), 200, body) != body {
		t.Fatal("the body was wrapped although nobody asked for the model")
	}
}

func TestLiveCallsWhileRunning(t *testing.T) {
	const task = "live while running"
	running := func() int {
		n := 0
		for _, l := range LiveCalls(task) {
			n += l.Running
		}
		return n
	}
	ctx := WithTaskID(transcript.WithSessionID(context.Background(), "exp7-worker-i3"), task)
	seen := -1
	p := answerProvider{body: `{"model":"m1"}`, status: 200, during: func() { seen = running() }}
	r := Wrap(p, nil, "configured", "", "", "", func() bool { return false })
	for range r.Stream(ctx, llm.CompletionRequest{}) { //nolint:revive // only the bookkeeping matters
	}
	if seen != 1 || running() != 0 {
		t.Fatalf("stream: %d running during the call, %d after it; want 1 and 0", seen, running())
	}
	// A call that fails, or whose stream nobody reads to the end, ends too, and
	// keeps the model that answered before.
	r.inner = answerProvider{status: 500, err: errors.New("down")}
	for range r.Stream(ctx, llm.CompletionRequest{}) {
		break
	}
	_, _, _, _ = r.Complete(ctx, llm.CompletionRequest{})
	if got := LiveCalls(task); running() != 0 || len(got) != 1 || got[0].Model != "m1" {
		t.Fatalf("after failures: %+v", got)
	}
	// So does one that panics.
	r.inner = answerProvider{status: 200, during: func() { panic("boom") }}
	func() {
		defer func() { _ = recover() }()
		_, _, _, _ = r.Complete(ctx, llm.CompletionRequest{})
	}()
	if running() != 0 {
		t.Fatal("a panicking call stayed listed as running")
	}
	if got := LiveCalls("another task"); len(got) != 0 {
		t.Fatalf("another task sees %+v", got)
	}
}
