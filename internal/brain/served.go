package brain

// Which model answered. A call may be served by any provider of the chain, and
// a provider may answer with another model than the one asked for, so callers
// that show a model name record it from the replies instead of the settings.

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"unicode"
)

// Served collects the models that answered the calls made under one context.
type Served struct {
	mu     sync.Mutex
	labels []string
}

type servedCtxKey struct{}

// WithServed returns a context whose model calls are recorded in the returned
// Served.
func WithServed(ctx context.Context) (context.Context, *Served) {
	s := &Served{}
	return context.WithValue(ctx, servedCtxKey{}, s), s
}

// NoteServed records that provider's model answered a call made under ctx.
func NoteServed(ctx context.Context, provider, model string) {
	if ctx == nil {
		return
	}
	s, _ := ctx.Value(servedCtxKey{}).(*Served)
	label := servedLabel(provider, model)
	if s == nil || label == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.labels {
		if l == label {
			return
		}
	}
	s.labels = append(s.labels, label)
}

// Label is "provider/model", or several joined with " + " in the order they
// first answered. It is empty when no call was answered.
func (s *Served) Label() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.labels, " + ")
}

func servedLabel(provider, model string) string {
	model = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(model))
	if model == "" {
		return ""
	}
	if r := []rune(model); len(r) > 120 {
		model = string(r[:120])
	}
	return provider + "/" + model
}

// answeredModel is the model a raw provider reply names, or the one asked for
// when the reply names none.
func answeredModel(raw []byte, asked string) string {
	var r struct {
		Model        string `json:"model"`
		ModelVersion string `json:"modelVersion"` // Gemini
	}
	_ = json.Unmarshal(raw, &r)
	return firstNonEmpty(strings.TrimSpace(r.Model), strings.TrimSpace(r.ModelVersion), asked)
}

// answeredModel is the model Claude Code reports using. A call can touch a
// small helper model too, so the list only decides when it names one model.
func (r claudeCodeResult) answeredModel(asked string) string {
	if len(r.ModelUsage) == 1 {
		for m := range r.ModelUsage {
			return firstNonEmpty(strings.TrimSpace(m), asked)
		}
	}
	return asked
}
