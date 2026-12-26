package agent

import (
	"context"

	"github.com/Autumn-27/norma/agentcore"
)

// SecondModel holds what a session must respect of a second model that answers its
// calls while the first one stays the fallback.
type SecondModel struct {
	Window       int // compaction window in tokens
	NonStreaming bool
}

type secondModelKey struct{}

// WithSecondModel makes the agent sessions of ctx fit both models. fn is read when a
// session is built, and returns false once the second model is out of use.
func WithSecondModel(ctx context.Context, fn func() (SecondModel, bool)) context.Context {
	return context.WithValue(ctx, secondModelKey{}, fn)
}

func applySecondModel(ctx context.Context, opts *agentcore.Options) {
	fn, _ := ctx.Value(secondModelKey{}).(func() (SecondModel, bool))
	if fn == nil {
		return
	}
	if m, ok := fn(); ok {
		opts.Compaction.ContextWindow = min(opts.Compaction.ContextWindow, m.Window)
		opts.NonStreaming = opts.NonStreaming || m.NonStreaming
	}
}
