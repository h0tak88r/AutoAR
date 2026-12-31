package agent

import (
	"context"
	"testing"

	"github.com/Autumn-27/norma/agentcore"
)

func TestApplySecondModel(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		window        int
		nonStreaming  bool
		second        *SecondModel // nil = none
		active        bool
		wantWindow    int
		wantNonStream bool
	}{
		{"no second model", 200_000, false, nil, false, 200_000, false},
		{"smaller window", 200_000, false, &SecondModel{Window: 64_000}, true, 64_000, false},
		{"larger window", 64_000, false, &SecondModel{Window: 200_000}, true, 64_000, false},
		{"second model without streaming", 64_000, false, &SecondModel{Window: 64_000, NonStreaming: true}, true, 64_000, true},
		{"first model without streaming", 64_000, true, &SecondModel{Window: 64_000}, true, 64_000, true},
		{"out of use", 200_000, false, &SecondModel{Window: 64_000, NonStreaming: true}, false, 200_000, false},
	} {
		ctx := context.Background()
		if tc.second != nil {
			ctx = WithSecondModel(ctx, func() (SecondModel, bool) { return *tc.second, tc.active })
		}
		opts := agentcore.Options{Compaction: compactionConfig(tc.window), NonStreaming: tc.nonStreaming}
		applySecondModel(ctx, &opts)
		if opts.Compaction.ContextWindow != tc.wantWindow || opts.NonStreaming != tc.wantNonStream {
			t.Errorf("%s: window %d, non-streaming %v", tc.name, opts.Compaction.ContextWindow, opts.NonStreaming)
		}
	}
}
