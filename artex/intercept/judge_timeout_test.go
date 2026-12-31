package intercept

import (
	"context"
	"testing"
	"testing/synctest"
)

// A judge callback that ignores its deadline and returns a valid allow after
// the deadline must not be accepted in either judge mode.
func TestJudgeDeadlineRejectsLateAllow(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		complete := func(ctx context.Context, id int64, _, _ string) (string, int64, error) {
			<-ctx.Done()
			return closedReply(nil), id, nil
		}
		dec, ok := judgeWith(t.Context(), closedCfg(), nil, complete, "fixture", []byte("{}"))
		if !ok || dec.Action != "ask" || !dec.ModelFallback {
			t.Fatalf("closed timeout decision = %+v, want ask", dec)
		}

		cfg := JudgeConfig{Enabled: true, Mode: JudgeModeFreeform, TimeoutSeconds: 5, FailAction: "deny"}
		review := func(ctx context.Context, _ int64, _ string, _ ReviewInput) (Decision, error) {
			<-ctx.Done()
			return Decision{Action: "allow", Message: "late allow"}, nil
		}
		dec, ok = judgeWith(t.Context(), cfg, review, nil, "fixture", []byte("{}"))
		if !ok || dec.Action != "deny" || !dec.ModelFallback {
			t.Fatalf("freeform timeout decision = %+v, want deny", dec)
		}
	})
}

func TestJudgeParentCancellationPreservesDeny(t *testing.T) {
	t.Parallel()
	cfg := JudgeConfig{Enabled: true, Mode: JudgeModeFreeform, TimeoutSeconds: 5, FailAction: "allow"}
	for _, action := range []string{"deny", "allow"} {
		ctx, cancel := context.WithCancel(t.Context())
		review := func(context.Context, int64, string, ReviewInput) (Decision, error) {
			cancel()
			return Decision{Action: action, Message: "fixture"}, nil
		}
		dec, ok := judgeWith(ctx, cfg, review, nil, "fixture", []byte("{}"))
		cancel()
		if !ok || dec.Action == "allow" {
			t.Fatalf("cancelled review (%s) returned %q", action, dec.Action)
		}
		if action == "deny" && (dec.Action != "deny" || dec.ModelFallback || dec.Message != "[model] fixture") {
			t.Fatalf("cancelled review lost the denial: %+v", dec)
		}
	}
}
