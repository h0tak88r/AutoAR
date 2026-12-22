package intercept

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestJudgeConfigCurrentTracksJudgeSettingsAndProfile(t *testing.T) {
	d := targetTestDB(t)
	t.Setenv("ARTEX_SECRET_KEY", strings.Repeat("00", 32))
	if err := d.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	profile := &db.LLMProfile{
		Name:      "judge-current-test",
		Format:    "openai",
		BaseURL:   "https://judge-a.example/v1",
		Model:     "judge-a",
		APIKey:    "test-key",
		Streaming: true,
	}
	pid, err := d.SaveProfile(profile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteProfile(pid) })
	profile.ID = pid

	ic := New(d)
	prior := ic.GetJudgeConfig()
	t.Cleanup(func() { _ = ic.SetJudgeConfig(prior) })
	baseCfg := func() JudgeConfig {
		return JudgeConfig{
			Enabled:           true,
			Mode:              JudgeModeFreeform,
			ProfileID:         pid,
			Prompt:            DefaultJudgePrompt,
			TimeoutSeconds:    defaultJudgeTimeoutSecs,
			FailAction:        defaultJudgeFailAction,
			AskTimeoutSeconds: defaultJudgeAskTimeoutSecs,
			AskTimeoutAction:  defaultJudgeAskTimeoutAction,
		}
	}
	if err := ic.SetJudgeConfig(baseCfg()); err != nil {
		t.Fatal(err)
	}
	ic.SetReviewer(func(context.Context, int64, string, ReviewInput) (Decision, error) {
		return Decision{Action: "allow", Message: "ok", ProfileID: pid}, nil
	})
	dec, ok := ic.Judge(t.Context(), "path_access", []byte(`{"path":"/srv/datasets","access":"read","reason":"dataset"}`))
	if !ok || dec.Action != "allow" || dec.ConfigDigest == "" {
		t.Fatalf("judge decision = %+v ok=%v", dec, ok)
	}
	if !ic.JudgeConfigCurrent(dec) {
		t.Fatal("current decision rejected by JudgeConfigCurrent")
	}
	tx, err := d.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	okTx, err := ic.JudgeConfigCurrentTx(t.Context(), tx, dec)
	if err != nil || !okTx {
		t.Fatalf("transactional current check = %v, err=%v", okTx, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	// Changing the model or endpoint under the same profile ID invalidates it.
	profile.Model = "judge-b"
	if _, err := d.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	if got, err := d.ProfileByID(pid); err != nil || got == nil || got.Model != "judge-b" {
		t.Fatalf("profile after model update = %+v err=%v", got, err)
	}
	if ic.JudgeConfigCurrent(dec) {
		t.Fatal("changed profile model accepted by JudgeConfigCurrent")
	}
	profile.Model = "judge-a"
	profile.BaseURL = "https://judge-b.example/v1"
	if _, err := d.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	if ic.JudgeConfigCurrent(dec) {
		t.Fatal("changed profile endpoint accepted by JudgeConfigCurrent")
	}
	profile.BaseURL = "https://judge-a.example/v1"
	if _, err := d.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	if !ic.JudgeConfigCurrent(dec) {
		t.Fatal("restored profile rejected by JudgeConfigCurrent")
	}
	// Rotating the API key changes the profile revision too.
	profile.APIKey = "rotated-key"
	if _, err := d.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	if ic.JudgeConfigCurrent(dec) {
		t.Fatal("rotated API key accepted by JudgeConfigCurrent")
	}
	profile.APIKey = "test-key"
	if _, err := d.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}

	// A profile mutation during the model call must bind the verdict to the
	// pre-call snapshot, so the changed current profile invalidates it.
	ic.SetReviewer(func(context.Context, int64, string, ReviewInput) (Decision, error) {
		profile.Model = "judge-mutated-during-call"
		if _, err := d.SaveProfile(profile); err != nil {
			return Decision{}, err
		}
		return Decision{Action: "allow", Message: "ok", ProfileID: pid}, nil
	})
	decMid, ok := ic.Judge(t.Context(), "path_access", []byte(`{"path":"/srv/datasets","access":"read","reason":"dataset"}`))
	if !ok || decMid.Action != "allow" {
		t.Fatalf("mid-call decision = %+v ok=%v", decMid, ok)
	}
	if ic.JudgeConfigCurrent(decMid) {
		t.Fatal("profile changed during call accepted by JudgeConfigCurrent")
	}
	profile.Model = "judge-a"
	if _, err := d.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	ic.SetReviewer(func(context.Context, int64, string, ReviewInput) (Decision, error) {
		return Decision{Action: "allow", Message: "ok", ProfileID: pid}, nil
	})

	// Disabling the judge or changing its prompt invalidates an in-flight allow.
	cfg := baseCfg()
	cfg.Enabled = false
	if err := ic.SetJudgeConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if ic.JudgeConfigCurrent(dec) {
		t.Fatal("disabled judge accepted by JudgeConfigCurrent")
	}
	cfg = baseCfg()
	cfg.Prompt = "different policy"
	if err := ic.SetJudgeConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if ic.JudgeConfigCurrent(dec) {
		t.Fatal("changed judge prompt accepted by JudgeConfigCurrent")
	}
}

func TestJudgeConfigReadsOneRevision(t *testing.T) {
	ic := New(targetTestDB(t))
	prior := ic.GetJudgeConfig()
	t.Cleanup(func() { _ = ic.SetJudgeConfig(prior) })
	a, b := prior, prior
	a.Prompt, a.TimeoutSeconds = "first", 15
	b.Prompt, b.TimeoutSeconds = "second", 30
	if err := ic.SetJudgeConfig(a); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		for range 48 {
			for _, cfg := range []JudgeConfig{b, a} {
				if err := ic.SetJudgeConfig(cfg); err != nil {
					done <- err
					return
				}
			}
		}
		done <- nil
	}()
	for range 48 {
		if got := ic.GetJudgeConfig(); got != a && got != b {
			t.Errorf("mixed settings: prompt=%q timeout=%d", got.Prompt, got.TimeoutSeconds)
			break
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestJudgeUnavailableSettingsFailClosed(t *testing.T) {
	dec, ok := New(closedStore(t)).Judge(t.Context(), "fixture", []byte("{}"))
	if !ok || dec.Action != "deny" || !dec.ModelFallback {
		t.Fatalf("unreadable settings: %+v, ok=%v", dec, ok)
	}
}
