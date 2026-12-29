package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/oob"
	actool "github.com/Autumn-27/norma/tool"
)

func TestOOBProbeToolDisabledByDefault(t *testing.T) {
	t.Parallel()
	s := &Server{m: &Manager{}}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 77, IntentID: 5})
	in, _ := json.Marshal(map[string]any{"label": "ssrf"})
	res, err := s.oobProbeTool().Call(ctx, in, &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "disabled") {
		t.Fatalf("disabled oob_probe result = isError=%v %q", res.IsError, res.Flatten())
	}
}

func TestOOBProbeToolAllocatesTaskAndIntentScopedCallback(t *testing.T) {
	t.Parallel()
	store, err := oob.NewStore("https://oob.example.test")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{oob: &oobLink{store: store}}}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 77, IntentID: 5})
	in, _ := json.Marshal(map[string]any{"label": "ssrf"})
	res, err := s.oobProbeTool().Call(ctx, in, &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("oob_probe failed: %s", res.Flatten())
	}
	var out struct {
		Token       string `json:"token"`
		CallbackURL string `json:"callback_url"`
		Label       string `json:"label"`
		IntentID    int64  `json:"intent_id"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("output JSON: %v %q", err, res.Flatten())
	}
	if !strings.HasPrefix(out.Token, "oob_") || out.CallbackURL != "https://oob.example.test/oob/"+out.Token ||
		out.Label != "ssrf" || out.IntentID != 5 {
		t.Fatalf("oob_probe output = %+v", out)
	}
	if _, ok := store.RecordCallback(out.Token, "GET", "/oob/"+out.Token+"/hit", "203.0.113.5:1234"); !ok {
		t.Fatal("allocated token was not valid in its task scope")
	}
	if got := store.Interactions("78"); len(got) != 0 {
		t.Fatalf("task 78 observed task 77 probe: %+v", got)
	}
}

// Deleting or archiving a task must give its probe slots back.
func TestForgetTaskReleasesOOBProbes(t *testing.T) {
	store, err := oob.NewStore("https://oob.example.test")
	if err != nil {
		t.Fatal(err)
	}
	m := &Manager{tasks: map[string]*Task{}, oob: &oobLink{store: store}}
	gone, err := store.Allocate("77", 5, "ssrf")
	if err != nil {
		t.Fatal(err)
	}
	kept, err := store.Allocate("78", 5, "ssrf")
	if err != nil {
		t.Fatal(err)
	}
	m.forgetTask("77", 77)
	if store.ValidToken(gone.Token) || !store.ValidToken(kept.Token) {
		t.Fatalf("after deleting task 77: its token valid = %v, the token of task 78 valid = %v",
			store.ValidToken(gone.Token), store.ValidToken(kept.Token))
	}
}
