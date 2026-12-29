package api

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/huntllm"
)

// agentModels is the engine with AutoAR's setup, and no provider but the named ones.
func agentModels(t *testing.T, keys ...string) *fakeEngine {
	t.Helper()
	huntTestDB(t)
	t.Chdir(t.TempDir())
	t.Setenv(huntllm.AgentModelsEnv, "")
	for _, p := range huntllm.PickProviders() {
		t.Setenv(p.KeyEnv, "")
	}
	for _, env := range keys {
		t.Setenv(env, "k-"+strings.ToLower(env))
	}
	e := newFakeEngine(t)
	huntProvision(t)
	return e
}

func setModel(t *testing.T, agent, provider, model string) (int, map[string]any, string) {
	t.Helper()
	code, out, raw := huntReq(t, "member", "PUT", "/api/hunt/engine/agent-models/"+agent, map[string]any{"provider": provider, "model": model})
	row, _ := out["agent"].(map[string]any)
	return code, row, raw
}

func TestAnAgentGetsItsOwnModel(t *testing.T) {
	e := agentModels(t, "ZHIPU_API_KEY")
	worker := "AutoAR agent worker"
	code, row, raw := setModel(t, "worker", "zai", " glm-5.3 ")
	if code != 200 || row["provider"] != "zai" || row["model"] != "glm-5.3" {
		t.Fatal(code, raw)
	}
	p := e.profile(worker)
	if p["model"] != "zai:glm-5.3" || p["pool_exclude"] != true || p["is_default"] == true || e.agent("worker") != e.profileID(worker) || e.agent("worker") == 0 {
		t.Fatalf("profile %v, agents %v", p, e.agents)
	}
	if e.agent("planner") != e.profileID("AutoAR planner") || e.agent("auto") != 0 {
		t.Errorf("the others changed too: %v", e.agents)
	}

	// The next setup changes nothing, and what somebody changes on the engine's pages does not
	// win over the choice here.
	writes := e.writes
	huntProvision(t)
	if e.writes != writes {
		t.Errorf("%d writes without a change", e.writes-writes)
	}
	e.profile(worker)["model"], e.agents[3]["llm_profile_id"] = "other", nil
	huntProvision(t)
	if e.profile(worker)["model"] != "zai:glm-5.3" || e.agent("worker") != e.profileID(worker) {
		t.Errorf("profile %v, agents %v", e.profile(worker), e.agents)
	}
	e.agents[3]["llm_profile_id"] = nil
	e.profiles = slices.DeleteFunc(e.profiles, func(p map[string]any) bool { return p["name"] == worker })
	huntProvision(t)
	if e.agent("worker") != e.profileID(worker) || e.agent("worker") == 0 {
		t.Errorf("a deleted profile does not come back: %v, %v", e.profiles, e.agents)
	}

	// Another model for it, and one for the planner.
	setModel(t, "worker", "zai", "glm-5.3-air")
	setModel(t, "planner", "zai", "glm-5.3")
	if e.profile(worker)["model"] != "zai:glm-5.3-air" || e.agent("planner") != e.profileID("AutoAR agent planner") || len(e.profiles) != 5 {
		t.Errorf("%v %v", e.profiles, e.agents)
	}

	// Automatic takes both the binding and the profile away.
	for _, agent := range []string{"worker", "planner"} {
		if code, row, raw := setModel(t, agent, "", ""); code != 200 || row["provider"] != "" || row["model"] != "" {
			t.Fatal(code, raw)
		}
	}
	if e.agent("worker") != 0 || e.agent("planner") != e.profileID("AutoAR planner") || len(e.profiles) != 3 || os.Getenv(huntllm.AgentModelsEnv) != "" {
		t.Errorf("%v %v %q", e.profiles, e.agents, os.Getenv(huntllm.AgentModelsEnv))
	}
}

func TestTheDreamerGetsItsOwnModel(t *testing.T) {
	e := agentModels(t, "ZHIPU_API_KEY")
	usual := e.profile("AutoAR brainstorm")["model"]
	id := e.profileID("AutoAR brainstorm")
	if code, _, raw := setModel(t, "dreamer", "zai", "glm-5.3"); code != 200 {
		t.Fatal(code, raw)
	}
	if e.profile("AutoAR brainstorm")["model"] != "zai:glm-5.3" || e.profileID("AutoAR brainstorm") != id || len(e.profiles) != 3 {
		t.Fatalf("%v", e.profiles)
	}
	setModel(t, "dreamer", "", "")
	if e.profile("AutoAR brainstorm")["model"] != usual || len(e.profiles) != 3 {
		t.Errorf("%v", e.profiles)
	}
}

// A model that somebody added on the engine's page LLM can be given to an agent as well. One that
// was bound there before shows up as chosen, and Automatic takes it off.
func TestAnAgentGetsAModelOfTheUsersOwn(t *testing.T) {
	e := agentModels(t)
	e.profiles = append(e.profiles, map[string]any{"id": "77", "name": "Mine", "model": "local-model", "base_url": "https://models.example.com/v1", "is_default": false})
	e.agents[4]["llm_profile_id"] = int64(77)
	huntProvision(t)
	rows := agentRows(t)
	if rows["auto"]["provider"] != "profile" || rows["auto"]["model"] != "77" || rows["worker"]["provider"] != "" {
		t.Fatalf("%v", rows)
	}
	if code, _, raw := setModel(t, "worker", "profile", "77"); code != 200 || e.agent("worker") != 77 {
		t.Fatal(code, raw, e.agents)
	}
	setModel(t, "auto", "", "")
	setModel(t, "worker", "", "")
	if e.agent("auto") != 0 || e.agent("worker") != 0 || len(e.profiles) != 4 {
		t.Errorf("%v %v", e.agents, e.profiles)
	}
	// It is deleted there: the agent has the usual model, and the page says why.
	setModel(t, "worker", "profile", "77")
	e.agents[3]["llm_profile_id"] = nil
	e.profiles = e.profiles[:3]
	huntProvision(t)
	if row := agentRows(t)["worker"]; e.agent("worker") != 0 || row["trouble"] != "this model was deleted on the page LLM" {
		t.Errorf("%v %v", e.agents, row)
	}
}

func agentRows(t *testing.T) map[string]map[string]any {
	t.Helper()
	code, out, raw := huntReq(t, "member", "GET", "/api/hunt/engine/agent-models", nil)
	if code != 200 {
		t.Fatal(code, raw)
	}
	rows := map[string]map[string]any{}
	for _, r := range out["agents"].([]any) {
		row := r.(map[string]any)
		rows[row["key"].(string)] = row
	}
	return rows
}

func TestAgentModelsThatCannotWork(t *testing.T) {
	e := agentModels(t, "ZHIPU_API_KEY")
	writes := e.writes
	for _, c := range []struct {
		agent, provider, model string
		code                   int
		say                    string
	}{
		{"nobody", "zai", "glm-5.3", 404, `There is no agent "nobody".`},
		{"worker", "nobody", "x", 400, `Agents cannot use the provider "nobody".`},
		{"worker", "gemini", "gemini-3-pro", 400, `Agents cannot use the provider "gemini".`},
		{"worker", "zai", "", 400, "Choose a model of "},
		{"worker", "", "glm-5.3", 400, `Choose the provider of "glm-5.3" too.`},
		{"worker", "zai", "two words", 400, `"two words" is not the name of a model.`},
		{"worker", "openrouter", "vendor/model", 400, " has no API key yet. Add one in Settings, AI Providers."},
		{"worker", "claudecode", "claude-opus-5-6", 400, " has no token yet. Add one in Settings, AI Providers."},
		{"worker", "claudecode", "opus", 400, "start with claude-."},
		{"worker", "profile", "1", 400, "Choose one of your own models."},
		{"dreamer", "profile", "77", 400, "The Dreamer cannot use a model of the page LLM."},
	} {
		code, out, raw := huntReq(t, "admin", "PUT", "/api/hunt/engine/agent-models/"+c.agent, map[string]any{"provider": c.provider, "model": c.model})
		if code != c.code || !strings.Contains(fmt.Sprint(out["error"]), c.say) {
			t.Errorf("%+v: %d %s", c, code, raw)
		}
	}
	if e.writes != writes || os.Getenv(huntllm.AgentModelsEnv) != "" {
		t.Error("something was saved")
	}
	e.srv.Close()
	if code, _, raw := setModel(t, "worker", "zai", "glm-5.3"); code != 503 || !strings.Contains(raw, "does not answer") {
		t.Error(code, raw)
	}
}

func TestTheModelsOfAProvider(t *testing.T) {
	agentModels(t)
	code, out, raw := huntReq(t, "member", "GET", "/api/hunt/engine/agent-models/claudecode", nil)
	if code != 200 || len(out["models"].([]any)) != len(huntClaudeModels) {
		t.Error(code, raw)
	}
	if code, out, raw := huntReq(t, "member", "GET", "/api/hunt/engine/agent-models/zai", nil); code != 200 || len(out["models"].([]any)) != 0 {
		t.Error(code, raw)
	}
	if code, _, raw := huntReq(t, "member", "GET", "/api/hunt/engine/agent-models/gemini", nil); code != 404 {
		t.Error(code, raw)
	}
}

func TestHowMuchOfAModelsMemoryIsUsed(t *testing.T) {
	for want, p := range map[int]huntllm.Pick{
		1000: {Provider: "vercel", Model: "deepseek/deepseek-v4.1-flash"},
		117:  {Provider: "openrouter", Model: "vendor/works", ContextK: huntContextOf(131_072)},
		178:  {Provider: "100millionseek", Model: "deepseek-v4.1-flash-free"},
		360:  {Provider: "openrouter", Model: "anthropic/claude-opus-5.6", ContextK: huntContextOf(1_000_000)},
		128:  {Provider: "zai", Model: "glm-5.3"},
	} {
		if got := huntPickContextK(p); got != want {
			t.Errorf("%+v: %d, want %d", p, got, want)
		}
	}
}
