package server

import (
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

type fakePromptReseedStore struct {
	settings     map[string]string
	agent        *db.Agent
	agentErr     error
	current      string
	currentErr   error
	resetErr     error
	resetCalled  int
	resetTo      string
	resetAgentID int64
	setFlags     []string
}

func (f *fakePromptReseedStore) GetSetting(key string) (string, bool, error) {
	v, ok := f.settings[key]
	return v, ok, nil
}

func (f *fakePromptReseedStore) SetSetting(key, value string) error {
	if f.settings == nil {
		f.settings = map[string]string{}
	}
	f.settings[key] = value
	f.setFlags = append(f.setFlags, key)
	return nil
}

func (f *fakePromptReseedStore) GetAgentByKey(string) (*db.Agent, error) {
	return f.agent, f.agentErr
}

func (f *fakePromptReseedStore) CurrentPrompt(int64) (string, error) {
	return f.current, f.currentErr
}

func (f *fakePromptReseedStore) ResetPromptToDefault(agentID int64, tmpl string) (int, error) {
	f.resetCalled++
	f.resetAgentID = agentID
	f.resetTo = tmpl
	if f.resetErr != nil {
		return 0, f.resetErr
	}
	f.current = tmpl
	return 1, nil
}

func TestReseedPromptDefaultRefreshesChangedPromptsOnce(t *testing.T) {
	t.Parallel()
	seeds := agent.BuiltinPromptSeeds()
	for _, tc := range []struct {
		key  string
		flag string
		v    string
	}{
		{"planner", plannerPromptReseedFlag, "_v8"},
		{"worker", workerPromptReseedFlag, "_v9"},
	} {
		if !strings.HasSuffix(tc.flag, tc.v) {
			t.Fatalf("%s flag %q was not bumped to %s", tc.key, tc.flag, tc.v)
		}
		if tc.key == "planner" {
			if !strings.Contains(seeds[tc.key], "verified_scope") ||
				!strings.Contains(seeds[tc.key], "endpoint_state_digests") ||
				!strings.Contains(seeds[tc.key], "UNCOVERED_FRONTIER_GATE") {
				t.Fatalf("planner builtin seed missing verified_scope/endpoint_state_digests/UNCOVERED_FRONTIER_GATE rules")
			}
		}
		store := &fakePromptReseedStore{
			settings: map[string]string{},
			agent:    &db.Agent{ID: 17, Key: tc.key},
			current:  "old stored prompt",
		}
		reseedPromptDefault(store, tc.key, tc.flag, "fail %v", "ok")
		if store.resetCalled != 1 || store.resetAgentID != 17 || store.resetTo != seeds[tc.key] {
			t.Fatalf("%s reset call = count %d agent %d equal=%v", tc.key, store.resetCalled, store.resetAgentID, store.resetTo == seeds[tc.key])
		}
		if store.settings[tc.flag] != "true" {
			t.Fatalf("%s flag not set: %+v", tc.key, store.settings)
		}
		// A second call sees the flag and does nothing.
		store.current = "user edited prompt"
		reseedPromptDefault(store, tc.key, tc.flag, "fail %v", "ok")
		if store.resetCalled != 1 {
			t.Fatalf("%s refreshed twice: %d", tc.key, store.resetCalled)
		}
	}
}

func TestReseedPromptDefaultSkipsFreshEqualOrMissingAndSetsFlag(t *testing.T) {
	t.Parallel()
	store := &fakePromptReseedStore{
		settings: map[string]string{},
		agent:    &db.Agent{ID: 3, Key: "worker"},
		current:  agent.BuiltinPromptSeeds()["worker"],
	}
	reseedPromptDefault(store, "worker", workerPromptReseedFlag, "fail %v", "ok")
	if store.resetCalled != 0 || store.settings[workerPromptReseedFlag] != "true" {
		t.Fatalf("fresh equal prompt reset=%d settings=%+v", store.resetCalled, store.settings)
	}

	store = &fakePromptReseedStore{settings: map[string]string{}, agent: nil, current: "old"}
	reseedPromptDefault(store, "planner", plannerPromptReseedFlag, "fail %v", "ok")
	if store.resetCalled != 0 || store.settings[plannerPromptReseedFlag] != "true" {
		t.Fatalf("missing nil agent reset=%d settings=%+v", store.resetCalled, store.settings)
	}

	store = &fakePromptReseedStore{settings: map[string]string{}, agentErr: errors.New("db down"), current: "old"}
	reseedPromptDefault(store, "planner", plannerPromptReseedFlag, "fail %v", "ok")
	if store.resetCalled != 0 || store.settings[plannerPromptReseedFlag] == "true" {
		t.Fatalf("agent lookup error should retry: reset=%d settings=%+v", store.resetCalled, store.settings)
	}

	store = &fakePromptReseedStore{settings: map[string]string{}, agent: &db.Agent{ID: 3, Key: "planner"}, current: "old", resetErr: errors.New("db down")}
	reseedPromptDefault(store, "planner", plannerPromptReseedFlag, "fail %v", "ok")
	if store.resetCalled != 1 || store.settings[plannerPromptReseedFlag] == "true" {
		t.Fatalf("failed reset should retry: reset=%d settings=%+v", store.resetCalled, store.settings)
	}
	store.resetErr = nil
	reseedPromptDefault(store, "planner", plannerPromptReseedFlag, "fail %v", "ok")
	if store.resetCalled != 2 || store.settings[plannerPromptReseedFlag] != "true" {
		t.Fatalf("failed reset was not retried: reset=%d settings=%+v", store.resetCalled, store.settings)
	}
}
