package server

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/skill"
	actool "github.com/Autumn-27/norma/tool"
)

// emptyServer has none of what the tools and skills of ARTEX need beside the engine, as
// AutoAR's docker-compose.yml. have puts a program on the PATH of the engine and its agents.
func emptyServer(t *testing.T) (have func(program string)) {
	t.Helper()
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	for _, k := range []string{"ARTEX_GHIDRA_URL", "ARTEX_ADB_ENDPOINTS", "ARTEX_ADB_SERIAL"} {
		t.Setenv(k, "")
	}
	return func(program string) {
		if err := os.WriteFile(filepath.Join(bin, program), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// A skill of ARTEX that leads nowhere on this server is not offered, says why when an agent
// names it, and comes back with what it needs. What an admin shows to the agent stays.
func TestSkillsThatCannotWorkAreNotOffered(t *testing.T) {
	g := newGateServer(t)
	have := emptyServer(t)
	pg, dir := g.m.pg, filepath.Join("..", "skills")
	g.s.skillDir = dir
	wireAgentAugment(pg, dir, nil, ExecPrivilege{}, nil)
	scope := "203.0.113.0/24"
	agent.SetNetworkGuard(&agent.NetworkGuard{Policy: func(context.Context) *sandbox.EgressPolicy {
		return &sandbox.EgressPolicy{CIDRs: []netip.Prefix{netip.MustParsePrefix(scope)}}
	}})
	t.Cleanup(func() { agent.SetToolAugment(nil); agent.SetToolResolve(nil); agent.SetNetworkGuard(nil) })

	planner, err := pg.GetAgentByKey("planner")
	if err != nil {
		t.Fatal(err)
	}
	before, _ := pg.AgentSkillNames(planner.ID)
	t.Cleanup(func() { _ = pg.SetAgentSkillVisibility(planner.ID, before) })
	needs := map[string]string{
		"android-device":   "needs adb",
		"rea":              "needs the MCP server rea",
		"gsc-sast":         "needs the MCP server gsc",
		"ghidra":           "needs the Ghidra container",
		"cloud-k8s-audit":  "needs kubectl",
		"ad-network-audit": "needs a private network in the scope of the AutoAi run",
		"edr-bypass-re":    "needs a private network in the scope of the AutoAi run",
		"nuclei-scan":      "",
	}
	shown := []string{}
	for name := range needs {
		shown = append(shown, name)
	}
	slices.Sort(shown)
	words, err := os.ReadFile(filepath.Join("..", "web", "src", "i18n", "locales", "es.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.SetAgentSkillVisibility(planner.ID, shown); err != nil {
		t.Fatal(err)
	}

	check := func(when string, page map[string]string) {
		t.Helper()
		tools, def, cleanup := agent.ToolAugment()(t.Context(), "planner")
		defer cleanup()
		tool := names(tools)["Skill"]
		if tool == nil {
			t.Fatalf("%s: no tool Skill", when)
		}
		for name, why := range needs {
			in, _ := json.Marshal(map[string]string{"name": name})
			res, err := tool.Call(t.Context(), in, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := res.Flatten(); why != "" && got != "The skill "+name+" is not offered: it "+why+". Go on without it." || res.IsError != (why != "") {
				t.Errorf("%s: %s answers %.200q", when, name, got)
			}
			if listed := strings.Contains(tool.Prompt()+"\n", "\n- "+name+":"); listed != (why == "") {
				t.Errorf("%s: the tool lists %s: %v", when, name, listed)
			}
			if listed := slices.Contains(strings.FieldsFunc(def.SkillIndex, func(r rune) bool { return strings.ContainsRune(", \n", r) }), name); listed != (why == "") {
				t.Errorf("%s: the prompt lists %s: %v", when, name, listed)
			}
		}
		_, out := g.do(t, "GET", "/api/skills", "")
		list, _ := out["skills"].([]any)
		seen := 0
		for _, s := range list {
			s := s.(map[string]any)
			name, _ := s["name"].(string)
			if got, _ := s["not_offered"].(string); got != page[name] {
				t.Errorf("%s: the page says of %s %q, want %q", when, name, got, page[name])
			} else if got != "" && !strings.Contains(string(words), "\n  \""+got+"\": ") {
				t.Errorf("%q has no translation", got)
			}
			if _, ok := needs[name]; ok {
				seen++
			}
		}
		if seen != len(needs) {
			t.Errorf("%s: the page lists %d of %d skills", when, seen, len(needs))
		}
		if now, _ := pg.AgentSkillNames(planner.ID); !slices.Equal(slices.Sorted(slices.Values(now)), shown) {
			t.Errorf("%s: the agent sees %v now", when, now)
		}
	}
	check("nothing there", needs)
	missing, err := pg.MissingSkillStats(0)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range missing {
		if _, ok := needs[m.Skill]; ok {
			t.Errorf("%s is listed as a skill that is missing", m.Skill)
		}
	}

	have("adb")
	have("kubectl")
	needs["android-device"], needs["cloud-k8s-audit"] = "needs an Android device", ""
	check("the programs are there", needs)

	t.Setenv("ARTEX_GHIDRA_URL", "http://ghidra.example:9090")
	t.Setenv("ARTEX_ADB_ENDPOINTS", "198.51.100.7:5037")
	t.Setenv("ARTEX_ADB_SERIAL", "emulator-5554")
	scope = "10.20.0.0/16"
	private := needs["ad-network-audit"]
	for name := range needs {
		needs[name] = ""
	}
	servers := testMCPs(t)[1:]
	servers[0].Name, servers[1].Name = "REA", "gsc"
	for _, m := range servers {
		m.Enabled = true
		if m.ID, err = pg.SaveMCP(m); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.DeleteMCP(m.ID) })
	}
	// The page speaks for every hunt, and most list no private network.
	page := map[string]string{"ad-network-audit": private, "edr-bypass-re": private}
	needs["gsc-sast"], page["gsc-sast"] = "needs the MCP server gsc", "needs the MCP server gsc"
	check("no agent sees the server gsc", page)
	if err := pg.ToggleVisibility(planner.ID, "mcp", servers[1].ID, true); err != nil {
		t.Fatal(err)
	}
	needs["gsc-sast"], page["gsc-sast"] = "", ""
	check("everything there", page) // rea waits for its skill now: the last run named its tools
	if err := pg.UpdateMCPHealth(servers[0].ID, false, "connect: refused"); err != nil {
		t.Fatal(err)
	}
	if why := g.s.notOffered()(skill.Skill{Dir: "skills/rea", MCPs: []string{"rea"}}); why != "" {
		t.Errorf("the page says that rea %s, and an agent who loads it asks the server again", why)
	}
	check("the server did not answer the last time", page)

	servers[0].Enabled = false
	if _, err := pg.SaveMCP(servers[0]); err != nil {
		t.Fatal(err)
	}
	needs["rea"], page["rea"] = "needs the MCP server rea", "needs the MCP server rea"
	check("a server is off", page)

	agent.SetNetworkGuard(nil)
	check("no scope guard", map[string]string{"rea": needs["rea"]})
}

// rea can also work with a server that an admin shows to the agent and took off the skill.
func TestReaWithAServerOfTheAgent(t *testing.T) {
	for _, there := range []bool{true, false} {
		why := skillNeeds(skill.Skill{Dir: "skills/rea"}, func(server string) bool { return there && server == "rea" }, nil)
		if (why == "") != there {
			t.Errorf("with the server there %v, rea %q", there, why)
		}
	}
}

// An agent whose skills all lack something has no tool Skill, as one that is shown none.
func TestNoSkillLeftIsNoSkillTool(t *testing.T) {
	g := newGateServer(t)
	emptyServer(t)
	wireAgentAugment(g.m.pg, filepath.Join("..", "skills"), nil, ExecPrivilege{}, nil)
	t.Cleanup(func() { agent.SetToolAugment(nil); agent.SetToolResolve(nil) })
	planner, err := g.m.pg.GetAgentByKey("planner")
	if err != nil {
		t.Fatal(err)
	}
	before, _ := g.m.pg.AgentSkillNames(planner.ID)
	t.Cleanup(func() { _ = g.m.pg.SetAgentSkillVisibility(planner.ID, before) })
	if err := g.m.pg.SetAgentSkillVisibility(planner.ID, []string{"ghidra"}); err != nil {
		t.Fatal(err)
	}
	tools, def, cleanup := agent.ToolAugment()(t.Context(), "planner")
	defer cleanup()
	if hasSkillTool(tools) || strings.Contains(def.SkillIndex, "ghidra") {
		t.Errorf("the agent has a tool Skill, and reads %q", def.SkillIndex)
	}
}

// path_access answers every call with an error without the sandbox, so no agent has it: neither
// its own nor the one of the tools table. TestWireToolsKeepsUnconfiguredGhidraToolsOut has the
// same for the tools of Ghidra, which the original leaves out itself.
func TestDeadToolsAreNotHandedOut(t *testing.T) {
	g := newGateServer(t)
	emptyServer(t)
	wireTools(g.m.pg, g.s.buildDomainReg())
	t.Cleanup(func() { agent.SetToolAugment(nil); agent.SetToolResolve(nil) })
	ts := agent.NewToolSet(nil, "")
	for _, sandboxed := range []bool{false, true} {
		if sandboxed {
			agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired})
			t.Cleanup(func() { agent.SetSandboxExecutor(nil) })
		}
		for key, base := range map[string][]actool.CoreTool{"worker": ts.WorkerTools(), "planner": ts.PlannerTools(), "mainagent": ts.MainAgentTools()} {
			has := names(agent.ToolResolve()(t.Context(), key, base))
			if _, ok := has["path_access"]; ok != sandboxed {
				t.Errorf("with the sandbox %v, %s has path_access: %v", sandboxed, key, ok)
			}
			if _, ok := has["register_pivot"]; key == "worker" && ok != sandboxed {
				t.Errorf("with the sandbox %v, the worker has register_pivot: %v", sandboxed, ok)
			}
			if _, ok := has["network_access"]; key == "worker" && !ok {
				t.Error("worker lost network_access")
			}
		}
	}
	if row, err := g.m.pg.GetTool("path_access"); err != nil || row == nil || !row.Enabled || !slices.Contains(row.Agents, "worker") {
		t.Errorf("the table says of path_access: %+v %v", row, err)
	}
	agent.SetSandboxExecutor(nil)
	if deadTool(&db.Tool{Key: "path_access"}) {
		t.Error("a tool that an admin made is taken away")
	}
}
