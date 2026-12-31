package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/ghidra"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/skill"
	actool "github.com/Autumn-27/norma/tool"
)

// Tools and skills of ARTEX that cannot work on this server are not offered to an agent,
// and come back by themselves once there is what they need. The tools table and the skills
// that an admin shows to an agent stay as they are.

// deadTool reports whether a built-in tool does nothing here: path_access answers every call
// with an error, and only the sandbox sends connections into the tunnels that the pivot tools
// record. The original leaves the tools of Ghidra out itself (DropUnconfiguredGhidraTools).
func deadTool(t *db.Tool) bool {
	return t.System && !agent.SandboxRequired() && slices.Contains([]string{"path_access", "register_pivot", "list_pivots", "remove_pivot"}, t.Key)
}

// skillNeeds is what a skill lacks here, or "". connected says whether an MCP server is there,
// and private whether an agent can reach a private network. The page Skills translates these
// words.
func skillNeeds(s skill.Skill, connected func(server string) bool, private func() bool) string {
	if slices.ContainsFunc(s.MCPs, connected) {
		return "" // it has a server of its own to work with
	}
	switch filepath.Base(s.Dir) {
	case "android-device":
		if !agent.SandboxRequired() && !installed("adb") { // the sandbox has its own
			return "needs adb"
		}
		if !sandbox.ADBDeviceConfigured() {
			return "needs an Android device"
		}
	case "cloud-k8s-audit":
		if !installed("kubectl") { // a KUBECONFIG of the engine does not reach its agents
			return "needs kubectl"
		}
	case "ghidra":
		if !ghidra.FromEnv().Configured() {
			return "needs the Ghidra container"
		}
	case "rea":
		if !connected("rea") {
			return "needs the MCP server rea"
		}
	case "gsc-sast":
		if !connected("gsc") {
			return "needs the MCP server gsc"
		}
	case "ad-network-audit", "edr-bypass-re":
		if !private() {
			return "needs a private network in the scope of the AutoAi run"
		}
	}
	return ""
}

func installed(program string) bool {
	_, err := exec.LookPath(program)
	return err == nil
}

// reachesPrivate reports whether the run in ctx can reach a private network: the scope guard
// opens one only when the scope of the hunt lists it.
func reachesPrivate(ctx context.Context) bool {
	if !agent.NetworkGuarded() {
		return true
	}
	p := agent.SandboxEgressPolicy(ctx)
	return p != nil && slices.ContainsFunc(p.CIDRs, func(n netip.Prefix) bool { return n.Addr().IsPrivate() })
}

// offerSkills splits the skills an admin shows to an agent: those for this run (nil for none),
// and by name what each of the others needs. connected says whether the run has an MCP server:
// it is connected to it, or will be when an agent loads the skill (mcp_lazy.go).
func offerSkills(ctx context.Context, reg *skill.Registry, connected func(server string) bool) (*skill.Registry, map[string]string) {
	if reg == nil {
		return nil, nil
	}
	offered, needs := skill.NewRegistry(), map[string]string{}
	for _, s := range reg.List() {
		why := skillNeeds(s, connected, func() bool { return reachesPrivate(ctx) })
		if why == "" {
			offered.Add(s)
		} else {
			needs[s.Name] = why
		}
	}
	if len(offered.List()) == 0 {
		offered = nil
	}
	return offered, needs
}

// offeredSkills is the tool Skill, which says of a skill that is not offered what it needs.
// Other skills, prompts and older turns of a chat may still name one.
type offeredSkills struct {
	actool.CoreTool
	needs map[string]string
}

func (t offeredSkills) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(input, &in) // the tool itself refuses what is not valid
	if why := t.needs[strings.TrimSpace(in.Name)]; why != "" {
		return actool.Errorf(fmt.Sprintf("The skill %s is not offered: it %s. Go on without it.", strings.TrimSpace(in.Name), why)), nil
	}
	return t.CoreTool.Call(ctx, input, tc)
}

// notOffered is what the page Skills shows about a skill that no agent, or not every hunt,
// is offered. An MCP server counts as there when it is switched on and answered last time,
// and an agent sees it or the skill names it: a run is connected to no other. One that waits
// for its skill counts also when it did not answer, because loading the skill asks it again.
func (s *Server) notOffered() func(skill.Skill) string {
	up, seen, waits := map[string]bool{}, map[string]bool{}, map[string]bool{}
	if s.m.pg != nil {
		servers, err := s.m.pg.ListMCP()
		if err != nil {
			slog.Warn("[skills] failed to read the MCP servers", "err", err)
		}
		for _, m := range servers {
			k := mcpGateKey(m.Name)
			if m.Enabled && (m.LastConnectOK == nil || *m.LastConnectOK) {
				agents, _ := s.m.pg.ResourceAgents("mcp", m.ID)
				up[k], seen[k] = true, seen[k] || len(agents) > 0
			} else if m.Enabled && newLazyMCP(context.Background(), s.m.pg, m, ExecPrivilege{}, nil) != nil {
				waits[k] = true
			}
		}
	}
	return func(sk skill.Skill) string {
		connected := func(server string) bool {
			k := mcpGateKey(server)
			named := slices.ContainsFunc(sk.MCPs, func(m string) bool { return mcpGateKey(m) == k })
			return up[k] && (seen[k] || named) || waits[k] && named
		}
		return skillNeeds(sk, connected, func() bool { return !agent.NetworkGuarded() })
	}
}
