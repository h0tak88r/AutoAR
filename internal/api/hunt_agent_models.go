package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
	"github.com/h0tak88r/AutoAR/internal/huntllm"
)

// The provider and the model of each agent, as people choose them on the Agent page
// (huntllm.Picks). An agent nobody chose one for is on "Automatic": the models of
// huntModels. The engine knows a choice as a model profile of its own that this agent is
// bound to, with the model named "provider:model", which the gateway takes apart again.

// huntProfileAgent starts the role of such a profile, before the agent's key.
const huntProfileAgent = "agent:"

const huntModelListWait = 10 * time.Second

// huntClaudeModels are the models offered for the Claude plan, which has no list.
var huntClaudeModels = []brain.ToolModel{{ID: "claude-opus-5-6"}, {ID: "claude-mythos-5-2"}, {ID: "claude-fable-5-2"},
	{ID: "claude-sonnet-5-6"}, {ID: "claude-haiku-5-5"}}

// huntProviderNotes are what a person should know before giving an agent this provider.
var huntProviderNotes = map[string]string{
	brain.ClaudeCodeID: "Your Claude plan works only in hunts that an admin started. In other hunts, and while the plan is at its limit, the automatic model takes over.",
	"100millionseek":   "100millionseek keeps every request for up to 90 days and may share it as training data, with the passwords, cookies and bugs in it.",
	"openscale":        "OpenScale's Unlimited plan is for your own agents, not for a key that several people use. How many calls it answers at once depends on the plan.",
	"opencode-go":      "OpenCode made this plan for coding agents, so using it for hunts is your decision.",
	"zai":              "Z.ai has no list of models, so type the name of one, for example glm-5.3.",
}

type huntModelOf struct {
	Provider string `json:"provider"`
	Model    string `json:"model"`
}

type huntAgentModel struct {
	Key         string      `json:"key"`
	Name        string      `json:"name"`
	huntModelOf             // "" for both is Automatic
	Usual       huntModelOf `json:"usual"`             // what Automatic is right now
	Trouble     string      `json:"trouble,omitempty"` // why the chosen model does not answer right now
}

type huntPickProvider struct {
	ID     string            `json:"id"`
	Name   string            `json:"name"`
	Ready  bool              `json:"ready"` // it has a key
	Lists  bool              `json:"lists"` // its models can be listed
	Note   string            `json:"note,omitempty"`
	Models []brain.ToolModel `json:"models,omitempty"` // for those AutoAR knows without asking
}

// huntEngineProfile is a model profile of the engine.
type huntEngineProfile struct {
	ID      huntID `json:"id"`
	Name    string `json:"name"`
	Model   string `json:"model"`
	BaseURL string `json:"base_url"`
}

// own is a profile that somebody added on the engine's page LLM.
func (p huntEngineProfile) own() bool {
	return !strings.HasSuffix(p.BaseURL, huntengine.GatewayPath)
}

// huntPickContextK is how much of the chosen model's memory the engine uses, see huntContextK.
func huntPickContextK(p huntllm.Pick) int {
	k := huntContextK(p.Model)
	if p.ContextK > 0 {
		k = p.ContextK
	} else if p.Provider == "100millionseek" {
		k = huntContextOf(198_000) // docs of the provider
	}
	if strings.Contains(strings.ToLower(p.Model), "claude") {
		k = min(k, huntContextK("claude-"))
	}
	return k
}

// huntContextOf is the engine's setting for a model that reads this many tokens, 0 for 0. One
// with less than a million keeps a tenth free for the answer.
func huntContextOf(tokens int) int {
	if tokens >= 1_000_000 {
		return 1000
	}
	return tokens * 9 / 10 / 1000
}

// huntUsualModel is the model of huntModels that an agent has without a choice.
func huntUsualModel(agent string) string {
	m := huntModels()
	switch {
	case agent == huntllm.Dreamer:
		return m.Brainstorm
	case huntProfileFor(agent) == huntProfilePlanner:
		return m.Planner
	}
	return m.Worker
}

// huntAgentsAndProfiles are the engine's agents, the Dreamer behind them, and its profiles.
func huntAgentsAndProfiles(ctx context.Context, cl *huntengine.Client) ([]huntEngineAgent, []huntEngineProfile, error) {
	agents, err := huntAgents(ctx, cl)
	if err != nil {
		return nil, nil, err
	}
	var out struct {
		Profiles []huntEngineProfile `json:"profiles"`
	}
	if err := cl.JSON(ctx, http.MethodGet, "/api/llm/profiles", nil, &out); err != nil {
		return nil, nil, err
	}
	return append(agents, huntEngineAgent{Key: huntllm.Dreamer, Name: "Dreamer"}), out.Profiles, nil
}

func huntAgentModelOf(a huntEngineAgent, profiles []huntEngineProfile) huntAgentModel {
	out := huntAgentModel{Key: a.Key, Name: a.Name, Usual: huntModelOf{Model: huntUsualModel(a.Key)}}
	gw := huntLLM.Load()
	if gw != nil {
		out.Usual.Provider, out.Usual.Model = gw.Usual(out.Usual.Model)
	}
	pick, chosen := huntllm.Picks()[a.Key]
	if !chosen && a.ProfileID != nil {
		// Bound on the engine's own pages, before a model could be chosen here.
		if i := slices.IndexFunc(profiles, func(p huntEngineProfile) bool { return int64(p.ID) == *a.ProfileID }); i >= 0 && profiles[i].own() {
			pick, chosen = huntllm.Pick{Provider: huntllm.OwnProfile, Model: strconv.FormatInt(*a.ProfileID, 10)}, true
		}
	}
	if !chosen {
		return out
	}
	out.huntModelOf = huntModelOf{pick.Provider, pick.Model}
	switch {
	case pick.Provider == huntllm.OwnProfile:
		if !slices.ContainsFunc(profiles, func(p huntEngineProfile) bool { return fmt.Sprint(p.ID) == pick.Model }) {
			out.Trouble = "this model was deleted on the page LLM"
		}
	case gw != nil:
		out.Trouble = gw.PickTrouble(pick)
	}
	return out
}

func huntPickProviders(profiles []huntEngineProfile) []huntPickProvider {
	var out []huntPickProvider
	for _, p := range huntllm.PickProviders() {
		v := huntPickProvider{ID: p.ID, Name: p.Name, Ready: p.Configured(), Lists: p.SupportsModelList(), Note: huntProviderNotes[p.ID]}
		if p.ID == brain.ClaudeCodeID {
			v.Models = huntClaudeModels
		}
		out = append(out, v)
	}
	own := huntPickProvider{ID: huntllm.OwnProfile, Name: "Your own models (page LLM)", Ready: true}
	for _, p := range profiles {
		if p.own() {
			own.Models = append(own.Models, brain.ToolModel{ID: fmt.Sprint(p.ID), Name: p.Name + " (" + p.Model + ")"})
		}
	}
	if len(own.Models) > 0 {
		out = append(out, own)
	}
	return out
}

var errHuntEngineSilent = huntRefuse(http.StatusServiceUnavailable, "The AutoAi engine does not answer. It may still be starting.")

// GET /api/hunt/engine/agent-models
func apiHuntAgentModels(c *gin.Context) {
	cl, err := huntengine.NewClient()
	if err != nil {
		huntAnswer(c, 0, nil, huntRefuse(http.StatusServiceUnavailable, "The AutoAi engine is off."))
		return
	}
	agents, profiles, err := huntAgentsAndProfiles(c.Request.Context(), cl)
	if err != nil {
		log.Printf("[hunt-engine] read the agents' models: %v", err)
		huntAnswer(c, 0, nil, errHuntEngineSilent)
		return
	}
	rows := make([]huntAgentModel, 0, len(agents))
	for _, a := range agents {
		rows = append(rows, huntAgentModelOf(a, profiles))
	}
	c.JSON(http.StatusOK, gin.H{"agents": rows, "providers": huntPickProviders(profiles)})
}

// huntPickProviderByID is a provider that agents can be given.
func huntPickProviderByID(id string) (brain.Provider, bool) {
	all := huntllm.PickProviders()
	i := slices.IndexFunc(all, func(p brain.Provider) bool { return p.ID == id })
	if i < 0 {
		return brain.Provider{}, false
	}
	return all[i], true
}

// GET /api/hunt/engine/agent-models/:provider lists the models of one provider that take tools.
func apiHuntProviderModels(c *gin.Context) {
	p, ok := huntPickProviderByID(c.Param("provider"))
	switch {
	case !ok:
		huntAnswer(c, 0, nil, huntRefuse(http.StatusNotFound, "Agents cannot use this provider."))
		return
	case p.ID == brain.ClaudeCodeID:
		c.JSON(http.StatusOK, gin.H{"models": huntClaudeModels})
		return
	case !p.SupportsModelList():
		c.JSON(http.StatusOK, gin.H{"models": []brain.ToolModel{}})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), huntModelListWait)
	defer cancel()
	models, err := p.ToolModels(ctx)
	if err != nil {
		huntAnswer(c, 0, nil, huntRefuse(http.StatusBadGateway, "%s did not send its list of models: %s", p.Name, clipRunes(p.Scrub(err.Error()), 200)))
		return
	}
	c.JSON(http.StatusOK, gin.H{"models": models})
}

var huntAgentModelMu sync.Mutex

// PUT /api/hunt/engine/agent-models/:agent {"provider","model"}, both empty for Automatic
func apiHuntSetAgentModel(c *gin.Context) {
	var in huntModelOf
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1<<16)
	if err := c.ShouldBindJSON(&in); err != nil {
		huntAnswer(c, 0, nil, huntRefuse(http.StatusBadRequest, "The request is not valid."))
		return
	}
	row, note, herr := setHuntAgentModel(c.Request.Context(), c.Param("agent"), strings.TrimSpace(in.Provider), strings.TrimSpace(in.Model))
	if herr == nil {
		audit(c, "hunt.agent.model", row.Key, cmp.Or(strings.TrimSpace(row.Provider+" "+row.Model), "automatic"))
	}
	huntAnswer(c, http.StatusOK, gin.H{"agent": row, "note": note}, herr)
}

func setHuntAgentModel(ctx context.Context, agent, provider, model string) (row huntAgentModel, note string, herr *huntError) {
	cl, err := huntengine.NewClient()
	if err != nil {
		return row, "", huntRefuse(http.StatusServiceUnavailable, "The AutoAi engine is off.")
	}
	agents, profiles, err := huntAgentsAndProfiles(ctx, cl)
	if err != nil {
		log.Printf("[hunt-engine] read the agents' models: %v", err)
		return row, "", errHuntEngineSilent
	}
	at := slices.IndexFunc(agents, func(a huntEngineAgent) bool { return a.Key == agent })
	if at < 0 {
		return row, "", huntRefuse(http.StatusNotFound, "There is no agent %q.", clipRunes(agent, 40))
	}
	pick := huntllm.Pick{Provider: provider, Model: model}
	automatic := provider == ""
	switch {
	case automatic:
		if model != "" {
			return row, "", huntRefuse(http.StatusBadRequest, "Choose the provider of %q too.", clipRunes(model, 80))
		}
	case brain.OnlyActive() && pick.Provider != brain.Active().ID:
		return row, "", huntRefuse(http.StatusBadRequest, "AutoAR uses only %s now. Switch that off in Settings, AI Providers, to choose another provider.", brain.Active().Name)
	case provider == huntllm.OwnProfile:
		if agent == huntllm.Dreamer {
			return row, "", huntRefuse(http.StatusBadRequest, "The Dreamer cannot use a model of the page LLM. Choose one of a provider.")
		}
		if !slices.ContainsFunc(profiles, func(p huntEngineProfile) bool { return p.own() && fmt.Sprint(p.ID) == model }) {
			return row, "", huntRefuse(http.StatusBadRequest, "Choose one of your own models. They are added on the page LLM.")
		}
	default:
		if pick, note, herr = huntCheckPick(ctx, pick); herr != nil {
			return row, "", herr
		}
	}

	huntAgentModelMu.Lock()
	defer huntAgentModelMu.Unlock()
	picks := huntllm.Picks()
	maps.DeleteFunc(picks, func(key string, _ huntllm.Pick) bool { // agents that were deleted, too
		return key == agent || !slices.ContainsFunc(agents, func(a huntEngineAgent) bool { return a.Key == key })
	})
	if !automatic {
		picks[agent] = pick
	}
	if err := saveEnvSetting(huntllm.AgentModelsEnv, huntllm.FormatPicks(picks)); err != nil {
		log.Printf("[hunt-engine] save the agents' models: %v", err)
		return row, "", huntRefuse(http.StatusInternalServerError, "The model could not be saved.")
	}
	if gw := huntLLM.Load(); gw != nil {
		gw.Chosen()
	}
	if err := applyHuntAgentModels(ctx, cl, agent, automatic); err != nil {
		// The bridge tries it again, because huntSetupFingerprint has changed.
		log.Printf("[hunt-engine] give the engine the model of %s: %v", agent, err)
		note = "It is saved, but the AutoAi engine did not take it yet. AutoAR tries again in a moment."
	}
	huntStatusReset()
	go huntsGoOn() // those that wait for a model try this one at once
	if automatic {
		agents[at].ProfileID = nil
	}
	return huntAgentModelOf(agents[at], profiles), note, nil
}

// huntCheckPick refuses what cannot work and finds out how much the model reads.
func huntCheckPick(ctx context.Context, pick huntllm.Pick) (_ huntllm.Pick, note string, herr *huntError) {
	p, ok := huntPickProviderByID(pick.Provider)
	switch {
	case !ok:
		return pick, "", huntRefuse(http.StatusBadRequest, "Agents cannot use the provider %q.", clipRunes(pick.Provider, 40))
	case pick.Model == "":
		return pick, "", huntRefuse(http.StatusBadRequest, "Choose a model of %s too.", p.Name)
	case !huntllm.ValidPick(pick) && p.ID == brain.ClaudeCodeID:
		return pick, "", huntRefuse(http.StatusBadRequest, "The names of the models on your Claude plan start with claude-.")
	case !huntllm.ValidPick(pick):
		return pick, "", huntRefuse(http.StatusBadRequest, "%q is not the name of a model.", clipRunes(pick.Model, 80))
	case !p.Configured():
		what := "API key"
		if p.ID == brain.ClaudeCodeID {
			what = "token"
		}
		return pick, "", huntRefuse(http.StatusBadRequest, "%s has no %s yet. Add one in Settings, AI Providers.", p.Name, what)
	case !p.SupportsModelList():
		return pick, "", nil
	}
	ctx, cancel := context.WithTimeout(ctx, huntModelListWait)
	defer cancel()
	models, err := p.ToolModels(ctx)
	if err != nil {
		return pick, "", nil // then it is not known, and a call shows whether it works
	}
	i := slices.IndexFunc(models, func(m brain.ToolModel) bool { return m.ID == pick.Model })
	if i < 0 {
		return pick, fmt.Sprintf("%s lists no model %q that can use tools. If it does not answer, the automatic model takes over.", p.Name, pick.Model), nil
	}
	pick.ContextK = huntContextOf(models[i].Context)
	return pick, "", nil
}

// applyHuntAgentModels gives the engine the chosen models now instead of with the bridge's next
// round. agent is the one that was just changed; automatic takes any model off it.
func applyHuntAgentModels(ctx context.Context, cl *huntengine.Client, agent string, automatic bool) error {
	huntSetupMu.Lock()
	defer huntSetupMu.Unlock()
	st, err := loadHuntSetup()
	if err != nil {
		return err
	}
	var profiles struct {
		Profiles []map[string]any `json:"profiles"`
	}
	if err := cl.JSON(ctx, http.MethodGet, "/api/llm/profiles", nil, &profiles); err != nil {
		return err
	}
	if len(st.Profiles) == 0 || st.fromAnotherEngine(profiles.Profiles) {
		return errors.New("the engine is not set up yet")
	}
	if automatic {
		agents, err := huntAgents(ctx, cl)
		if err != nil {
			return err
		}
		for _, a := range agents {
			if a.Key == agent && a.ProfileID != nil {
				st.Agents[agent] = *a.ProfileID // whoever bound it: huntBindAgents may change it now
			}
		}
	}
	err = huntSetProfiles(ctx, cl, &st, profiles.Profiles)
	if err == nil {
		err = huntBindAgents(ctx, cl, &st, profiles.Profiles)
	}
	if err == nil {
		err = huntDropProfiles(ctx, cl, &st, profiles.Profiles)
	}
	return cmp.Or(err, st.save())
}

// huntDropProfiles deletes the profiles of agents that are on Automatic again, or on one of
// the user's own.
func huntDropProfiles(ctx context.Context, cl *huntengine.Client, st *huntSetupState, have []map[string]any) error {
	picks := huntllm.Picks()
	for role, set := range st.Profiles {
		agent, ours := strings.CutPrefix(role, huntProfileAgent)
		if p, chosen := picks[agent]; !ours || chosen && p.Provider != huntllm.OwnProfile {
			continue
		}
		changed := slices.ContainsFunc(have, func(p map[string]any) bool {
			return huntJSONInt(p["id"]) == set.ID && huntJSONStr(p["base_url"]) != set.BaseURL
		})
		if !changed { // else somebody made it a model of their own
			err := cl.JSON(ctx, http.MethodDelete, "/api/llm/profiles/"+strconv.FormatInt(set.ID, 10), nil, nil)
			var ae *huntengine.APIError
			if errors.As(err, &ae) && ae.Status == http.StatusConflict {
				continue // in use at this moment: with the next setup
			}
			if err != nil && (ae == nil || ae.Status != http.StatusNotFound) {
				return fmt.Errorf("%s: %w", set.Name, err)
			}
		}
		delete(st.Profiles, role)
	}
	return nil
}
