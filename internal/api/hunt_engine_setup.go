package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
	"github.com/h0tak88r/AutoAR/internal/huntllm"
)

// Keeping the engine configured. AutoAR remembers every value it set
// (huntSetupKey) and changes one again only while it still is what AutoAR left
// there, so a change an admin makes on the engine's pages stays.

// huntModelSet names the models the engine's agents run on.
type huntModelSet struct {
	Planner    string
	Brainstorm string
	Worker     string
}

// huntModels returns the models to use.
var huntModels = func() huntModelSet {
	planner, brainstorm, worker := huntllm.Models()
	return huntModelSet{Planner: planner, Brainstorm: brainstorm, Worker: worker}
}

const (
	huntSetupKey = "hunt_engine_setup"
)

// The three model profiles AutoAR keeps in the engine, besides one for each agent that somebody
// chose a model for (huntProfileAgent).
const (
	huntProfilePlanner    = "planner"
	huntProfileBrainstorm = "brainstorm"
	huntProfileWorker     = "worker"
)

// huntProfileFor is the profile an engine agent is bound to, "" for none. An agent
// without one runs on the model chosen for its hunt or chat, else on the default
// profile, the worker's, as do the approval judge and the summaries. The Dreamer,
// which brainstorms, takes the profile named "AutoAR brainstorm" by itself.
func huntProfileFor(agentKey string) string {
	if agentKey == "goals" || agentKey == "planner" {
		return huntProfilePlanner
	}
	return ""
}

// huntContextK is how many thousand tokens the engine takes as the model's memory. It clears old
// tool answers from about 60 % of that and shortens the conversation from about 90 %. DeepSeek's
// models read 1,000,000 and get all of it, which is also the most the engine takes.
func huntContextK(model string) int {
	switch {
	case strings.Contains(strings.ToLower(model), "deepseek"): // with the provider in front too
		return 1000
	case strings.HasPrefix(model, "claude-"):
		return 360
	}
	return 128
}

// huntSetupState is what AutoAR last set in the engine. It holds hashes of
// tokens, never a token.
type huntSetupState struct {
	Profiles map[string]huntSetProfile `json:"profiles,omitempty"`
	Default  int64                     `json:"default,omitempty"`
	Agents   map[string]int64          `json:"agents,omitempty"`
	Settings map[string]any            `json:"settings,omitempty"`
}

type huntSetProfile struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Format   string `json:"format"`
	BaseURL  string `json:"base_url"`
	Model    string `json:"model"`
	ContextK int    `json:"context_k"`
	KeyHash  string `json:"key_hash"`
	KeyHint  string `json:"key_hint"`
}

var huntSetupMu sync.Mutex

// loadHuntSetup returns the remembered setup. A failed read is an error, not an
// empty setup: with that, AutoAR would take over what an admin changed.
func loadHuntSetup() (huntSetupState, error) {
	var st huntSetupState
	raw, err := db.GetSetting(huntSetupKey)
	if err != nil {
		return st, fmt.Errorf("read the remembered setup: %w", err)
	}
	_ = json.Unmarshal([]byte(raw), &st)
	st.fill()
	return st, nil
}

func (st *huntSetupState) fill() {
	if st.Profiles == nil {
		st.Profiles = map[string]huntSetProfile{}
	}
	if st.Agents == nil {
		st.Agents = map[string]int64{}
	}
	if st.Settings == nil {
		st.Settings = map[string]any{}
	}
}

func (st huntSetupState) save() error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return db.SetSetting(huntSetupKey, string(b))
}

func huntHash(s string) string {
	if s == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

type huntEngineAgent struct {
	ID        string `json:"id"`
	Key       string `json:"key"`
	Name      string `json:"name"`
	ProfileID *int64 `json:"llm_profile_id"`
}

// huntReady is true once the engine that answers has AutoAR's models and
// settings. After it was away it is false again: its database can be a new one.
var huntReady atomic.Bool

// huntMakeReady does the part of the setup a hunt needs from its first second. A
// hunt that starts without it asks no model for its goals.
func huntMakeReady(ctx context.Context, cl *huntengine.Client) error {
	if huntReady.Load() {
		return nil
	}
	return setUpHuntEngine(ctx, cl, true)
}

// provisionHuntEngine brings the engine's configuration up to date.
func provisionHuntEngine(ctx context.Context, cl *huntengine.Client) error {
	return setUpHuntEngine(ctx, cl, false)
}

// setUpHuntEngine saves each part as soon as it is done, so a failure later does
// not lose what was set. startOnly leaves the tool servers for later: the engine
// connects to each one when it is added.
func setUpHuntEngine(ctx context.Context, cl *huntengine.Client, startOnly bool) error {
	huntSetupMu.Lock()
	defer huntSetupMu.Unlock()
	if startOnly && huntReady.Load() { // done while this call waited
		return nil
	}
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
	var servers struct {
		Servers []map[string]any `json:"servers"`
	}
	if err := cl.JSON(ctx, http.MethodGet, "/api/mcp", nil, &servers); err != nil {
		return err
	}
	if st.fromAnotherEngine(profiles.Profiles) {
		log.Printf("[hunt-engine] the engine's database is new, setting it up again")
		st = huntSetupState{}
		st.fill()
	}
	var firstErr error
	step := func(what string, err error) error {
		if serr := st.save(); err == nil {
			err = serr
		}
		if err != nil {
			err = fmt.Errorf("%s: %w", what, err)
			if firstErr == nil {
				firstErr = err
			}
		}
		return err
	}
	notReady := step("models", huntSetProfiles(ctx, cl, &st, profiles.Profiles))
	step("agents", huntBindAgents(ctx, cl, &st, profiles.Profiles))
	step("models no agent uses", huntDropProfiles(ctx, cl, &st, profiles.Profiles))
	step("settings", huntSetSettings(ctx, cl, &st))
	// Last, because a hunt keeps the limits it starts with. One that was saved meanwhile is sent too.
	for try := 0; try < 3; try++ {
		saved := huntLimitsSaved.Load()
		if err := step("limits", huntSetLimits(ctx, cl)); notReady == nil {
			notReady = err
		}
		huntReady.Store(firstErr == nil)
		if huntLimitsSaved.Load() == saved {
			break
		}
		huntReady.Store(false)
	}
	if startOnly {
		return notReady // the rest is tried again by the bridge, which also logs it
	}
	step("tools", huntCheckMCPServers(ctx, cl, servers.Servers))
	return firstErr
}

// fromAnotherEngine reports whether nothing AutoAR remembers setting exists any
// more, which means the engine's database was replaced.
func (st huntSetupState) fromAnotherEngine(profiles []map[string]any) bool {
	if len(st.Profiles) == 0 {
		return false
	}
	for _, want := range st.Profiles {
		for _, p := range profiles {
			if huntJSONInt(p["id"]) == want.ID && p["base_url"] == want.BaseURL {
				return false
			}
		}
	}
	return true
}

// huntID is an engine id, which some of its lists give as text and some as a number.
type huntID int64

func (id *huntID) UnmarshalJSON(b []byte) error {
	n, err := strconv.ParseInt(strings.Trim(string(b), `"`), 10, 64)
	*id = huntID(n)
	return err
}

func huntJSONInt(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case string:
		i, _ := strconv.ParseInt(n, 10, 64)
		return i
	}
	return 0
}

func huntJSONStr(v any) string { s, _ := v.(string); return s }

func huntSetProfiles(ctx context.Context, cl *huntengine.Client, st *huntSetupState, have []map[string]any) error {
	cfg := cl.Config()
	token := cfg.EngineToken()
	models := huntModels()
	type profile struct {
		role, name, model string
		contextK          int
		chosen            bool // by a person, after anything they changed on the engine's pages
	}
	want := []profile{
		// The worker first: the engine makes its first profile the default.
		{huntProfileWorker, "AutoAR worker", models.Worker, huntContextK(models.Worker), false},
		{huntProfilePlanner, "AutoAR planner", models.Planner, huntContextK(models.Planner), false},
	}
	picks := huntllm.Picks()
	if p, chosen := picks[huntllm.Dreamer]; chosen { // it takes the profile of this name by itself
		want = append(want, profile{huntProfileBrainstorm, "AutoAR brainstorm", p.ID(), huntPickContextK(p), true})
	} else {
		want = append(want, profile{huntProfileBrainstorm, "AutoAR brainstorm", models.Brainstorm, huntContextK(models.Brainstorm), false})
	}
	for _, agent := range slices.Sorted(maps.Keys(picks)) {
		if p := picks[agent]; agent != huntllm.Dreamer && p.Provider != huntllm.OwnProfile {
			want = append(want, profile{huntProfileAgent + agent, "AutoAR agent " + agent, p.ID(), huntPickContextK(p), true})
		}
	}
	var defaultID int64
	byID, byName := map[int64]map[string]any{}, map[string]map[string]any{}
	for _, p := range have {
		byID[huntJSONInt(p["id"])], byName[huntJSONStr(p["name"])] = p, p
		if d, _ := p["is_default"].(bool); d {
			defaultID = huntJSONInt(p["id"])
		}
	}
	changed := false
	for _, w := range want {
		set := huntSetProfile{Name: w.name, Format: "openai", BaseURL: cfg.Callback + huntengine.GatewayPath,
			Model: w.model, ContextK: w.contextK, KeyHash: huntHash(token)}
		last, known := st.Profiles[w.role]
		if known && w.chosen && byID[last.ID] == nil {
			known = false // deleted on the engine's page, and then chosen again
		}
		if cur := byName[w.name]; !known && cur != nil {
			// AutoAR forgot that it made this one, e.g. after a restored backup.
			// Names are unique in the engine.
			if !strings.HasSuffix(huntJSONStr(cur["base_url"]), huntengine.GatewayPath) {
				continue
			}
			last, known = huntSetProfile{ID: huntJSONInt(cur["id"]), Name: w.name, Format: huntJSONStr(cur["format"]), BaseURL: huntJSONStr(cur["base_url"]),
				Model: huntJSONStr(cur["model"]), ContextK: int(huntJSONInt(cur["context_window_k"])), KeyHint: huntJSONStr(cur["api_key_hint"])}, true
		}
		body := map[string]any{"name": set.Name, "format": set.Format, "base_url": set.BaseURL, "model": set.Model,
			"context_window_k": set.ContextK, "streaming": true, "api_key": token}
		if strings.HasPrefix(w.role, huntProfileAgent) {
			body["pool_exclude"] = true // it answers for this agent only
		}
		if known {
			cur := byID[last.ID]
			if cur == nil {
				continue // deleted by an admin
			}
			// Keep every field as it is and change only the ones that still
			// hold AutoAR's last value.
			next := map[string]any{}
			for k, v := range cur {
				next[k] = v
			}
			next["id"] = last.ID // listed as text, taken as a number
			dirty := false
			swap := func(field string, old, new any) {
				if now := fmt.Sprint(cur[field]); now != fmt.Sprint(new) && (w.chosen || now == fmt.Sprint(old)) {
					next[field], dirty = new, true
				}
			}
			swap("base_url", last.BaseURL, set.BaseURL)
			swap("model", last.Model, set.Model)
			swap("context_window_k", last.ContextK, set.ContextK)
			// The token may only go to AutoAR's own address, and only replace
			// AutoAR's own token.
			oursKey := huntJSONStr(cur["api_key_hint"]) == last.KeyHint
			dirty = dirty || w.chosen && !oursKey
			if (oursKey || w.chosen) && huntJSONStr(next["base_url"]) == set.BaseURL && (dirty || last.KeyHash != set.KeyHash) {
				next["api_key"], dirty = token, true
			}
			set.ID, set.KeyHint, set.Name, set.Format = last.ID, last.KeyHint, last.Name, last.Format
			if !dirty {
				// Remember the wanted values only where they are really set.
				continue
			}
			body = next
		}
		var saved struct {
			ID int64 `json:"id"`
		}
		if err := cl.JSON(ctx, http.MethodPost, "/api/llm/profiles", body, &saved); err != nil {
			return fmt.Errorf("%s: %w", w.name, err)
		}
		if saved.ID > 0 {
			set.ID = saved.ID
		}
		if known && !w.chosen {
			// What an admin changed stays recorded at AutoAR's last value, so
			// it keeps differing and is never touched again.
			cur := byID[last.ID]
			if fmt.Sprint(cur["base_url"]) != last.BaseURL {
				set.BaseURL = last.BaseURL
			}
			if fmt.Sprint(cur["model"]) != last.Model {
				set.Model = last.Model
			}
			if fmt.Sprint(cur["context_window_k"]) != fmt.Sprint(last.ContextK) {
				set.ContextK = last.ContextK
			}
			if _, sent := body["api_key"]; !sent {
				set.KeyHash = last.KeyHash
			}
		}
		st.Profiles[w.role] = set
		changed = true
	}
	if changed {
		// Read back the key hints, and which profile became the default.
		var after struct {
			Profiles []map[string]any `json:"profiles"`
		}
		if err := cl.JSON(ctx, http.MethodGet, "/api/llm/profiles", nil, &after); err != nil {
			return err
		}
		for _, p := range after.Profiles {
			id := huntJSONInt(p["id"])
			if d, _ := p["is_default"].(bool); d {
				defaultID = id
			}
			for role, s := range st.Profiles {
				if s.ID == id && s.KeyHash == huntHash(token) {
					s.KeyHint = huntJSONStr(p["api_key_hint"])
					st.Profiles[role] = s
				}
			}
		}
	}
	worker := st.Profiles[huntProfileWorker].ID
	if worker == 0 || worker == defaultID {
		if worker != 0 {
			st.Default = worker
		}
		return nil
	}
	ours := defaultID == 0 || defaultID == st.Default
	for _, s := range st.Profiles {
		ours = ours || (st.Default == 0 && s.ID == defaultID)
	}
	if !ours {
		return nil // an admin chose another default
	}
	if err := cl.JSON(ctx, http.MethodPost, "/api/llm/profiles/active", map[string]int64{"id": worker}, nil); err != nil {
		return fmt.Errorf("default model: %w", err)
	}
	st.Default = worker
	return nil
}

func huntAgents(ctx context.Context, cl *huntengine.Client) ([]huntEngineAgent, error) {
	var out struct {
		Agents []huntEngineAgent `json:"agents"`
	}
	err := cl.JSON(ctx, http.MethodGet, "/api/agents", nil, &out)
	return out.Agents, err
}

// have are the engine's profiles from before huntSetProfiles.
func huntBindAgents(ctx context.Context, cl *huntengine.Client, st *huntSetupState, have []map[string]any) error {
	agents, err := huntAgents(ctx, cl)
	if err != nil {
		return err
	}
	picks := huntllm.Picks()
	for _, a := range agents {
		role, want := huntProfileFor(a.Key), int64(0)
		pick, picked := picks[a.Key]
		chosen := picked
		if chosen && pick.Provider == huntllm.OwnProfile {
			want, _ = strconv.ParseInt(pick.Model, 10, 64)
			// Without that profile the agent has the usual model.
			chosen = slices.ContainsFunc(have, func(p map[string]any) bool { return huntJSONInt(p["id"]) == want })
		} else if chosen {
			want = st.Profiles[huntProfileAgent+a.Key].ID
		}
		var bind any // null takes a binding away
		if chosen {
			bind = want
		} else if want = 0; role != "" {
			if want = st.Profiles[role].ID; want == 0 {
				continue
			}
			bind = want
		}
		cur := int64(0)
		if a.ProfileID != nil {
			cur = *a.ProfileID
		}
		last, known := st.Agents[a.Key]
		switch {
		case cur == want:
		case !picked && (known && cur != last || !known && cur != 0):
			continue // an admin's choice
		default:
			if err := cl.JSON(ctx, http.MethodPut, "/api/agents/"+url.PathEscape(a.Key)+"/config",
				map[string]any{"llm_profile_id": bind}, nil); err != nil {
				return fmt.Errorf("%s: %w", a.Key, err)
			}
		}
		st.Agents[a.Key] = want
	}
	return nil
}

// huntLinksSetting is the address the engine puts before the links in its
// notifications and in the answers of its chat bot.
const huntLinksSetting = "notify_public_base_url"

// huntLinkBase is that address: AutoAR's own Hunt pages, or "" while AutoAR does
// not know where it is reached. The engine refuses anything but a web address, and
// every other setting of the same call with it.
func huntLinkBase() string {
	base := publicOrigin()
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "" {
		return ""
	}
	return base + huntPagePrefix
}

func huntSetSettings(ctx context.Context, cl *huntengine.Client, st *huntSetupState) error {
	// Everything else keeps the engine's own defaults.
	want := map[string]any{
		// The engine's own default. v7.0.0 set "balanced", which writes a page of scanning
		// rules into the agents' prompts and answers a repeated GET from a cache. The scope
		// guard keeps to 5 requests a second per host without it.
		"noise_profile": "off",
		// Findings keep their own copy of the requests that prove them.
		"traffic_retention_days": 30}
	if base := huntLinkBase(); base != "" {
		want[huntLinksSetting] = base
	}
	var cur map[string]any
	if err := cl.JSON(ctx, http.MethodGet, "/api/settings", nil, &cur); err != nil {
		return err
	}
	patch := map[string]any{}
	for k, w := range want {
		last, known := st.Settings[k]
		if k == huntLinksSetting && !known {
			last, known = "", true // empty until somebody sets it: anything else is an admin's
		}
		switch {
		case known && fmt.Sprint(cur[k]) != fmt.Sprint(last): // an admin's choice
		case fmt.Sprint(cur[k]) != fmt.Sprint(w):
			patch[k] = w
		default:
			st.Settings[k] = w
		}
	}
	if len(patch) == 0 {
		return nil
	}
	if err := cl.JSON(ctx, http.MethodPut, "/api/settings", patch, nil); err != nil {
		return err
	}
	for k, v := range patch {
		st.Settings[k] = v
	}
	return nil
}

const allowSensitiveEnv = "AUTOAR_HUNT_ALLOW_SENSITIVE"

// huntSensitiveAllowed is the switch for what costs money or acts for the owner: the
// sign-ups of hunts, and MCP servers that ask before every call.
func huntSensitiveAllowed() bool { return strings.TrimSpace(os.Getenv(allowSensitiveEnv)) == "1" }

// huntCheckMCPServers turns off the MCP servers that ask a person before every call while the
// owner's switch is off, and every one that leads to AutoAR's own /mcp: whoever reaches that
// starts, answers and approves hunts, which a hunt's agents must never do. The one that
// v7.0.0 added is removed. All others are the matter of the hunt's MCP page.
func huntCheckMCPServers(ctx context.Context, cl *huntengine.Client, servers []map[string]any) error {
	var failed error
	for _, s := range servers {
		var err error
		own := huntIsOwnMCP(s, cl.Config())
		switch {
		case own && s["name"] == "autoar" && s["url"] == cl.Config().Callback+"/mcp":
			err = cl.JSON(ctx, http.MethodDelete, "/api/mcp/"+strconv.FormatInt(huntJSONInt(s["id"]), 10), nil, nil)
		case s["enabled"] == true && (own || s["ask"] == true && !huntSensitiveAllowed()):
			s["enabled"] = false
			err = cl.JSON(ctx, http.MethodPost, "/api/mcp", s, nil)
			why := "it asks before every call, and " + allowSensitiveEnv + "=1 is not set"
			if own {
				why = "it is AutoAR's own, which starts and approves AutoAi runs"
			}
			log.Printf("[hunt-engine] MCP server %v is off: %s", s["name"], why)
		}
		if err != nil { // its text can repeat the server's address
			failed = fmt.Errorf("the engine did not take a change of the MCP server %v", s["name"])
		}
	}
	return failed
}

var huntAddressInText = regexp.MustCompile(`(?i)https?://[^\s"'<>\\]+`)

// huntIsOwnMCP says whether an MCP server of the engine leads to AutoAR's own /mcp, by its
// address or by one that its command is started with.
func huntIsOwnMCP(server map[string]any, cfg huntengine.Config) bool {
	text, _ := json.Marshal([]any{server["url"], server["command"], server["args"]})
	for _, found := range huntAddressInText.FindAllString(string(text), -1) {
		u, err := url.Parse(found)
		if err != nil || !strings.HasPrefix(path.Clean("/"+strings.ToLower(u.Path)), "/mcp") {
			continue
		}
		for _, own := range []string{cfg.Callback, publicOrigin()} {
			if o, err := url.Parse(own); err == nil && o.Host != "" && strings.EqualFold(o.Hostname(), u.Hostname()) {
				return true
			}
		}
	}
	return false
}

// huntSetupFingerprint changes when a setting the engine depends on changes.
func huntSetupFingerprint(cfg huntengine.Config) string {
	m := huntModels()
	limits, _ := huntSavedLimits()
	parts := []string{m.Planner, m.Brainstorm, m.Worker, os.Getenv(huntllm.AgentModelsEnv), cfg.BaseURL.String(), cfg.Callback, huntLinkBase(), fmt.Sprint(limits)}
	return huntHash(strings.Join(parts, "\x00"))
}
