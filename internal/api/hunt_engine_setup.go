package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/hunt"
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
	huntSetupKey      = "hunt_engine_setup"
	huntMCPName       = "autoar"
	huntConnMCPPrefix = "hunt-"
	huntWorkersWanted = 3
)

// The three model profiles AutoAR keeps in the engine.
const (
	huntProfilePlanner    = "planner"
	huntProfileBrainstorm = "brainstorm"
	huntProfileWorker     = "worker"
)

// huntProfileFor is the profile an engine agent runs on. The approval judge,
// summaries and side questions have no agent of their own: the judge uses the
// default profile (the worker's), the other two the agent they belong to.
func huntProfileFor(agentKey string) string {
	switch agentKey {
	case "goals", "planner", "mainagent":
		return huntProfilePlanner
	case "dreamer", "hypothesis":
		return huntProfileBrainstorm
	}
	return huntProfileWorker
}

func huntContextK(model string) int {
	if strings.HasPrefix(model, "claude-") {
		return 200
	}
	return 128
}

// huntSetupState is what AutoAR last set in the engine. It holds hashes of
// tokens, never a token.
type huntSetupState struct {
	Profiles map[string]huntSetProfile `json:"profiles,omitempty"`
	Default  int64                     `json:"default,omitempty"`
	Agents   map[string]int64          `json:"agents,omitempty"`
	MCP      map[string]huntSetMCP     `json:"mcp,omitempty"`
	// Visible holds "<agent key>/<mcp id>" for every tool server already shown
	// to an agent, so one an admin hides stays hidden.
	Visible  map[string]bool `json:"visible,omitempty"`
	Settings map[string]any  `json:"settings,omitempty"`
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

type huntSetMCP struct {
	ID      int64  `json:"id"`
	Address string `json:"address"` // huntEngineMCP.address
	Enabled bool   `json:"enabled"`
	KeyHash string `json:"key_hash,omitempty"`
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
	if st.MCP == nil {
		st.MCP = map[string]huntSetMCP{}
	}
	if st.Visible == nil {
		st.Visible = map[string]bool{}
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

// huntBrainstormPin is the profile new tasks carry. The engine has no agent for
// brainstorming: it uses the task's own profile, which every other agent
// overrides with the one it is bound to. 0 once the engine has such an agent.
func huntBrainstormPin() int64 {
	st, err := loadHuntSetup()
	if err != nil {
		log.Printf("[hunt-engine] brainstorming model: %v", err)
		return 0
	}
	for _, k := range []string{"dreamer", "hypothesis"} {
		if _, ok := st.Agents[k]; ok {
			return 0
		}
	}
	return st.Profiles[huntProfileBrainstorm].ID
}

type huntEngineAgent struct {
	ID        string `json:"id"`
	Key       string `json:"key"`
	Name      string `json:"name"`
	ProfileID *int64 `json:"llm_profile_id"`
}

type huntEngineMCP struct {
	ID        int64           `json:"id"`
	Name      string          `json:"name"`
	Transport string          `json:"transport"`
	Command   string          `json:"command"`
	Args      json.RawMessage `json:"args"`
	URL       string          `json:"url"`
	Enabled   bool            `json:"enabled"`
	Tools     []string        `json:"tools"`
}

// address is a hash of where the server is: a URL or an argument can hold a token.
func (s huntEngineMCP) address() string {
	return huntHash(strings.Join([]string{s.Transport, s.URL, s.Command, huntCompactJSON(s.Args)}, "\x00"))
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
		Servers []huntEngineMCP `json:"servers"`
	}
	if err := cl.JSON(ctx, http.MethodGet, "/api/mcp", nil, &servers); err != nil {
		return err
	}
	if st.fromAnotherEngine(profiles.Profiles, servers.Servers) {
		log.Printf("[hunt-engine] the engine's database is new, setting it up again")
		st = huntSetupState{}
		st.fill()
	}
	var firstErr error
	step := func(what string, err error) {
		if serr := st.save(); err == nil {
			err = serr
		}
		if err != nil {
			err = fmt.Errorf("%s: %w", what, err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	step("models", huntSetProfiles(ctx, cl, &st, profiles.Profiles))
	noModels := firstErr
	step("agents", huntBindAgents(ctx, cl, &st))
	step("settings", huntSetSettings(ctx, cl, &st))
	huntReady.Store(firstErr == nil)
	if startOnly {
		return noModels // the rest is tried again by the bridge, which also logs it
	}
	sensitive := huntSetSensitiveRules(ctx, cl, servers.Servers)
	step("tools", huntSetMCPServers(ctx, cl, &st, servers.Servers, sensitive == nil))
	step("approvals", sensitive)
	return firstErr
}

// fromAnotherEngine reports whether nothing AutoAR remembers setting exists any
// more, which means the engine's database was replaced.
func (st huntSetupState) fromAnotherEngine(profiles []map[string]any, servers []huntEngineMCP) bool {
	if len(st.Profiles) == 0 && len(st.MCP) == 0 {
		return false
	}
	for _, want := range st.Profiles {
		for _, p := range profiles {
			if huntJSONInt(p["id"]) == want.ID && p["base_url"] == want.BaseURL {
				return false
			}
		}
	}
	for name, want := range st.MCP {
		for _, s := range servers {
			if s.ID == want.ID && s.Name == name {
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
	want := []struct{ role, name, model string }{
		// The worker first: the engine makes its first profile the default.
		{huntProfileWorker, "AutoAR worker", models.Worker},
		{huntProfilePlanner, "AutoAR planner", models.Planner},
		{huntProfileBrainstorm, "AutoAR brainstorm", models.Brainstorm},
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
			Model: w.model, ContextK: huntContextK(w.model), KeyHash: huntHash(token)}
		last, known := st.Profiles[w.role]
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
				if fmt.Sprint(cur[field]) == fmt.Sprint(old) && fmt.Sprint(old) != fmt.Sprint(new) {
					next[field], dirty = new, true
				}
			}
			swap("base_url", last.BaseURL, set.BaseURL)
			swap("model", last.Model, set.Model)
			swap("context_window_k", last.ContextK, set.ContextK)
			// The token may only go to AutoAR's own address, and only replace
			// AutoAR's own token.
			oursKey := huntJSONStr(cur["api_key_hint"]) == last.KeyHint
			if oursKey && huntJSONStr(next["base_url"]) == set.BaseURL && (dirty || last.KeyHash != set.KeyHash) {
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
		if known {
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

func huntBindAgents(ctx context.Context, cl *huntengine.Client, st *huntSetupState) error {
	agents, err := huntAgents(ctx, cl)
	if err != nil {
		return err
	}
	for _, a := range agents {
		want := st.Profiles[huntProfileFor(a.Key)].ID
		if want == 0 {
			continue
		}
		cur := int64(0)
		if a.ProfileID != nil {
			cur = *a.ProfileID
		}
		last, known := st.Agents[a.Key]
		switch {
		case cur == want:
		case known && cur != last, !known && cur != 0:
			continue // an admin's choice
		default:
			if err := cl.JSON(ctx, http.MethodPut, "/api/agents/"+url.PathEscape(a.Key)+"/config",
				map[string]any{"llm_profile_id": want}, nil); err != nil {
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
	want := map[string]any{"traffic_capture": true, "agent_traffic_binding": true, "workers": huntWorkersWanted,
		// 5 requests a second per host, enforced by the engine's traffic proxy.
		"noise_profile": "balanced",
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

// huntWantedMCP is one tool server the engine should have.
type huntWantedMCP struct {
	name      string
	transport string
	url       string
	command   string
	args      []string
	token     string
	extra     map[string]string // more headers, or the environment of a local command
	enabled   bool
	sensitive bool // a person approves every call
}

// env is what the engine stores as the server's environment: the HTTP headers,
// or the variables of a local command.
func (w huntWantedMCP) env() map[string]string {
	env := map[string]string{}
	for k, v := range w.extra {
		if k = strings.TrimSpace(k); k != "" {
			env[k] = v
		}
	}
	if w.token != "" {
		if w.transport == "stdio" {
			env["AUTH_TOKEN"] = w.token
		} else {
			env["Authorization"] = "Bearer " + w.token
		}
	}
	return env
}

// secretHash changes when anything in env changes.
func (w huntWantedMCP) secretHash() string {
	b, _ := json.Marshal(w.env()) // map keys are sorted
	return huntHash(string(b))
}

func (w huntWantedMCP) address() string {
	return huntEngineMCP{Transport: w.transport, URL: w.url, Command: w.command, Args: json.RawMessage(w.argsJSON())}.address()
}

func (w huntWantedMCP) argsJSON() string {
	if len(w.args) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(w.args)
	return string(b)
}

// huntWantedServers is AutoAR's own MCP server and the ones the admin saved
// under the hunt connectors.
func huntWantedServers(cfg huntengine.Config) ([]huntWantedMCP, error) {
	out := []huntWantedMCP{{name: huntMCPName, transport: "http", url: cfg.Callback + "/mcp", token: cfg.EngineToken(), enabled: true}}
	conns, err := huntConnectors()
	if err != nil {
		return nil, err
	}
	for _, c := range conns {
		if w, ok := huntConnectorMCP(c); ok {
			out = append(out, w)
		}
	}
	return out, nil
}

func huntConnectors() ([]ConnectorConfig, error) {
	all, err := db.GetAllSettings()
	if err != nil {
		return nil, err
	}
	var out []ConnectorConfig
	for k, v := range all {
		var c ConnectorConfig
		if strings.HasPrefix(k, connectorSettingPrefix) && v != "" && json.Unmarshal([]byte(v), &c) == nil && c.Kind == "mcp_server" {
			c.ID = strings.TrimPrefix(k, connectorSettingPrefix)
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func huntConnectorMCP(c ConnectorConfig) (huntWantedMCP, bool) {
	w := huntWantedMCP{name: huntConnMCPPrefix + db.NormalizeCoverageClass(c.ID), token: strings.TrimSpace(c.AuthToken), extra: c.Extra,
		enabled: c.Enabled && (!c.Sensitive || huntSensitiveAllowed()), sensitive: c.Sensitive}
	ep := strings.TrimSpace(c.Endpoint)
	if w.name == huntConnMCPPrefix || ep == "" {
		return w, false
	}
	if cmd, ok := strings.CutPrefix(ep, "stdio:"); ok {
		f := strings.Fields(cmd)
		if len(f) == 0 {
			return w, false
		}
		w.transport, w.command, w.args = "stdio", f[0], f[1:]
		return w, true
	}
	u, err := url.Parse(ep)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return w, false
	}
	w.transport, w.url = "http", ep
	if strings.HasSuffix(strings.TrimRight(u.Path, "/"), "/sse") {
		w.transport = "sse"
	}
	return w, true
}

// huntSensitiveAllowed is the switch for connectors that cost money or act for the
// owner: phone numbers, mailboxes, account creation, payments.
func huntSensitiveAllowed() bool { return strings.TrimSpace(os.Getenv(hunt.AllowSensitiveEnv)) == "1" }

const huntRulePrefix = "AutoAR: "

type huntEngineRule struct {
	ID          int64  `json:"id,omitempty"`
	Name        string `json:"name"`
	Enabled     bool   `json:"enabled"`
	Priority    int    `json:"priority"`
	MatchTarget string `json:"match_target"`
	MatchType   string `json:"match_type"`
	Pattern     string `json:"pattern"`
	Action      string `json:"action"`
	Message     string `json:"message"`
	// Without a timeout it waits until someone decides.
	TimeoutEnabled bool   `json:"timeout_enabled"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	TimeoutAction  string `json:"timeout_action"`
}

func huntToolPattern(server string) string { return "^mcp__" + regexp.QuoteMeta(server) + "__" }

// huntSetSensitiveRules makes every call to a sensitive connector wait for a
// person, and puts the rules back when someone removed or loosened them. The deny
// rule behind the ask never decides: it keeps a task's Turbo mode, which approves
// by itself, from answering the ask.
func huntSetSensitiveRules(ctx context.Context, cl *huntengine.Client, servers []huntEngineMCP) error {
	conns, err := huntConnectors()
	if err != nil {
		return err
	}
	want := map[string]huntEngineRule{}
	clear := map[string]bool{} // the owner took the mark off a connector
	for _, c := range conns {
		w, ok := huntConnectorMCP(c)
		if ok && !w.sensitive {
			clear[huntToolPattern(w.name)] = true
		}
		if !ok || !w.sensitive {
			continue
		}
		r := huntEngineRule{Name: huntRulePrefix + "approve every call to " + w.name, Enabled: true, Priority: 1000, MatchTarget: "tool_name",
			MatchType: "regex", Pattern: huntToolPattern(w.name), Action: "ask", TimeoutAction: "deny",
			Message: "This connector is marked sensitive in AutoAR (phone numbers, mail, accounts or payments). A person approves every call."}
		want[r.Name] = r
		r.Name, r.Priority, r.Action = huntRulePrefix+"never approve "+w.name+" automatically", 999, "deny"
		want[r.Name] = r
	}
	var have struct {
		Rules []huntEngineRule `json:"rules"`
	}
	if err := cl.JSON(ctx, http.MethodGet, "/api/intercept/rules", nil, &have); err != nil {
		return err
	}
	for _, r := range have.Rules {
		w, ok := want[r.Name]
		if !ok {
			// A rule stays as long as its server is still there.
			inUse := slices.ContainsFunc(servers, func(s huntEngineMCP) bool {
				return s.Enabled && huntToolPattern(s.Name) == r.Pattern && !clear[r.Pattern]
			})
			if strings.HasPrefix(r.Name, huntRulePrefix) && !inUse {
				if err := cl.JSON(ctx, http.MethodDelete, "/api/intercept/rules/"+strconv.FormatInt(r.ID, 10), nil, nil); err != nil {
					return err
				}
			}
			continue
		}
		delete(want, r.Name)
		if w.ID = r.ID; w == r {
			continue
		}
		w.ID = 0
		if err := cl.JSON(ctx, http.MethodPut, "/api/intercept/rules/"+strconv.FormatInt(r.ID, 10), w, nil); err != nil {
			return err
		}
	}
	for _, w := range want {
		if err := cl.JSON(ctx, http.MethodPost, "/api/intercept/rules", w, nil); err != nil {
			return err
		}
	}
	return nil
}

// huntSetMCPServers leaves a sensitive server off unless its approval rules are
// in place (gated).
func huntSetMCPServers(ctx context.Context, cl *huntengine.Client, st *huntSetupState, have []huntEngineMCP, gated bool) error {
	want, err := huntWantedServers(cl.Config())
	if err != nil {
		return err
	}
	byName := map[string]huntEngineMCP{}
	for _, s := range have {
		byName[s.Name] = s
	}
	var firstErr error
	fail := func(name string, err error) {
		var ae *huntengine.APIError
		if errors.As(err, &ae) {
			// The error is logged, and the engine's text can repeat a connector's address.
			err = fmt.Errorf("the engine answered %d", ae.Status)
		}
		if firstErr == nil {
			firstErr = fmt.Errorf("%s: %w", name, err)
		}
	}
	wanted := map[string]bool{}
	for _, w := range want {
		wanted[w.name] = true
		w.enabled = w.enabled && (!w.sensitive || gated)
		cur, exists := byName[w.name]
		last, known := st.MCP[w.name]
		if known && !exists {
			continue // removed by an admin
		}
		if exists && !known {
			if cur.URL != w.url || cur.Command != w.command {
				continue // somebody else's server with this name
			}
			last = huntSetMCP{ID: cur.ID, Address: cur.address(), Enabled: cur.Enabled}
		}
		if !exists && !w.enabled {
			continue // the engine gets a connector's token only once it is switched on
		}
		set := huntSetMCP{ID: cur.ID, Address: w.address(), Enabled: w.enabled, KeyHash: w.secretHash()}
		if exists {
			// The address and its token belong together: once an admin changed
			// the address, neither is touched.
			if cur.address() != last.Address {
				huntShowMCP(ctx, cl, st, cur.ID, fail)
				continue
			}
			if cur.Enabled != last.Enabled {
				set.Enabled = cur.Enabled // switched by an admin
			}
			if set.Address == last.Address && set.Enabled == cur.Enabled && set.KeyHash == last.KeyHash {
				if cur.Enabled && len(cur.Tools) == 0 {
					// AutoAR was not up yet when the engine first asked.
					_ = cl.JSON(ctx, http.MethodPost, "/api/mcp/"+strconv.FormatInt(cur.ID, 10)+"/refresh", nil, nil)
				}
				huntShowMCP(ctx, cl, st, cur.ID, fail)
				continue
			}
		}
		var saved struct {
			ID int64 `json:"id"`
		}
		if err := cl.JSON(ctx, http.MethodPost, "/api/mcp", map[string]any{"id": cur.ID, "name": w.name, "transport": w.transport,
			"url": w.url, "command": w.command, "args": json.RawMessage(w.argsJSON()), "env": w.env(), "enabled": set.Enabled,
			"timeout_seconds": 120}, &saved); err != nil {
			fail(w.name, err)
			continue
		}
		if saved.ID > 0 {
			set.ID = saved.ID
		}
		if exists && cur.Enabled != last.Enabled {
			set.Enabled = last.Enabled // keeps differing, see above
		}
		st.MCP[w.name] = set
		huntShowMCP(ctx, cl, st, set.ID, fail)
	}
	// A connector removed in AutoAR is removed here too, unless it was changed.
	for name, last := range st.MCP {
		if wanted[name] || name == huntMCPName {
			continue
		}
		if cur, ok := byName[name]; ok && cur.ID == last.ID && cur.address() == last.Address {
			if err := cl.JSON(ctx, http.MethodDelete, "/api/mcp/"+strconv.FormatInt(cur.ID, 10), nil, nil); err != nil {
				fail(name, err)
				continue
			}
		}
		delete(st.MCP, name)
	}
	return firstErr
}

func huntCompactJSON(raw []byte) string {
	var v []string
	if json.Unmarshal(raw, &v) != nil || len(v) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// huntShowMCP makes a tool server visible to every agent, once per agent. The
// engine shows a new one to nobody, and never to "auto", which only delegates.
func huntShowMCP(ctx context.Context, cl *huntengine.Client, st *huntSetupState, id int64, fail func(string, error)) {
	if id == 0 {
		return
	}
	agents, err := huntAgents(ctx, cl)
	if err != nil {
		fail("agents", err)
		return
	}
	for _, a := range agents {
		k := a.Key + "/" + strconv.FormatInt(id, 10)
		if a.Key == "auto" || st.Visible[k] {
			continue
		}
		if err := cl.JSON(ctx, http.MethodPost, "/api/visibility/toggle",
			map[string]any{"agent_id": a.ID, "kind": "mcp", "resource_id": id, "visible": true}, nil); err != nil {
			fail(a.Key, err)
			return
		}
		st.Visible[k] = true
	}
}

// huntSetupFingerprint changes when a setting the engine depends on changes.
func huntSetupFingerprint(cfg huntengine.Config) string {
	m := huntModels()
	servers, _ := huntWantedServers(cfg)
	parts := []string{m.Planner, m.Brainstorm, m.Worker, cfg.BaseURL.String(), cfg.Callback, huntLinkBase()}
	for _, s := range servers {
		parts = append(parts, s.name, s.transport, s.url, s.command, s.argsJSON(), s.secretHash(), strconv.FormatBool(s.enabled), strconv.FormatBool(s.sensitive))
	}
	return huntHash(strings.Join(parts, "\x00"))
}
