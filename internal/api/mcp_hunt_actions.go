package api

// What the Hunt pages can do, over MCP: the tools hunt_runs, hunt_approvals, hunt_traffic and
// hunt_setup. Each action is a request of one of the pages (mcp_hunt_tables.go), sent in the
// name and with the role of whoever holds the token. So the engine and AutoAR's own routes
// decide what is allowed, as they do for the page, and no right is written down here.

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

const (
	huntActionWait = 110 * time.Second // an MCP server of the hunts can take 45 s to answer
	huntRowsShown  = 20
	huntAnswerMax  = 60000
	huntOwnAPI     = "/api/hunt/engine/" // AutoAR's own routes; everything else is the engine's
	mcpInAppAgent  = "ai-agent"          // the assistant inside AutoAR, as mcpCallToolRole names it
)

// huntAction is one thing that can be done, and the request that does it.
type huntAction struct {
	Name  string
	Route string // {word} is an argument; several requests that read are joined with " + "
	Args  string // the arguments besides those in the route, see huntArg
	Does  string // for the agent; a row with nothing else is a heading
}

// huntArg is a word of huntAction.Args: name[>field][:type][!], where field is its name in the
// request and "!" says that it must be there. field=value is sent as it is. The types:
//
//	int, ints, x60   a number, numbers, minutes that are sent as seconds
//	page0, skip      a page from 1 for a request that counts pages from 0, or rows
//	none             a number, and 0 takes away what is there
//	on               true when it is left out
//	kept             never from the agent: what is there stays (a key that must not get lost)
//	word             a number that the request has as text
//	list             one text that is sent as a list
//	same             the number or host of what is deleted, once more
//	all              what is deleted with a hunt (huntDeletesToo)
//	spread           an object whose fields are the request's own
//	form             such an object that stays one, in a field
//	wait             seconds to wait for an answer, never sent (mcp_hunt_talk.go)
type huntArg struct {
	Name, Field, Type string
	Must              bool
	Fixed             any
}

// huntTool is an MCP tool made of such actions.
type huntTool struct {
	name    string
	numbers bool // {id} is the number of a hunt
	actions []huntAction
	other   map[string]string // other words for an action
	props   map[string]any
}

var huntRouteWord = regexp.MustCompile(`\{(\w+)\}`)

func (a huntAction) args() []huntArg {
	var out []huntArg
	for _, w := range strings.Fields(a.Args) {
		if field, value, fixed := strings.Cut(w, "="); fixed {
			arg := huntArg{Field: field, Fixed: value}
			var v any
			if json.Unmarshal([]byte(value), &v) == nil {
				arg.Fixed = v
			}
			out = append(out, arg)
			continue
		}
		var arg huntArg
		w, arg.Must = strings.CutSuffix(w, "!")
		w, arg.Type, _ = strings.Cut(w, ":")
		arg.Name, arg.Field, _ = strings.Cut(w, ">")
		arg.Field = cmp.Or(arg.Field, arg.Name)
		out = append(out, arg)
	}
	return out
}

func (a huntAction) reads() bool { return strings.HasPrefix(a.Route, "GET ") }

// takes lists the arguments of an action, the needed ones first.
func (t *huntTool) takes(a huntAction) (must, may []string) {
	add := func(list *[]string, name string) {
		if !slices.Contains(must, name) && !slices.Contains(may, name) {
			*list = append(*list, name)
		}
	}
	for _, m := range huntRouteWord.FindAllStringSubmatch(a.Route+" "+huntKeeps[t.name+"."+a.Name].list, -1) {
		add(&must, m[1])
	}
	for _, arg := range a.args() {
		if arg.Must {
			add(&must, arg.Name)
		}
	}
	for _, arg := range a.args() {
		if arg.Fixed == nil && arg.Type != "kept" {
			add(&may, arg.Name)
		}
	}
	return must, may
}

// usage is an action with its arguments, "goal_add id text [kind]".
func (t *huntTool) usage(a huntAction) string {
	must, may := t.takes(a)
	words := append([]string{a.Name}, must...)
	for _, name := range may {
		words = append(words, "["+name+"]")
	}
	return strings.Join(words, " ")
}

// text is the list of actions for the schema: clients cut a long description of a tool, and
// no schema. brief leaves the arguments out: action=help gives them.
func (t *huntTool) text(brief bool) string {
	var b strings.Builder
	for i, a := range t.actions {
		switch {
		case a.Name == "":
			b.WriteString(" " + a.Does + ":")
			continue
		case i > 0 && t.actions[i-1].Name != "":
			b.WriteString(map[bool]string{true: ",", false: " |"}[brief])
		}
		b.WriteByte(' ')
		if brief {
			b.WriteString(a.Name)
			continue
		}
		b.WriteString(t.usage(a))
		if a.Does != "" {
			b.WriteString(" (" + a.Does + ")")
		}
	}
	return strings.TrimSpace(b.String())
}

func (t *huntTool) names() []string {
	var out []string
	for _, a := range t.actions {
		if a.Name != "" {
			out = append(out, a.Name)
		}
	}
	return out
}

func (t *huntTool) register(description string, brief bool) {
	props := maps.Clone(t.props)
	props["action"] = strProp(t.text(brief))
	mcpTools = append(mcpTools, mcpTool{Name: t.name, Description: description, InputSchema: obj(props, "action")})
	mcpRoleTools[t.name] = t.call
}

// help is what the actions take, for a part of the list or all of it.
func (t *huntTool) help(q string) map[string]any {
	var lines []string
	heading := ""
	for _, a := range t.actions {
		if a.Name == "" {
			heading = a.Does
			continue
		}
		if q = strings.ToLower(strings.TrimSpace(q)); q != "" && !strings.Contains(strings.ToLower(heading+" "+a.Name), q) {
			continue
		}
		line := t.usage(a)
		if a.Does != "" {
			line += ": " + a.Does
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return mcpErr(fmt.Errorf("no action of %s has %q in its name; action=help without q lists all of them", t.name, q))
	}
	return mcpText("An argument in [ ] may be left out. A change keeps what is left out.\n" + strings.Join(lines, "\n"))
}

func (t *huntTool) call(role, actor, base string, args map[string]any) map[string]any {
	name := strings.ToLower(strings.TrimSpace(argStr(args, "action")))
	if says := huntDecisions[name]; says != "" && t.other[name] == "decide" {
		if d := huntWord(args["decision"]); d != "" && d != says {
			return mcpErr(fmt.Errorf("action=%s and decision=%s do not fit together: nothing was decided", name, clipStr(d, 40)))
		}
		args = maps.Clone(args)
		args["decision"] = says
	}
	name = cmp.Or(t.other[name], name)
	if why := huntNever[name]; why != "" {
		return mcpErr(errors.New(why))
	}
	if name == "help" {
		return t.help(argStr(args, "q"))
	}
	i := slices.IndexFunc(t.actions, func(a huntAction) bool { return a.Name == name && name != "" })
	if i < 0 {
		return mcpErr(fmt.Errorf("%s: action must be one of %s", t.name, strings.Join(t.names(), " | ")))
	}
	a := t.actions[i]
	if actor == mcpInAppAgent && !a.reads() {
		return mcpErr(errors.New("the assistant inside AutoAR only reads AutoAi runs: a person changes them on the AutoAi pages, or an agent of theirs does it over MCP"))
	}
	h := &huntActionCall{tool: t, action: a, actor: actor, role: huntTokenRole(role), base: base}
	var err error
	if h.cl, err = huntMCPClient(); err != nil {
		return mcpErr(err)
	}
	var cancel context.CancelFunc
	h.ctx, cancel = context.WithTimeout(context.Background(), huntActionWait)
	defer cancel()
	text, err := h.run(args)
	if err != nil {
		return mcpErr(err)
	}
	return mcpText(text)
}

// huntDecisions are the actions that are a decision in one word.
var huntDecisions = map[string]string{"approve": "allowed", "allow": "allowed", "deny": "denied", "refuse": "denied"}

// huntTokenRole is the engine's role of a token.
func huntTokenRole(role string) string {
	if role == mcpRoleAdmin {
		return huntengine.RoleAdmin
	}
	return huntengine.RoleMember
}

func huntMCPClient() (*huntengine.Client, error) {
	cl, err := huntengine.NewClient()
	if errors.Is(err, huntengine.ErrOff) {
		return nil, errors.New("the AutoAi engine is not set up on this AutoAR; docs/HUNT_ENGINE.md says how an admin sets it up")
	}
	if err != nil {
		return nil, errors.New("the AutoAi engine is set up wrongly")
	}
	return cl, nil
}

// huntActionCall is one call of one action.
type huntActionCall struct {
	ctx    context.Context
	cl     *huntengine.Client
	tool   *huntTool
	action huntAction
	actor  string
	role   string
	base   string // the address the caller reached AutoAR at
	given  map[string]any
}

// take reads the arguments of the call and refuses those that the action does not have.
func (h *huntActionCall) take(args map[string]any) error {
	h.given = map[string]any{}
	for k, v := range args {
		if k != "action" && k != "fields" && v != nil {
			h.given[k] = v
		}
	}
	fields, _ := args["fields"].(map[string]any)
	for k, v := range fields {
		h.given[k] = v
	}
	return h.unknown()
}

func (h *huntActionCall) run(args map[string]any) (string, error) {
	if err := h.take(args); err != nil {
		return "", err
	}
	if err := h.check(); err != nil {
		return "", err
	}
	limit := argInt(h.given, "limit", huntRowsShown)
	if limit <= 0 || limit > 200 {
		limit = huntRowsShown
	}
	if h.action.Name == "watch" {
		return h.watch()
	}
	if h.action.reads() {
		return h.read(limit)
	}
	method, path, err := h.place(h.action.Route)
	if err != nil {
		return "", err
	}
	path, query, _ := strings.Cut(path, "?")
	body, err := h.body()
	if err != nil {
		return "", err
	}
	if h.action.Name == "mcp_server_save" && huntIsOwnMCP(body, h.cl.Config()) {
		return "", errors.New("this is AutoAR's own MCP server. The AutoAi runs' agents must not reach it: they could start, answer and approve runs")
	}
	if len(body) == 0 {
		body = nil
	}
	if huntRemovesAssets.MatchString(method + " " + path) {
		if err := keepHuntAssets(h.ctx); err != nil {
			return "", errors.New("nothing was removed, because AutoAR has not copied the newest assets of the AutoAi runs yet. Try again in a minute")
		}
	}
	if query != "" {
		path += "?" + query
	}
	talk, answersLater := h.talk()
	since := int64(0)
	if answersLater && h.waits() > 0 {
		if since, err = h.lastEntry(talk); err != nil {
			return "", h.failure(err)
		}
	}
	raw, err := h.send(h.role, method, path, body)
	if err != nil {
		return "", h.failure(err)
	}
	if !strings.HasPrefix(path, huntOwnAPI) { // those write their own line
		auditActor(h.actor, "hunt.mcp", h.target(), h.detail())
	}
	if h.action.Name == "create" || h.action.Name == "create_free" {
		raw = huntPageOf(raw)
	}
	if h.action.Name == "browser_code" {
		raw = huntBrowserLink(raw, h.base)
	}
	if answersLater {
		return h.answer(talk, raw, since), nil
	}
	if huntChangesCode.MatchString(path) && h.action.Name != "hook_test" {
		raw = huntOnly(raw, "id", "name", "enabled", "version", "load_error", "ok", "deleted")
	}
	text := huntAgentText(raw, limit, 4000)
	if text = strings.TrimSpace(text); text == "" || text == "{}" || text == "null" {
		return h.action.Name + ": done", nil
	}
	return h.action.Name + ": done\n" + text, nil
}

// unknown refuses what the action does not take, so the agent's next call is right. Ignoring an
// argument is worse: a rule without its note, a hunt without its limit.
func (h *huntActionCall) unknown() error {
	must, may := h.tool.takes(h.action)
	known := append(slices.Clone(must), may...)
	if h.action.reads() {
		known = append(known, "limit")
	}
	for _, k := range slices.Sorted(maps.Keys(h.given)) {
		if huntMCPSecret.MatchString(k) && !slices.Contains(known, k) {
			return errors.New(huntSecretWords)
		}
		if !slices.Contains(known, k) {
			return fmt.Errorf("%s does not take %q. It takes: %s", h.action.Name, k, h.tool.usage(h.action))
		}
		if h.tool.name == "hunt_setup" && huntHoldsSecret(h.given[k]) {
			return errors.New(huntSecretWords)
		}
	}
	return nil
}

// check names what the call lacks.
func (h *huntActionCall) check() error {
	must, may := h.tool.takes(h.action)
	known := append(slices.Clone(must), may...)
	for _, k := range must {
		if v := h.given[k]; v == nil || v == "" {
			return fmt.Errorf("%s needs %s. It takes: %s", h.action.Name, k, h.tool.usage(h.action))
		}
	}
	if some, _ := h.given["hosts"].([]any); h.action.Name == "open_host" && huntWord(h.given["host"]) == "" && len(some) == 0 {
		return fmt.Errorf("open_host needs host, or hosts for several of them. It takes: %s", h.tool.usage(h.action))
	}
	if n := h.action.Name; h.tool.name == "hunt_runs" && (n == "browsers" || n == "browser_code" || n == "signups") {
		hunt, platform, handle := huntWord(h.given["id"]) != "", huntWord(h.given["platform"]) != "", huntWord(h.given["handle"]) != ""
		if hunt == (platform || handle) || platform != handle {
			return fmt.Errorf("%s needs either id, for an AutoAi run that is there, or platform and handle, for a run that is not started yet", n)
		}
	}
	if w := h.given["wait"]; w != nil && slices.Contains(known, "wait") {
		if n, err := strconv.Atoi(huntWord(w)); err != nil || n < 0 || n > huntWaitMax {
			return fmt.Errorf("wait is a number of seconds from 0 to %d", huntWaitMax)
		}
	}
	if h.tool.numbers && slices.Contains(known, "id") && h.given["id"] != nil {
		if n, err := strconv.ParseInt(huntWord(h.given["id"]), 10, 64); err != nil || n <= 0 {
			return fmt.Errorf("there is no AutoAi run %q; hunt_runs action=list shows the number of each run", huntWord(h.given["id"]))
		}
	}
	for _, a := range h.action.args() {
		if a.Type == "same" && huntWord(h.given[a.Name]) != huntWord(cmp.Or(h.given["item"], h.given["host"], h.given["id"])) {
			return fmt.Errorf("%s is final. Say the same once more in %s, and only when the person wants exactly this", h.action.Name, a.Name)
		}
	}
	return nil
}

// huntHoldsSecret finds a login in an address, and headers or keys inside a value. What the
// engine showed masked may come back: it keeps the stored value then.
func huntHoldsSecret(v any) bool {
	switch v := v.(type) {
	case string:
		return huntIsLogin.MatchString(v) && !strings.Contains(v, huntMasked)
	case []any:
		return slices.ContainsFunc(v, huntHoldsSecret)
	case map[string]any:
		for k, x := range v {
			b, _ := json.Marshal(x)
			text := strings.Trim(string(b), `"{}[] `)
			if huntHoldsSecret(x) || huntMCPSecret.MatchString(k) && text != "" && text != "null" && !strings.Contains(text, huntMasked) {
				return true
			}
		}
	}
	return false
}

// huntWord is a number or text from the agent as text.
func huntWord(v any) string {
	switch v := v.(type) {
	case string:
		return strings.TrimSpace(v)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}

// place fills the arguments into a route.
func (h *huntActionCall) place(route string) (method, path string, err error) {
	method, path, _ = strings.Cut(route, " ")
	path, query, hasQuery := strings.Cut(path, "?")
	fill := func(s string, escape func(string) string) string {
		return huntRouteWord.ReplaceAllStringFunc(s, func(m string) string { return escape(huntWord(h.given[m[1:len(m)-1]])) })
	}
	path = fill(path, func(s string) string {
		parts := strings.Split(s, "/")
		for i, p := range parts {
			// The engine would read ".." as another route. Only a file has parts.
			if p == "" || p == "." || p == ".." || strings.ContainsFunc(p, func(r rune) bool { return r == '\\' || r < 0x20 || r == 0x7f }) || len(parts) > 1 && !strings.Contains(route, "{file}") {
				err = fmt.Errorf("%q is not an id of %s", clipStr(s, 80), h.action.Name)
			}
			parts[i] = url.PathEscape(p)
		}
		return strings.Join(parts, "/")
	})
	if hasQuery {
		path += "?" + fill(query, url.QueryEscape)
	}
	return method, path, err
}

// value is an argument in the form the request has it.
func (a huntArg) value(v any) (any, error) {
	number := func(v any) (int64, error) {
		n, err := strconv.ParseInt(huntWord(v), 10, 64)
		if err != nil {
			return 0, fmt.Errorf("%s must be a number", a.Name)
		}
		return n, nil
	}
	switch a.Type {
	case "int", "x60", "page0", "skip":
		n, err := number(v)
		return map[string]int64{"int": n, "x60": n * 60, "page0": max(0, n-1), "skip": max(0, n-1)}[a.Type], err
	case "none": // 0 takes it away
		n, err := number(v)
		if n == 0 {
			return nil, err
		}
		return n, err
	case "word":
		return huntWord(v), nil
	case "list":
		return []any{huntWord(v)}, nil
	case "ints":
		list, ok := v.([]any)
		if !ok {
			return nil, fmt.Errorf("%s must be a list of numbers", a.Name)
		}
		out := []int64{}
		for _, x := range list {
			n, err := number(x)
			if err != nil {
				return nil, err
			}
			out = append(out, n)
		}
		return out, nil
	}
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s), nil
	}
	return v, nil
}

// body is what the action sends. A request that replaces a whole entry gets what the agent
// left out from the entry as it is.
func (h *huntActionCall) body() (map[string]any, error) {
	now, err := h.present()
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	put := func(field string, v any) {
		if outer, inner, nested := strings.Cut(field, "."); nested { // program.handle
			m, _ := out[outer].(map[string]any)
			if m == nil {
				m = map[string]any{}
			}
			m[inner], out[outer] = v, m
			return
		}
		out[field] = v
	}
	for _, a := range h.action.args() {
		v, given := h.given[a.Name]
		switch {
		case a.Fixed == "$new":
			put(a.Field, "mcp-"+rand.Text())
		case a.Fixed != nil:
			put(a.Field, a.Fixed)
		case a.Type == "same", a.Type == "wait":
		case a.Type == "all":
			words, _ := v.([]any)
			for _, w := range words {
				if !slices.Contains(huntDeletesToo, huntWord(w)) {
					return nil, fmt.Errorf("%s can have %s", a.Name, strings.Join(huntDeletesToo, ", "))
				}
				put("delete_"+huntWord(w), true)
			}
		case a.Type == "form" && !given: // what is there stays
		case a.Type == "spread" || a.Type == "form":
			props, _ := h.tool.props[a.Name].(map[string]any)
			inner, _ := props["properties"].(map[string]any)
			m, _ := v.(map[string]any)
			if _, err := huntFit(a.Name, props, m); err != nil {
				return nil, err
			}
			if h.action.Name == "create_free" {
				if err := huntFreeForm(m); err != nil {
					return nil, err
				}
			}
			if rules, _ := m["intercept_rules"].([]any); rules != nil {
				huntRulesOn(rules)
			}
			if a.Type == "form" {
				form := map[string]any{}
				was, _ := now["body"].(map[string]any)
				maps.Copy(form, was)
				maps.Copy(form, m)
				put(a.Field, form)
				continue
			}
			for k := range inner {
				if x, ok := now[k]; ok {
					put(k, x)
				}
			}
			for k, x := range m {
				put(k, x)
			}
		case given:
			x, err := a.value(v)
			if err != nil {
				return nil, err
			}
			if rules, _ := x.([]any); a.Field == "intercept_rules" {
				huntRulesOn(rules)
			}
			put(a.Field, x)
		default:
			if x, ok := now[a.Field]; ok {
				put(a.Field, x)
			} else if a.Type == "on" {
				put(a.Field, true)
			}
		}
	}
	return out, nil
}

// huntFit gives a value of a form the type that its schema names, and says where that fails.
// The request drops a field it does not know, and of a wrong type it says only that something is.
func huntFit(at string, prop map[string]any, v any) (any, error) {
	want, _ := prop["type"].(string)
	fits := want == ""
	switch x := v.(type) {
	case nil:
		return nil, nil
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(x)); want == "integer" && err == nil {
			return float64(n), nil
		}
		fits = fits || want == "string"
	case float64:
		if want == "string" {
			return huntWord(x), nil
		}
		fits = fits || want == "number" || want == "integer" && x == math.Trunc(x)
	case bool:
		fits = fits || want == "boolean"
	case []any:
		if fits = fits || want == "array"; want != "array" {
			break
		}
		items, _ := prop["items"].(map[string]any)
		for i := range x {
			one, err := huntFit(fmt.Sprintf("%s[%d]", at, i), items, x[i])
			if err != nil {
				return nil, err
			}
			x[i] = one
		}
	case map[string]any:
		inner, _ := prop["properties"].(map[string]any)
		if fits = fits || want == "object"; !fits || inner == nil {
			break
		}
		has := strings.Join(slices.Sorted(maps.Keys(inner)), ", ")
		for _, k := range slices.Sorted(maps.Keys(x)) {
			if inner[k] == nil {
				return nil, fmt.Errorf("%s does not have %q. It has: %s", at, clipStr(k, 80), has)
			}
		}
		if err := mcpFitProps(at, inner, x); err != nil {
			return nil, err
		}
		for _, k := range slices.Sorted(maps.Keys(x)) {
			p, _ := inner[k].(map[string]any)
			one, err := huntFit(at+"."+k, p, x[k])
			if err != nil {
				return nil, err
			}
			x[k] = one
		}
		needs, _ := prop["required"].([]string)
		for _, k := range needs {
			if x[k] == nil || x[k] == "" {
				return nil, fmt.Errorf("%s needs %s. It has: %s", at, k, has)
			}
		}
	default:
		return v, nil
	}
	if !fits {
		return nil, fmt.Errorf("%s must be %s", at, cmp.Or(map[string]string{"string": "a text", "integer": "a whole number", "number": "a number",
			"boolean": "true or false", "array": "a list", "object": "an object"}[want], want))
	}
	return v, nil
}

// huntFreeForm makes the form of a hunt without a program what the engine takes, as the page
// does. It ignores what it does not know, so that is refused.
func huntFreeForm(m map[string]any) error {
	for _, k := range huntOfProgram {
		if m[k] != nil {
			return fmt.Errorf("hunt.%s is for an AutoAi run on a program: use create. create_free takes the target and the instructions in description", k)
		}
	}
	for _, k := range []string{"description", "goal"} {
		if argStr(m, k) == "" {
			return fmt.Errorf("create_free needs hunt.%s", k)
		}
	}
	if n := argInt(m, "timeout_minutes", 0); n > 0 {
		m["timeout_seconds"] = n * 60
	}
	delete(m, "timeout_minutes")
	return nil
}

// huntRulesOn makes rules without the word enabled work: the request reads them as off.
func huntRulesOn(rules []any) {
	for _, r := range rules {
		if m, ok := r.(map[string]any); ok && m["enabled"] == nil {
			m["enabled"] = true
		}
	}
}

// present reads the entry an action replaces, nil for the actions that change one field.
func (h *huntActionCall) present() (map[string]any, error) {
	keep, ok := huntKeeps[h.tool.name+"."+h.action.Name]
	if !ok {
		return nil, nil
	}
	_, path, err := h.place(keep.list)
	if err != nil {
		return nil, err
	}
	if keep.of != "" && huntWord(h.given[keep.of]) == "" {
		return nil, nil // a new one
	}
	raw, err := h.send(h.role, http.MethodGet, path, nil)
	if err != nil {
		return nil, h.failure(err)
	}
	if keep.of == "" {
		var one map[string]any
		return one, json.Unmarshal(raw, &one)
	}
	var answer map[string]any
	if err := json.Unmarshal(raw, &answer); err != nil {
		return nil, errors.New("the AutoAi engine's answer could not be read")
	}
	for _, list := range answer {
		rows, _ := list.([]any)
		for _, r := range rows {
			row, _ := r.(map[string]any)
			if want := huntWord(h.given[keep.of]); row != nil && (huntWord(row["id"]) == want || huntWord(row["key"]) == want) {
				return row, nil
			}
		}
	}
	return nil, fmt.Errorf("%s: there is no %s", h.action.Name, huntWord(h.given[keep.of]))
}

// read answers one or several requests that only read.
func (h *huntActionCall) read(limit int) (string, error) {
	query := url.Values{}
	for _, a := range h.action.args() {
		v, given := h.given[a.Name]
		if a.Fixed != nil {
			v = a.Fixed
		} else if a.Name == "limit" {
			v = float64(limit)
		} else if !given {
			continue
		}
		x, err := a.value(v)
		if err != nil {
			return "", err
		}
		if n, ok := x.(int64); ok && a.Type == "skip" {
			x = n * int64(limit)
		}
		s := huntWord(x) // a large number without an exponent
		if s == "" {
			s = fmt.Sprint(x)
		}
		if s != "" {
			query.Set(a.Field, s)
		}
	}
	routes := strings.Split(h.action.Route, " + ")
	answers := map[string]json.RawMessage{}
	var raw []byte
	for _, route := range routes {
		_, path, err := h.place(route)
		if err != nil {
			return "", err
		}
		path, own, _ := strings.Cut(path, "?")
		q, _ := url.ParseQuery(own)
		maps.Copy(q, query)
		if len(q) > 0 {
			own = "?" + q.Encode()
		}
		// The setup pages show keys. Nobody needs them over MCP, so it asks for a text
		// without them first.
		role := h.role
		if huntHidesKeys(h.tool.name, h.action.Name) {
			role = huntengine.RoleReader
		}
		raw, err = h.send(role, http.MethodGet, path+own, nil)
		if ae := (*huntengine.APIError)(nil); role != h.role && errors.As(err, &ae) && (ae.Status == http.StatusForbidden || ae.Status == http.StatusBadRequest) { // 400 for a file that is not a hunt's
			raw, err = h.send(h.role, http.MethodGet, path+own, nil)
		}
		if err != nil && len(answers) == 0 {
			return "", h.failure(err)
		}
		if len(routes) == 1 {
			break
		}
		if err != nil { // the rest is worth reading
			raw, _ = json.Marshal(h.failure(err).Error())
		} else if !json.Valid(raw) {
			raw, _ = json.Marshal(string(raw))
		}
		answers[huntAnswerName(h.action, route, answers)] = raw
	}
	if len(routes) > 1 {
		raw, _ = json.Marshal(answers)
	}
	words := 1500 // of one text in a list
	if one := routes[0]; strings.HasSuffix(one, "{item}") || strings.HasSuffix(one, "{file}") || huntLongTexts[h.action.Name] {
		words = 40000
	}
	return huntAgentText(raw, limit, words), nil
}

// huntAnswerName is what one of several answers is called: the end of its route.
func huntAnswerName(a huntAction, route string, taken map[string]json.RawMessage) string {
	path, _, _ := strings.Cut(route, "?")
	words := strings.Split(path, "/")
	name := words[len(words)-1]
	if strings.HasPrefix(name, "{") {
		name = a.Name
	}
	if taken[name] != nil {
		name = words[len(words)-2] + "_" + name
	}
	return name
}

// send asks AutoAR's own route or the engine.
func (h *huntActionCall) send(role, method, path string, body map[string]any) ([]byte, error) {
	var in any
	if body != nil {
		in = body
	}
	if !strings.HasPrefix(path, huntOwnAPI) {
		return h.cl.BytesAs(h.ctx, h.actor, role, method, path, in)
	}
	b, _ := json.Marshal(in)
	req, err := http.NewRequestWithContext(context.WithValue(h.ctx, huntPerson{}, [2]string{h.actor, h.role}), method, path, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	w := httptest.NewRecorder()
	huntOwnRoutes().ServeHTTP(w, req)
	if w.Code < 200 || w.Code > 299 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &e)
		return nil, &huntError{Status: w.Code, Message: cmp.Or(e.Error, http.StatusText(w.Code))}
	}
	return w.Body.Bytes(), nil
}

type huntPerson struct{}

// huntOwnRoutes are AutoAR's own routes of the Hunt pages, with their own checks, for the
// person of the request.
var huntOwnRoutes = sync.OnceValue(func() http.Handler {
	r := gin.New()
	registerHuntEngineRoutes(r, func(c *gin.Context) {
		who, ok := c.Request.Context().Value(huntPerson{}).([2]string)
		if !ok {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Set("auth_sub", who[0])
		c.Set("auth_role", who[1])
	})
	return r
})

// failure words an error of a page's request for the agent.
func (h *huntActionCall) failure(err error) error {
	hide := func(s string) string { // the engine can repeat what it was sent
		if p := huntWord(h.given["password"]); p != "" {
			s = strings.ReplaceAll(s, p, "…")
		}
		return clipRunes(s, 500)
	}
	if own := (*huntError)(nil); errors.As(err, &own) {
		return fmt.Errorf("%s: %s", h.action.Name, hide(own.Message))
	}
	ae := (*huntengine.APIError)(nil)
	switch {
	case !errors.As(err, &ae): // its text holds the engine's address
		return fmt.Errorf("%s: the AutoAi engine does not answer", h.action.Name)
	case ae.Status == http.StatusForbidden:
		return fmt.Errorf("%s: only an admin may do this (%s)", h.action.Name, hide(ae.Message))
	case ae.Status == http.StatusUnauthorized:
		return fmt.Errorf("%s: the AutoAi engine refused AutoAR's sign-in", h.action.Name)
	case ae.Status == http.StatusInternalServerError:
		return fmt.Errorf("%s: the AutoAi engine failed", h.action.Name)
	case ae.Status == http.StatusNotFound && h.tool.name == "hunt_approvals" && strings.HasPrefix(h.action.Route, "GET /api/intercept/pending/"):
		return fmt.Errorf("%s: no open approval has the number %s. It may be decided (action=decided), or it is the number of a blocker: action=blockers with the id of the run shows those", h.action.Name, huntWord(h.given["item"]))
	}
	return fmt.Errorf("%s: %s", h.action.Name, hide(ae.Message))
}

func (h *huntActionCall) target() string {
	id := huntWord(h.given["id"])
	if h.tool.numbers && id != "" {
		return "hunt " + id
	}
	return cmp.Or(id, huntWord(h.given["item"]), h.tool.name)
}

// huntLogged are the arguments and fields that the activity log shows with their text. Of any
// other one it has the name: a message, a body, a rule or the code of a hook can hold a password
// or a key. Numbers and switches need no place here.
var huntLogged = strings.Fields("access action address agent_id agent_key agents also binding_ids decision dimension domain enabled_tools file finding goal hosts item " +
	"key kind label match_target match_type mcp method mode name new_base_url old_host path pattern platform handle program.platform program.handle reason report_state " +
	"role server severity skill skill_name status text title transport url username value vulnclass")

var huntAddressQuery = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://[^\s?#]*)[?#]\S*`)

// detail is what was changed, for the activity log: never a password.
func (h *huntActionCall) detail() string {
	args := map[string]huntArg{}
	for _, a := range h.action.args() {
		args[a.Name] = a
	}
	out := []string{h.action.Name}
	for _, k := range slices.Sorted(maps.Keys(h.given)) {
		if k == "id" || k == "confirm" || huntMCPSecret.MatchString(k) {
			continue
		}
		v, plain := huntLogValue(h.given[k])
		number := slices.Contains([]string{"int", "ints", "x60", "none"}, args[k].Type) // sent as text by some agents
		if !plain && !number && !slices.Contains(huntLogged, cmp.Or(args[k].Field, k)) {
			out = append(out, k)
			continue
		}
		v = huntAddressQuery.ReplaceAllString(strings.Join(strings.Fields(v), " "), "$1?…")
		out = append(out, k+"="+clipRunes(huntCommandLine(redactHuntText(v)), 120))
	}
	return clipRunes(strings.Join(out, " "), 400)
}

// huntLogValue is a value as text. plain says that it holds no text, only numbers and switches.
func huntLogValue(v any) (text string, plain bool) {
	switch v := v.(type) {
	case bool:
		return strconv.FormatBool(v), true
	case float64:
		return huntWord(v), true
	case string:
		return v, false
	case []any:
		out := []string{}
		plain = true
		for _, x := range v[:min(5, len(v))] {
			text, one := huntLogValue(x)
			out, plain = append(out, text), plain && one
		}
		if n := len(v) - 5; n > 0 {
			out = append(out, fmt.Sprintf("%d more", n))
		}
		return "[" + strings.Join(out, ", ") + "]", plain
	}
	return "{…}", false
}

// huntChangesCode are the changes of hooks and rewrite rules. The engine answers them with the
// code and the values, which the lists hide from an agent: they can hold keys.
var huntChangesCode = regexp.MustCompile(`^/api/traffic/(hooks|rewrite-rules)(/[^/]+(/toggle|/rollback)?)?$`)

// huntOnly keeps those fields of an answer.
func huntOnly(raw []byte, fields ...string) []byte {
	var all map[string]any
	if json.Unmarshal(raw, &all) != nil {
		return raw
	}
	maps.DeleteFunc(all, func(k string, _ any) bool { return !slices.Contains(fields, k) })
	out, _ := json.Marshal(all)
	return out
}

// huntPageOf gives a new hunt the address of its page in AutoAR.
func huntPageOf(raw []byte) []byte {
	var made map[string]any
	if json.Unmarshal(raw, &made) != nil {
		return raw
	}
	if path, _ := made["path"].(string); path != "" {
		made["page"] = huntPagePrefix + path
		delete(made, "path")
	}
	out, _ := json.Marshal(made)
	return out
}

// huntBrowserLink makes the address of a code's page whole, for the person to open.
func huntBrowserLink(raw []byte, base string) []byte {
	var made map[string]any
	if json.Unmarshal(raw, &made) != nil {
		return raw
	}
	if path, _ := made["path"].(string); path != "" {
		if at := dashboardAt(base); at != "" {
			made["link"] = at + path
			delete(made, "path")
		}
	}
	out, _ := json.Marshal(made)
	return out
}

// huntAgentText is an answer of the engine for an agent: short, with the ids it needs next.
func huntAgentText(raw []byte, rows, words int) string {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return clipRunes(string(raw), huntAnswerMax)
	}
	short := huntShort(v, rows, words)
	if s, ok := short.(string); ok {
		return s
	}
	huntKeepEmpty(v, short, true)
	return clipRunes(mcpJSON(short), huntAnswerMax)
}

// huntKeepEmpty puts the empty lists of an answer back, also when it is one of several
// (deeper): an agent has to see that nothing waits. Inside a row they only cost words.
func huntKeepEmpty(all, short any, deeper bool) {
	from, _ := all.(map[string]any)
	to, ok := short.(map[string]any)
	if !ok {
		return
	}
	for k, x := range from {
		if list, ok := x.([]any); ok && len(list) == 0 {
			to[k] = list
		} else if one, ok := x.(map[string]any); ok && deeper {
			inner, _ := to[k].(map[string]any)
			if inner == nil {
				inner = map[string]any{}
			}
			if huntKeepEmpty(one, inner, false); len(inner) > 0 {
				to[k] = inner
			}
		}
	}
	if len(to) == 0 { // {"items": null}
		maps.Copy(to, from)
		maps.DeleteFunc(to, func(_ string, x any) bool { return x != nil })
	}
}

// huntShort leaves out what is empty, cuts long texts and lists, and never shows a key.
func huntShort(v any, rows, words int) any {
	switch v := v.(type) {
	case string:
		if n := len([]rune(v)) - words; n > 0 {
			return clipStr(v, words) + fmt.Sprintf("… (%d more characters)", n)
		}
	case []any:
		out := []any{}
		for _, x := range v[:min(rows, len(v))] {
			out = append(out, huntShort(x, rows, words))
		}
		if n := len(v) - rows; n > 0 {
			out = append(out, fmt.Sprintf("(%d more: raise limit or ask for the next page)", n))
		}
		return out
	case map[string]any:
		out := map[string]any{}
		for k, x := range v {
			if k == "id" && v["finding_id"] != nil {
				k = "node_id" // a finding has two numbers, and the actions take finding_id
			}
			if s, ok := x.(string); ok && s != "" && huntMCPHidden.MatchString(k) {
				out[k] = "(set, not shown here)"
				continue
			}
			switch x := huntShort(x, rows, words); y := x.(type) {
			case nil:
			case string:
				if y != "" && y != "0001-01-01T00:00:00Z" {
					out[k] = y
				}
			case []any:
				if len(y) > 0 {
					out[k] = y
				}
			case map[string]any:
				if len(y) > 0 {
					out[k] = y
				}
			default:
				out[k] = x
			}
		}
		return out
	}
	return v
}
