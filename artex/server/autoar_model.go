package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/artex/server/typedkey"
	actool "github.com/Autumn-27/norma/tool"
)

// AutoAR's model gateway picks the model plan from who a call is for, so every
// model request to AutoAR's origin names the task, the agent and the role of
// the person who started the work.

// modelCaller says what a model call is for.
type modelCaller struct {
	Task  string // task id, "" outside a task
	Agent string // agent key
	Role  string // role of the person who started the work
	// PlanCalls is how many calls of this task's planning Claude has answered, -1
	// when the call is not part of it. AutoAR limits them for each task.
	PlanCalls int
}

type (
	modelCallerKey struct{}
	starterKey     struct{}
)

func withModelCaller(ctx context.Context, c modelCaller) context.Context {
	return context.WithValue(ctx, modelCallerKey{}, c)
}

// withStarter marks a chat turn with the person it runs for.
func withStarter(ctx context.Context, st starter) context.Context {
	return context.WithValue(ctx, starterKey{}, st)
}

func starterFromContext(ctx context.Context) (starter, bool) {
	st, ok := ctx.Value(starterKey{}).(starter)
	return st, ok
}

// taskStarter returns who started a task; an unknown task gives a member.
func (s *Server) taskStarter(taskID string) starter {
	if s.m != nil {
		if t, ok := s.m.Task(taskID); ok {
			return starter{User: t.StartedBy, Role: t.StartedByRole}
		}
	}
	return starter{Role: roleMember}
}

// taskModelCaller names a model call of a task. It is for the person whose chat
// turn it is, else for whoever started the task. Without AutoAR it does nothing.
func (s *Server) taskModelCaller(ctx context.Context, taskID, agentKey string) context.Context {
	if s.autoar == nil {
		return ctx
	}
	ctx = llmrec.WithTaskID(ctx, taskID) // else the call counts for the task with the exploration's id
	role := s.taskStarter(taskID).Role
	if st, ok := starterFromContext(ctx); ok && st.Role != "" {
		role = st.Role
	}
	return withModelCaller(ctx, modelCaller{Task: taskID, Agent: agentKey, Role: role, PlanCalls: s.planCalls(ctx, taskID, agentKey, role)})
}

// planCalls is modelCaller.PlanCalls for a call of agentKey. Only an admin's
// tasks plan on the Claude plan.
func (s *Server) planCalls(ctx context.Context, taskID, agentKey, role string) int {
	if role != roleAdmin || !slices.Contains([]string{"goals", "planner", "dreamer"}, agentKey) || s.m == nil || s.m.PG() == nil {
		return -1
	}
	n, err := s.m.PG().PlanCalls(ctx, taskID)
	if err != nil {
		log.Printf("[autoar] task %s: its planning calls could not be counted: %v", taskID, err)
		return -1
	}
	return n
}

// notePlanLimit writes into the task that AutoAR's limit on planning calls was
// reached, once for each limit.
func (s *Server) notePlanLimit(req *http.Request, res *http.Response) {
	if s.autoar == nil || res == nil || s.engine == nil || s.m == nil || !s.autoar.trusts(req.URL) {
		return
	}
	limit, err := strconv.Atoi(res.Header.Get("X-Autoar-Plan-Limit"))
	c, _ := req.Context().Value(modelCallerKey{}).(modelCaller)
	if err != nil || c.Task == "" {
		return
	}
	if old, noted := s.autoar.planLimits.Swap(c.Task, limit); noted && old == limit {
		return
	}
	if t, ok := s.m.Task(c.Task); ok && t.Store != nil {
		s.engine.emitActivity(t, db.Activity{Worker: "planner", Kind: "text", Summary: fmt.Sprintf(
			"This hunt has used its %d planning calls on the Claude plan. The worker model plans from here on. An admin can change the limit in Settings, under AI Providers.", limit)})
	}
}

// chatModelCaller names the model calls of a chat turn outside a task.
func (s *Server) chatModelCaller(ctx context.Context, agentKey string) context.Context {
	if s.autoar == nil {
		return ctx
	}
	st, _ := starterFromContext(ctx)
	return withModelCaller(ctx, modelCaller{Agent: agentKey, Role: st.Role, PlanCalls: -1})
}

// toolModelCaller names a model call made while a tool call is checked: it
// belongs to the task or chat turn the tool call is part of.
func (s *Server) toolModelCaller(ctx context.Context, agentKey string) context.Context {
	if s.autoar == nil {
		return ctx
	}
	if scope, ok := intercept.TargetScopeFromContext(ctx); ok && scope.TaskID != "" {
		return s.taskModelCaller(ctx, scope.TaskID, agentKey)
	}
	return s.chatModelCaller(ctx, agentKey)
}

// sourceTasksStarter returns who a run triggered by tasks is for. It counts as
// an admin's only when every source task does.
func (s *Server) sourceTasksStarter(taskIDs []int64) starter {
	out := starter{Role: roleMember}
	for i, id := range taskIDs {
		st := s.taskStarter(strconv.FormatInt(id, 10))
		if i == 0 {
			out = st
		} else if st.Role != roleAdmin {
			out.Role = roleMember
		}
	}
	return out
}

// spawnStarter returns who a task spawned by an agent runs for: the person
// whose chat turn it is, else whoever started the calling task. The model
// cannot choose it.
func (s *Server) spawnStarter(ctx context.Context) starter {
	if s.autoar == nil {
		return starter{}
	}
	if st, ok := starterFromContext(ctx); ok && st.Role != "" {
		return st
	}
	if scope, ok := intercept.TargetScopeFromContext(ctx); ok && scope.TaskID != "" {
		return s.taskStarter(scope.TaskID)
	}
	return starter{Role: roleMember}
}

// modelRequest returns req with the X-Autoar-* headers when it goes to AutoAR's
// origin, and req itself otherwise. An unknown caller counts as a member.
func (a *autoarMode) modelRequest(req *http.Request) *http.Request {
	if !a.trusts(req.URL) {
		return req
	}
	c, _ := req.Context().Value(modelCallerKey{}).(modelCaller)
	role := roleMember
	if c.Role == roleAdmin {
		role = roleAdmin
	}
	req = req.Clone(req.Context())
	req.Header.Set("X-Autoar-Task", c.Task)
	req.Header.Set("X-Autoar-Agent", c.Agent)
	req.Header.Set("X-Autoar-Started-By-Role", role)
	if c.PlanCalls >= 0 {
		req.Header.Set("X-Autoar-Plan-Calls", strconv.Itoa(c.PlanCalls))
	}
	return req
}

// autoarTransport is modelRequest for a client that has no guardedModelTransport.
// It serves the connection test, which names its caller, and the triage of a
// running intent, which does not.
type autoarTransport struct {
	s    *Server
	base http.RoundTripper
}

func (t autoarTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if _, named := req.Context().Value(modelCallerKey{}).(modelCaller); !named {
		req = req.WithContext(t.s.toolModelCaller(req.Context(), "triage"))
	}
	return t.base.RoundTrip(t.s.autoar.modelRequest(req))
}

// configTool is wrTool for a tool that changes the engine's configuration. In
// AutoAR mode it works only in a chat turn of a person who may use the routes that do
// the same: the MCP servers are the admin's.
func (s *Server) configTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return wrTool(name, desc, schema, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if s.autoar != nil {
			scope, _ := intercept.TargetScopeFromContext(ctx)
			st, ok := starterFromContext(ctx)
			allowed := st.Role == roleAdmin || st.Role == roleMember && !strings.HasSuffix(name, "_mcp")
			if !ok || !st.Direct || !allowed || scope.TaskID != "" {
				return actool.Errorf(name + " changes the engine's configuration: only a person who may do that can ask for it, in their own chat"), nil
			}
		}
		defer s.typing()()
		return run(ctx, in)
	})
}

// secretMasker hides the passwords of test accounts and the keys people typed from a
// reader. It returns nil for everybody else and when there are none. taskID names
// the task whose data is shown, "" for data of no single task (captured traffic).
//
// The passwords of every task count: a task shows what it inherits from others,
// and traffic is recorded without its task.
func (s *Server) secretMasker(r *http.Request, taskID string) *textMasker {
	if !isReader(r) || s.m == nil || s.m.PG() == nil {
		return nil
	}
	m, err := s.membersMask(r.Context(), taskID)
	if err != nil {
		log.Printf("[autoar] hiding all texts from a reader: %v", err)
		return &textMasker{}
	}
	return m
}

// membersMask is secretMasker for a text that members read somewhere else.
func (s *Server) membersMask(ctx context.Context, taskID string) (*textMasker, error) {
	secrets, err := s.m.PG().AccountSecrets(ctx)
	if err != nil {
		return nil, fmt.Errorf("the passwords of test accounts could not be read: %w", err)
	}
	var forms []string
	for _, c := range secrets {
		least := 6 // shorter ones would blank ordinary words in other tasks' data
		if strconv.FormatInt(c.TaskID, 10) == taskID {
			least = 4
		}
		if len(c.Password) < least {
			continue
		}
		forms = append(forms, secretForms(c.Username, c.Password)...)
	}
	typed, err := s.typedKeys(false)
	if err != nil {
		return nil, fmt.Errorf("the keys in tools, skills and prompts could not be read: %w", err)
	}
	return newTextMasker(forms, typed), nil
}

// newTextMasker hides forms and the typed keys.
func newTextMasker(forms []string, typed *keyMask) *textMasker {
	if len(forms) == 0 && typed == nil {
		return nil
	}
	return &textMasker{hides: forms, replacer: hiding(forms), typed: typed}
}

// secretForms returns password as it appears in commands, requests and records:
// as is, URL-encoded, in Basic authorization, in base64 as some sign-in pages send
// it, and inside a JSON string or a JSON string within one.
func secretForms(username, password string) []string {
	query := url.QueryEscape(password)
	component := strings.ReplaceAll(query, "+", "%20")
	browser := strings.NewReplacer("%21", "!", "%27", "'", "%28", "(", "%29", ")", "%2A", "*").Replace(component) // encodeURIComponent
	out := append(inJSON(password), base64.StdEncoding.EncodeToString([]byte(username+":"+password)), base64.StdEncoding.EncodeToString([]byte(password+":")),
		base64.RawStdEncoding.EncodeToString([]byte(password)))
	for _, f := range []string{query, component, browser, strings.ReplaceAll(query, "%2A", "*"), url.PathEscape(password)} {
		out = append(out, f, percentEscape.ReplaceAllStringFunc(f, strings.ToLower))
	}
	return out
}

// inJSON returns text as is, inside a JSON string, and inside a JSON string within one.
func inJSON(text string) []string {
	out := []string{text}
	for i := range 3 {
		for _, html := range []bool{true, false} {
			var b strings.Builder
			enc := json.NewEncoder(&b)
			enc.SetEscapeHTML(html)
			_ = enc.Encode(out[i])
			out = append(out, strings.Trim(b.String(), "\n")[1:b.Len()-2])
		}
	}
	return out
}

var percentEscape = regexp.MustCompile(`%[0-9A-F]{2}`)

// textMasker replaces secrets in text. A nil one changes nothing; one without a
// replacer hides every text, because the secrets are not known.
type textMasker struct {
	hides    []string // the forms replacer replaces
	replacer *hider
	typed    *keyMask
}

func (m *textMasker) Replace(text string) string {
	switch {
	case m == nil || text == "":
		return text
	case m.replacer == nil:
		return secretMask
	}
	return m.replacer.Replace(m.typed.Replace(text))
}

// json masks the strings of a JSON document. Numbers and field names stay, so it
// remains valid JSON. lists are those of it that stand in the order of a text.
func (m *textMasker) json(raw []byte, lists ...string) json.RawMessage {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		b, _ := json.Marshal(m.Replace(string(raw)))
		return b
	}
	v = m.value(v, "")
	for _, list := range lists {
		hiddenLast(v, list)
	}
	b, _ := json.Marshal(v)
	return b
}

// plainFields hold fixed words the pages depend on, never text of an agent or a
// target.
var plainFields = []string{"status", "kind", "tool", "tool_name", "worker", "agent_name", "decision_source", "decided_by", "encoding", "direction"}

func (m *textMasker) value(v any, name string) any {
	switch x := v.(type) {
	case string:
		if m == nil || m.replacer == nil {
			return m.Replace(x)
		}
		return m.replacer.Replace(m.typed.value(name, x))
	case []any:
		for i := range x {
			x[i] = m.value(x[i], name)
		}
	case map[string]any:
		m.encoded(x)
		for field, e := range x {
			if _, text := e.(string); !text || !slices.Contains(plainFields, field) {
				x[field] = m.value(e, typedkey.NameOf(x, field, name))
			}
		}
	}
	return v
}

// encoded masks the bytes an object carries as base64: a binary body in a HAR, a
// binary message of a WebSocket.
func (m *textMasker) encoded(x map[string]any) {
	if x["encoding"] != "base64" {
		return
	}
	for _, field := range []string{"text", "payload"} {
		s, _ := x[field].(string)
		if raw, err := base64.StdEncoding.DecodeString(s); err == nil && s != "" {
			x[field] = base64.StdEncoding.EncodeToString([]byte(m.Replace(string(raw))))
		}
	}
}

// writeMasked is writeJSON for data that can hold a test account's password.
func (s *Server) writeMasked(w http.ResponseWriter, r *http.Request, taskID string, v any) {
	m := s.secretMasker(r, taskID)
	if m == nil {
		writeJSON(w, 200, v)
		return
	}
	raw, err := json.Marshal(v)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, m.json(raw))
}

// masked hides the passwords of test accounts from a reader in everything h
// answers: agents quote their requests in findings, facts and reports. Not for
// streams, because it holds the answer back until h is done.
func (s *Server) masked(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := w.(*heldResponse); ok { // an outer call does it
			h(w, r)
			return
		}
		m := s.secretMasker(r, maskedTask(r))
		if m == nil {
			h(w, r)
			return
		}
		refuse := func(code int, reason string) {
			w.Header().Del("Content-Disposition")
			w.Header().Del("Content-Length")
			writeErr(w, code, reason)
		}
		r.Header.Del("Range") // the parts of a masked answer are elsewhere
		held := &heldResponse{ResponseWriter: w, code: http.StatusOK}
		h(held, r)
		var err error
		if m.typed, err = s.typedKeys(false); err != nil { // again: an admin can have typed one since
			m.replacer = nil
		}
		w.Header().Del("Accept-Ranges")
		if m.replacer == nil {
			refuse(503, "the passwords and keys to hide could not be read, try again")
			return
		}
		if held.full {
			refuse(413, "this is too large to check for passwords and keys, ask an admin")
			return
		}
		body, kind := held.body.Bytes(), w.Header().Get("Content-Type")
		switch {
		case strings.HasPrefix(kind, "application/json"):
			body = m.json(body, byText[r.Pattern]...)
		case strings.HasPrefix(kind, "application/zip"):
			if body, err = m.zip(body); err != nil {
				refuse(500, err.Error())
				return
			}
		default:
			if err = m.gzipped(body, heldMax); err != nil {
				refuse(422, "the passwords and keys in this file cannot be hidden, ask an admin for it: "+err.Error())
				return
			}
			body = []byte(m.Replace(string(body)))
		}
		w.Header().Del("Content-Length")
		w.WriteHeader(held.code)
		_, _ = w.Write(body)
	}
}

// heldResponse keeps the answer of a handler instead of sending it.
type heldResponse struct {
	http.ResponseWriter
	code int
	body bytes.Buffer
	full bool // more than heldMax: the answer is not sent
}

const heldMax = 64 << 20

func (h *heldResponse) WriteHeader(code int) { h.code = code }
func (h *heldResponse) Write(p []byte) (int, error) {
	if h.full = h.full || h.body.Len()+len(p) > heldMax; h.full {
		return 0, errors.New("the answer is too large")
	}
	return h.body.Write(p)
}

// zip returns the archive raw with the secrets in its files masked.
func (m *textMasker) zip(raw []byte) ([]byte, error) {
	in, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	out := zip.NewWriter(&buf)
	for _, f := range in.File {
		r, err := f.Open()
		if err != nil {
			return nil, err
		}
		text, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			return nil, err
		}
		w, err := out.CreateHeader(&zip.FileHeader{Name: f.Name, Method: zip.Deflate, Modified: f.Modified})
		if err != nil {
			return nil, err
		}
		if _, err := io.WriteString(w, m.Replace(string(text))); err != nil {
			return nil, err
		}
	}
	if err := out.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

const secretMask = "[hidden]"

// memberWorkspaceDirs are the parts of the data directory a member can browse:
// the files of tasks and chats. The rest holds transcripts, browser profiles
// and other server data.
var memberWorkspaceDirs = []string{"tasks", "sessions"}

// memberWorkspacePath reports whether a member may read rel, or change it when
// write is set. The root and memberWorkspaceDirs themselves can only be read.
func memberWorkspacePath(rel string, write bool) bool {
	first, rest, _ := strings.Cut(rel, "/")
	if write && rest == "" {
		return false
	}
	return first == "." || first == "" || slices.Contains(memberWorkspaceDirs, first)
}

// maskActivities applies m to the texts of items; a nil m changes nothing.
func maskActivities(m *textMasker, items []db.Activity) []db.Activity {
	if m == nil {
		return items
	}
	out := slices.Clone(items)
	for i := range out {
		out[i].Summary, out[i].Detail = m.Replace(out[i].Summary), m.Replace(out[i].Detail)
		if len(out[i].Metadata) > 0 {
			out[i].Metadata = m.json(out[i].Metadata)
		}
	}
	return out
}
