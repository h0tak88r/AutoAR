package server

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmrec"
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

// taskModelCaller names a model call of a task. Without AutoAR it does nothing.
func (s *Server) taskModelCaller(ctx context.Context, taskID, agentKey string) context.Context {
	if s.autoar == nil {
		return ctx
	}
	ctx = llmrec.WithTaskID(ctx, taskID) // else the call counts for the task with the exploration's id
	return withModelCaller(ctx, modelCaller{Task: taskID, Agent: agentKey, Role: s.taskStarter(taskID).Role})
}

// chatModelCaller names the model calls of a chat turn outside a task.
func (s *Server) chatModelCaller(ctx context.Context, agentKey string) context.Context {
	if s.autoar == nil {
		return ctx
	}
	st, _ := starterFromContext(ctx)
	return withModelCaller(ctx, modelCaller{Agent: agentKey, Role: st.Role})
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
// AutoAR mode that is admin-only like the routes that do the same, so the tool
// works only in a chat turn an admin sent.
func (s *Server) configTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return wrTool(name, desc, schema, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if s.autoar != nil {
			scope, _ := intercept.TargetScopeFromContext(ctx)
			if st, ok := starterFromContext(ctx); !ok || !st.Direct || st.Role != roleAdmin || scope.TaskID != "" {
				return actool.Errorf(name + " changes the engine's configuration: only an admin can do this, in their own chat"), nil
			}
		}
		return run(ctx, in)
	})
}

// secretMasker hides the passwords of a task's test accounts from members.
// It returns nil for everybody else and when the task has none.
func (s *Server) secretMasker(r *http.Request, taskID string) *strings.Replacer {
	if !isMember(r) {
		return nil
	}
	var pairs []string
	for _, secret := range s.bridgeTaskSecrets(taskID) {
		if len(secret) < 4 {
			continue // too short to tell from ordinary text
		}
		pairs = append(pairs, secret, secretMask)
		// The same password inside a JSON string.
		if b, err := json.Marshal(secret); err == nil {
			if esc := string(b[1 : len(b)-1]); esc != secret {
				pairs = append(pairs, esc, secretMask)
			}
		}
	}
	if len(pairs) == 0 {
		return nil
	}
	return strings.NewReplacer(pairs...)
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
func maskActivities(m *strings.Replacer, items []db.Activity) []db.Activity {
	if m == nil {
		return items
	}
	out := slices.Clone(items)
	for i := range out {
		out[i].Summary, out[i].Detail = m.Replace(out[i].Summary), m.Replace(out[i].Detail)
		if len(out[i].Metadata) > 0 {
			out[i].Metadata = json.RawMessage(m.Replace(string(out[i].Metadata)))
		}
	}
	return out
}
