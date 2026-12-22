package server

import (
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
)

// Who is at work on a task right now: each agent with the model that answers
// it and its latest step. The Graph tab shows them.

type workingAgent struct {
	Key      string    `json:"key"`               // session key of the Sessions tab, or the lane
	Role     string    `json:"role"`              // planner, worker, mainagent, goals, dreamer, judge, …
	NodeID   string    `json:"node_id,omitempty"` // the intent a worker is on
	Title    string    `json:"title,omitempty"`   // that intent's text
	Model    string    `json:"model"`             // the model that answered last, else the configured one
	Answered bool      `json:"answered"`          // Model has answered
	Thinking bool      `json:"thinking"`          // waiting for the model
	Tool     string    `json:"tool,omitempty"`    // the tool of the latest step
	Doing    string    `json:"doing,omitempty"`   // the latest step
	Approval bool      `json:"approval"`          // a call of it waits for a person's approval
	Since    time.Time `json:"since"`             // when that began
}

// workerQuestion is what a worker asked a person, or what the whole hunt waits for.
type workerQuestion struct {
	Key  string `json:"key"` // session key of the Sessions tab
	Text string `json:"text"`
}

// liveLull is how long an agent without an intent still counts as at work after
// its last model call or step: a round's calls are only moments apart.
const liveLull = 20 * time.Second

// toolLull is the same while a tool runs, which can take minutes.
const toolLull = 15 * time.Minute

func (s *Server) workingAgents(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil || t.Store == nil {
		writeErr(w, 404, "hunt not found")
		return
	}
	models, err := s.m.PG().LastModels(t.Store.ID())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	running, err := t.Store.NodesInState("intent", "running", 50)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	pending, err := s.m.PG().TaskInterceptPendingSummary(r.Context(), t.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	approval := map[string]bool{} // by role, a worker by "#<intent>"
	for _, p := range pending.Agents {
		name := p.AgentName
		if _, intent, ok := strings.Cut(name, " · #"); ok {
			name = "#" + intent
		}
		approval[name] = true
	}
	mask := s.secretMasker(r, t.ID)
	hide := func(text string) string {
		if mask == nil {
			return text
		}
		return mask.Replace(text)
	}
	prefix := "exp" + strconv.FormatInt(t.Store.ID(), 10) + "-"
	calls := map[string]llmrec.Live{}
	for _, c := range llmrec.LiveCalls(t.ID) {
		lane := strings.TrimPrefix(c.Session, prefix)
		if c.Session == "" || c.Worker == judgeWorkerLane {
			lane = c.Worker // the judge's calls carry the session they check
		}
		if other, ok := calls[lane]; ok && (other.Running > 0 && c.Running == 0 || (other.Running > 0) == (c.Running > 0) && other.Changed.After(c.Changed)) {
			continue
		}
		calls[lane] = c
	}
	step := func(a *workingAgent, last *db.Activity) {
		if last == nil || last.CreatedAt.Before(a.Since) && a.Thinking {
			return
		}
		a.Tool, a.Doing = last.Tool, hide(last.Summary)
		if !a.Thinking {
			a.Since = last.CreatedAt
		}
	}
	model := func(a *workingAgent, lane string, c llmrec.Live) {
		a.Model, a.Answered = c.Model, c.Model != ""
		if !a.Answered {
			a.Model = models[prefix+lane]
			a.Answered = a.Model != ""
		}
		if !a.Answered {
			a.Model = c.Asked
		}
		a.Thinking = c.Running > 0
		if a.Thinking {
			a.Since = c.Changed
		}
	}

	status := s.resolvedTaskStatus(t)
	halted := status == "paused" || isTerminalStatus(status)

	// After a restart an intent stays claimed by the stopped server until its hunt resumes.
	if _, waits := s.pendingResume.Load(t.ID); waits {
		running = nil
	}
	out := []workingAgent{}
	for _, n := range running {
		if n.Inherited {
			continue
		}
		id := strconv.FormatInt(n.ID, 10)
		lane := "worker-i" + id
		a := workingAgent{Key: "intent:" + id, Role: "worker", NodeID: id, Title: hide(payloadText(n.Payload)), Since: n.CreatedAt, Approval: approval["#"+id]}
		model(&a, lane, calls[lane])
		delete(calls, lane)
		last, err := t.Store.LastStep(&n.ID, "")
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		step(&a, last)
		out = append(out, a)
	}
	for lane, c := range calls {
		role := c.Worker
		if role == "main" {
			role = "mainagent"
		}
		if role == "worker" || role == "" {
			continue // its intent is finished
		}
		a := workingAgent{Key: lane, Role: role, Since: c.Changed, Approval: approval[role]}
		switch {
		case role == "planner":
			a.Key = "plan"
		case role == "mainagent":
			seg := strings.TrimPrefix(strings.TrimPrefix(lane, "main"), "-s")
			if seg == "" {
				seg = "0"
			}
			a.Key = "main:" + seg
		}
		model(&a, lane, c)
		var last *db.Activity
		if role == "planner" || role == "mainagent" {
			if last, err = t.Store.LastStep(nil, role); err != nil {
				writeErr(w, 500, err.Error())
				return
			}
		}
		busy := a.Thinking || time.Since(c.Changed) < liveLull ||
			last != nil && last.Kind == "tool_use" && last.CreatedAt.After(c.Changed.Add(-time.Second)) && time.Since(last.CreatedAt) < toolLull
		if last != nil && last.Kind == "result" && !a.Thinking {
			busy = false // it said it is done
		}
		if halted && role != "mainagent" && !a.Thinking {
			busy = false // its round was cut off; only the main agent still answers
		}
		if !busy {
			continue
		}
		step(&a, last)
		out = append(out, a)
	}
	sort.SliceStable(out, func(i, j int) bool { return agentBefore(out[i], out[j]) })
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	open, err := openQuestions(r.Context(), s.m.PG(), taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	questions := []workerQuestion{}
	for _, q := range open {
		key := "main:0" // of the whole hunt: its main agent takes the answer
		if q.IntentID > 0 {
			key = "intent:" + strconv.FormatInt(q.IntentID, 10)
		}
		questions = append(questions, workerQuestion{Key: key, Text: hide(q.Question)})
	}
	answer := map[string]any{"agents": out, "status": status, "questions": questions}
	if at := s.engine.modelRetryAt(t.ID); !halted && !at.IsZero() {
		answer["model_retry_at"] = at
	}
	writeJSON(w, 200, answer)
}

// agentBefore orders the agents by role, and those of one role by the number in their key.
func agentBefore(a, b workingAgent) bool {
	if ra, rb := agentRank(a.Role), agentRank(b.Role); ra != rb {
		return ra < rb
	}
	if len(a.Key) != len(b.Key) {
		return len(a.Key) < len(b.Key)
	}
	return a.Key < b.Key
}

func agentRank(role string) int {
	switch role {
	case "mainagent":
		return 0
	case "goals":
		return 1
	case "planner":
		return 2
	case "dreamer":
		return 3
	case "worker":
		return 4
	}
	return 5
}

// payloadText is the readable text of a node.
func payloadText(raw json.RawMessage) string {
	var p struct {
		Summary string `json:"summary"`
		Text    string `json:"text"`
	}
	if json.Unmarshal(raw, &p) != nil {
		return ""
	}
	if p.Summary != "" {
		return p.Summary
	}
	return p.Text
}

// answeredModel is the model that gave the last answer in one session: a lane of
// a task ("planner", "worker-i3"), or "conv-<id>" without a task.
func (s *Server) answeredModel(w http.ResponseWriter, r *http.Request) {
	session := strings.TrimSpace(r.URL.Query().Get("session"))
	if session == "" {
		writeErr(w, 400, "missing session")
		return
	}
	if task := r.URL.Query().Get("task"); task != "" {
		t := s.m.ResolveTask(task)
		if t == nil || t.Store == nil {
			writeErr(w, 404, "hunt not found")
			return
		}
		session = "exp" + strconv.FormatInt(t.Store.ID(), 10) + "-" + session
	}
	model, err := s.m.PG().LastModel(session)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"model": model})
}
