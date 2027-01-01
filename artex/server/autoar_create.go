package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// taskStartReq is the part of a create request that a task must have before its
// first agent starts. Added afterwards, the agents already ask for an approval of
// the hosts they were created for.
type taskStartReq struct {
	Constraints []taskConstraintReq `json:"constraints,omitempty"`
	Scope       []taskScopeReq      `json:"scope,omitempty"`
	// KnownHosts is what AutoAR knows about the hosts of the task: its first agent finds
	// them among the assets.
	KnownHosts []db.KnownHost `json:"known_hosts,omitempty"`
	// SignupGrant lets the task sign up with the Gmail connected to AutoAR (autoar_signup.go).
	SignupGrant string `json:"signup_grant,omitempty"`
	// AutoOpenHosts lets the new hosts of the task open by themselves (autoar_open_hosts.go).
	AutoOpenHosts bool `json:"auto_open_hosts,omitempty"`
	// BugHunt leaves out what can only end in a low (autoar_bug_hunt.go): nil = on, false = Pentest.
	BugHunt *bool `json:"bug_hunt,omitempty"`
	// NoAccounts says the program allows no accounts (autoar_no_accounts.go).
	NoAccounts bool   `json:"no_accounts,omitempty"`
	by, from   string // who starts it, for the record of that
	// FirstCheck is what the task does before anything else is planned (seedFirstCheck).
	FirstCheck string `json:"first_check,omitempty"`
}

type taskConstraintReq struct {
	Kind string `json:"kind"` // allow or deny
	Text string `json:"text"`
}

type taskScopeReq struct {
	Kind   string `json:"kind"`
	Value  string `json:"value"`
	Reason string `json:"reason"`
	// Use is "reach" for a host that the task may reach and does not have to cover, "count"
	// for one that it has to cover and that stays closed, and empty for both. Only at a start.
	Use string `json:"use,omitempty"`
}

// addStartScope stores one scope entry of a new task.
func (s *Server) addStartScope(id int64, g taskScopeReq) (err error) {
	switch g.Use {
	case "":
		_, err = s.m.Assets().AddOperatorScope(id, g.Kind, g.Value, g.Reason)
	case "reach":
		err = s.m.Assets().AddReachScope(id, g.Kind, g.Value, g.Reason)
	case "count":
		_, err = s.m.Assets().AddAgentScope(id, g.Kind, g.Value, g.Reason, "agent")
	default:
		err = fmt.Errorf("unknown use %q", g.Use)
	}
	return err
}

// planQuietMode is ARTEX's switch for a planner that waits, up to 10 minutes, while one
// step is still running. Free workers wait with it, so AutoAR's hunts have it off unless
// the request asks for it: the planner follows up after every step.
func (s *Server) planQuietMode(asked *bool) *bool {
	if asked == nil && s.autoar != nil {
		return new(bool)
	}
	return asked
}

// prepareTask stores in for t, which has not started yet. When an entry is refused
// the task is removed again: nobody may start it half-configured.
func (s *Server) prepareTask(t *Task, in taskStartReq) error {
	err := s.addTaskStart(t, in)
	if err == nil {
		return nil
	}
	if _, derr := s.m.DeleteTask(t.ID, DeleteTaskOptions{}); derr != nil {
		log.Printf("[task] remove the refused task #%s: %v", t.ID, derr)
	}
	return err
}

// pauseNotStarted keeps a new hunt that could not start: whoever made it has been told that
// it is there. Without the pause nobody would see why it stands still, and removeHalfMade
// would take it for one that was never complete.
func (s *Server) pauseNotStarted(t *Task, err error) {
	if s.autoar == nil || s.engine.IsDeleting(t.ID) {
		return
	}
	reason := "Paused: the run did not start (" + strings.TrimRight(preview(err.Error(), 240), ". ") + "). Resume it to try again."
	if s.captureMissing() {
		reason = captureOffPause
	}
	s.engine.pauseHunt(t, reason)
}

// removeHalfMade does the same for a task that the server stopped in while prepareTask
// worked on it: rules or hosts of it are missing, and whoever asked for it was told that
// it did not start. launchTask makes a task running or queued.
func (s *Server) removeHalfMade(t *Task) bool {
	lifecycle := t.lifecycleSnapshot()
	if s.autoar == nil || lifecycle.Status != "created" || lifecycle.Queued || lifecycle.Paused || hasWork(t) {
		return false
	}
	if _, err := s.m.DeleteTask(t.ID, DeleteTaskOptions{}); err != nil {
		log.Printf("[task] remove the half-made task #%s: %v", t.ID, err)
		return false
	}
	log.Printf("[task] removed task #%s: the server stopped before it was complete", t.ID)
	return true
}

func (s *Server) addTaskStart(t *Task, in taskStartReq) error {
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return err
	}
	for _, c := range in.Constraints {
		kind, text := normalizeConstraintKind(c.Kind), strings.TrimSpace(c.Text)
		if kind == "" || text == "" {
			return errors.New("a constraint needs the kind allow or deny, and a text")
		}
		if _, err := t.Store.AddConstraint(kind, text, "human"); err != nil {
			return fmt.Errorf("constraint not saved: %w", err)
		}
	}
	if len(in.Scope)+len(in.KnownHosts) > 0 && s.m.Assets() == nil {
		return errors.New("asset store not enabled")
	}
	for _, g := range in.Scope {
		if err := s.addStartScope(id, g); err != nil {
			return fmt.Errorf("invalid scope entry %s: %w", g.Value, err)
		}
	}
	if len(in.KnownHosts) > 0 {
		if _, err := s.m.Assets().AddKnownHosts(id, in.KnownHosts); err != nil {
			return fmt.Errorf("known hosts not saved: %w", err)
		}
	}
	if in.SignupGrant != "" {
		if err := s.m.PG().SetTaskSignupGrant(id, in.SignupGrant); err != nil {
			return fmt.Errorf("the permission to sign up was not saved: %w", err)
		}
	}
	if in.AutoOpenHosts {
		if err := s.m.PG().SetOpensHosts(context.Background(), id, true, in.by, in.from); err != nil {
			return fmt.Errorf("the automatic approval of new hosts was not saved: %w", err)
		}
	}
	if startsAsBugHunt(in.BugHunt, t.ctf()) {
		if err := s.m.PG().SetBugHunt(context.Background(), id, true, in.by, in.from); err != nil {
			return fmt.Errorf("the mode Bug hunt was not saved: %w", err)
		}
	}
	if in.NoAccounts {
		if err := s.m.PG().SetNoAccounts(context.Background(), id, true, in.by, in.from); err != nil {
			return fmt.Errorf("the switch No accounts was not saved: %w", err)
		}
	}
	return nil
}

// seedFirstCheck makes text, whose first line is its name, the first check of a new task. A
// worker starts it at once: engine.Run holds the first planning round back while a check is
// ready or runs, and the planner goes on when it ends or waits for a person. It has no share
// of the time limit as the check of seed_first_intent has, which is the whole task.
func (s *Server) seedFirstCheck(t *Task, text string) bool {
	name, detail, _ := strings.Cut(strings.TrimSpace(text), "\n")
	if name == "" {
		return false
	}
	id, err := t.Store.AddIntent(map[string]any{"summary": name, "detail": detail}, 10, nil, "autoar")
	if err != nil {
		log.Printf("[task] #%s: its first check was not saved, the planner starts at once: %v", t.ID, err)
		return false
	}
	if origin, _ := t.Store.OriginFactID(); origin > 0 {
		_ = t.Store.Link(origin, db.RelDerivedFrom, id)
	}
	return true
}
