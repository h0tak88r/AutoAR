package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
)

// taskStartReq is the part of a create request that a task must have before its
// first agent starts. Added afterwards, the agents already ask for an approval of
// the hosts they were created for.
type taskStartReq struct {
	Constraints []taskConstraintReq `json:"constraints,omitempty"`
	Scope       []taskScopeReq      `json:"scope,omitempty"`
	// Credentials: test accounts declared at creation (#3). An empty password means
	// "agent generates": the agent registers that account and records it back.
	Credentials []taskCredentialReq `json:"credentials,omitempty"`
}

type taskConstraintReq struct {
	Kind string `json:"kind"` // allow or deny
	Text string `json:"text"`
}

type taskScopeReq struct {
	Kind   string `json:"kind"`
	Value  string `json:"value"`
	Reason string `json:"reason"`
}

// brainstorm switches the Dreamer on for a new task, however it was made. ARTEX leaves
// that to the task's page. The engine bounds it: one short model call every 5 minutes
// while there is new activity, at most 48 a day.
func (s *Server) brainstorm(t *Task) {
	if s.autoar == nil {
		return
	}
	id, err := parseTaskID(t.ID)
	if err == nil {
		err = s.m.PG().SetDreamerEnabled(context.Background(), id, true)
	}
	if err != nil {
		log.Printf("[dreamer] task #%s runs without it: %v", t.ID, err)
	}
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
	if len(in.Scope) > 0 && s.m.Assets() == nil {
		return errors.New("asset store not enabled")
	}
	for _, g := range in.Scope {
		if _, err := s.m.Assets().AddOperatorScope(id, g.Kind, g.Value, g.Reason); err != nil {
			return fmt.Errorf("invalid scope entry %s: %w", g.Value, err)
		}
	}
	for _, c := range in.Credentials {
		if notify.IsMasked(c.Password) {
			return fmt.Errorf("invalid credential for %s: the password is a masked placeholder", c.Domain)
		}
		if _, err := s.m.PG().UpsertTaskCredential(id, db.TaskCredentialInput{
			Domain: c.Domain, Username: c.Username, Password: c.Password, Source: "user", Note: c.Note,
		}); err != nil {
			return fmt.Errorf("invalid credential for %s: %w", c.Domain, err)
		}
	}
	return nil
}
