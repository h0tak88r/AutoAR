package server

import (
	"context"
	"log"
	"net/http"
	"regexp"
	"strconv"

	"github.com/Autumn-27/artex/agent"
)

// The switch No accounts marks a hunt whose program allows no accounts: its agents test only
// what works without signing in, and never ask for an account (agent/autoar_no_accounts.go).
// The tools with which a worker asks for one answer that the hunt works without accounts.

// noAccountsReply is the one sentence such a tool answers.
const noAccountsReply = "This AutoAi run works without accounts: it signs in nowhere and never asks for an account, a sign-in, a code or a session."

// A code or a session alone may be what a page behind a check for people needs, so those words
// are not among them.
var accountAsk = regexp.MustCompile(`(?i)\baccounts?\b|\bpassword|\bcredential|\bsign[ -]?up\b|\bregister\b|\blog[ -]?in\b|\bsign[ -]?in\b|\bmailbox\b|\binbox\b`)

// asksForAccount reports whether a question of a worker asks a person for an account or a
// sign-in.
func asksForAccount(q string) bool {
	return accountAsk.MatchString(q) || personSignIn.MatchString(q) || personFactor.MatchString(q) || personPhone.MatchString(q) || personMail.MatchString(q)
}

// switchNoAccounts is the switch on the page of a hunt.
func (s *Server) switchNoAccounts(w http.ResponseWriter, r *http.Request, t *Task, on bool) bool {
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err == nil {
		err = s.m.PG().SetNoAccounts(r.Context(), id, on, s.approver(r), clientIP(r, s.trustedProxies))
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return false
	}
	return true
}

// noAccountsHunts are the hunts whose program allows no accounts, for the answers of the API.
func (s *Server) noAccountsHunts(ctx context.Context) map[string]bool {
	on, err := s.m.PG().NoAccountsHunts(ctx)
	if err != nil {
		log.Printf("[tasks] which hunts allow no accounts: %v", err)
	}
	return on
}

// noAccountsHunt reports whether the hunt allows no accounts now.
func (s *Server) noAccountsHunt(taskID int64) bool {
	t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok || t.Store == nil {
		return false
	}
	on, err := t.Store.NoAccounts()
	if err != nil {
		log.Printf("[autoar] the switch No accounts of task #%d: %v", taskID, err)
	}
	return on
}

// noAccountsAsk refuses a question of a worker for an account, a sign-in, a code or a
// session. Any other question to a person goes on as usual.
func (s *Server) noAccountsAsk(t *Task, run agent.RunInfo, q string) bool {
	if t.Store == nil {
		return false
	}
	on, err := t.Store.NoAccounts()
	if err != nil {
		log.Printf("[autoar] the switch No accounts of task #%d: %v", run.TaskID, err)
		return false
	}
	return on && asksForAccount(q)
}
