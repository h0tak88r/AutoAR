package server

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// operatorQuestionLead starts the text of every ask_operator question.
const operatorQuestionLead = "OPERATOR INPUT REQUESTED: "

const autoarUpdatesMax = 500

// autoarUpdates is what AutoAR reads every minute: what was tested since the last
// time, for its Coverage, the credentials of targets that agents wrote on assets, for
// its Found Secrets, the accounts agents saved, for its Test accounts, and the questions
// that wait for a person. It holds passwords, so no browser gets it, not even an admin's.
func (s *Server) autoarUpdates(w http.ResponseWriter, r *http.Request) {
	if p, _ := requestPrincipal(r); p.Role != roleService {
		writeErr(w, 403, "only AutoAR itself reads this")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("coverage_after"), 10, 64)
	coverage, next, err := pg.CoverageUpdates(r.Context(), after, autoarUpdatesMax)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	secretsAfter, _ := strconv.ParseInt(r.URL.Query().Get("secrets_after"), 10, 64)
	secrets, secretsNext, more, err := pg.LeakedSecrets(r.Context(), secretsAfter, autoarUpdatesMax)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	accountsAfter, _ := strconv.ParseInt(r.URL.Query().Get("accounts_after"), 10, 64)
	accounts, accountsNext, moreAccounts, err := pg.SavedAccounts(r.Context(), accountsAfter, autoarUpdatesMax)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	questions, err := openQuestions(r.Context(), pg, 0)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	mask, err := s.membersMask(r.Context(), "") // they read the coverage in AutoAR, and are told of a question
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for i := range coverage {
		c := &coverage[i]
		c.Surface, c.Actor, c.Evidence, c.Reason = mask.Replace(c.Surface), mask.Replace(c.Actor), mask.Replace(c.Evidence), mask.Replace(c.Reason)
	}
	for i := range questions {
		questions[i].Question = mask.Replace(questions[i].Question)
	}
	writeJSON(w, 200, map[string]any{"coverage": coverage, "coverage_next": next,
		"secrets": secrets, "secrets_next": secretsNext, "accounts": accounts, "accounts_next": accountsNext,
		"more": more || moreAccounts || len(coverage) == autoarUpdatesMax, "questions": questions})
}

// autoarModelsBack wakes the hunts that wait for a model, and the report writers that
// got no answer. AutoAR calls it when one answers again after an outage.
func (s *Server) autoarModelsBack(w http.ResponseWriter, r *http.Request) {
	woken := 0
	for _, t := range s.m.List() {
		if s.engine.modelsBack(r.Context(), t) {
			woken++
		}
	}
	s.resumeWG.Add(1)
	go func() {
		defer s.resumeWG.Done()
		s.reportsAgain()
	}()
	writeJSON(w, 200, map[string]any{"woken": woken})
}

// openQuestions lists what agents asked a person and nobody answered, of one
// task or, with 0, of all.
func openQuestions(ctx context.Context, pg *db.DB, taskID int64) ([]db.OperatorQuestion, error) {
	questions, err := pg.OperatorQuestions(ctx, operatorQuestionLead, taskID)
	for i := range questions {
		q, _, _ := strings.Cut(strings.TrimPrefix(questions[i].Question, operatorQuestionLead), " (this intent is pausing;")
		questions[i].Question = q
	}
	return questions, err
}
