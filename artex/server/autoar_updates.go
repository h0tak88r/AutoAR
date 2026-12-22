package server

import (
	"net/http"
	"strconv"
	"strings"
)

// operatorQuestionLead starts the text of every ask_operator question.
const operatorQuestionLead = "OPERATOR INPUT REQUESTED: "

const autoarUpdatesMax = 500

// autoarUpdates is what AutoAR reads every minute: what was tested since the last
// time, for its Coverage, and the questions that wait for a person.
func (s *Server) autoarUpdates(w http.ResponseWriter, r *http.Request) {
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
	questions, err := pg.OperatorQuestions(r.Context(), operatorQuestionLead)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for i := range questions {
		q, _, _ := strings.Cut(strings.TrimPrefix(questions[i].Question, operatorQuestionLead), " (this intent is pausing;")
		questions[i].Question = q
	}
	writeJSON(w, 200, map[string]any{"coverage": coverage, "coverage_next": next, "more": len(coverage) == autoarUpdatesMax, "questions": questions})
}
