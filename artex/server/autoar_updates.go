package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// operatorQuestionLead starts the text of every ask_operator question.
const operatorQuestionLead = "OPERATOR INPUT REQUESTED: "

const autoarUpdatesMax = 500

// autoarUpdates is what AutoAR reads every minute: what was tested since the last
// time, for its Coverage, the secrets targets leaked, for its Found Secrets, and
// the questions that wait for a person.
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
	secretsAfter, _ := strconv.ParseInt(r.URL.Query().Get("secrets_after"), 10, 64)
	secrets, secretsNext, err := pg.LeakedSecrets(r.Context(), secretsAfter, 5*time.Second, autoarUpdatesMax)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	questions, err := openQuestions(r.Context(), pg, 0)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"coverage": coverage, "coverage_next": next,
		"secrets": secrets, "secrets_next": secretsNext,
		"more": len(coverage) == autoarUpdatesMax || len(secrets) == autoarUpdatesMax, "questions": questions})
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

// toolRecordLeakedSecret keeps a value the target leaked out of the facts and
// findings: it goes to AutoAR's Found Secrets, which only the admin reads.
func (s *Server) toolRecordLeakedSecret() actool.CoreTool {
	return wrTool("record_leaked_secret",
		"Store a key, token or password the TARGET leaked (in a JS bundle, a debug endpoint, a backup file ...). It is kept encrypted for the operator. Not for the task's own test accounts or your own session. Give the exact location. Afterwards name the location, never the value, in facts, findings and messages.",
		objSchema(map[string]any{
			"kind":     strParam("api_key | token | jwt | password | cookie | private_key | connection_string | other"),
			"name":     strParam("What it is, e.g. \"Stripe live key in main.js\""),
			"location": strParam("The exact URL, file or response it was found in"),
			"secret":   strParam("The value"),
			"login":    strParam("The username or key id that goes with it, if there is one"),
			"note":     strParam("What was seen, e.g. what the page says it is for"),
		}, "kind", "name", "location", "secret"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var l db.LeakedSecret
			if err := json.Unmarshal(in, &l); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			for _, f := range []*string{&l.Kind, &l.Name, &l.Location, &l.Login, &l.Secret, &l.Note} {
				*f = strings.TrimSpace(*f)
			}
			if l.Name == "" || l.Location == "" || l.Secret == "" || len(l.Secret) > 16000 {
				return actool.Errorf("name, location and secret are required, and the secret can have at most 16000 bytes"), nil
			}
			if l.TaskID = agent.RunInfoFrom(ctx).TaskID; l.TaskID == 0 {
				return actool.Errorf("record_leaked_secret is only available inside a task"), nil
			}
			if err := s.m.pg.RecordLeakedSecret(ctx, l); err != nil {
				return actool.Errorf("the secret could not be stored"), nil
			}
			return actool.Text("stored for the operator"), nil
		})
}
