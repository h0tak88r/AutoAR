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

// autoarModelsBack wakes the hunts that wait for a model. AutoAR calls it when one
// answers again after an outage.
func (s *Server) autoarModelsBack(w http.ResponseWriter, r *http.Request) {
	woken := 0
	for _, t := range s.m.List() {
		if s.engine.modelsBack(r.Context(), t) {
			woken++
		}
	}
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

// toolRecordLeakedSecret keeps a value the target leaked out of the facts and
// findings: it goes to AutoAR's Found Secrets, which only the admin reads.
func (s *Server) toolRecordLeakedSecret() actool.CoreTool {
	return wrTool("record_leaked_secret",
		"Store a key, token or password the TARGET leaked (in a JS bundle, a debug endpoint, a backup file ...). It is kept encrypted for the operator, once per value and host. Not for the task's own test accounts or your own session. Not a leak: keys that are made to stand in a page, such as publishable payment keys (pk_...), map, captcha site, analytics, error reporting, search-only and Firebase web keys. Store such a key only when it opened data or an action the page itself does not offer. Give the exact location and, in reach, what is known about its use; a key nobody tried is still worth storing. Afterwards name the location, never the value, in facts, findings and messages.",
		objSchema(map[string]any{
			"kind":     strParam("api_key | token | jwt | password | cookie | private_key | connection_string | other"),
			"name":     strParam("What it is, e.g. \"Stripe live key in main.js\""),
			"location": strParam("The exact URL, file or response it was found in"),
			"secret":   strParam("The value"),
			"login":    strParam("The username or key id that goes with it, if there is one"),
			"note":     strParam("What was seen, e.g. what the page says it is for"),
			"reach": map[string]any{"type": "string", "enum": []string{db.ReachNotTried, db.ReachOpens, db.ReachRefused, db.ReachPublic},
				"description": "not_tried = nobody used it; opens = it gave access, say to what in opened; refused = it was tried and does not work; public = it opens only what the page shows anyway"},
			"opened": strParam("Required with reach=opens: the request sent with it and what it returned that is not public"),
		}, "kind", "name", "location", "secret", "reach"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var l db.LeakedSecret
			if err := json.Unmarshal(in, &l); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			for _, f := range []*string{&l.Kind, &l.Name, &l.Location, &l.Login, &l.Secret, &l.Note, &l.Reach, &l.Opened} {
				*f = strings.TrimSpace(*f)
			}
			if l.Name == "" || l.Location == "" || l.Secret == "" || len(l.Secret) > 16000 {
				return actool.Errorf("name, location and secret are required, and the secret can have at most 16000 bytes"), nil
			}
			if strings.ContainsRune(l.Secret, 0) { // sealed it can be stored here, but not in AutoAR's database
				return actool.Errorf("the secret holds a NUL byte. Store a binary value as base64 and say so in note"), nil
			}
			switch l.Reach {
			case "", db.ReachNotTried, db.ReachRefused, db.ReachPublic:
			case db.ReachOpens:
				if l.Opened == "" {
					return actool.Errorf("reach=opens needs opened: the request sent with the value and what it returned. If nobody tried it, use not_tried"), nil
				}
			default:
				return actool.Errorf("reach must be not_tried, opens, refused or public"), nil
			}
			if len(l.Secret) >= 6 { // only the column of the value is encrypted
				for _, f := range []*string{&l.Name, &l.Location, &l.Note, &l.Opened} {
					*f = strings.ReplaceAll(*f, l.Secret, "<the value>")
				}
			}
			if l.TaskID = agent.RunInfoFrom(ctx).TaskID; l.TaskID == 0 {
				return actool.Errorf("record_leaked_secret is only available inside a task"), nil
			}
			done, err := s.m.pg.RecordLeakedSecret(ctx, l)
			if err != nil {
				return actool.Errorf("the secret could not be stored"), nil
			}
			return actool.Text(map[string]string{
				db.LeakStored:  "stored for the operator",
				db.LeakUpdated: "it was stored before; what it opens is added",
				db.LeakKnown:   "already stored for this host, nothing to add",
				db.LeakPublic:  "not stored: a public client key is no leak. Record a fact when it matters for another check",
			}[done]), nil
		})
}
