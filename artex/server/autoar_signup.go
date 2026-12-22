package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/agent"
	actool "github.com/Autumn-27/norma/tool"
)

// Sign-ups with the Gmail the admin connected to AutoAR. Which hunt may sign up, on which
// hosts, how often, and which mails it sees is decided in AutoAR (its file
// internal/api/hunt_signups.go). Here is only the tool.

const (
	signupsPath = "/internal/hunt/signups"
	signupWait  = 45 * time.Second // AutoAR gives Google 40
)

// signupTools is the tool signup_mail for a worker whose hunt may sign up, and nothing for
// every other run. It is in no list of tools and bound to no agent: those are ARTEX's.
func (s *Server) signupTools(ctx context.Context) []actool.CoreTool {
	run := agent.RunInfoFrom(ctx)
	if s.autoar == nil || s.autoar.origin == nil || run.TaskID <= 0 || run.IntentID <= 0 {
		return nil
	}
	grant, err := s.m.PG().TaskSignupGrant(run.TaskID)
	if err != nil {
		log.Printf("[autoar] sign-ups of task #%d: %v", run.TaskID, err)
	}
	if grant == "" {
		return nil
	}
	return []actool.CoreTool{wrTool("signup_mail", "Sign up on the target of this task with a mailbox of the operator. "+
		"action=address gives a new e-mail address for one account on `host`, which has to be in scope; a task gets at most 5. "+
		"action=mails shows the newest mails sent to that `address`, each with its text and its links: the confirmation link or the code is in there. "+
		"A mail can take some minutes, so wait and look again. A link with out_of_scope is on a host you cannot reach: ask the operator with ask_operator to open it from the mailbox. "+
		"Ask too when the form refuses the address or no mail comes."+mcpUntrustedNote,
		objSchema(map[string]any{
			"action":  map[string]any{"type": "string", "enum": []string{"address", "mails"}},
			"host":    strParam("Required for address: the host the sign-up is on, e.g. app.example.com."),
			"address": strParam("Required for mails: an address this tool gave you."),
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Action  string `json:"action"`
				Host    string `json:"host"`
				Address string `json:"address"`
			}
			if json.Unmarshal(in, &req) != nil || req.Action != "address" && req.Action != "mails" {
				return actool.Errorf("signup_mail action must be address or mails"), nil
			}
			var out json.RawMessage
			err := s.autoar.callAutoAR(ctx, signupWait, http.MethodPost, signupsPath+"/"+req.Action,
				map[string]any{"grant": grant, "task": run.TaskID, "host": req.Host, "address": req.Address}, &out)
			if err != nil {
				return actool.Errorf("signup_mail: " + err.Error()), nil
			}
			return actool.Text(string(out)), nil // as AutoAR wrote it: jsonResult makes \u0026 of the & in a link
		})}
}
