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
	s.learnSignups(run.TaskID, grant)
	return []actool.CoreTool{wrTool("signup_mail", "Sign up on the target of this task with a mailbox of the operator, and read the mails with its codes and links. "+
		"action=address gives a new e-mail address for one account on `host`, which has to be in scope. A task gets 5 at first, and `left` says how many remain: use the accounts it already has (list_task_credentials) before you make another. When all are used up, the operator can allow more: ask with ask_operator. "+
		"action=mails shows the newest mails sent to an `address`, each with its text and its links: an address this tool gave you, or, when the operator has opened all mail to hunts, any other, such as that of an account you are signed in with. "+
		"action=search, only then or for an address this tool gave you, shows the newest mails with all the words of `query`, or without one simply the newest. left_out counts mails of bounty platforms and Google, and any whose sender cannot be read: those are never shown. did_not_fit counts older mails left out for their length: search for them with more words. "+
		"A mail can take some minutes, so wait and look again. A code often expires after some minutes too, so look right after you asked for it. "+
		"Use codes and links only on the target of this task, for an account of the operator or of this task. "+
		"Look here before you ask the operator for a mailed code or link. "+
		"A link with out_of_scope is on a host you cannot reach: ask for that host once with network_access, if you have that tool. When it stays closed, ask the operator with ask_operator to open the link from the mailbox. "+
		"Ask too when the form refuses the address or no mail comes."+mcpUntrustedNote,
		objSchema(map[string]any{
			"action":  map[string]any{"type": "string", "enum": []string{"address", "mails", "search"}},
			"host":    strParam("Required for address: the host the sign-up is on, e.g. app.example.com."),
			"address": strParam("Required for mails: the address they were sent to."),
			"query":   strParam("For search: plain words of the sender, the subject, an address or the text, e.g. acme code. Operators such as from: do not work."),
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Action  string `json:"action"`
				Host    string `json:"host"`
				Address string `json:"address"`
				Query   string `json:"query"`
			}
			if json.Unmarshal(in, &req) != nil || req.Action != "address" && req.Action != "mails" && req.Action != "search" {
				return actool.Errorf("signup_mail action must be address, mails or search"), nil
			}
			if s.noAccountsHunt(run.TaskID) {
				return actool.Text(noAccountsReply), nil
			}
			var out json.RawMessage
			err := s.autoar.callAutoAR(ctx, signupWait, http.MethodPost, signupsPath+"/"+req.Action,
				map[string]any{"grant": grant, "task": run.TaskID, "host": req.Host, "address": req.Address, "query": req.Query}, &out)
			if err != nil {
				return actool.Errorf("signup_mail: " + err.Error()), nil
			}
			if req.Action == "address" {
				var made struct{ Address string }
				_ = json.Unmarshal(out, &made)
				s.ownSignups(run.TaskID, made.Address)
			}
			return actool.Text(string(out)), nil // as AutoAR wrote it: jsonResult makes \u0026 of the & in a link
		})}
}

// ownSignups tells the delete guard that the accounts with these addresses are the hunt's.
func (s *Server) ownSignups(task int64, addresses ...string) {
	tr := s.m.Traffic()
	if tr == nil {
		return
	}
	for _, a := range addresses {
		if err := tr.AddSignupLogin(task, a); err != nil {
			log.Printf("[autoar] keep a sign-up address of task #%d: %v", task, err)
		}
	}
}

// learnSignups asks AutoAR once for the addresses that the hunt was given before.
func (s *Server) learnSignups(task int64, grant string) {
	if _, done := s.autoar.signupsKnown.LoadOrStore(task, true); done {
		return
	}
	go func() {
		var out struct{ Addresses []string }
		err := s.autoar.callAutoAR(context.Background(), signupWait, http.MethodPost, signupsPath+"/given", map[string]any{"grant": grant, "task": task}, &out)
		if err != nil {
			log.Printf("[autoar] the sign-up addresses of task #%d: %v", task, err)
			s.autoar.signupsKnown.Delete(task)
			return
		}
		s.ownSignups(task, out.Addresses...)
	}()
}
