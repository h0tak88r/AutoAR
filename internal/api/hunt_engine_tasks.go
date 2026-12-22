package api

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// Creating an engine task for a program: every target is checked against the
// program first, and the task is removed again when a later step fails.

const (
	huntTargetsMax   = 200
	huntGrantsMax    = 400
	huntAccountsMax  = 20
	huntWorkersMax   = 20
	huntTimeoutMax   = 7 * 24 * 60 // minutes
	huntNameMax      = 200
	huntTextMax      = 20000
	huntCreateBudget = 90 * time.Second
	// huntPagePrefix is AutoAR's own page that shows an engine page.
	huntPagePrefix = "/hunts"
)

// huntTaskPath is the engine page of a task.
func huntTaskPath(id string) string {
	return "/function/tasks/detail/?id=" + url.QueryEscape(id)
}

type huntTaskInput struct {
	Name           string   `json:"name"`
	Goal           string   `json:"goal"`
	Platform       string   `json:"platform"`
	Handle         string   `json:"handle"`
	Targets        []string `json:"targets"`
	Instructions   string   `json:"instructions"`
	TestAccountIDs []int64  `json:"test_account_ids"`
	Workers        int      `json:"workers"`
	TimeoutMinutes int      `json:"timeout_minutes"`
	Blind          bool     `json:"blind"` // the agents are not told what AutoAR already found or tested
}

// huntError is a refusal or failure with the HTTP status to answer. Its text is
// shown to the user, so it never holds the engine's address or a secret.
type huntError struct {
	Status  int
	Message string
}

func (e *huntError) Error() string { return e.Message }

func huntRefuse(status int, format string, a ...any) *huntError {
	return &huntError{Status: status, Message: fmt.Sprintf(format, a...)}
}

// huntRules is what no hunt may do. The engine's own hunting rules, which every
// agent's prompt carries, say the rest: here it would only cost tokens twice.
const huntRules = "Denial of service or load tests, guessing or spraying passwords, bulk sign-ups, social engineering, " +
	"contact with the target's staff or users, reading or changing other people's data, and using an out-of-scope host to reach an in-scope one."

// createHuntTask checks the request against the program and creates the task.
// user and role are the AutoAR user who starts it.
func createHuntTask(ctx context.Context, user, role string, in huntTaskInput) (string, *huntError) {
	cl, err := huntengine.NewClient()
	if err != nil {
		if errors.Is(err, huntengine.ErrOff) {
			return "", huntRefuse(http.StatusServiceUnavailable, "The hunt engine is not set up.")
		}
		return "", huntRefuse(http.StatusServiceUnavailable, "The hunt engine is set up wrongly. Check its URL and secret in AutoAR's environment.")
	}
	in.Name = clipRunes(strings.Join(strings.Fields(in.Name), " "), huntNameMax)
	in.Goal, in.Instructions = strings.TrimSpace(in.Goal), strings.TrimSpace(in.Instructions)
	switch {
	case strings.TrimSpace(in.Platform) == "" || strings.TrimSpace(in.Handle) == "":
		return "", huntRefuse(http.StatusBadRequest, "Choose a program first.")
	case len(in.Goal) > huntTextMax || len(in.Instructions) > huntTextMax:
		return "", huntRefuse(http.StatusBadRequest, "The goal and the instructions can each have at most %d characters.", huntTextMax)
	case len(in.Targets) > huntTargetsMax:
		return "", huntRefuse(http.StatusBadRequest, "Choose at most %d targets, or none for everything in scope.", huntTargetsMax)
	case in.TimeoutMinutes < 0 || in.TimeoutMinutes > huntTimeoutMax:
		return "", huntRefuse(http.StatusBadRequest, "The time limit must be between 0 (none) and %d minutes.", huntTimeoutMax)
	case in.Workers < 0 || in.Workers > huntWorkersMax:
		return "", huntRefuse(http.StatusBadRequest, "Workers must be between 1 and %d.", huntWorkersMax)
	case len(in.TestAccountIDs) > 0 && role != roleAdmin:
		return "", huntRefuse(http.StatusForbidden, "Only the admin can add test accounts to a hunt.")
	case len(in.TestAccountIDs) > huntAccountsMax:
		return "", huntRefuse(http.StatusBadRequest, "Choose at most %d test accounts.", huntAccountsMax)
	}

	p, err := loadHuntProgram(in.Platform, in.Handle)
	if errors.Is(err, errHuntNoProgram) {
		return "", huntRefuse(http.StatusNotFound, "AutoAR does not know the program %s %s.", clipRunes(in.Platform, 40), clipRunes(in.Handle, 130))
	}
	if err != nil {
		log.Printf("[hunt-engine] read scope of %s %s: %v", in.Platform, in.Handle, err)
		return "", huntRefuse(http.StatusInternalServerError, "The program's scope could not be read, so nothing was started.")
	}
	if p.Inactive != "" {
		return "", huntRefuse(http.StatusConflict, "%s is %s right now, so it cannot be hunted.", p.Name, p.Inactive)
	}
	targets, herr := p.checkTargets(in.Targets)
	if herr != nil {
		return "", herr
	}
	accounts, herr := p.testAccounts(in.TestAccountIDs)
	if herr != nil {
		return "", herr
	}
	identity, missing := p.identity(in.Instructions)
	if len(missing) > 0 {
		return "", huntRefuse(http.StatusConflict, "%s wants every request to carry \"%s\", and AutoAR does not know what to fill in. Write the finished line in the instructions, or save your username with your platform account in Settings.",
			p.Name, clipRunes(strings.Join(missing, "\", \""), 300))
	}
	targets, said, elsewhere := p.reachable(targets)

	known := p.known(targets)
	if in.Blind {
		known.Reported, known.Clean, known.Open = nil, nil, nil
	}
	rules, grants, words := p.engineScope()
	if len(grants) > huntGrantsMax {
		// The rest is still allowed, the operator approves its first request.
		grants = grants[:huntGrantsMax]
	}
	body := map[string]any{
		"name":            firstNonEmptyStr(in.Name, "Hunt "+p.Name),
		"description":     p.description(targets) + known.brief(p.id.Handle, in.Blind),
		"goal":            huntGoal(p, in.Goal, targets, said, elsewhere),
		"timeout_seconds": in.TimeoutMinutes * 60,
		"target_gate":     true,  // hosts outside the scope below wait for an approval
		"turbo":           false, // and nobody approves them automatically
		"intercept_rules": rules,
		// With the call, not after it: the first agents start at once.
		"constraints":     p.constraints(in, identity, words, known.Reported),
		"scope":           grants,
		"credentials":     huntCredentials(accounts),
		"started_by":      user,
		"started_by_role": role,
	}
	if in.Workers > 0 {
		body["workers"] = in.Workers
	}
	if !identity.empty() {
		body["identity"] = identity // the engine puts it on every request
	}

	// Not the request's context: a closed browser must not leave half a task.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), huntCreateBudget)
	defer cancel()
	if err := huntMakeReady(ctx, cl); err != nil {
		return "", huntEngineFailure("The hunt was not started, because the hunt engine could not be set up", err, true)
	}
	if id := huntBrainstormPin(); id > 0 { // known only after the setup
		body["llm_profile_ids"] = []int64{id}
	}
	var made struct {
		ID string `json:"id"`
	}
	if err := cl.JSONAs(ctx, user, role, http.MethodPost, "/api/tasks", body, &made); err != nil {
		// The engine's reason helps, unless it repeats a password it was sent.
		repeats := slices.ContainsFunc(accounts, func(a *db.TargetTestAccount) bool { return a.Secret != "" && strings.Contains(err.Error(), a.Secret) })
		return "", huntEngineFailure("The hunt was not started", err, !repeats)
	}
	if n, err := strconv.ParseInt(made.ID, 10, 64); err != nil || n <= 0 {
		return "", huntRefuse(http.StatusBadGateway, "The hunt was not started: the hunt engine's answer had no task number.")
	}
	// Brainstorming is off for a new task. The engine bounds it: one short model
	// call every 5 minutes while there is new activity, at most 48 a day.
	if err := cl.JSON(ctx, http.MethodPut, "/api/tasks/"+url.PathEscape(made.ID)+"/dreamer/settings",
		map[string]any{"enabled": true, "revision": "0"}, nil); err != nil {
		log.Printf("[hunt-engine] task %s runs without brainstorming: %v", made.ID, err)
	}
	id, _ := strconv.ParseInt(made.ID, 10, 64)
	if err := db.SaveHuntEngineTask(db.HuntEngineTask{TaskID: id, Platform: p.id.Platform, Handle: p.id.Handle, StartedBy: user}); err != nil {
		log.Printf("[hunt-engine] remember program of task %s: %v", made.ID, err)
	}
	for _, a := range accounts {
		auditActor(user, "hunt.engine.test_account", testAccountAuditTarget(a), "hunt "+made.ID)
	}
	auditActor(user, "hunt.engine.create", made.ID, p.id.Platform+" "+p.id.Handle)
	huntStatusReset()
	return made.ID, nil
}

// huntCredentials are the test accounts as the engine's agents get them.
func huntCredentials(accounts []*db.TargetTestAccount) []map[string]string {
	out := make([]map[string]string, 0, len(accounts))
	for _, a := range accounts {
		note := "Test account, role " + a.Role
		if a.LoginURL != "" {
			note += ", sign in at " + a.LoginURL
		}
		if a.Note != "" {
			note += ". " + a.Note
		}
		out = append(out, map[string]string{"domain": a.Host, "username": a.Login, "password": a.Secret, "note": note})
	}
	return out
}

// huntEngineFailure words an engine error for the user. detail passes on the
// engine's own reason for a refused request.
func huntEngineFailure(what string, err error, detail bool) *huntError {
	var ae *huntengine.APIError
	if !errors.As(err, &ae) {
		// The error text holds the engine's address: it goes nowhere.
		return huntRefuse(http.StatusBadGateway, "%s: the hunt engine does not answer.", what)
	}
	switch {
	case ae.Status == http.StatusUnauthorized || ae.Status == http.StatusForbidden:
		return huntRefuse(http.StatusBadGateway, "%s: the hunt engine refused AutoAR's sign-in.", what)
	case ae.Status >= 400 && ae.Status < 500 && detail:
		st := http.StatusBadRequest
		if ae.Status == http.StatusConflict || ae.Status == http.StatusNotFound {
			st = ae.Status
		}
		return huntRefuse(st, "%s: %s", what, clipRunes(ae.Message, 300))
	case ae.Status == http.StatusServiceUnavailable && detail:
		// No hunt can start now, for example while traffic capture is off.
		return huntRefuse(ae.Status, "%s: %s", what, clipRunes(ae.Message, 400))
	}
	return huntRefuse(http.StatusBadGateway, "%s: the hunt engine had an error.", what)
}

// checkTargets returns the targets to name in the goal: the given ones once every
// one of them is in scope, else everything in scope.
func (p *huntProgram) checkTargets(given []string) ([]string, *huntError) {
	var out []string
	for _, t := range given {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		if len(t) > 500 || strings.ContainsAny(t, "\r\n\t") {
			return nil, huntRefuse(http.StatusBadRequest, "%s is not a valid target.", clipRunes(strings.Join(strings.Fields(t), " "), 100))
		}
		switch p.verdict(t) {
		case "in":
			out = appendUniqueStr(out, t)
		case "out":
			return nil, huntRefuse(http.StatusBadRequest, "%s is out of scope for %s.", t, p.Name)
		default:
			return nil, huntRefuse(http.StatusBadRequest, "%s is not in the scope of %s.", t, p.Name)
		}
	}
	if len(out) > 0 {
		return out, nil
	}
	for _, a := range p.allowed() {
		out = appendUniqueStr(out, a)
	}
	if len(out) == 0 {
		return nil, huntRefuse(http.StatusBadRequest, "AutoAR has no in-scope assets for %s, so there is nothing to hunt.", p.Name)
	}
	return out, nil
}

// testAccounts loads the chosen accounts. Each must be on a host the program has
// in scope: its password is about to be used there.
func (p *huntProgram) testAccounts(ids []int64) ([]*db.TargetTestAccount, *huntError) {
	var out []*db.TargetTestAccount
	seen := map[int64]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		a, err := db.GetTargetTestAccount(id)
		if errors.Is(err, db.ErrTestAccountNotFound) {
			return nil, huntRefuse(http.StatusBadRequest, "Test account %d does not exist.", id)
		}
		if err != nil {
			log.Printf("[hunt-engine] read test account %d: %v", id, err)
			return nil, huntRefuse(http.StatusInternalServerError, "Test account %d could not be read.", id)
		}
		if a.Program != "" && !strings.EqualFold(a.Program, p.id.Handle) && !strings.EqualFold(a.Program, p.Name) {
			return nil, huntRefuse(http.StatusBadRequest, "Test account %d belongs to another program.", id)
		}
		if p.verdict(a.Host) != "in" {
			return nil, huntRefuse(http.StatusBadRequest, "Test account %d is for %s, which is not in the scope of %s.", id, a.Host, p.Name)
		}
		if a.Secret == "" {
			return nil, huntRefuse(http.StatusBadRequest, "Test account %d has no password saved.", id)
		}
		out = append(out, a)
	}
	return out, nil
}

func (p *huntProgram) label() string { return p.id.Platform + " " + p.id.Handle }

func (p *huntProgram) description(targets []string) string {
	return fmt.Sprintf("Bug bounty hunt on %s (%s), started from AutoAR. Test only what the program has in scope: %s.",
		p.Name, p.label(), huntJoin(targets, 40))
}

// huntGoal is the goal the engine plans from. It always names the targets, which
// the engine requires. said is what the program adds in words, elsewhere what it
// lists and no request of a hunt reaches.
func huntGoal(p *huntProgram, goal string, targets, said, elsewhere []string) string {
	if goal == "" {
		goal = "Find security bugs with real, demonstrated impact that the program would accept."
	}
	goal += "\n\nTargets of " + p.Name + " to test, all in scope: " + huntJoin(targets, 40) + "."
	if len(said) > 0 {
		goal += "\nThe program adds in its own words: " + strings.Join(said[:min(len(said), 10)], "; ") + "."
	}
	if len(elsewhere) > 0 {
		goal += "\nThe program also lists these, which this hunt cannot test: " + huntJoin(elsewhere, 20) + "."
	}
	return goal + "\nProve each finding with the exact request and response."
}

func huntJoin(list []string, max int) string {
	if len(list) <= max {
		return strings.Join(list, ", ")
	}
	return strings.Join(list[:max], ", ") + fmt.Sprintf(" and %d more", len(list)-max)
}

type huntConstraint struct {
	Kind string `json:"kind"` // allow | deny
	Text string `json:"text"`
}

// constraints are the program's scope, exclusions and policy, what is already
// reported, AutoAR's rules and the user's instructions, as the engine's operation
// constraints.
func (p *huntProgram) constraints(in huntTaskInput, identity huntIdentity, words, reported []string) []huntConstraint {
	var out []huntConstraint
	list := func(kind, head string, items []string) {
		text := ""
		for _, it := range items {
			if text != "" && len(text)+len(it) > huntListTextMax {
				out = append(out, huntConstraint{kind, head + text})
				text = ""
			}
			if text != "" {
				text += "; "
			}
			text += it
		}
		if text != "" {
			out = append(out, huntConstraint{kind, head + text})
		}
	}
	assets, _, _ := p.reachable(huntAssetNames(p.In))
	list("allow", "Test only these assets of the program: ", assets)
	list("deny", "Out of scope, never send traffic to: ", huntAssetNames(p.Out))
	list("deny", "Scope details: ", words)
	out = append(out, huntConstraint{"deny", huntRules})
	list("deny", "From the program's policy (quoted, follow its limits): ", p.Notes)
	if !identity.empty() {
		out = append(out, huntConstraint{"allow", "What the program demands of every request is done for you, on commands, browser and tools alike: " +
			identity.words() + ". Leave it out of commands and of the work you hand out: do not add, change or look for it, and do not sleep between requests for it."})
	}
	list("deny", "AutoAR already has these findings. Do not report them again or spend a check on them; routes next to them are worth testing: ", reported)
	if in.Blind {
		out = append(out, huntConstraint{"deny", "Reading AutoAR's coverage, program record or earlier findings: this hunt is blind and works from the target alone."})
	}
	if in.Instructions != "" {
		out = append(out, huntConstraint{"allow", "Instructions from the operator: " + in.Instructions})
	}
	return out
}
