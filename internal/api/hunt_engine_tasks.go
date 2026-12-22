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
	huntTaskOptions
	Name           string           `json:"name"`
	Description    string           `json:"description"`
	Goal           string           `json:"goal"`
	Platform       string           `json:"platform"`
	Handle         string           `json:"handle"`
	Targets        []string         `json:"targets"`
	Instructions   string           `json:"instructions"`
	InterceptRules []huntRule       `json:"intercept_rules"` // besides the program's own
	TestAccountIDs []int64          `json:"test_account_ids"`
	Credentials    []huntCredential `json:"credentials"` // test accounts typed by hand
	Workers        int              `json:"workers"`
	TimeoutMinutes int              `json:"timeout_minutes"` // or timeout_seconds
	Blind          bool             `json:"blind"`           // the agents are not told what AutoAR already found or tested
	// Limits are what the agents must not do, one per entry. nil = huntLimits.
	Limits []string `json:"limits"`
}

// huntTask is the engine's create request (createTaskReq in artex/server/server.go).
type huntTask struct {
	huntTaskOptions
	Name        string           `json:"name"`
	Description string           `json:"description"`
	Goal        string           `json:"goal"`
	Workers     int              `json:"workers,omitempty"`
	Identity    *huntIdentity    `json:"identity,omitempty"` // the engine puts it on every request
	Rules       []huntRule       `json:"intercept_rules"`
	Constraints []huntConstraint `json:"constraints"`
	Scope       []huntGrant      `json:"scope"` // never null: the engine would look for a host in the goal
	Credentials []huntCredential `json:"credentials"`
	StartedBy   string           `json:"started_by"`
	StartedRole string           `json:"started_by_role"`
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

// huntLimits are the limits of a bug bounty hunt, as the New hunt form offers them.
// They become entries of the task's forbidden operations, so each one names what is
// forbidden.
var huntLimits = []string{
	"Denial of service, load tests, or anything else that can slow down or break the target.",
	"Guessing or spraying passwords of other people's accounts.",
	"Bulk sign-ups, social engineering, and contact with the target's staff or users.",
	"Changing or deleting anything that does not belong to this hunt's own test accounts.",
	"Reading on when another person's data shows up. Record the least that proves it and stop there.",
}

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
	in.Description, in.Goal, in.Instructions = strings.TrimSpace(in.Description), strings.TrimSpace(in.Goal), strings.TrimSpace(in.Instructions)
	if in.Limits == nil {
		in.Limits = huntLimits
	}
	if in.TargetGate == nil {
		in.TargetGate = new(true)
	}
	if in.TimeoutMinutes != 0 {
		in.TimeoutSeconds = in.TimeoutMinutes * 60
	}
	switch {
	case strings.TrimSpace(in.Platform) == "" || strings.TrimSpace(in.Handle) == "":
		return "", huntRefuse(http.StatusBadRequest, "Choose a program first.")
	case max(len(in.Description), len(in.Goal), len(in.Instructions)) > huntTextMax:
		return "", huntRefuse(http.StatusBadRequest, "The description, the goal and the instructions can each have at most %d characters.", huntTextMax)
	case len(strings.Join(in.Limits, "")) > huntTextMax:
		return "", huntRefuse(http.StatusBadRequest, "The limits can have at most %d characters.", huntTextMax)
	case len(in.Targets) > huntTargetsMax:
		return "", huntRefuse(http.StatusBadRequest, "Choose at most %d targets, or none for everything in scope.", huntTargetsMax)
	case in.TimeoutSeconds < 0 || in.TimeoutSeconds > huntTimeoutMax*60:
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
	if herr := p.checkTyped(in.InterceptRules, in.Credentials); herr != nil {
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
	about := fmt.Sprintf("Bug bounty hunt on %s (%s), started from AutoAR.", p.Name, p.label())
	if in.Description != "" {
		about += "\n\n" + in.Description
	}
	body := huntTask{
		huntTaskOptions: in.huntTaskOptions,
		Name:            firstNonEmptyStr(in.Name, "Hunt "+p.Name),
		Description:     about + known.brief(in.Blind),
		Goal:            huntGoal(p, in.Goal, targets, said, elsewhere),
		Workers:         in.Workers,
		Rules:           append(rules, in.InterceptRules...),
		// With the call, not after it: the first agents start at once.
		Constraints: p.constraints(in, identity, words, known.Reported),
		Scope:       append([]huntGrant{}, grants...),
		Credentials: append(huntCredentials(accounts), in.Credentials...),
		StartedBy:   user,
		StartedRole: role,
	}
	if !identity.empty() {
		body.Identity = &identity
	}

	// Not the request's context: a closed browser must not leave half a task.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), huntCreateBudget)
	defer cancel()
	if err := huntMakeReady(ctx, cl); err != nil {
		return "", huntEngineFailure("The hunt was not started, because the hunt engine could not be set up", err, true)
	}
	if herr := p.checkWithEngine(in.huntTaskOptions, func(path string, out any) error {
		return cl.JSONAs(ctx, user, role, http.MethodGet, path, nil, out)
	}); herr != nil {
		return "", herr
	}
	var made struct {
		ID string `json:"id"`
	}
	if err := cl.JSONAs(ctx, user, role, http.MethodPost, "/api/tasks", body, &made); err != nil {
		// The engine's reason helps, unless it repeats a password it was sent.
		repeats := slices.ContainsFunc(body.Credentials, func(c huntCredential) bool { return c.Password != "" && strings.Contains(err.Error(), c.Password) })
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
func huntCredentials(accounts []*db.TargetTestAccount) []huntCredential {
	out := make([]huntCredential, 0, len(accounts))
	for _, a := range accounts {
		note := "Test account, role " + a.Role
		if a.LoginURL != "" {
			note += ", sign in at " + a.LoginURL
		}
		if a.Note != "" {
			note += ". " + a.Note
		}
		out = append(out, huntCredential{Domain: a.Host, Username: a.Login, Password: a.Secret, Note: note})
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

// huntGoal is the goal the engine plans from. The engine refuses one that names no
// target or has fewer than 80 characters, so the sentence about the targets is long
// enough for the shortest goal. said is what the program adds in words, elsewhere what
// it lists and no request of a hunt reaches.
func huntGoal(p *huntProgram, goal string, targets, said, elsewhere []string) string {
	if goal == "" {
		goal = "Find security bugs with real, demonstrated impact that the program would accept."
	}
	goal += "\n\nTargets of " + p.Name + " to test, all of them in the scope of its bug bounty program: " + huntJoin(targets, 40) + "."
	if len(said) > 0 {
		goal += "\nThe program adds in its own words: " + strings.Join(said[:min(len(said), 10)], "; ") + "."
	}
	if len(elsewhere) > 0 {
		goal += "\nThe program also lists these, which this hunt cannot test: " + huntJoin(elsewhere, 20) + "."
	}
	return goal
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

// constraints are the program's scope, exclusions and policy, the limits, what is
// already reported and the user's instructions, as the engine's operation
// constraints. The engine shows them to its agents in two lists, "Allowed
// operations" and "Forbidden operations".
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
	list("allow", "Authorized target scope: ", assets)
	list("deny", "Out of scope, never send traffic to: ", huntAssetNames(p.Out))
	list("deny", "Scope details: ", words)
	for _, l := range in.Limits {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, huntConstraint{"deny", l})
		}
	}
	list("deny", "From the program's policy (quoted, follow its limits): ", p.Notes)
	if !identity.empty() {
		out = append(out, huntConstraint{"allow", "Every request already carries what the program asks for, there is nothing to add: " + identity.words() + "."})
	}
	list("deny", "Already reported, do not report again: ", reported)
	if in.Instructions != "" {
		out = append(out, huntConstraint{"allow", "Instructions from the operator: " + in.Instructions})
	}
	return out
}
