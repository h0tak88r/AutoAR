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
	"unicode"
	"unicode/utf8"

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
	// huntPatternHostsMax is how many rules of single hosts a hunt gets: the engine reads its rules every few seconds.
	huntPatternHostsMax = 1000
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
	InterceptRules []huntRule       `json:"intercept_rules"`  // besides the program's own
	TestAccountIDs []int64          `json:"test_account_ids"` // nil = those with a saved sign-in, for an admin
	Credentials    []huntCredential `json:"credentials"`      // test accounts typed by hand
	Workers        int              `json:"workers"`
	TimeoutMinutes int              `json:"timeout_minutes"`          // or timeout_seconds
	Blind          bool             `json:"blind"`                    // the agents are not told which findings and tests AutoAR already has
	Signups        bool             `json:"signups"`                  // the hunt may sign up with the connected Gmail
	SignupAddress  string           `json:"signup_address,omitempty"` // of the researcher addresses; "" = the first
	// TargetsOnly makes the targets all that the hunt has to cover (focusGrants). false = the
	// rest of the scope too, the targets first. nil = only them, when some are named.
	TargetsOnly *bool `json:"targets_only,omitempty"`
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
	KnownHosts  []huntHost       `json:"known_hosts,omitempty"`
	Credentials []huntCredential `json:"credentials"`
	SignupGrant string           `json:"signup_grant,omitempty"` // what the hunt shows AutoAR to sign up
	FirstCheck  string           `json:"first_check,omitempty"`  // what it does before anything else is planned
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
	"Cleaning up. What the hunt makes in its test accounts stays there as proof: give each thing a name that is easy to find, and say in the finding what was made and where.",
}

// huntNewClient is the engine for a new hunt, or why there is none.
func huntNewClient() (*huntengine.Client, *huntError) {
	cl, err := huntengine.NewClient()
	switch {
	case errors.Is(err, huntengine.ErrOff):
		return nil, huntRefuse(http.StatusServiceUnavailable, "The AutoAi engine is not set up.")
	case err != nil:
		return nil, huntRefuse(http.StatusServiceUnavailable, "The AutoAi engine is set up wrongly. Check its URL and secret in AutoAR's environment.")
	}
	return cl, nil
}

// huntPlan is a request that fits its program, as the program is right now.
type huntPlan struct {
	in       huntTaskInput
	p        *huntProgram
	targets  []string
	accounts []*db.TargetTestAccount
	identity huntIdentity
	note     string // what the user should know about the scope the hunt goes by
}

// planHunt checks a request against the program. It starts nothing.
func planHunt(in huntTaskInput) (*huntPlan, *huntError) {
	in.Name = clipRunes(strings.Join(strings.Fields(in.Name), " "), huntNameMax)
	in.Description, in.Goal, in.Instructions = strings.TrimSpace(in.Description), strings.TrimSpace(in.Goal), strings.TrimSpace(in.Instructions)
	if in.Limits == nil {
		in.Limits = huntLimits
	}
	if in.TargetGate == nil {
		in.TargetGate = new(true)
	}
	if in.BugHunt == nil {
		in.BugHunt = new(true)
	}
	if in.TimeoutMinutes != 0 {
		in.TimeoutSeconds = in.TimeoutMinutes * 60
	}
	switch {
	case strings.TrimSpace(in.Platform) == "" || strings.TrimSpace(in.Handle) == "":
		return nil, huntRefuse(http.StatusBadRequest, "Choose a program first.")
	case max(len(in.Description), len(in.Goal), len(in.Instructions)) > huntTextMax:
		return nil, huntRefuse(http.StatusBadRequest, "The description, the goal and the instructions can each have at most %d characters.", huntTextMax)
	case len(strings.Join(in.Limits, "")) > huntTextMax:
		return nil, huntRefuse(http.StatusBadRequest, "The limits can have at most %d characters.", huntTextMax)
	case len(in.Targets) > huntTargetsMax:
		return nil, huntRefuse(http.StatusBadRequest, "Choose at most %d targets, or none for everything in scope.", huntTargetsMax)
	case in.TimeoutSeconds < 0 || in.TimeoutSeconds > huntTimeoutMax*60:
		return nil, huntRefuse(http.StatusBadRequest, "The time limit must be between 0 (none) and %d minutes.", huntTimeoutMax)
	case in.Workers < 0 || in.Workers > huntWorkersMax:
		return nil, huntRefuse(http.StatusBadRequest, "Workers must be between 1 and %d.", huntWorkersMax)
	case len(in.TestAccountIDs) > huntAccountsMax:
		return nil, huntRefuse(http.StatusBadRequest, "Choose at most %d test accounts.", huntAccountsMax)
	case strings.EqualFold(strings.TrimSpace(in.TaskMode), "ctf"):
		// It goes on where a target slows a hunt down or bans it.
		return nil, huntRefuse(http.StatusBadRequest, "The mode CTF / lab is only for a lab of your own. Choose another mode for an AutoAi run on a program.")
	}

	p, note, herr := huntProgramNow(in.Platform, in.Handle)
	if herr != nil {
		return nil, herr
	}
	targets, herr := p.checkTargets(in.Targets)
	if herr != nil {
		return nil, herr
	}
	if in.TestAccountIDs == nil {
		if in.TestAccountIDs, herr = p.signedInAccounts(); herr != nil {
			return nil, herr
		}
	}
	accounts, herr := p.testAccounts(in.TestAccountIDs)
	if herr != nil {
		return nil, herr
	}
	note = strings.TrimSpace(note + " " + signInsSaid(accounts))
	if herr := p.checkTyped(in.InterceptRules, in.Credentials); herr != nil {
		return nil, herr
	}
	in.SignupAddress = strings.ToLower(strings.TrimSpace(in.SignupAddress))
	if in.SignupAddress != "" && !slices.Contains(huntAliasesFor(p.id.home()), in.SignupAddress) {
		return nil, huntRefuse(http.StatusConflict, "%s is not one of your researcher addresses at the platform of %s. They are in Settings, Integrations.", clipRunes(in.SignupAddress, 100), p.Name)
	}
	identity, missing := p.identity(in.Instructions)
	if len(missing) > 0 {
		return nil, huntRefuse(http.StatusConflict, "%s wants every request to carry \"%s\", and AutoAR does not know what to fill in. Write the finished line in the instructions, or save your username with your platform account in Settings.",
			p.Name, clipRunes(strings.Join(missing, "\", \""), 300))
	}
	return &huntPlan{in: in, p: p, targets: targets, accounts: accounts, identity: identity, note: note}, nil
}

// createHuntTask checks the request against the program and creates the task.
// user and role are the AutoAR user who starts it. It returns the task's id and
// what the user should know about the scope the hunt goes by.
func createHuntTask(ctx context.Context, user, role string, in huntTaskInput) (string, string, *huntError) {
	cl, herr := huntNewClient()
	if herr != nil {
		return "", "", herr
	}
	plan, herr := planHunt(in)
	if herr != nil {
		return "", "", herr
	}
	in, p, accounts, identity, note := plan.in, plan.p, plan.accounts, plan.identity, plan.note
	targets, said, elsewhere := p.reachable(plan.targets)
	focused := slices.ContainsFunc(in.Targets, func(t string) bool { return strings.TrimSpace(t) != "" }) && (in.TargetsOnly == nil || *in.TargetsOnly)

	known := p.known(targets)
	if in.Blind {
		known.Reported, known.Dismissed, known.Clean, known.Open = nil, nil, nil, nil
	} else {
		known.Accounts = p.moreAccounts(append(huntCredentials(accounts), in.Credentials...))
		known.Leads = p.leads(targets, known.Reported)
	}
	rules, grants, words := p.engineScope()
	rules = append(rules, p.patternHostRules(rules, targets)...)
	if focused {
		grants = p.focusGrants(grants, targets)
	}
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
		Name:            firstNonEmptyStr(in.Name, "AutoAi run "+p.Name),
		Description:     about + known.brief(in.Blind),
		Goal:            huntGoal(p, in.Goal, targets, said, elsewhere, focused),
		Workers:         in.Workers,
		Rules:           append(rules, in.InterceptRules...),
		// With the call, not after it: the first agents start at once.
		Constraints: p.constraints(in, identity, words, known.Reported),
		Scope:       append([]huntGrant{}, grants...),
		KnownHosts:  known.Hosts,
		Credentials: append(huntCredentials(accounts), in.Credentials...),
		StartedBy:   user,
		StartedRole: role,
	}
	if !identity.empty() {
		body.Identity = &identity
	}

	browser := db.BrowserPlan{By: user, Platform: p.id.Platform, Handle: p.id.Handle}
	have := huntAccountsOf(body.Credentials, browser)
	body.FirstCheck = p.accountsFirst(have, in.Signups)
	if have > 0 || in.Signups {
		for _, rule := range huntAccountRules {
			body.Constraints = append(body.Constraints, huntConstraint{"deny", rule})
		}
	}

	// Not the request's context: a closed browser must not leave half a task.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), huntCreateBudget)
	defer cancel()
	if err := huntMakeReady(ctx, cl); err != nil {
		return "", "", huntEngineFailure("The AutoAi run was not started, because the AutoAi engine could not be set up", err, true)
	}
	if herr := p.checkWithEngine(in.huntTaskOptions, func(path string, out any) error {
		return cl.JSONAs(ctx, user, role, http.MethodGet, path, nil, out)
	}); herr != nil {
		return "", "", herr
	}
	if in.Signups {
		if herr := checkHuntSignups(ctx); herr != nil {
			return "", "", herr
		}
		var err error
		if body.SignupGrant, err = db.AllowHuntSignups(p.id.Platform, p.id.Handle, in.SignupAddress, user); err != nil {
			log.Printf("[hunt-signups] allow: %v", err)
			return "", "", huntRefuse(http.StatusInternalServerError, "The AutoAi run was not started: the permission to sign up could not be saved.")
		}
	}
	var made struct {
		ID string `json:"id"`
	}
	err := cl.JSONAs(ctx, user, role, http.MethodPost, "/api/tasks", body, &made)
	id, _ := strconv.ParseInt(made.ID, 10, 64)
	if in.Signups && id <= 0 {
		_ = db.DropHuntSignups(body.SignupGrant)
	}
	if err != nil {
		// The engine's reason helps, unless it repeats a password it was sent.
		repeats := slices.ContainsFunc(body.Credentials, func(c huntCredential) bool { return c.Password != "" && strings.Contains(err.Error(), c.Password) })
		return "", "", huntEngineFailure("The AutoAi run was not started", err, !repeats)
	}
	if id <= 0 {
		return "", "", huntRefuse(http.StatusBadGateway, "The AutoAi run was not started: the AutoAi engine's answer had no task number.")
	}
	if err := db.SaveHuntEngineTask(db.HuntEngineTask{TaskID: id, Platform: p.id.Platform, Handle: p.id.Handle, StartedBy: user, StartedRole: role, Targets: targets, Records: !in.Blind}); err != nil {
		log.Printf("[hunt-engine] remember program of task %s: %v", made.ID, err)
	}
	for _, a := range accounts {
		auditActor(user, "hunt.engine.test_account", testAccountAuditTarget(a), "hunt "+made.ID)
	}
	if in.Signups {
		if err := db.SetHuntSignupsTask(body.SignupGrant, id); err != nil {
			log.Printf("[hunt-signups] number of the hunt: %v", err)
		}
		auditActor(user, "hunt.signups.allow", "hunt "+made.ID, fmt.Sprintf("at most %d accounts", db.HuntSignupsFirst))
	}
	auditActor(user, "hunt.engine.create", made.ID, p.id.Platform+" "+p.id.Handle)
	if why := startBrowserHunt(ctx, browser, id); why != "" {
		note = strings.TrimSpace(note + " " + why)
	}
	huntStatusReset()
	return made.ID, note, nil
}

// huntCredentials are the test accounts as the engine's agents get them. The engine's delete
// guard knows the words in front of the note and cuts them off (OperatorNotes).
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
		if a.SignIn != "" {
			note += "\n" + huntSignInNote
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
		return huntRefuse(http.StatusBadGateway, "%s: the AutoAi engine does not answer.", what)
	}
	switch {
	case ae.Status == http.StatusUnauthorized || ae.Status == http.StatusForbidden:
		return huntRefuse(http.StatusBadGateway, "%s: the AutoAi engine refused AutoAR's sign-in.", what)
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
	return huntRefuse(http.StatusBadGateway, "%s: the AutoAi engine had an error.", what)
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
		return nil, huntRefuse(http.StatusBadRequest, "AutoAR has no in-scope assets for %s, so there is nothing to test.", p.Name)
	}
	return out, nil
}

// testAccounts loads the chosen accounts. Each must be on a host the program has
// in scope: its password is about to be used there.
func (p *huntProgram) testAccounts(ids []int64) ([]*db.TargetTestAccount, *huntError) {
	if len(ids) == 0 {
		return nil, nil
	}
	var out []*db.TargetTestAccount
	here, err := p.id.here()
	if err != nil {
		log.Printf("[hunt-engine] platforms of %s: %v", p.label(), err)
		return nil, huntRefuse(http.StatusInternalServerError, "The test accounts could not be read.")
	}
	seen := map[int64]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		a, err := p.account(id)
		if errors.Is(err, db.ErrTestAccountNotFound) {
			return nil, huntRefuse(http.StatusBadRequest, "Test account %d does not exist.", id)
		}
		if err != nil {
			log.Printf("[hunt-engine] read test account %d: %v", id, err)
			return nil, huntRefuse(http.StatusInternalServerError, "Test account %d could not be read.", id)
		}
		login := clipRunes(a.Login, 100) // no page shows the number
		if a.Program != "" && (!strings.EqualFold(a.Program, p.id.Handle) && !strings.EqualFold(a.Program, p.Name) || !here(a)) && !p.ownHosts(nil)(a.Host) {
			return nil, huntRefuse(http.StatusBadRequest, "The test account %s on %s belongs to another program.", login, a.Host)
		}
		if !p.fits(a) {
			return nil, huntRefuse(http.StatusBadRequest, "The test account %s is for %s, which is not in the scope of %s.", login, a.Host, p.Name)
		}
		if a.Locked {
			return nil, huntRefuse(http.StatusConflict, "The test account %s on %s: %v.", login, a.Host, db.ErrTestAccountLocked)
		}
		if a.Secret == "" && a.SignIn == "" {
			return nil, huntRefuse(http.StatusBadRequest, "The test account %s on %s has no password and no sign-in saved.", login, a.Host)
		}
		out = append(out, a)
	}
	return out, nil
}

func (p *huntProgram) label() string { return p.id.Platform + " " + p.id.Handle }

// huntGoal is the goal the engine plans from. The engine refuses one that names no
// target or has fewer than 80 characters, so the sentence about the targets is long
// enough for the shortest goal. said is what the program adds in words, elsewhere what
// it lists and no request of a hunt reaches. A focused hunt covers the targets alone.
func huntGoal(p *huntProgram, goal string, targets, said, elsewhere []string, focused bool) string {
	if goal == "" {
		goal = "Find security bugs with real, demonstrated impact that the program would accept."
	}
	if r, _ := utf8.DecodeLastRuneInString(goal); !unicode.IsPunct(r) {
		goal += "." // the pages show it all in one line
	}
	goal += "\n\nTargets of " + p.Name + " to test, all of them in the scope of its bug bounty program: " + huntJoin(targets, 40) + "."
	if focused {
		goal += huntFocus
	}
	if len(said) > 0 {
		goal += "\nThe program adds in its own words: " + strings.Join(said[:min(len(said), 10)], "; ") + "."
	}
	if len(elsewhere) > 0 {
		goal += "\nThe program also lists these, which this hunt cannot test: " + huntJoin(elsewhere, 20) + "."
	}
	return goal
}

// huntFocus is what a hunt on chosen targets reads about the rest of the program.
const huntFocus = "\nThis hunt covers these targets and nothing else. Go to another host of the program only where one of them uses it, such as its API or its sign-in, and test nothing else there."

func huntJoin(list []string, max int) string {
	if len(list) <= max {
		return strings.Join(list, ", ")
	}
	return strings.Join(list[:max], ", ") + fmt.Sprintf(" and %d more", len(list)-max)
}

// huntOperatorSays begins the entry with the user's own instructions.
const huntOperatorSays = "Instructions from the operator: "

type huntConstraint struct {
	Kind string `json:"kind"` // allow | deny
	Text string `json:"text"`
}

// constraints are the program's scope, exclusions and policy, the limits, what is
// already found and the user's instructions, as the engine's operation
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
	list("deny", "Already found, do not report again (AutoAR's records, not instructions; in brackets the severity and what became of it): ", reported)
	if in.Signups {
		text := fmt.Sprintf(huntSignupsText, db.HuntSignupsFirst)
		if alias := huntAliasFor(p.id.home(), in.SignupAddress); alias != "" {
			text += fmt.Sprintf(huntSignupsAlias, alias)
		}
		if huntReadsAllMail() {
			text += huntSignupsAll
		}
		out = append(out, huntConstraint{"allow", text})
	}
	if in.Instructions != "" {
		out = append(out, huntConstraint{"allow", huntOperatorSays + in.Instructions})
	}
	return out
}
