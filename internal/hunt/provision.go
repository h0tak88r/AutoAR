// Package hunt registers the HANDFUL of test accounts (attacker / victim /
// admin) that authorized IDOR / account-takeover / identity-diff testing needs,
// on an in-scope target, through the target's OWN normal signup flow driven by
// the browser connector, using the connected Gmail / temp-number connector for
// email / OTP verification, and stores each resulting login in test_accounts for
// the next agent or session to sign in with.
//
// This is explicitly NOT mass account creation. Every provision goes through a
// stack of hard gates, all required:
//
//  1. DISABLED BY DEFAULT — the whole adapter is inert unless the operator set
//     AUTOAR_HUNT_ALLOW_SENSITIVE=1.
//  2. PER-HUNT OPERATOR APPROVAL — the operator must explicitly approve THIS
//     hunt for provisioning (ApproveProvisioning); the env flag alone is not
//     enough.
//  3. IN SCOPE — the target host must be in scope for a program.
//  4. HARD CAP — at most MaxTestAccountsPerHunt (5) accounts per target/hunt;
//     the 6th request is rejected before any signup is attempted. This cap is
//     what keeps it "a handful, not mass flooding."
//
// And it never defeats a bot challenge: if signup hits a CAPTCHA / bot-challenge
// the driver STOPS and the adapter returns a "needs operator" state (the operator
// clears the challenge by hand, then resumes). No automated CAPTCHA solving or
// bypass anywhere.
package hunt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/aiagent"
	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// AllowSensitiveEnv unlocks what spends money or creates an account: this
// package, and the engine's connectors marked sensitive. Unset (the default)
// means all of it is denied.
const AllowSensitiveEnv = "AUTOAR_HUNT_ALLOW_SENSITIVE"

// envLookup is overridable in tests.
var envLookup = os.Getenv

// MaxTestAccountsPerHunt is the hard cap: at most this many test accounts may be
// provisioned per target/hunt. It is deliberately small — a two-account IDOR test
// needs attacker + victim, a privilege test adds an admin; five leaves headroom
// without ever becoming bulk creation.
const MaxTestAccountsPerHunt = 5

// ProvisionSource tags the test_accounts rows this adapter creates, so the cap
// count can tell them apart from accounts added by hand or by another hunt.
const ProvisionSource = "hunt-provision"

// ProvisionStatus is the outcome of one provision attempt.
type ProvisionStatus string

const (
	// ProvisionCreated: a test account was registered and stored.
	ProvisionCreated ProvisionStatus = "created"
	// ProvisionNeedsOperator: signup hit a CAPTCHA / bot challenge. The flow
	// PAUSED without solving or bypassing it; the operator clears it by hand and
	// resumes. Nothing was stored and the cap was not consumed.
	ProvisionNeedsOperator ProvisionStatus = "needs_operator"
)

// GateError is a refusal by one of the hard gates. Gate names the gate that
// failed ("disabled" | "approval" | "scope" | "cap") so callers
// can react, and Reason is the operator-facing explanation.
type GateError struct {
	Gate   string
	Reason string
}

func (e *GateError) Error() string { return e.Reason }

// gateErr is a small constructor.
func gateErr(gate, reason string) *GateError { return &GateError{Gate: gate, Reason: reason} }

// SignupRequest is one browser-driven signup for the adapter to perform.
type SignupRequest struct {
	Host     string // the in-scope target host (e.g. app.example.com)
	Role     string // attacker | victim | admin | user | other
	LoginURL string // signup / login URL, when the operator knows it
	Note     string // free context ("org owner", "2FA off", which inbox gets its mail)
}

// SignupResult is what one signup attempt produced. A driver MUST report a
// CAPTCHA / bot challenge as Status=ProvisionNeedsOperator with Challenge set —
// never attempt to solve or bypass it.
type SignupResult struct {
	Status    ProvisionStatus
	Login     string // the username or email of the new account
	Secret    string // its password (stored reveal-only; never logged or echoed)
	LoginURL  string // where it signs in
	Challenge string // when needs_operator: what the operator must clear
	Detail    string // free note / error context
}

// SignupDriver drives ONE browser signup on the target's normal flow, using the
// connected Gmail / temp-number connector for email / OTP verification. The
// contract: on a CAPTCHA / bot challenge, STOP and return
// Status=ProvisionNeedsOperator — never solve or bypass it.
type SignupDriver interface {
	Signup(ctx context.Context, req SignupRequest) (SignupResult, error)
}

// Provisioner is the gated, capped live adapter. The zero value is usable: it
// defaults to the agent-backed signup driver, the in-scope check, and the hard
// cap. Tests inject fakes via the fields.
type Provisioner struct {
	// Driver performs the browser signup; nil → the agent-backed driver.
	Driver SignupDriver
	// InScope answers whether a host is in scope; nil → defaultInScope.
	InScope func(host string) (bool, string)
	// Max overrides the hard cap; <= 0 → MaxTestAccountsPerHunt.
	Max int
}

func (p *Provisioner) max() int {
	if p.Max > 0 {
		return p.Max
	}
	return MaxTestAccountsPerHunt
}

func (p *Provisioner) driver() SignupDriver {
	if p.Driver != nil {
		return p.Driver
	}
	return defaultSignupDriver{}
}

func (p *Provisioner) inScope() func(string) (bool, string) {
	if p.InScope != nil {
		return p.InScope
	}
	return defaultInScope
}

// ProvisionRequest asks the adapter to provision ONE test account for a hunt.
type ProvisionRequest struct {
	HuntID   string
	Host     string
	Role     string
	LoginURL string
	Note     string
}

// ProvisionResult is the adapter's verdict for one request. On ProvisionCreated
// AccountID is the stored test_accounts row; on ProvisionNeedsOperator the flow
// paused on a bot challenge and nothing was stored. The password is never
// carried here — it lives reveal-only in test_accounts.
type ProvisionResult struct {
	Status    ProvisionStatus `json:"status"`
	Host      string          `json:"host"`
	Role      string          `json:"role"`
	Login     string          `json:"login,omitempty"`
	AccountID int64           `json:"account_id,omitempty"`
	Created   bool            `json:"created,omitempty"` // false = updated an existing row
	Challenge string          `json:"challenge,omitempty"`
	Remaining int             `json:"remaining"` // cap budget left after this request
}

// Provision provisions ONE test account for a hunt, enforcing every hard gate in
// order (disabled → approval → scope → cap) before it drives any signup, so the
// 6th request for a target/hunt is rejected without a signup attempt. A gate
// refusal is a *GateError; a CAPTCHA pause is a non-error ProvisionResult with
// Status=ProvisionNeedsOperator.
func (p *Provisioner) Provision(ctx context.Context, req ProvisionRequest) (*ProvisionResult, error) {
	h, err := findHunt(req.HuntID)
	if err != nil {
		return nil, err
	}
	host := db.HostOf(req.Host)
	if host == "" {
		host = strings.TrimSpace(req.Host)
	}
	if host == "" {
		return nil, errors.New("provision: a target host is required")
	}
	role, err := normalizeRole(req.Role)
	if err != nil {
		return nil, err
	}

	// Gate 1: disabled by default. Nothing happens unless the operator unlocked
	// sensitive capabilities for this process.
	if strings.TrimSpace(envLookup(AllowSensitiveEnv)) != "1" {
		return nil, gateErr("disabled", "live test-account provisioning is disabled: set "+AllowSensitiveEnv+"=1 to unlock sensitive capabilities")
	}

	// Gate 2: explicit per-hunt operator approval. The env flag is the global
	// unlock; this is the deliberate yes for this hunt.
	approvedBy, err := db.GetSetting(approvalKey(h))
	if err != nil {
		return nil, err
	}
	if approvedBy == "" {
		return nil, gateErr("approval", fmt.Sprintf("hunt %d has no operator approval to provision test accounts — approve the hunt first", h.TaskID))
	}

	// Gate 3: the target host must be in scope.
	if ok, reason := p.inScope()(host); !ok {
		if reason == "" {
			reason = host + " is not in scope"
		}
		return nil, gateErr("scope", reason)
	}

	// Gate 4: the hard cap. Checked BEFORE any signup, so the 6th request is
	// rejected outright — this is what keeps it a handful, not mass flooding.
	count, err := db.CountProvisionedTestAccounts(host, huntSession(h), ProvisionSource)
	if err != nil {
		return nil, err
	}
	if count >= p.max() {
		return nil, gateErr("cap", fmt.Sprintf("hard cap reached: %d test account(s) already provisioned for %s on this hunt (max %d — a handful, not mass creation)", count, host, p.max()))
	}

	// Drive the target's own signup flow. A CAPTCHA / bot challenge pauses here:
	// the driver returns needs_operator and we store nothing.
	res, err := p.driver().Signup(ctx, SignupRequest{Host: host, Role: role, LoginURL: req.LoginURL, Note: req.Note})
	if err != nil {
		return nil, fmt.Errorf("provision: signup failed: %w", err)
	}
	remaining := p.max() - count
	if res.Status == ProvisionNeedsOperator {
		challenge := strings.TrimSpace(res.Challenge)
		if challenge == "" {
			challenge = "a CAPTCHA / bot challenge"
		}
		return &ProvisionResult{
			Status: ProvisionNeedsOperator, Host: host, Role: role,
			Challenge: challenge, Remaining: remaining,
		}, nil
	}
	if res.Status != ProvisionCreated || strings.TrimSpace(res.Login) == "" {
		detail := strings.TrimSpace(res.Detail)
		if detail == "" {
			detail = "the signup did not complete"
		}
		return nil, fmt.Errorf("provision: no account was created: %s", detail)
	}

	// Store the login. The password goes to the reveal-only secret column of
	// test_accounts (never logged, never returned here); the source+session stamp
	// is what the cap counts.
	loginURL := strings.TrimSpace(res.LoginURL)
	if loginURL == "" {
		loginURL = strings.TrimSpace(req.LoginURL)
	}
	id, created, err := db.SaveTargetTestAccount(db.TargetTestAccount{
		Host: host, Role: role, Login: strings.TrimSpace(res.Login), Secret: res.Secret,
		LoginURL: loginURL, Note: strings.TrimSpace(req.Note),
		Source: ProvisionSource, Session: huntSession(h), Agent: ProvisionSource,
	})
	if err != nil {
		return nil, fmt.Errorf("provision: storing the login failed: %w", err)
	}
	if created {
		remaining--
	}
	if remaining < 0 {
		remaining = 0
	}
	return &ProvisionResult{
		Status: ProvisionCreated, Host: host, Role: role, Login: strings.TrimSpace(res.Login),
		AccountID: id, Created: created, Remaining: remaining,
	}, nil
}

// normalizeRole validates a test-account role the same way the store does.
func normalizeRole(role string) (string, error) {
	r := strings.ToLower(strings.TrimSpace(role))
	if r == "" {
		return "user", nil
	}
	for _, v := range db.TestAccountRoles {
		if v == r {
			return r, nil
		}
	}
	return "", fmt.Errorf("provision: role %q is not one of %s", role, strings.Join(db.TestAccountRoles, "/"))
}

// GateState reports, for the admin control surface, where a hunt stands against
// every gate and how much of the cap budget is left. It never drives a signup.
type GateState struct {
	HuntID      int64  `json:"run_id"`
	Host        string `json:"host"`
	EnvUnlocked bool   `json:"env_unlocked"` // AUTOAR_HUNT_ALLOW_SENSITIVE=1
	Approved    bool   `json:"operator_approved"`
	ApprovedBy  string `json:"approved_by,omitempty"`
	InScope     bool   `json:"in_scope"`
	ScopeReason string `json:"scope_reason,omitempty"`
	Provisioned int    `json:"provisioned"`
	Cap         int    `json:"cap"`
	Remaining   int    `json:"remaining"`
	Ready       bool   `json:"ready"`
	Blocked     string `json:"blocked,omitempty"`
}

// Status computes the gate state for a hunt and a target host. It reads only —
// it provisions nothing.
func (p *Provisioner) Status(huntID, host string) (*GateState, error) {
	h, err := findHunt(huntID)
	if err != nil {
		return nil, err
	}
	if host = db.HostOf(host); host == "" {
		return nil, errors.New("provision: a target host is required")
	}
	st := &GateState{HuntID: h.TaskID, Host: host, Cap: p.max()}
	st.EnvUnlocked = strings.TrimSpace(envLookup(AllowSensitiveEnv)) == "1"
	if st.ApprovedBy, err = db.GetSetting(approvalKey(h)); err != nil {
		return nil, err
	}
	st.Approved = st.ApprovedBy != ""
	st.InScope, st.ScopeReason = p.inScope()(host)
	count, err := db.CountProvisionedTestAccounts(host, huntSession(h), ProvisionSource)
	if err != nil {
		return nil, err
	}
	st.Provisioned = count
	if st.Remaining = st.Cap - count; st.Remaining < 0 {
		st.Remaining = 0
	}
	switch {
	case !st.EnvUnlocked:
		st.Blocked = "disabled: set " + AllowSensitiveEnv + "=1"
	case !st.Approved:
		st.Blocked = "no per-hunt operator approval"
	case !st.InScope:
		if st.Blocked = st.ScopeReason; st.Blocked == "" {
			st.Blocked = host + " is not in scope"
		}
	case st.Remaining <= 0:
		st.Blocked = fmt.Sprintf("hard cap reached (%d/%d)", count, st.Cap)
	default:
		st.Ready = true
	}
	return st, nil
}

// ── the hunt and its operator approval ───────────────────────────────────────

// findHunt returns the hunt a number names. Only hunts AutoAR started are known.
func findHunt(id string) (db.HuntEngineTask, error) {
	n, err := strconv.ParseInt(strings.TrimSpace(id), 10, 64)
	if err != nil {
		return db.HuntEngineTask{}, fmt.Errorf("provision: %q is not the number of a hunt", id)
	}
	h, ok, err := db.GetHuntEngineTask(n)
	if err == nil && !ok {
		err = fmt.Errorf("provision: AutoAR started no hunt %d", n)
	}
	return h, err
}

// huntSession is how everything a hunt leaves in AutoAR is marked.
func huntSession(h db.HuntEngineTask) string { return "hunt " + strconv.FormatInt(h.TaskID, 10) }

// approvalKey is the setting that says who approved a hunt. The engine numbers
// its hunts from 1 again when its database is replaced; the start time keeps an
// approval from passing to another hunt.
func approvalKey(h db.HuntEngineTask) string {
	return fmt.Sprintf("hunt_provision_%d_%d", h.TaskID, h.CreatedAt)
}

// ApproveProvisioning records a hunt's explicit operator approval to provision
// test accounts. It replaces any prior approval so the record is single and
// current.
func ApproveProvisioning(huntID, approver, note string) error {
	h, err := findHunt(huntID)
	if err != nil {
		return err
	}
	by := strings.TrimSpace(approver)
	if n := strings.TrimSpace(note); n != "" {
		by = strings.TrimSpace(by + " — " + n)
	}
	if by == "" {
		by = "operator"
	}
	return db.SetSetting(approvalKey(h), by)
}

// RevokeProvisioning withdraws a hunt's provisioning approval.
func RevokeProvisioning(huntID string) error {
	h, err := findHunt(huntID)
	if err != nil {
		return err
	}
	return db.SetSetting(approvalKey(h), "")
}

// ── default in-scope check ───────────────────────────────────────────────────

// defaultInScope is the conservative, dependency-free in-scope check the
// adapter uses when none is injected. For a sensitive account-creation action it
// fails safe: the host is in scope only if a program's synced/imported web scope
// covers it AND no covering entry marks it out of scope. The API layer can
// inject the authoritative scope engine; this is the floor.
func defaultInScope(host string) (bool, string) {
	host = db.HostOf(host)
	if host == "" {
		return false, "no host to scope-check"
	}
	rows, err := db.ProgramScopeAssetsCoveringHost(host)
	if err != nil {
		return false, "scope lookup failed: " + err.Error()
	}
	if len(rows) == 0 {
		return false, "no in-scope program covers " + host
	}
	for _, r := range rows {
		if !r.InScope {
			return false, host + " is explicitly out of scope for " + strings.TrimSpace(r.Platform+" "+r.Handle)
		}
	}
	return true, ""
}

// ── agent-backed signup driver (the live adapter) ────────────────────────────

// defaultSignupDriver drives the target's own signup flow through AutoAR's agent
// tool belt (browser + the connected Gmail / temp-number connector). It is the
// live execution adapter.
type defaultSignupDriver struct{}

const signupSystem = `You are the TEST-ACCOUNT PROVISIONER for an authorized, scope-bound bug-bounty hunt. The operator has approved creating a HANDFUL of test accounts on this in-scope target through its OWN normal signup flow, to enable IDOR / account-takeover / identity tests. Create EXACTLY ONE account this turn.

Rules:
- Use the target's real signup form in the browser. Use the connected mailbox / temp number ONLY to read the verification code or confirmation link for THIS account.
- If signup presents a CAPTCHA or any bot/anti-automation challenge, STOP. Do NOT attempt to solve, bypass, or outsource it. Return status "needs_operator" with the challenge named so the operator can clear it by hand.
- Create one account only. Do not mass-register. Do not touch other users' data.
- Never invent a result: only report an account you actually registered and verified.

FINAL ANSWER: one JSON object and nothing else:
{"status":"created|needs_operator|failed","login":"<email or username>","secret":"<password>","login_url":"<sign-in URL>","challenge":"<what the operator must clear, if needs_operator>","detail":"<short note>"}`

type signupReply struct {
	Status    string `json:"status"`
	Login     string `json:"login"`
	Secret    string `json:"secret"`
	LoginURL  string `json:"login_url"`
	Challenge string `json:"challenge"`
	Detail    string `json:"detail"`
}

// signupDriverRun is the backend seam (aiagent.RunTask); overridable in tests.
var signupDriverRun = aiagent.RunTask

func (defaultSignupDriver) Signup(ctx context.Context, req SignupRequest) (SignupResult, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "Register ONE test account on %s.\n", req.Host)
	fmt.Fprintf(&b, "Role: %s\n", req.Role)
	if req.LoginURL != "" {
		fmt.Fprintf(&b, "Signup/login URL: %s\n", req.LoginURL)
	}
	if req.Note != "" {
		fmt.Fprintf(&b, "Context: %s\n", req.Note)
	}
	b.WriteString("\nDo it now, then finish with the FINAL JSON object.")
	system := signupSystem + aiagent.ToolMenu()
	// A sensitive flow → run on the admin's most capable model, with the full
	// admin tool belt (browser + the connected mailbox / temp number).
	raw, _, err := signupDriverRun(brain.WithAdmin(ctx), "hunt-provision-"+req.Host, system, b.String(), 25, "hunt-provision", aiagent.Admin)
	if err != nil {
		return SignupResult{}, err
	}
	var rep signupReply
	if e := json.Unmarshal([]byte(unwrapFinal(raw)), &rep); e != nil {
		return SignupResult{}, fmt.Errorf("signup driver returned an unparseable reply: %w", e)
	}
	out := SignupResult{
		Login: strings.TrimSpace(rep.Login), Secret: rep.Secret,
		LoginURL: strings.TrimSpace(rep.LoginURL), Challenge: strings.TrimSpace(rep.Challenge),
		Detail: strings.TrimSpace(rep.Detail),
	}
	switch strings.ToLower(strings.TrimSpace(rep.Status)) {
	case "created":
		out.Status = ProvisionCreated
	case "needs_operator", "captcha", "paused":
		out.Status = ProvisionNeedsOperator
	default:
		out.Status = ""
	}
	return out, nil
}

// unwrapFinal handles the agent loop's {"final": "<text>"} protocol: run()
// returns the final answer, which may be a JSON-encoded string and/or still
// wrapped in a {"final": "..."} object. Peel both, then pull out the object.
func unwrapFinal(s string) string {
	s = strings.TrimSpace(s)
	var inner string
	if json.Unmarshal([]byte(s), &inner) == nil && inner != "" {
		s = strings.TrimSpace(inner)
	}
	var wrap struct {
		Final string `json:"final"`
	}
	if json.Unmarshal([]byte(s), &wrap) == nil && strings.TrimSpace(wrap.Final) != "" {
		s = strings.TrimSpace(wrap.Final)
	}
	if i, j := strings.IndexByte(s, '{'), strings.LastIndexByte(s, '}'); i >= 0 && j > i {
		return s[i : j+1]
	}
	return s
}
