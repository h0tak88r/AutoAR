package hunt

// The gated, capped LIVE adapter for the sensitive gmail_create_account
// capability: it provisions the HANDFUL of test accounts (attacker / victim /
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
//     AUTOAR_HUNT_ALLOW_SENSITIVE=1 (the same global unlock CheckCapability uses
//     for every sensitive capability).
//  2. CAPABILITY — gmail_create_account must be attached+enabled as a connector
//     on the run and have a live adapter (CheckCapability).
//  3. PER-RUN OPERATOR APPROVAL — the operator must explicitly approve THIS run
//     for provisioning (ApproveProvisioning); the env flag alone is not enough.
//  4. IN SCOPE — the target host must be in scope for a program.
//  5. HARD CAP — at most MaxTestAccountsPerRun (5) accounts per target/run; the
//     6th request is rejected before any signup is attempted. This cap is what
//     keeps it "a handful, not mass flooding."
//
// And it never defeats a bot challenge: if signup hits a CAPTCHA / bot-challenge
// the driver STOPS and the adapter returns a "needs operator" state (the operator
// clears the challenge by hand, then resumes). No automated CAPTCHA solving or
// bypass anywhere.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/aiagent"
	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// MaxTestAccountsPerRun is the hard cap: at most this many test accounts may be
// provisioned per target/run. It is deliberately small — a two-account IDOR test
// needs attacker + victim, a privilege test adds an admin; five leaves headroom
// without ever becoming bulk creation.
const MaxTestAccountsPerRun = 5

// ProvisionSource tags the test_accounts rows this adapter creates, so the cap
// count can tell them apart from accounts added by hand or by another run.
const ProvisionSource = "hunt-provision"

// provisionApprovalInput is the reserved run-input name that records a run's
// explicit per-run operator approval to provision accounts.
const provisionApprovalInput = "provision_approval"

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
// failed ("disabled" | "capability" | "approval" | "scope" | "cap") so callers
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
// run's enabled Gmail / temp-number connector for email / OTP verification. The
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
	// Max overrides the hard cap; <= 0 → MaxTestAccountsPerRun.
	Max int
}

func (p *Provisioner) max() int {
	if p.Max > 0 {
		return p.Max
	}
	return MaxTestAccountsPerRun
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

// ProvisionRequest asks the adapter to provision ONE test account for a run.
type ProvisionRequest struct {
	RunID    string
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

// Provision provisions ONE test account for a run, enforcing every hard gate in
// order (disabled → capability → approval → scope → cap) before it drives any
// signup, so the 6th request for a target/run is rejected without a signup
// attempt. A gate refusal is a *GateError; a CAPTCHA pause is a non-error
// ProvisionResult with Status=ProvisionNeedsOperator.
func (p *Provisioner) Provision(ctx context.Context, req ProvisionRequest) (*ProvisionResult, error) {
	runID := strings.TrimSpace(req.RunID)
	if runID == "" {
		return nil, errors.New("provision: run id is required")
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

	// Gate 2: the gmail_create_account connector must be attached+enabled on the
	// run and have a live adapter (it now does).
	if d := CheckCapability(runID, CapGmailCreateAcct); !d.Allowed {
		return nil, gateErr("capability", d.Reason)
	}

	// Gate 3: explicit per-run operator approval. The env flag is the global
	// unlock; this is the deliberate per-run yes.
	approved, _, err := ProvisioningApproval(runID)
	if err != nil {
		return nil, err
	}
	if !approved {
		return nil, gateErr("approval", "run "+runID+" has no operator approval to provision test accounts — approve the run first")
	}

	// Gate 4: the target host must be in scope.
	if ok, reason := p.inScope()(host); !ok {
		if reason == "" {
			reason = host + " is not in scope"
		}
		return nil, gateErr("scope", reason)
	}

	// Gate 5: the hard cap. Checked BEFORE any signup, so the 6th request is
	// rejected outright — this is what keeps it a handful, not mass flooding.
	count, err := db.CountProvisionedTestAccounts(host, runID, ProvisionSource)
	if err != nil {
		return nil, err
	}
	if count >= p.max() {
		return nil, gateErr("cap", fmt.Sprintf("hard cap reached: %d test account(s) already provisioned for %s on this run (max %d — a handful, not mass creation)", count, host, p.max()))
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
		Source: ProvisionSource, Session: runID, Agent: ProvisionSource,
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

// GateState reports, for the admin control surface, where a run stands against
// every gate and how much of the cap budget is left. It never drives a signup.
type GateState struct {
	RunID       string `json:"run_id"`
	Host        string `json:"host,omitempty"`
	EnvUnlocked bool   `json:"env_unlocked"`      // AUTOAR_HUNT_ALLOW_SENSITIVE=1
	Connector   bool   `json:"connector_enabled"` // gmail_create_account attached+enabled+live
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

// Status computes the gate state for a run (and optional target host). Host
// defaults to the run's own target. It reads only — it provisions nothing.
func (p *Provisioner) Status(runID, host string) (*GateState, error) {
	runID = strings.TrimSpace(runID)
	if runID == "" {
		return nil, errors.New("provision: run id is required")
	}
	run, err := db.GetRun(runID)
	if err != nil {
		return nil, err
	}
	if run == nil {
		return nil, fmt.Errorf("provision: run %q not found", runID)
	}
	if host = db.HostOf(host); host == "" {
		host = db.HostOf(run.Target)
	}
	if host == "" {
		host = strings.TrimSpace(run.Target)
	}
	st := &GateState{RunID: runID, Host: host, Cap: p.max()}
	st.EnvUnlocked = strings.TrimSpace(envLookup(AllowSensitiveEnv)) == "1"
	st.Connector = CheckCapability(runID, CapGmailCreateAcct).Allowed
	approved, by, err := ProvisioningApproval(runID)
	if err != nil {
		return nil, err
	}
	st.Approved, st.ApprovedBy = approved, by
	st.InScope, st.ScopeReason = p.inScope()(host)
	count, err := db.CountProvisionedTestAccounts(host, runID, ProvisionSource)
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
	case !st.Connector:
		st.Blocked = "gmail_create_account is not an enabled connector on this run"
	case !st.Approved:
		st.Blocked = "no per-run operator approval"
	case !st.InScope:
		st.Blocked = firstNonEmpty(st.ScopeReason, host+" is not in scope")
	case st.Remaining <= 0:
		st.Blocked = fmt.Sprintf("hard cap reached (%d/%d)", count, st.Cap)
	default:
		st.Ready = true
	}
	return st, nil
}

// ── per-run operator approval (stored as a reserved run-input note) ──────────

// ApproveProvisioning records a run's explicit per-run operator approval to
// provision test accounts. It replaces any prior approval so the record is
// single and current.
func ApproveProvisioning(runID, approver, note string) error {
	runID = strings.TrimSpace(runID)
	if runID == "" {
		return errors.New("provision: run id is required")
	}
	if run, err := db.GetRun(runID); err != nil {
		return err
	} else if run == nil {
		return fmt.Errorf("provision: run %q not found", runID)
	}
	if err := clearProvisioningApproval(runID); err != nil {
		return err
	}
	detail := strings.TrimSpace(approver)
	if n := strings.TrimSpace(note); n != "" {
		detail = strings.TrimSpace(detail + " — " + n)
	}
	if detail == "" {
		detail = "operator"
	}
	_, err := db.AddRunInput(db.HuntRunInput{RunID: runID, Kind: db.InputNote, Name: provisionApprovalInput, Detail: detail, Enabled: true})
	return err
}

// RevokeProvisioning withdraws a run's provisioning approval.
func RevokeProvisioning(runID string) error { return clearProvisioningApproval(runID) }

func clearProvisioningApproval(runID string) error {
	ins, err := db.ListRunInputs(runID, db.InputNote)
	if err != nil {
		return err
	}
	for _, in := range ins {
		if in.Name == provisionApprovalInput {
			if err := db.DeleteRunInput(in.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// ProvisioningApproval reports whether a run is approved for provisioning and by
// whom.
func ProvisioningApproval(runID string) (approved bool, by string, err error) {
	ins, err := db.ListRunInputs(strings.TrimSpace(runID), db.InputNote)
	if err != nil {
		return false, "", err
	}
	for _, in := range ins {
		if in.Name == provisionApprovalInput && in.Enabled {
			return true, in.Detail, nil
		}
	}
	return false, "", nil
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
// tool belt (browser + the connected Gmail / temp-number connector), the same
// way the hunt worker runs its checks. It is the live execution adapter.
type defaultSignupDriver struct{}

const signupSystem = `You are the TEST-ACCOUNT PROVISIONER for an authorized, scope-bound bug-bounty Hunt Run. The operator has approved creating a HANDFUL of test accounts on this in-scope target through its OWN normal signup flow, to enable IDOR / account-takeover / identity tests. Create EXACTLY ONE account this turn.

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
