package hunt

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/aiagent"
	"github.com/h0tak88r/AutoAR/internal/db"
)

func newTestDB(t *testing.T) {
	t.Helper()
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(t.TempDir(), "hunt.db"))
	t.Setenv("AUTOAR_SILENT", "true")
	db.SetDB(nil)
	if err := db.Init(); err != nil {
		t.Fatal(err)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Close()
		db.SetDB(nil)
	})
}

// fakeDriver is an injectable SignupDriver: it never touches a browser. It
// returns a configured outcome and counts how many times it was called, so a
// test can assert the cap gate rejects the 6th request BEFORE a signup attempt.
type fakeDriver struct {
	status ProvisionStatus
	err    error
	calls  int
	seq    int
}

func (f *fakeDriver) Signup(_ context.Context, req SignupRequest) (SignupResult, error) {
	f.calls++
	if f.err != nil {
		return SignupResult{}, f.err
	}
	switch f.status {
	case ProvisionCreated:
		f.seq++
		return SignupResult{
			Status: ProvisionCreated,
			Login:  fmt.Sprintf("acct%d@t.example", f.seq),
			Secret: fmt.Sprintf("secret-%d", f.seq),
			// a real signup URL the driver observed
			LoginURL: "https://" + req.Host + "/login",
		}, nil
	case ProvisionNeedsOperator:
		return SignupResult{Status: ProvisionNeedsOperator, Challenge: "hCaptcha on the signup form"}, nil
	default:
		return SignupResult{Status: f.status}, nil
	}
}

// allowSensitive flips the AUTOAR_HUNT_ALLOW_SENSITIVE unlock the gate reads,
// restoring the real lookup afterwards.
func allowSensitive(t *testing.T, on bool) {
	t.Helper()
	prev := envLookup
	envLookup = func(k string) string {
		if on && k == AllowSensitiveEnv {
			return "1"
		}
		return ""
	}
	t.Cleanup(func() { envLookup = prev })
}

// newHunt records hunt 7, as AutoAR does when it starts one.
func newHunt(t *testing.T) string {
	t.Helper()
	if err := db.SaveHuntEngineTask(db.HuntEngineTask{TaskID: 7, Platform: "h1", Handle: "acme"}); err != nil {
		t.Fatal(err)
	}
	return "7"
}

// approvedHunt is a hunt with operator approval granted — every gate except the
// one under test.
func approvedHunt(t *testing.T) string {
	t.Helper()
	id := newHunt(t)
	if err := ApproveProvisioning(id, "tester", "unit test"); err != nil {
		t.Fatal(err)
	}
	return id
}

// inScopeAlways / inScopeNever are scope seams for tests.
func inScopeAlways(string) (bool, string) { return true, "" }
func inScopeNever(string) (bool, string)  { return false, "out of scope (test)" }

func gateOf(t *testing.T, err error) string {
	t.Helper()
	var ge *GateError
	if !errors.As(err, &ge) {
		t.Fatalf("expected a *GateError, got %v", err)
	}
	return ge.Gate
}

// Gate 1: disabled by default — with no AUTOAR_HUNT_ALLOW_SENSITIVE the adapter
// refuses and never drives a signup.
func TestProvisionDisabledByDefault(t *testing.T) {
	newTestDB(t)
	allowSensitive(t, false)
	id := approvedHunt(t)
	drv := &fakeDriver{status: ProvisionCreated}
	p := &Provisioner{Driver: drv, InScope: inScopeAlways}

	_, err := p.Provision(context.Background(), ProvisionRequest{HuntID: id, Host: "app.example.com", Role: "attacker"})
	if g := gateOf(t, err); g != "disabled" {
		t.Fatalf("want gate=disabled, got %q (err=%v)", g, err)
	}
	if drv.calls != 0 {
		t.Fatalf("driver must not run when disabled; calls=%d", drv.calls)
	}
}

// Gate 2: explicit per-hunt operator approval is required.
func TestProvisionRequiresApproval(t *testing.T) {
	newTestDB(t)
	allowSensitive(t, true)
	id := newHunt(t) // deliberately NOT approved
	drv := &fakeDriver{status: ProvisionCreated}
	p := &Provisioner{Driver: drv, InScope: inScopeAlways}

	_, err := p.Provision(context.Background(), ProvisionRequest{HuntID: id, Host: "app.example.com", Role: "attacker"})
	if g := gateOf(t, err); g != "approval" {
		t.Fatalf("want gate=approval, got %q (err=%v)", g, err)
	}
	if drv.calls != 0 {
		t.Fatalf("driver must not run without approval; calls=%d", drv.calls)
	}
}

// Gate 3: the target must be in scope.
func TestProvisionRequiresInScope(t *testing.T) {
	newTestDB(t)
	allowSensitive(t, true)
	id := approvedHunt(t)
	drv := &fakeDriver{status: ProvisionCreated}
	p := &Provisioner{Driver: drv, InScope: inScopeNever}

	_, err := p.Provision(context.Background(), ProvisionRequest{HuntID: id, Host: "app.example.com", Role: "attacker"})
	if g := gateOf(t, err); g != "scope" {
		t.Fatalf("want gate=scope, got %q (err=%v)", g, err)
	}
	if drv.calls != 0 {
		t.Fatalf("driver must not run when out of scope; calls=%d", drv.calls)
	}
}

// Gate 4: the hard cap — the 6th request for a target/hunt is rejected, before a
// signup is attempted. This is what keeps it "a handful, not mass creation."
func TestProvisionCapEnforced(t *testing.T) {
	newTestDB(t)
	allowSensitive(t, true)
	id := approvedHunt(t)
	drv := &fakeDriver{status: ProvisionCreated}
	p := &Provisioner{Driver: drv, InScope: inScopeAlways}

	for i := 0; i < MaxTestAccountsPerHunt; i++ {
		res, err := p.Provision(context.Background(), ProvisionRequest{HuntID: id, Host: "app.example.com", Role: "attacker"})
		if err != nil {
			t.Fatalf("provision %d should succeed: %v", i+1, err)
		}
		if res.Status != ProvisionCreated {
			t.Fatalf("provision %d: want created, got %q", i+1, res.Status)
		}
	}
	// 6th request → rejected by the cap.
	_, err := p.Provision(context.Background(), ProvisionRequest{HuntID: id, Host: "app.example.com", Role: "attacker"})
	if g := gateOf(t, err); g != "cap" {
		t.Fatalf("want gate=cap on the 6th, got %q (err=%v)", g, err)
	}
	if drv.calls != MaxTestAccountsPerHunt {
		t.Fatalf("driver must run exactly %d times (6th rejected before signup); calls=%d", MaxTestAccountsPerHunt, drv.calls)
	}
	n, err := db.CountProvisionedTestAccounts("app.example.com", "hunt "+id, ProvisionSource)
	if err != nil {
		t.Fatal(err)
	}
	if n != MaxTestAccountsPerHunt {
		t.Fatalf("want %d provisioned accounts stored, got %d", MaxTestAccountsPerHunt, n)
	}
}

// A CAPTCHA / bot challenge PAUSES: the adapter surfaces needs_operator, solves
// nothing, stores nothing, and does not consume the cap budget.
func TestProvisionCaptchaPauses(t *testing.T) {
	newTestDB(t)
	allowSensitive(t, true)
	id := approvedHunt(t)
	drv := &fakeDriver{status: ProvisionNeedsOperator}
	p := &Provisioner{Driver: drv, InScope: inScopeAlways}

	res, err := p.Provision(context.Background(), ProvisionRequest{HuntID: id, Host: "app.example.com", Role: "attacker"})
	if err != nil {
		t.Fatalf("a CAPTCHA pause is not an error: %v", err)
	}
	if res.Status != ProvisionNeedsOperator {
		t.Fatalf("want needs_operator, got %q", res.Status)
	}
	if res.Challenge == "" {
		t.Error("needs_operator must name the challenge for the operator to clear")
	}
	if res.AccountID != 0 {
		t.Error("a paused signup must not store an account")
	}
	// Nothing stored, cap not consumed.
	n, err := db.CountProvisionedTestAccounts("app.example.com", "hunt "+id, ProvisionSource)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("a CAPTCHA pause must store nothing and consume no budget; count=%d", n)
	}
	_, total, err := db.ListTargetTestAccounts(db.TestAccountFilter{Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if total != 0 {
		t.Fatalf("no test account should exist after a pause; total=%d", total)
	}
}

// A successful provision stores the login in test_accounts (password reveal-only
// and never echoed in the result), stamped so the cap can count it.
func TestProvisionStoresLoginInTestAccounts(t *testing.T) {
	newTestDB(t)
	allowSensitive(t, true)
	id := approvedHunt(t)
	drv := &fakeDriver{status: ProvisionCreated}
	p := &Provisioner{Driver: drv, InScope: inScopeAlways}

	res, err := p.Provision(context.Background(), ProvisionRequest{
		HuntID: id, Host: "app.example.com", Role: "victim", Note: "org owner",
	})
	if err != nil {
		t.Fatalf("provision: %v", err)
	}
	if res.Status != ProvisionCreated || res.AccountID == 0 {
		t.Fatalf("want created with an account id, got %+v", res)
	}

	a, err := db.GetTargetTestAccount(res.AccountID)
	if err != nil {
		t.Fatal(err)
	}
	if a.Login != "acct1@t.example" {
		t.Errorf("stored login mismatch: %q", a.Login)
	}
	if a.Secret != "secret-1" {
		t.Errorf("password must be stored (reveal-only), got %q", a.Secret)
	}
	if a.Role != "victim" {
		t.Errorf("role not stored: %q", a.Role)
	}
	if a.Host != "app.example.com" {
		t.Errorf("host not stored: %q", a.Host)
	}
	if a.Source != ProvisionSource || a.Session != "hunt "+id {
		t.Errorf("row must be stamped source=%q session=%q, got source=%q session=%q", ProvisionSource, "hunt "+id, a.Source, a.Session)
	}
	if a.LoginURL == "" {
		t.Error("login_url should be stored")
	}
	// The password must never be echoed back in the provision result. The result
	// type has no secret field — this asserts the login is present but is a
	// reminder that the secret stays in the reveal-only store.
	if res.Login != a.Login {
		t.Errorf("result login %q != stored login %q", res.Login, a.Login)
	}
}

// Approval is granted, replaced and withdrawn per hunt.
func TestProvisioningApproval(t *testing.T) {
	newTestDB(t)
	id := newHunt(t)
	by := func() string {
		t.Helper()
		st, err := (&Provisioner{InScope: inScopeAlways}).Status(id, "app.example.com")
		if err != nil {
			t.Fatal(err)
		}
		if st.Approved != (st.ApprovedBy != "") {
			t.Fatalf("approved and approved_by disagree: %+v", st)
		}
		return st.ApprovedBy
	}
	if got := by(); got != "" {
		t.Fatalf("a new hunt must not be approved, is by %q", got)
	}
	for _, step := range []struct{ who, note, want string }{{"alice", "idor test", "alice — idor test"}, {"bob", "", "bob"}, {"", "", "operator"}} {
		if err := ApproveProvisioning(id, step.who, step.note); err != nil {
			t.Fatal(err)
		}
		if got := by(); got != step.want {
			t.Fatalf("approved by %q, want %q", got, step.want)
		}
	}
	if err := RevokeProvisioning(id); err != nil {
		t.Fatal(err)
	}
	if got := by(); got != "" {
		t.Fatalf("approval should be withdrawn after revoke, is by %q", got)
	}

	// Only a hunt AutoAR started can be approved, and a number the engine uses
	// again does not bring its approval along.
	for _, unknown := range []string{"8", "run_18f2", ""} {
		if err := ApproveProvisioning(unknown, "x", ""); err == nil {
			t.Errorf("approving hunt %q should fail", unknown)
		}
	}
	if approvalKey(db.HuntEngineTask{TaskID: 7, CreatedAt: 1}) == approvalKey(db.HuntEngineTask{TaskID: 7, CreatedAt: 2}) {
		t.Error("a later hunt with the same number shares the approval")
	}
}

// Status reports the gate ladder for a hunt without provisioning anything.
func TestProvisionerStatus(t *testing.T) {
	newTestDB(t)
	allowSensitive(t, true)
	id := approvedHunt(t)
	p := &Provisioner{Driver: &fakeDriver{status: ProvisionCreated}, InScope: inScopeAlways}

	st, err := p.Status(id, "app.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !st.EnvUnlocked || !st.Approved || !st.InScope {
		t.Fatalf("all gates should be satisfied: %+v", st)
	}
	if st.Cap != MaxTestAccountsPerHunt || st.Remaining != MaxTestAccountsPerHunt || st.Provisioned != 0 {
		t.Fatalf("cap budget wrong: %+v", st)
	}
	if !st.Ready || st.Blocked != "" {
		t.Fatalf("status should be ready: %+v", st)
	}
	if _, err := p.Status(id, ""); err == nil {
		t.Error("status needs a host")
	}

	// Revoke approval → not ready, blocked on approval.
	if err := RevokeProvisioning(id); err != nil {
		t.Fatal(err)
	}
	st, err = p.Status(id, "app.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if st.Ready || st.Approved {
		t.Fatalf("status should not be ready after revoke: %+v", st)
	}
	if st.Blocked == "" {
		t.Error("status should name the blocking gate")
	}
}

// The agent's last answer comes back bare, fenced, or wrapped once or twice.
func TestSignupReplyIsRead(t *testing.T) {
	prev := signupDriverRun
	t.Cleanup(func() { signupDriverRun = prev })
	const obj = `{"status":"created","login":"a@t.example","secret":"s"}`
	for _, raw := range []string{obj, "```json\n" + obj + "\n```", `{"final":` + fmt.Sprintf("%q", obj) + `}`, fmt.Sprintf("%q", `{"final":`+fmt.Sprintf("%q", obj)+`}`)} {
		signupDriverRun = func(context.Context, string, string, string, int, string, aiagent.Caller) (string, []aiagent.LogEntry, error) {
			return raw, nil, nil
		}
		res, err := defaultSignupDriver{}.Signup(context.Background(), SignupRequest{Host: "app.example.com", Role: "attacker"})
		if err != nil || res.Status != ProvisionCreated || res.Login != "a@t.example" || res.Secret != "s" {
			t.Errorf("%s: %+v, %v", raw, res, err)
		}
	}
}
