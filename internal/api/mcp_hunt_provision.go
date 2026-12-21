package api

// MCP tool provision_accounts: the admin-only control surface for the gated,
// capped LIVE test-account provisioning adapter (internal/hunt/provision.go). It
// lets the operator grant the explicit per-run approval the adapter requires,
// read where a run stands against every gate, and run ONE bounded provision at a
// time. It is deliberately admin-gated: it creates identities on a live target.
//
// This surface never solves a CAPTCHA and never raises the cap — it only drives
// the adapter, which enforces disabled-by-default, per-run approval, in-scope and
// the hard cap of 5 per target/run, and pauses (never bypasses) on a bot
// challenge.

import (
	"context"
	"errors"
	"fmt"

	"github.com/h0tak88r/AutoAR/internal/hunt"
)

// provisionScopeCheck is the authoritative in-scope check the live adapter uses
// over MCP: the same scope verdict scope_check reports. Only a definite "in" is
// allowed to proceed — paused, out and unknown all block.
func provisionScopeCheck(host string) (bool, string) {
	sc := triageScopeFor(host)
	prog := ""
	if sc.Program != "" {
		prog = " (" + sc.Program + ")"
	}
	switch sc.Status {
	case "in":
		return true, ""
	case "out":
		return false, host + " is out of scope" + prog
	case "paused":
		return false, "the program covering " + host + " is paused/closed" + prog
	default:
		return false, "no in-scope program covers " + host
	}
}

// huntProvisioner builds the live adapter wired to the authoritative scope
// check. It is a var so tests can swap in a Provisioner with a fake signup
// driver (no browser) to exercise the approve/status/run surface.
var huntProvisioner = func() *hunt.Provisioner {
	return &hunt.Provisioner{InScope: provisionScopeCheck}
}

func mcpProvisionStatus(args map[string]any) map[string]any {
	runID := argStr(args, "run_id")
	if runID == "" {
		return mcpErr(fmt.Errorf("run_id is required"))
	}
	st, err := huntProvisioner().Status(runID, argStr(args, "host"))
	if err != nil {
		return mcpErr(err)
	}
	return mcpText(mcpJSON(st))
}

func mcpProvisionApprove(args map[string]any) map[string]any {
	runID := argStr(args, "run_id")
	if runID == "" {
		return mcpErr(fmt.Errorf("run_id is required"))
	}
	approver := firstNonEmptyStr(argStr(args, "approver"), "mcp-operator")
	if err := hunt.ApproveProvisioning(runID, approver, argStr(args, "note")); err != nil {
		return mcpErr(err)
	}
	mcpAudit("hunt.provision.approve", runID, approver)
	return mcpText(fmt.Sprintf("approved run %s for live test-account provisioning (hard cap %d per target/run; still disabled unless %s=1). Check gates with action=status, then action=run.",
		runID, hunt.MaxTestAccountsPerRun, hunt.AllowSensitiveEnv))
}

func mcpProvisionRevoke(args map[string]any) map[string]any {
	runID := argStr(args, "run_id")
	if runID == "" {
		return mcpErr(fmt.Errorf("run_id is required"))
	}
	if err := hunt.RevokeProvisioning(runID); err != nil {
		return mcpErr(err)
	}
	mcpAudit("hunt.provision.revoke", runID, "")
	return mcpText("withdrew provisioning approval for run " + runID)
}

func mcpProvisionRun(args map[string]any) map[string]any {
	runID := argStr(args, "run_id")
	host := argStr(args, "host")
	if runID == "" || host == "" {
		return mcpErr(fmt.Errorf("run_id and host are required"))
	}
	res, err := huntProvisioner().Provision(context.Background(), hunt.ProvisionRequest{
		RunID: runID, Host: host, Role: argStr(args, "role"),
		LoginURL: argStr(args, "login_url"), Note: argStr(args, "note"),
	})
	if err != nil {
		var ge *hunt.GateError
		if errors.As(err, &ge) {
			return mcpErr(fmt.Errorf("refused by the %s gate: %s", ge.Gate, ge.Reason))
		}
		return mcpErr(err)
	}
	if res.Status == hunt.ProvisionNeedsOperator {
		mcpAudit("hunt.provision.pause", res.Host+"/"+res.Role, "needs operator — bot challenge")
		return mcpText(fmt.Sprintf("PAUSED — needs operator: signup on %s hit %s. Solve it by hand (this adapter never does), then run action=run again. Nothing was created; %d of %d budget remains.",
			res.Host, res.Challenge, res.Remaining, hunt.MaxTestAccountsPerRun))
	}
	// Audit the identity, never the password.
	mcpAudit("hunt.provision.create", res.Host+"/"+res.Role+"/"+res.Login, "stored in test_accounts")
	verb := "provisioned"
	if !res.Created {
		verb = "updated"
	}
	return mcpText(fmt.Sprintf("%s test account #%d: %s (role %s) on %s — stored in test_accounts, password reveal-only. %d of %d budget remains for this target/run.",
		verb, res.AccountID, res.Login, res.Role, res.Host, res.Remaining, hunt.MaxTestAccountsPerRun))
}
