package hunt

import (
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func TestCapabilityCatalog(t *testing.T) {
	if _, ok := CapabilityByID("BROWSER"); !ok {
		t.Error("lookup should be case-insensitive")
	}
	gca, _ := CapabilityByID(CapGmailCreateAcct)
	if !gca.Sensitive {
		t.Error("gmail_create_account must be marked sensitive")
	}
	if !gca.Live {
		t.Error("gmail_create_account must now be live (it has a gated+capped provisioning adapter)")
	}
	tn, _ := CapabilityByID(CapTempNumber)
	if !tn.Sensitive || tn.Live {
		t.Error("temp_number must be sensitive and not live")
	}
	br, _ := CapabilityByID(CapBrowser)
	if br.Sensitive || !br.Live {
		t.Error("browser must be non-sensitive and live")
	}
}

func enableConnector(t *testing.T, runID, name string) {
	t.Helper()
	in, err := db.AddRunInput(db.HuntRunInput{RunID: runID, Kind: db.InputConnector, Name: name, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	_ = in
}

func TestCheckCapabilityGate(t *testing.T) {
	newTestDB(t)
	run, _ := db.CreateRun(db.HuntRun{Target: "app.example.com"})

	// Unknown capability.
	if d := CheckCapability(run.ID, "nope"); d.Allowed {
		t.Error("unknown capability should be denied")
	}
	// Not attached → denied.
	if d := CheckCapability(run.ID, CapBrowser); d.Allowed {
		t.Error("browser not attached should be denied")
	}

	// Safe + live + enabled → allowed.
	enableConnector(t, run.ID, CapBrowser)
	if d := CheckCapability(run.ID, CapBrowser); !d.Allowed {
		t.Errorf("enabled browser should be allowed, got %q", d.Reason)
	}

	// Enabled but no live adapter (gmail_read) → denied with the adapter reason.
	enableConnector(t, run.ID, CapGmailRead)
	if d := CheckCapability(run.ID, CapGmailRead); d.Allowed || !strings.Contains(d.Reason, "no execution adapter") {
		t.Errorf("gmail_read should be denied for no adapter, got allowed=%v reason=%q", d.Allowed, d.Reason)
	}

	// Sensitive, enabled, env NOT set → denied for the sensitive unlock.
	enableConnector(t, run.ID, CapGmailCreateAcct)
	enableConnector(t, run.ID, CapTempNumber)
	envLookup = func(string) string { return "" }
	if d := CheckCapability(run.ID, CapGmailCreateAcct); d.Allowed || !strings.Contains(d.Reason, "operator approval") {
		t.Errorf("sensitive cap without the env unlock should be denied, got allowed=%v reason=%q", d.Allowed, d.Reason)
	}

	// Env set now. gmail_create_account has a live adapter (provision.go), so the
	// capability gate allows it — the provisioning layer applies the extra
	// per-run approval / in-scope / cap gates on top (see provision_test.go).
	envLookup = func(k string) string {
		if k == AllowSensitiveEnv {
			return "1"
		}
		return ""
	}
	t.Cleanup(func() { envLookup = defaultEnvLookup })
	if d := CheckCapability(run.ID, CapGmailCreateAcct); !d.Allowed {
		t.Errorf("gmail_create_account with env unlock + enabled connector should be allowed (live adapter), got %q", d.Reason)
	}

	// temp_number is still sensitive with NO live adapter: with the env unlock and
	// the connector enabled it must still be denied for the missing adapter
	// (defence in depth — the unlock alone never spends money).
	if d := CheckCapability(run.ID, CapTempNumber); d.Allowed || !strings.Contains(d.Reason, "no execution adapter") {
		t.Errorf("temp_number with env unlock but no adapter must still be denied, got allowed=%v reason=%q", d.Allowed, d.Reason)
	}
}
