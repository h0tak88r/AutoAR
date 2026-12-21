package hunt

// The connector capability layer: the catalog of things a Hunt Run worker can be
// granted (browser, HTTP, file ingest, Gmail, temp phone numbers, MCP servers)
// and the gate that decides whether a given run may actually use one.
//
// Safety model (deliberate): a capability existing in the catalog does NOT mean
// a worker can use it. A connector must be (1) attached to the run as an enabled
// connector input, and (2) for a SENSITIVE capability — one that spends money or
// creates an account/identity — additionally unlocked by an operator via the
// AUTOAR_HUNT_ALLOW_SENSITIVE env flag.
//
// ONE sensitive capability now has a live execution adapter: gmail_create_account
// (test-account provisioning), in provision.go. That adapter is itself gated and
// capped beyond this layer — explicit per-run operator approval, an in-scope
// check, and a HARD CAP of 5 accounts per target/run — so it creates the handful
// of attacker/victim/admin logins authorized IDOR/ATO/identity testing needs, and
// never mass accounts. It also pauses (never solves) on a CAPTCHA/bot challenge.
// The remaining sensitive capability (temp_number, which spends money) still has
// NO live adapter: it is parity surface (so the engine knows about it and the UI
// can show it), gated off, pending an explicit, supervised integration. Nothing
// here buys a number.

import (
	"os"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// Capability ids. These double as the connector input Name on a run.
const (
	CapBrowser         = "browser"
	CapHTTP            = "http"
	CapFileIngest      = "file_ingest"
	CapMCP             = "mcp"
	CapGmailRead       = "gmail_read"
	CapGmailCreateAcct = "gmail_create_account"
	CapTempNumber      = "temp_number"
	CapInterceptor     = "interceptor"
	CapChromeExt       = "chrome_extension"
)

// Capability describes one connector the engine can expose to a worker.
type Capability struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	// Sensitive means the capability spends money or creates an account/identity.
	// Sensitive capabilities are gated off by default and have no live adapter in
	// this build.
	Sensitive bool `json:"sensitive"`
	// NeedsSecret means it needs an admin-configured secret/key (set under
	// Settings), not something a member supplies in the onboarding form.
	NeedsSecret bool `json:"needs_secret"`
	// Live reports whether an execution adapter exists yet. Safe connectors are
	// live via the agent's existing tool belt; of the sensitive ones only
	// gmail_create_account is live (provision.go — gated, capped at 5/run).
	Live bool `json:"live"`
}

var capabilities = []Capability{
	{CapBrowser, "Browser", "Drive a browser against the target — navigate, read the page, fill and submit forms.", false, false, true},
	{CapHTTP, "HTTP", "Send crafted HTTP requests to in-scope hosts (scope-checked, SSRF-guarded).", false, false, true},
	{CapFileIngest, "File ingest", "Read operator-supplied context files — scope docs, HAR captures, notes.", false, false, true},
	{CapMCP, "MCP servers", "Call MCP servers the operator attached to the run.", false, true, true},
	{CapGmailRead, "Gmail (read)", "Read a connected mailbox for verification codes and confirmation links.", false, true, false},
	{CapGmailCreateAcct, "Gmail (create account)", "Provision the handful of test accounts (attacker/victim/admin) authorized IDOR/ATO testing needs via the target's normal signup flow, using a connected mailbox for verification. Gated: operator approval + in-scope + a hard cap of 5 per target/run.", true, true, true},
	{CapTempNumber, "Temp phone number", "Buy a temporary phone number for SMS verification.", true, true, false},
	{CapInterceptor, "Interceptor", "Route traffic through an intercepting proxy (Caido, Burp Suite) for deeper request analysis.", false, true, false},
	{CapChromeExt, "Chrome extension", "Connect the operator's Chrome browser via the Claude-in-Chrome or Batch Write extension for OAuth flows and authenticated browsing.", false, true, false},
}

// Capabilities returns a copy of the connector catalog.
func Capabilities() []Capability {
	return append([]Capability(nil), capabilities...)
}

// CapabilityByID looks up a capability (case-insensitive).
func CapabilityByID(id string) (Capability, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	for _, c := range capabilities {
		if c.ID == id {
			return c, true
		}
	}
	return Capability{}, false
}

// AllowSensitiveEnv unlocks sensitive capabilities (money / account creation).
// Unset (the default) means every sensitive capability is denied.
const AllowSensitiveEnv = "AUTOAR_HUNT_ALLOW_SENSITIVE"

// GateDecision is the verdict on whether a capability may run for a run.
type GateDecision struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"`
}

// envLookup is overridable in tests; defaults to os.Getenv.
var defaultEnvLookup = os.Getenv
var envLookup = defaultEnvLookup

// CheckCapability decides whether capID may run for runID right now. It is the
// one place the safety contract is enforced:
//   - unknown capability → denied;
//   - not attached+enabled as a connector input on the run → denied;
//   - no live adapter yet → denied (so a gated-but-unbuilt connector can't run);
//   - sensitive capability without AUTOAR_HUNT_ALLOW_SENSITIVE → denied.
func CheckCapability(runID, capID string) GateDecision {
	c, ok := CapabilityByID(capID)
	if !ok {
		return GateDecision{false, "unknown capability " + capID}
	}
	enabled := false
	inputs, _ := db.ListRunInputs(runID, db.InputConnector)
	for _, in := range inputs {
		if strings.EqualFold(strings.TrimSpace(in.Name), c.ID) && in.Enabled {
			enabled = true
			break
		}
	}
	if !enabled {
		return GateDecision{false, c.Name + " is not enabled as a connector on this run"}
	}
	if c.Sensitive && strings.TrimSpace(envLookup(AllowSensitiveEnv)) != "1" {
		return GateDecision{false, c.Name + " is a sensitive capability (money / account creation): it needs operator approval — set " + AllowSensitiveEnv + "=1"}
	}
	if !c.Live {
		return GateDecision{false, c.Name + " has no execution adapter in this build (gated parity surface)"}
	}
	return GateDecision{true, ""}
}
