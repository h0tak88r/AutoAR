package agent

import (
	"encoding/json"
	"log/slog"
	"slices"

	"github.com/Autumn-27/artex/cvss"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// A hunt in the mode Bug hunt is after what a bounty program pays for. A weakness that can only
// end in a low is not tested there, not looked for on the next host or route, and not recorded as
// a finding. In the mode Pentest, which is ARTEX's own way, every weakness counts.

const bugHuntRules = `

[Mode of this hunt: Bug hunt. The operator wants bugs with a real impact, medium or worse, and no time spent on lows. This goes before every instruction to test everything, to repeat a flaw on other routes or to record each weakness. It opens nothing: scope and constraints stay as they are.
- Before you plan or start a check, name the worst result that it can have. When that is a low, leave it out: missing security headers or cookie flags, versions and banners, verbose errors and stack traces, an internal address or host name in an answer, another virtual host through the Host header alone, an answer that only tells whether an account, an address or a tenant exists, an HTTP 500 for odd input, TLS, e-mail and DNS settings, self-XSS, an open redirect alone, CORS without private data that can be read, a missing rate limit without a takeover.
- Such a weakness is worth a check only as a step to something worse. Name that step and the medium or worse result in the check, and test exactly that step. When it fails, the lead is closed.
- What you notice in passing is one fact with its evidence. Do not prove it a second time, and do not look for it on other hosts, routes, methods or parameters.
- Waiting and running checks that can only end in a low: stop the running ones that you may stop, and end your own at once with one line that says why.
- A coverage cell is done when the ways to a medium or worse result were tested. It asks for no lows: "misconfig" there means open admin pages, default passwords, public files or storage with private data, readable secrets, debug functions that do something.
- report_finding takes no low in this hunt. Rate what you showed, never higher so that it is taken.]`

// bugHunt reports whether the hunt of ts is in the mode Bug hunt. When that is not known it
// is not: nothing gets lost then.
func bugHunt(ts *db.ExplorationStore) bool {
	if ts == nil {
		return false
	}
	on, err := ts.BugHunt()
	if err != nil {
		slog.Warn("[mode] the mode of the hunt was not read", "exploration", ts.ID(), "err", err)
	}
	return on
}

// bugHuntBlock is what the agents of such a hunt read next to its constraints.
func bugHuntBlock(ts *db.ExplorationStore) string {
	if !bugHunt(ts) {
		return ""
	}
	return bugHuntRules
}

const lowNotTaken = "This hunt is in the mode Bug hunt, so a low is not recorded as a finding: nothing was registered. " +
	"Keep it as one fact with its evidence if you have not yet, and go on with other work. Do not look for it anywhere else. " +
	"When you can name a step from it to a medium or worse result, test that step, and report what it shows. Do not send this again with a higher severity."

// lowNotReported answers a report of a low in the mode Bug hunt.
func (t *ToolSet) lowNotReported(severity string, vector json.RawMessage) (answer actool.Result, low bool) {
	if !isLow(severity) || !bugHunt(t.ts) {
		return actool.Result{}, false
	}
	if canonical, _ := decodeCVSSVectorInput(vector); canonical != "" {
		if v, err := cvss.Parse(canonical); err == nil && !isLow(v.Rating()) {
			return actool.Result{}, false // its own vector says more
		}
	}
	return actool.Errorf(lowNotTaken), true
}

func isLow(severity string) bool {
	return slices.Contains([]string{"low", "info", "informational", "informative", "none"}, db.NormalizeSeverity(severity))
}

// worthSweeping leaves the lows out of the findings whose flaw is looked for on the routes next
// to them. A hunt that was switched to Bug hunt has some.
func (t *ToolSet) worthSweeping(findings []*db.Node) []*db.Node {
	if !slices.ContainsFunc(findings, isLowFinding) || !bugHunt(t.ts) {
		return findings
	}
	return slices.DeleteFunc(slices.Clone(findings), isLowFinding)
}

func isLowFinding(n *db.Node) bool {
	var p struct {
		Severity string `json:"severity"`
	}
	return n != nil && json.Unmarshal(n.Payload, &p) == nil && isLow(p.Severity)
}
