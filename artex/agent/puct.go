package agent

import (
	"encoding/json"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// What the agents side knows about the place of an intent and about the worth of a host
// or a route, in the form db.PuctOrder ranks by.

// IntentPuctPath returns the place of an intent on host, empty when it is not known. The
// text of the intent names its route more closely than asset, the URL of its first asset,
// which only stands in for a text without a route. A route needs a host.
func IntentPuctPath(payload json.RawMessage, host, asset string) db.PuctPath {
	var p map[string]any
	_ = json.Unmarshal(payload, &p)
	summary, _ := p["summary"].(string)
	path := db.PuctPath{Host: db.PuctHost(host), Leaf: db.PuctLeaf("", extractIntentVector(p, summary), "")}
	if path.Host == "" {
		return path
	}
	route := extractIntentRoute(p, summary)
	if u, err := url.Parse(asset); route == "" && err == nil {
		route = normalizeRoutePath(u.Path)
	}
	path.Route = db.PuctRoute(route)
	return path
}

// IntentAssetIDs returns the assets an intent was given, in its order.
func IntentAssetIDs(intent *db.Node) []int64 { return intentAssetIDs(intent) }

// PuctSignalsOf turns the passive signals of a planning round into signs for the ranking.
// Plain topology and leads that a worker followed already say nothing for a route, and
// neither does anything seen on a route or a host that looks like a trap.
func PuctSignalsOf(signals []PassiveSignalSummary) []db.PuctSignal {
	traps := map[[2]string]bool{}
	for _, s := range signals {
		switch s.Kind {
		case "SUSPECTED_DECOY_TRAP":
			traps[[2]string{db.PuctHost(s.Host), db.PuctRoute(s.Template)}] = true
		case "SUSPECTED_LLM_HONEYPOT":
			traps[[2]string{db.PuctHost(s.Host), ""}] = true
		}
	}
	var out []db.PuctSignal
	for _, s := range signals {
		sign := db.PuctSignal{Host: db.PuctHost(s.Host), Route: db.PuctRoute(s.Template), Kind: s.Kind}
		switch {
		case s.Consumed, s.Kind == "PROXY_STACK", traps[[2]string{sign.Host, ""}], traps[[2]string{sign.Host, sign.Route}]:
			continue
		case s.Kind == "OBJECT_CROSS_ACCOUNT":
			sign.Weight = 0.75
		case strings.EqualFold(s.Severity, "high"):
			sign.Weight = 0.5
		case strings.EqualFold(s.Severity, "medium"):
			sign.Weight = 0.25
		default:
			continue
		}
		out = append(out, sign)
	}
	return out
}

// SourceLeadSignals returns a sign for each live route that the source of the application
// has a lead for. One whose route no traffic has shown yet counts half.
func SourceLeadSignals(as *db.AssetStore, taskID int64) []db.PuctSignal {
	sources := sourceExposures.leadSources(taskID)
	if len(sources) == 0 {
		return nil
	}
	return leadPuctSignals(placeLeads(sources, collectSweepRoutes(as, taskID)))
}

func leadPuctSignals(leads []sourceLead) []db.PuctSignal {
	var out []db.PuctSignal
	for _, l := range leads {
		sign := db.PuctSignal{Host: db.PuctHost(l.host), Route: db.PuctRoute(l.route), Kind: "source_lead", Weight: 0.25}
		if l.recorded {
			sign.Weight = 0.5
		}
		out = append(out, sign)
	}
	return out
}
