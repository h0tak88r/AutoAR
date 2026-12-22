package agent

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// A worker says "clean", the recorded requests say what was sent. Where the two do
// not fit, the record says what is missing instead.

// RouteReader is implemented by the FindingRecorder that owns the recorded traffic.
type RouteReader interface {
	TaskRoutes(ctx context.Context, taskID int64, facts []string) ([]traffic.Route, error)
}

// huntRoutes is nil without AutoAR or recorded traffic; the coverage then stays as
// the workers wrote it.
func (t *ToolSet) huntRoutes(ctx context.Context) []traffic.Route {
	reader, ok := t.findingRecorder.(RouteReader)
	if !ok || !HuntingRulesOn() || t.taskID <= 0 {
		return nil
	}
	var facts []string
	if t.ts != nil {
		nodes, err := t.ts.ListByKind(db.KindFact, 300)
		if err != nil {
			slog.Warn("[coverage] reading the facts failed", "task_id", t.taskID, "err", err)
		}
		for _, n := range nodes {
			if n.State != db.StateOrigin { // the task's own text is no observation
				facts = append(facts, string(n.Payload))
			}
		}
	}
	routes, err := reader.TaskRoutes(ctx, t.taskID, facts)
	if err != nil {
		slog.Warn("[coverage] reading the recorded requests failed", "task_id", t.taskID, "err", err)
		return nil
	}
	return routes
}

var (
	surfaceHost = regexp.MustCompile(`(?i)^[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::[0-9]+)?$`)
	// Access to the objects of others needs two accounts to test, and every method.
	riskOwner  = regexp.MustCompile(`(?i)\b(?:idor|bola|tenant|cross[ _-]?(?:tenant|account|user)|object[ _-]level)`)
	riskAccess = regexp.MustCompile(`(?i)\b(?:bac\b|bfla|access[ _-]control|broken[ _-]access|function[ _-]level|authori[sz]ation|authz|privilege|privesc)`)
	riskWrite  = regexp.MustCompile(`(?i)\b(?:csrf|mass[ _-]assignment|cross[ _-]site[ _-]request)`)
)

// surfaceRoutes reads the host and the paths a surface names.
func surfaceRoutes(surface string) (host string, paths []string) {
	for _, w := range strings.FieldsFunc(surface, func(r rune) bool { return r == ' ' || r == ',' || r == ';' }) {
		w = strings.Trim(w, "`\"'().")
		h, path := "", w
		if i := strings.Index(w, "://"); i >= 0 {
			u, err := url.Parse(w)
			if err != nil {
				continue
			}
			h, path = u.Hostname(), u.Path
		} else if !strings.HasPrefix(w, "/") {
			name, rest, slash := strings.Cut(w, "/")
			if !surfaceHost.MatchString(name) || (!slash && host != "") {
				continue
			}
			if h, _, _ = strings.Cut(name, ":"); slash {
				rest = "/" + rest
			}
			path = rest
		}
		if h != "" && host == "" {
			host = strings.ToLower(h)
		}
		if i := strings.IndexAny(path, "?#"); i >= 0 {
			path = path[:i]
		}
		if path = strings.TrimRight(path, "/"); path != "" && !slices.Contains(paths, path) {
			paths = append(paths, path)
		}
	}
	return host, paths
}

// oneRoute refuses a surface that lists several routes: one row cannot say what
// was tested on each.
func oneRoute(surface string) error {
	if _, paths := surfaceRoutes(surface); HuntingRulesOn() && len(paths) > 1 {
		return fmt.Errorf("surface names %d routes (%s). Record each one with a call of its own, as a full URL, and only those you tested", len(paths), strings.Join(paths[:min(len(paths), 4)], ", "))
	}
	return nil
}

// judgeCoverage adds what was sent to e. A clean verdict that needs more than that
// becomes a follow-up, and short says why.
func judgeCoverage(e db.CoverageEntry, routes []traffic.Route) (out db.CoverageEntry, short string) {
	host, paths := surfaceRoutes(e.Surface)
	if len(paths) != 1 {
		return e, ""
	}
	hosts, recorded := map[string]bool{}, false
	for _, r := range routes {
		if host != "" && r.Host != host {
			continue
		}
		recorded = recorded || len(r.Sent) > 0
		if _, ok := traffic.FindRoute([]traffic.Route{r}, r.Host, paths[0]); ok {
			hosts[r.Host] = true
		}
	}
	if !recorded || len(hosts) > 1 {
		return e, ""
	}
	for h := range hosts {
		host = h
	}
	r, _ := traffic.FindRoute(routes, host, paths[0])
	e.Methods, e.Missing, e.Accounts = strings.Join(r.Methods(), " "), strings.Join(r.Missing(), " "), r.Accounts
	if r.Unsure {
		e.Accounts = 0
	}
	if e.Outcome != db.OutcomeNoIssueFound && e.Outcome != db.OutcomeRuledOut {
		return e, ""
	}
	sent := strings.Join(r.Methods(), ", ")
	writes := slices.DeleteFunc(r.Missing(), func(m string) bool { return !traffic.IsWrite(m) })
	owner := riskOwner.MatchString(e.RiskArea)
	access := owner || riskAccess.MatchString(e.RiskArea)
	switch {
	case sent == "":
		short = "This hunt sent no request to this route."
	case access && len(writes) > 0:
		short = "Only " + sent + " was sent to this route, never " + strings.Join(writes, ", ") + "."
	case riskWrite.MatchString(e.RiskArea) && !slices.ContainsFunc(r.Methods(), traffic.IsWrite):
		short = "Only " + sent + " was sent to this route, nothing that changes it."
	case owner && r.Accounts == 0 && !r.Unsure:
		short = "Tested without a signed-in account only."
	case access && r.Accounts == 1 && !r.Unsure && (owner || r.LetIn):
		short = "Tested with one account only."
	default:
		return e, ""
	}
	e.Outcome = db.OutcomeNeedsFollowUp
	e.Reason = strings.TrimSpace(short + " " + e.Reason)
	if r := []rune(e.Reason); len(r) > db.MaxCoverageReason {
		e.Reason = string(r[:db.MaxCoverageReason])
	}
	return e, short
}

// recheckCoverage reads the clean rows again: a script or a description found
// later can name a method nobody had known when the row was written.
func (t *ToolSet) recheckCoverage(routes []traffic.Route) {
	if len(routes) == 0 {
		return
	}
	l, err := t.as.CoverageLedger(t.taskID)
	if err != nil {
		return
	}
	for _, e := range l.Entries {
		if now, short := judgeCoverage(e, routes); short != "" {
			if err := t.as.RecordCoverage(t.taskID, now); err != nil {
				slog.Warn("[coverage] correcting a row failed", "task_id", t.taskID, "surface", e.Surface, "err", err)
			}
		}
	}
}

const (
	routesField       = "routes"
	plannerRoutesMax  = 20
	plannerNoRowsMax  = 10
	plannerRouteWidth = 120
)

var staticPath = regexp.MustCompile(`(?i)\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|txt|xml)$`)

// routesBlock tells the planner which known methods nobody sent, and which routes
// were requested without a result in the ledger.
func (t *ToolSet) routesBlock(routes []traffic.Route, env dataEnvelope) string {
	if len(routes) == 0 {
		return ""
	}
	l, err := t.as.CoverageLedger(t.taskID)
	if err != nil {
		return ""
	}
	return renderRoutes(routes, l.Entries, env)
}

func renderRoutes(routes []traffic.Route, entries []db.CoverageEntry, env dataEnvelope) string {
	hosts := map[string]bool{}
	for _, r := range routes {
		hosts[r.Host] = true
	}
	name := func(r traffic.Route) string {
		s := r.Path
		if len(hosts) > 1 {
			s = r.Host + s
		}
		if utf8.RuneCountInString(s) > plannerRouteWidth {
			s = string([]rune(s)[:plannerRouteWidth]) + "…"
		}
		return db.NormalizeCoverageField(s)
	}
	type row struct{ host, path string }
	var rows []row
	for _, e := range entries {
		if h, paths := surfaceRoutes(e.Surface); len(paths) == 1 {
			rows = append(rows, row{h, paths[0]})
		}
	}
	var open, unread, noRow []string
	first := 0
	for _, r := range routes {
		if staticPath.MatchString(r.Path) || r.Path == "/" {
			continue
		}
		if missing := r.Missing(); len(missing) > 0 {
			line := name(r) + " " + strings.Join(append(r.Methods(), "+"+strings.Join(missing, " +")), " ")
			if len(r.Sent) > 0 {
				open = append(open, line)
			} else {
				unread = append(unread, line)
			}
		}
		if len(rows) > 0 && len(r.Sent) > 0 && !slices.ContainsFunc(rows, func(x row) bool {
			_, ok := traffic.FindRoute([]traffic.Route{r}, x.host, x.path)
			return ok
		}) {
			if r.Path == "/login" || r.Path == "/logout" {
				continue
			}
			// Pages say less than objects and changes.
			if strings.Contains(r.Path, "{id}") || slices.ContainsFunc(r.Methods(), traffic.IsWrite) {
				noRow = slices.Insert(noRow, first, name(r))
				first++
			} else {
				noRow = append(noRow, name(r))
			}
		}
	}
	open = append(open, unread...)
	var lines []string
	lines = append(lines, open[:min(len(open), plannerRoutesMax)]...)
	if n := len(open) - plannerRoutesMax; n > 0 {
		lines = append(lines, fmt.Sprintf("and %d more", n))
	}
	if len(noRow) > 0 {
		s := "No coverage recorded: " + strings.Join(noRow[:min(len(noRow), plannerNoRowsMax)], ", ")
		if n := len(noRow) - plannerNoRowsMax; n > 0 {
			s += fmt.Sprintf(" and %d more", n)
		}
		lines = append(lines, s)
	}
	if len(lines) == 0 {
		return ""
	}
	return "\n\n[Untested methods: per route the methods sent, then with + those the app names and this hunt never sent. Access control on a route is open until its + methods were tried]\n" +
		env.wrap(routesField, strings.Join(lines, "\n"))
}
