package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/codegraph"
	"github.com/Autumn-27/artex/sourceintel"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	codeInvariantSummary  = "code invariant:"
	maxCodeInvariantFact  = 10 // rules in the fact
	maxCodeInvariantBytes = 8000
)

func codeAuthMatrix(t *ToolSet) actool.CoreTool {
	return codeTool(t, "code_auth_matrix",
		"Compare the checks in front of the HTTP routes of a source tree (login, role, tenant, CSRF, rate limit), and name the routes without the one that their neighbours have. "+
			"Such an outlier is a question, not a finding: the check can stand where it was not seen, and low confidence also means that routers were not followed completely. Confirm on the running target. "+
			"With target_host, high and medium outliers without a login, role or tenant check become leads for the planner; other ones are recorded as one fact.",
		obj(map[string]any{
			"dir":         codeDirField(),
			"under":       str("only files below this path in dir, or with / in front routes below it"),
			"limit":       intp("rules, default 20, at most 50"),
			"target_host": codeTargetField("where this source runs, for the leads"),
		}, "dir"), false,
		func(ctx context.Context, dir string, in codeMatrixInput) (codeAnswer, error) {
			backend, err := t.codeBackend()
			if err != nil {
				return codeAnswer{}, err
			}
			return t.runCodeMatrix(ctx, dir, in, backend)
		})
}

func codeTargetField(use string) map[string]any {
	return str("optional host[:port] or http(s) base URL in the declared scope of the task, " + use)
}

// codeBackend returns what the tools that record something write to.
func (t *ToolSet) codeBackend() (sourceIngestBackend, error) {
	if t.ts == nil || t.as == nil {
		return nil, errors.New("needs the exploration graph and the assets of a task")
	}
	return &toolSetSourceBackend{t: t}, nil
}

// codeTarget checks an optional target before any file is read, as ingest_source_surface
// does. Without one, base and host are empty.
func (t *ToolSet) codeTarget(raw string, backend sourceIngestBackend) (base, host string, err error) {
	if strings.TrimSpace(raw) == "" {
		return "", "", nil
	}
	if base, host, err = normalizeSourceTarget(raw); err != nil {
		return "", "", err
	}
	declared, err := backend.HostInDeclaredScope(t.taskID, host)
	if err != nil {
		return "", "", fmt.Errorf("host scope check: %w", err)
	}
	if !declared {
		return "", "", fmt.Errorf("target_host %q is not in the declared scope of the task, and this tool never adds to it", host)
	}
	return base, host, nil
}

type codeMatrixInput struct {
	Dir        string `json:"dir"`
	Under      string `json:"under"`
	Limit      int    `json:"limit"`
	TargetHost string `json:"target_host"`
}

// codeMatrixRecord tells what became of the outliers with high and medium confidence.
type codeMatrixRecord struct {
	Leads         int      `json:"leads"` // for the planner, on target_host
	LeadsLeftOut  int      `json:"leads_left_out,omitempty"`
	FactsWritten  int      `json:"facts_written"`
	FactsExisting int      `json:"facts_existing"`
	Errors        []string `json:"errors,omitempty"`
	Skipped       string   `json:"skipped,omitempty"`
}

func (t *ToolSet) runCodeMatrix(ctx context.Context, dir string, in codeMatrixInput, backend sourceIngestBackend) (codeAnswer, error) {
	base, host, err := t.codeTarget(in.TargetHost, backend)
	if err != nil {
		return codeAnswer{}, err
	}
	ix, err := t.codeIndex(ctx, dir, in.Dir)
	if err != nil {
		return codeAnswer{}, err
	}
	in.Dir, in.Under = filepath.ToSlash(filepath.Clean(in.Dir)), belowCodeDir(ix, in.Dir, in.Under)
	// What is recorded must not depend on how many rules were asked for.
	all := ix.Matrix(ctx, codegraph.MatrixQuery{Under: in.Under, All: true})
	if in.Under != "" && len(all.Routes) == 0 {
		all.Notes = append(all.Notes, fmt.Sprintf("no route of dir is below %q", clipRunes(in.Under, 200)))
	}

	out := struct {
		codegraph.MatrixResult
		Recorded codeMatrixRecord `json:"recorded"`
	}{MatrixResult: all.Short(in.Limit)}
	rec := &out.Recorded
	if slices.ContainsFunc(all.Truncated, func(note string) bool { return strings.HasPrefix(note, "time") }) {
		rec.Skipped = "the time was over before all routes were compared, so nothing is recorded"
	} else {
		leads, rest := splitOutliers(all.Invariants, host != "")
		if host != "" {
			source := codeLeadSource(ix, all.Routes, dir, in, base, host)
			source.leads = leads
			sourceExposures.keepLeads(t.taskID, source)
			rec.Leads = min(len(leads), maxLeadsPerSource)
			rec.LeadsLeftOut = len(leads) - rec.Leads
		}
		if len(rest) > 0 {
			rec.FactsWritten, rec.FactsExisting, rec.Errors, err = backend.RecordFacts([]factItem{codeInvariantFact(in, rest)})
			if err != nil { // the answer is worth more than the fact
				slog.Warn("code_auth_matrix: the fact was not recorded", "err", err)
				rec.Errors = []string{"the fact could not be recorded"}
			}
		}
	}
	m := &out.MatrixResult
	return codeAnswer{data: &out, less: "Ask with under or a smaller limit.",
		lists: []codeList{listOf("invariants", &m.Invariants), listOf("unguarded_routes", &m.Unguarded), listOf("groups", &m.Groups), listOf("notes", &m.Notes), listOf("truncated", &m.Truncated)}}, nil
}

// splitOutliers picks the outliers that are worth to be recorded: nothing explains them,
// and the confidence is not low. Those without a login, role or tenant check become
// leads when there is a target. The other ones come back below their rule.
func splitOutliers(invariants []codegraph.Invariant, target bool) (leads []sourceintel.Lead, rest []codegraph.Invariant) {
	for _, inv := range invariants {
		access := inv.Kind == "authentication" || inv.Kind == "authorization" || inv.Kind == "tenant"
		var others []codegraph.MatrixOutlier
		for _, o := range inv.Outliers {
			path := o.Mount + "/" + o.Path
			switch {
			case o.Explained != "" || o.Confidence == "low":
			case target && access && !strings.ContainsFunc(path, notShown) && len(path) <= maxLeadPath:
				lead := sourceintel.Lead{Kind: sourceintel.LeadMissingGuard, Method: strings.ReplaceAll(o.Method, "|", ","),
					Router: o.Mount, Path: o.Path, File: o.File, Line: o.Line, AuthHint: sourceintel.AuthHintUnknown}
				if !slices.Contains(leads, lead) { // two rules can miss their check on one route
					leads = append(leads, lead)
				}
			default:
				others = append(others, o)
			}
		}
		if len(others) > 0 {
			inv.Outliers = others
			rest = append(rest, inv)
		}
	}
	return leads, rest
}

// codeLeadSource names the source of matrix leads, with every route that it declares: with
// the path of its router for those of the matrix, and as it is written for any other.
func codeLeadSource(ix *codegraph.Index, rows []codegraph.MatrixRoute, workingDir string, in codeMatrixInput, base, host string) leadSource {
	s := leadSource{key: strings.Join([]string{"code_auth_matrix", base, workingDir, in.Dir, in.Under}, " "), dir: in.Dir, host: canonicalWireHost(host)}
	if u, err := url.Parse(base); err == nil {
		s.base = u.Path
	}
	seen := map[string]bool{}
	add := func(path string) {
		p := routePattern(path)
		if len(s.routes) == sourceintel.DefaultMaxRoutes || seen[path] || countWords(p) == 0 || len(path) > maxLeadPath {
			return
		}
		seen[path] = true
		s.routes = append(s.routes, p)
	}
	type declared struct {
		file, path string
		line       int
	}
	compared := map[declared]bool{}
	for _, r := range rows {
		compared[declared{r.File, r.Path, r.Line}] = true
		add(r.Mount + "/" + r.Path)
	}
	for _, f := range ix.Files {
		for _, r := range f.Scan.Routes {
			if !compared[declared{f.Path, r.Path, r.Line}] {
				add(r.Path)
			}
		}
	}
	return s
}

// codeInvariantFact writes rules and their outliers as one fact. The same source gives
// the same text, so the graph has it once.
func codeInvariantFact(in codeMatrixInput, invariants []codegraph.Invariant) factItem {
	type outlier struct {
		ID         string `json:"id"`
		Method     string `json:"method"`
		Path       string `json:"path"`
		At         string `json:"at"`
		Confidence string `json:"confidence"`
		Reason     string `json:"reason"`
	}
	type rule struct {
		ID       string    `json:"id"`
		Group    string    `json:"group"`
		Guard    []string  `json:"guard"`
		Kind     string    `json:"kind"`
		Holds    int       `json:"holds"`
		Of       int       `json:"of"`
		Outliers []outlier `json:"outliers"`
	}
	doc := struct {
		Schema     string `json:"schema"`
		Dir        string `json:"dir"`
		Under      string `json:"under,omitempty"`
		Total      int    `json:"invariants_total"`
		Invariants []rule `json:"invariants"`
	}{Schema: codegraph.InvariantSchema, Dir: clipRunes(in.Dir, 200), Under: clipRunes(in.Under, 200), Total: len(invariants)}
	routes := map[string]bool{} // one can be an outlier of several rules
	for _, inv := range invariants {
		r := rule{ID: inv.ID, Group: inv.Group, Guard: inv.Guard, Kind: inv.Kind, Holds: inv.Holds, Of: inv.Of}
		for _, o := range inv.Outliers {
			at := fmt.Sprintf("%s:%d", o.File, o.Line)
			routes[o.Method+" "+o.Mount+o.Path+" "+at] = true
			r.Outliers = append(r.Outliers, outlier{o.ID, o.Method, o.Mount + o.Path, at, o.Confidence, o.Reason})
		}
		doc.Invariants = append(doc.Invariants, r)
	}
	doc.Invariants = doc.Invariants[:min(len(doc.Invariants), maxCodeInvariantFact)]
	raw, _ := json.Marshal(doc)
	for len(raw) > maxCodeInvariantBytes && len(doc.Invariants) > 0 {
		doc.Invariants = doc.Invariants[:len(doc.Invariants)-1]
		raw, _ = json.Marshal(doc)
	}
	return factItem{
		Summary: fmt.Sprintf("%s %d routes in %s lack a check that the routes next to them have (static reading, to be confirmed)",
			codeInvariantSummary, len(routes), strconv.Quote(cmp.Or(doc.Dir, "."))),
		Detail: strconv.Quote(redactJSONStrings(string(raw))),
		Source: factSourceToolOutput,
	}
}
