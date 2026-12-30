package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sourceintel"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	sourceSurfaceIngestSummaryPrefix = "source surface ingested:"
	sourceIngestMaxFactRoutes        = 20
	sourceIngestMaxFactSinks         = 30
	sourceIngestMaxFactEntrypoints   = 20
)

type sourceIngestBackend interface {
	HostInDeclaredScope(taskID int64, host string) (bool, error)
	TaskCoverageConfig(taskID int64) (mode, profile string, classes []string, err error)
	CoverageFrontierFull(taskID int64) (bool, error)
	IngestSourceSurfaceCells(taskID int64, targetHost string, cells []db.SourceFrontierCell, evidence string, candidatesOmitted bool) (added, ledgerAdded int, frontierFull, omitted bool, err error)
	ListFactNodes() ([]*db.Node, error)
	RecordFacts(facts []factItem) (written, existing int, errs []string, err error)
}

type toolSetSourceBackend struct {
	t *ToolSet
}

func (b *toolSetSourceBackend) HostInDeclaredScope(taskID int64, host string) (bool, error) {
	return b.t.as.HostInDeclaredScope(taskID, host)
}

func (b *toolSetSourceBackend) TaskCoverageConfig(taskID int64) (string, string, []string, error) {
	return b.t.as.TaskCoverageConfig(taskID)
}

func (b *toolSetSourceBackend) CoverageFrontierFull(taskID int64) (bool, error) {
	return b.t.as.CoverageFrontierFull(taskID)
}

func (b *toolSetSourceBackend) IngestSourceSurfaceCells(taskID int64, targetHost string, cells []db.SourceFrontierCell, evidence string, candidatesOmitted bool) (int, int, bool, bool, error) {
	return b.t.as.IngestSourceSurfaceCells(taskID, targetHost, cells, evidence, candidatesOmitted)
}

func (b *toolSetSourceBackend) ListFactNodes() ([]*db.Node, error) {
	if b.t.ts == nil {
		return nil, nil
	}
	var all []*db.Node
	for before, more := int64(0), true; more; {
		nodes, hasMore, err := b.t.ts.ListByKindPage(db.KindFact, before, 500)
		if err != nil {
			return nil, err
		}
		all = append(all, nodes...)
		if len(nodes) > 0 {
			before = nodes[len(nodes)-1].ID
		}
		more = hasMore
	}
	return all, nil
}

func (b *toolSetSourceBackend) RecordFacts(facts []factItem) (int, int, []string, error) {
	return b.t.recordScanFacts(facts)
}

// normalizeSourceTarget parses target_host (either a bare host[:port] or an
// http(s) base URL) into a normalized baseURL (userinfo, query and fragment
// stripped) and canonical lowercase host/IP for HostInDeclaredScope checks.
func normalizeSourceTarget(raw string) (baseURL, host string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", errors.New("target_host is required")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return "", "", fmt.Errorf("invalid target_host %q", raw)
	}
	hasScheme := strings.Contains(s, "://")
	if !hasScheme {
		if strings.HasPrefix(s, "/") || strings.Contains(s, "@") {
			return "", "", fmt.Errorf("invalid target_host %q", raw)
		}
		if strings.HasSuffix(s, ":80") {
			s = "http://" + s
		} else {
			s = "https://" + s
		}
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", "", fmt.Errorf("invalid target_host %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", fmt.Errorf("target_host scheme %q must be http or https", u.Scheme)
	}
	host = scanHost(u.Hostname())
	if host == "" || (net.ParseIP(host) == nil && strings.ContainsAny(host, " \t\r\n/:@")) {
		return "", "", fmt.Errorf("invalid target_host %q", raw)
	}
	hostport := canonicalHostPort(scheme, host, u.Port())
	basePath := strings.TrimRight(u.EscapedPath(), "/")
	return scheme + "://" + hostport + basePath, host, nil
}

func joinBaseRouteURL(baseURL, routePath string) string {
	p := strings.TrimSpace(routePath)
	if p == "" {
		p = "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.TrimRight(baseURL, "/") + p
}

// sourceSinkRiskArea maps a canonical sourceintel sink kind to its canonical
// ARTEX coverage risk area.
func sourceSinkRiskArea(kind string) string {
	switch sourceintel.NormalizeSinkKind(kind) {
	case sourceintel.SinkSQLi, sourceintel.SinkRCE, sourceintel.SinkSSTI,
		sourceintel.SinkXSS, sourceintel.SinkDeserialization, sourceintel.SinkPathTraversal:
		return "injection"
	case sourceintel.SinkSSRF:
		return "ssrf"
	case sourceintel.SinkOpenRedirect:
		return "misconfig"
	case sourceintel.SinkHardcodedSecret:
		return "secrets_leakage"
	case sourceintel.SinkMemorySafety:
		return "native_code"
	default:
		return "misconfig"
	}
}

func isSourceActorScopedRisk(riskArea string) bool {
	switch strings.ToLower(strings.TrimSpace(riskArea)) {
	case "authn_authz", "authn_bypass", "session_mgmt", "idor_bola", "privilege_escalation", "csrf_cors":
		return true
	default:
		return false
	}
}

// sourceSurfaceCells derives deterministic coverage frontier candidates from a
// normalized source surface. High-signal sink cells are emitted before route
// cells so large route tables cannot crowd out dangerous sinks at
// db.MaxFrontierCellsPerTask.
func sourceSurfaceCells(s *sourceintel.Surface, baseURL, actor string) ([]db.SourceFrontierCell, bool) {
	if s == nil {
		return nil, false
	}
	routesByFile := map[string][]sourceintel.SourceRoute{}
	for _, r := range s.Routes {
		if r.File != "" {
			routesByFile[r.File] = append(routesByFile[r.File], r)
		}
	}

	type cellKey struct{ surface, vector, risk, actor string }
	seen := map[cellKey]bool{}
	var cells []db.SourceFrontierCell
	capped := false

	add := func(surface, vector, riskArea, cellActor string) bool {
		surface = db.ClampCoverageField(db.NormalizeCoverageField(surface), db.MaxCoverageSurface)
		vector = db.ClampCoverageField(db.NormalizeCoverageField(strings.ToLower(strings.TrimSpace(vector))), db.MaxCoverageVector)
		riskArea = strings.ToLower(strings.TrimSpace(riskArea))
		cellActor = db.ClampCoverageField(db.NormalizeCoverageField(cellActor), db.MaxCoverageActor)
		if surface == "" || riskArea == "" {
			return true
		}
		k := cellKey{surface: surface, vector: vector, risk: riskArea, actor: cellActor}
		if seen[k] {
			return true
		}
		if len(cells) >= db.MaxFrontierCellsPerTask {
			capped = true
			return false
		}
		seen[k] = true
		cells = append(cells, db.SourceFrontierCell{
			Surface:  surface,
			Vector:   vector,
			RiskArea: riskArea,
			Actor:    cellActor,
		})
		return true
	}

	// 1. High-signal static code sinks first.
	for _, sk := range s.Sinks {
		if capped {
			break
		}
		kind := sourceintel.NormalizeSinkKind(sk.Kind)
		if !sourceintel.ValidSinkKind(kind) {
			continue
		}
		riskArea := sourceSinkRiskArea(kind)
		surface := baseURL
		if fileRoutes := routesByFile[sk.File]; len(fileRoutes) > 0 && len(fileRoutes) <= 3 {
			surface = joinBaseRouteURL(baseURL, fileRoutes[0].Path)
		}
		if !add(surface, "source:"+kind, riskArea, "") {
			break
		}
	}

	// 2. Discovered route cells.
	for _, r := range s.Routes {
		if capped {
			break
		}
		surface := joinBaseRouteURL(baseURL, r.Path)
		riskSet := map[string]bool{}
		var riskOrder []string
		addRisk := func(ra string) {
			ra = strings.ToLower(strings.TrimSpace(ra))
			if ra == "" || riskSet[ra] {
				return
			}
			riskSet[ra] = true
			riskOrder = append(riskOrder, ra)
		}

		if r.AuthHint != sourceintel.AuthHintPublic {
			addRisk("authn_authz")
		}
		if len(r.Params) > 0 {
			addRisk("idor_bola")
			addRisk("injection")
		}
		if r.Method == "POST" || r.Method == "PUT" || r.Method == "PATCH" || r.Method == "DELETE" {
			addRisk("injection")
		}
		for _, hint := range r.RiskHints {
			switch strings.ToLower(strings.TrimSpace(hint)) {
			case "authn_authz", "idor_bola", "injection", "ssrf", "business_logic", "misconfig", "secrets_leakage":
				addRisk(hint)
			}
		}
		if len(riskOrder) == 0 {
			addRisk("misconfig")
		}

		for _, ra := range riskOrder {
			cellActor := ""
			if isSourceActorScopedRisk(ra) {
				cellActor = actor
			}
			if !add(surface, db.CoverageMethodVector(r.Method, ra), ra, cellActor) {
				break
			}
		}
	}

	// Keep high-signal static sink cells strictly ahead of route cells so when
	// the database applies MaxFrontierCellsPerTask, sinks are never displaced
	// by earlier-sorting route URLs.
	sort.SliceStable(cells, func(i, j int) bool {
		a, b := cells[i], cells[j]
		aSink := strings.HasPrefix(a.Vector, "source:")
		bSink := strings.HasPrefix(b.Vector, "source:")
		if aSink != bSink {
			return aSink
		}
		return sourceFrontierCellLess(a, b)
	})
	return cells, capped
}

func sourceFrontierCellLess(a, b db.SourceFrontierCell) bool {
	if a.Surface != b.Surface {
		return a.Surface < b.Surface
	}
	if a.Vector != b.Vector {
		return a.Vector < b.Vector
	}
	if a.RiskArea != b.RiskArea {
		return a.RiskArea < b.RiskArea
	}
	return a.Actor < b.Actor
}

func sourceFrontierCellsHash(cells []db.SourceFrontierCell) string {
	ordered := append([]db.SourceFrontierCell(nil), cells...)
	sort.Slice(ordered, func(i, j int) bool {
		return sourceFrontierCellLess(ordered[i], ordered[j])
	})
	h := sha256.New()
	for _, c := range ordered {
		fmt.Fprintf(h, "%d:%s;%d:%s;%d:%s;%d:%s;\n",
			len(c.Surface), c.Surface,
			len(c.Vector), c.Vector,
			len(c.RiskArea), c.RiskArea,
			len(c.Actor), c.Actor)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// sourceHashesForFact decides which hashes to persist on the ingest fact.
// surfaceHash is always preserved so distinct surfaces keep distinct fact
// identities even when the frontier adds zero cells. Frontier completion is
// tracked separately via frontier_hash, which is persisted only when seeding
// ran without omitting any candidates.
func sourceHashesForFact(frontierSeeded, frontierOmitted bool, surfaceHash, frontierHash string) (recordedSurfaceHash, recordedFrontierHash string) {
	if !frontierSeeded || frontierOmitted {
		return surfaceHash, ""
	}
	return surfaceHash, frontierHash
}

type sourceSurfaceIngestMeta struct {
	TargetHost         string         `json:"target_host"`
	BaseURL            string         `json:"base_url"`
	RepoName           string         `json:"repo_name,omitempty"`
	SurfaceHash        string         `json:"surface_hash,omitempty"`
	Actor              string         `json:"actor,omitempty"`
	Languages          []string       `json:"languages,omitempty"`
	RoutesTotal        int            `json:"routes_total"`
	RoutesUnprotected  int            `json:"routes_unprotected"`
	SinksTotal         int            `json:"sinks_total"`
	SinksByKind        map[string]int `json:"sinks_by_kind,omitempty"`
	FrontierSeeded     *bool          `json:"frontier_seeded,omitempty"`
	FrontierHash       string         `json:"frontier_hash,omitempty"`
	FrontierCandidates int            `json:"frontier_candidates"`
	UnprotectedRoutes  []string       `json:"unprotected_routes,omitempty"`
	SinkLocations      []string       `json:"sink_locations,omitempty"`
	EntrypointsTotal   int            `json:"entrypoints_total,omitempty"`
	Entrypoints        []string       `json:"entrypoints,omitempty"`
}

func priorSourceIngestBetter(candidate, current sourceSurfaceIngestMeta, wantedFrontierHash string) bool {
	candSeeded := candidate.FrontierSeeded != nil && *candidate.FrontierSeeded
	curSeeded := current.FrontierSeeded != nil && *current.FrontierSeeded
	candMatches := candSeeded && wantedFrontierHash != "" && candidate.FrontierHash == wantedFrontierHash
	curMatches := curSeeded && wantedFrontierHash != "" && current.FrontierHash == wantedFrontierHash
	if candMatches != curMatches {
		return candMatches
	}
	if candSeeded != curSeeded {
		return candSeeded
	}
	return candidate.FrontierCandidates > current.FrontierCandidates
}

func matchPriorSourceSurfaceIngest(nodes []*db.Node, targetHost, baseURL, surfaceHash, actor, wantedFrontierHash string) (sourceSurfaceIngestMeta, bool) {
	var best sourceSurfaceIngestMeta
	found := false
	for _, n := range nodes {
		rawDetail, ok := ingestFactDetail(n, sourceSurfaceIngestSummaryPrefix)
		if !ok {
			continue
		}
		var meta sourceSurfaceIngestMeta
		if json.Unmarshal([]byte(rawDetail), &meta) != nil {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(meta.TargetHost), targetHost) {
			continue
		}
		if strings.TrimSpace(meta.BaseURL) != baseURL {
			continue
		}
		if meta.SurfaceHash == "" || !strings.EqualFold(strings.TrimSpace(meta.SurfaceHash), surfaceHash) {
			continue
		}
		if strings.TrimSpace(meta.Actor) != actor {
			continue
		}
		if !found || priorSourceIngestBetter(meta, best, wantedFrontierHash) {
			best = meta
			found = true
		}
	}
	return best, found
}

func shouldShortCircuitSourceIngest(prior sourceSurfaceIngestMeta, matched, coverageMode bool, candidateCells int, candidateHash string, candidatesCapped bool) bool {
	if !matched {
		return false
	}
	if coverageMode && candidateCells > 0 {
		if candidatesCapped {
			return false
		}
		if prior.FrontierSeeded == nil || !*prior.FrontierSeeded {
			return false
		}
		if candidateHash != "" {
			return prior.FrontierHash == candidateHash
		}
		return prior.FrontierCandidates >= candidateCells
	}
	return true
}

// extractSourceDirInBase opens the validated workspace root and target
// source_dir as confined os.Root handles under the configured file tool
// identity, then walks and reads files exclusively through that handle so
// containment validation, directory traversal, and file reads share the same
// root and executor permissions without TOCTOU races.
func extractSourceDirInBase(ctx context.Context, base, workingDir, rel string, opts sourceintel.ExtractOptions) (*sourceintel.Surface, error) {
	if strings.TrimSpace(rel) == "" {
		return nil, errors.New("source_dir is empty")
	}
	if strings.ContainsRune(rel, 0) {
		return nil, errors.New("source_dir contains null byte")
	}
	if filepath.IsAbs(rel) {
		return nil, errors.New("source_dir must be relative to the working directory")
	}
	if slices.Contains(strings.Split(filepath.ToSlash(rel), "/"), "..") {
		return nil, errors.New("source_dir escapes working directory")
	}
	if strings.TrimSpace(workingDir) == "" {
		return nil, errors.New("source_dir requires an active working directory")
	}

	var surf *sourceintel.Surface
	var err error
	idErr := RunAsRunIdentity(ctx, func() {
		var w *workRoot
		if strings.TrimSpace(base) != "" {
			w, err = openWorkRoot(base, workingDir)
			if err != nil {
				return
			}
		} else {
			absRoot, aerr := filepath.Abs(workingDir)
			if aerr != nil {
				err = fmt.Errorf("resolve working directory: %w", aerr)
				return
			}
			r, oerr := os.OpenRoot(absRoot)
			if oerr != nil {
				err = fmt.Errorf("open working directory: %w", oerr)
				return
			}
			w = &workRoot{Root: r, dir: absRoot}
		}
		defer w.Close()

		cleanRel, rerr := w.rel(rel)
		if rerr != nil {
			err = errors.New("source_dir escapes working directory")
			return
		}
		var targetRoot *os.Root
		if cleanRel == "." {
			targetRoot = w.Root
		} else {
			fi, serr := w.Stat(cleanRel)
			if serr != nil {
				err = fmt.Errorf("resolve source_dir: %w", serr)
				return
			}
			if !fi.IsDir() {
				err = errors.New("source_dir must be a directory")
				return
			}
			sub, oerr := w.OpenRoot(cleanRel)
			if oerr != nil {
				err = fmt.Errorf("open source_dir: %w", oerr)
				return
			}
			defer sub.Close()
			targetRoot = sub
		}

		if strings.TrimSpace(opts.RepoName) == "" {
			if cleanRel == "." {
				opts.RepoName = filepath.Base(w.dir)
			} else {
				opts.RepoName = filepath.Base(cleanRel)
			}
		}
		surf, err = sourceintel.ExtractRoot(targetRoot, opts)
	})
	if idErr != nil {
		return nil, idErr
	}
	return surf, err
}

// ingestSourceSurface ingests a grey-box artex.source_surface.v1 JSON document
// (inline via surface_json, by workspace-relative path, or extracted from a
// local workspace source_dir) for an in-scope web target_host, records a framed
// source_surface fact with secret-redacted file:line summaries, and seeds
// coverage_frontier cells without overwriting existing outcomes or expanding
// task scope.
func (t *ToolSet) ingestSourceSurface() actool.CoreTool {
	const name = "ingest_source_surface"
	return actool.Build(actool.Spec{
		Name: name,
		Description: "Ingest a grey-box web application source surface (schema artex.source_surface.v1) for an in-scope target_host.\n" +
			"Provide target_host (hostname or http(s) base URL already in the task's declared scope; out-of-scope hosts are refused fail-closed and scope is never expanded) and exactly one source input: surface_json (inline artex.source_surface.v1 JSON, preferred from sandboxed workers), path (workspace-relative JSON file), or source_dir (workspace-relative source directory when directly accessible).\n" +
			"Records a framed source_surface fact summarizing discovered routes, auth-unprotected routes, and bounded secret-redacted file:line sinks, and seeds coverage_frontier cells mapped to canonical ARTEX risk areas (respecting MaxFrontierCellsPerTask and preserving existing completed outcomes).\n" +
			"Idempotent per (target_host, base_url, surface_hash, actor): re-ingesting an identical fully seeded surface short-circuits cleanly with already_ingested=true.\n" +
			"Returns: {target_host, base_url, repo_name, surface_hash, already_ingested, languages, routes_total, routes_unprotected, sinks_total, sinks_by_kind, entrypoints_total, frontier_candidates, frontier_cells_added, ledger_entries_added, frontier_capped, frontier_omitted, frontier_skipped, coverage_mode, facts_written, facts_existing, fact_errors}",
		Schema: obj(map[string]any{
			"target_host": str("hostname or http(s) base URL of the running web target (must already be in declared task scope)"),
			"surface_json": map[string]any{
				"type":        "string",
				"description": "inline artex.source_surface.v1 JSON document (primary portable input from worker sandbox)",
			},
			"path": map[string]any{
				"type":        "string",
				"description": "optional path to an artex.source_surface.v1 JSON file relative to your working directory",
			},
			"source_dir": map[string]any{
				"type":        "string",
				"description": "optional local source directory relative to your working directory to extract directly",
			},
			"actor": map[string]any{
				"type":        "string",
				"maxLength":   db.MaxCoverageActor,
				"description": "optional caller identity for actor-scoped route frontier cells (default empty)",
			},
		}, "target_host"),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return t.needExploration(name, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				return t.runIngestSourceSurface(ctx, in, tc)
			})(ctx, in)
		},
	})
}

func (t *ToolSet) runIngestSourceSurface(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if t.as == nil {
		return actool.Errorf("ingest_source_surface is not enabled: AssetStore is not initialized"), nil
	}
	if t.taskID <= 0 {
		return actool.Errorf("ingest_source_surface requires a task context"), nil
	}
	return t.runIngestSourceSurfaceWithBackend(ctx, in, tc, &toolSetSourceBackend{t: t})
}

func (t *ToolSet) runIngestSourceSurfaceWithBackend(ctx context.Context, in json.RawMessage, tc *actool.ToolContext, backend sourceIngestBackend) (actool.Result, error) {
	var a struct {
		TargetHost  string `json:"target_host"`
		SurfaceJSON string `json:"surface_json"`
		Path        string `json:"path"`
		SourceDir   string `json:"source_dir"`
		Actor       string `json:"actor"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf("invalid input: " + err.Error()), nil
	}
	baseURL, host, err := normalizeSourceTarget(a.TargetHost)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	actor := db.NormalizeCoverageField(strings.TrimSpace(a.Actor))
	if utf8.RuneCountInString(actor) > db.MaxCoverageActor {
		return actool.Errorf(fmt.Sprintf("actor is too long (max %d)", db.MaxCoverageActor)), nil
	}

	// Enforce declared scope fail-closed BEFORE reading files or writing any facts/cells.
	declared, err := backend.HostInDeclaredScope(t.taskID, host)
	if err != nil {
		return actool.Errorf("host scope check: " + err.Error()), nil
	}
	if !declared {
		return actool.Errorf(fmt.Sprintf("target_host %q is not in the task's declared scope; ingest_source_surface never expands scope", host)), nil
	}

	inputsProvided := 0
	if strings.TrimSpace(a.SurfaceJSON) != "" {
		inputsProvided++
	}
	if strings.TrimSpace(a.Path) != "" {
		inputsProvided++
	}
	if strings.TrimSpace(a.SourceDir) != "" {
		inputsProvided++
	}
	if inputsProvided != 1 {
		return actool.Errorf("provide exactly one of surface_json, path, or source_dir"), nil
	}

	workingDir := ""
	if tc != nil {
		workingDir = tc.WorkingDir
	}

	var surf *sourceintel.Surface
	sourceDir, workOf := "", "" // what stands in front of the file names of surf, and where that is
	if strings.TrimSpace(workingDir) != "" {
		workOf = filepath.Clean(workingDir)
	}
	switch {
	case strings.TrimSpace(a.SurfaceJSON) != "":
		surf, err = sourceintel.ParseSurfaceJSON([]byte(a.SurfaceJSON))
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
	case strings.TrimSpace(a.Path) != "":
		f, openErr := openScanOutputFor(ctx, t.workBase, workingDir, a.Path)
		if openErr != nil {
			return actool.Errorf(openErr.Error()), nil
		}
		raw, readErr := io.ReadAll(io.LimitReader(f, sourceintel.MaxSurfaceJSONBytes+1))
		_ = f.Close()
		if readErr != nil {
			return actool.Errorf("read: the surface file could not be read"), nil
		}
		if len(raw) > sourceintel.MaxSurfaceJSONBytes {
			return actool.Errorf(fmt.Sprintf("the surface file exceeds the %d byte cap", sourceintel.MaxSurfaceJSONBytes)), nil
		}
		surf, err = sourceintel.ParseSurfaceJSON(raw)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
	default:
		surf, err = extractSourceDirInBase(ctx, t.workBase, workingDir, a.SourceDir, sourceintel.ExtractOptions{
			RootHint: filepath.ToSlash(filepath.Clean(a.SourceDir)),
		})
		if err != nil {
			return actool.Errorf("extract source_dir: " + err.Error()), nil
		}
		sourceDir = surf.RootHint
		sourceExposures.noteSurface(t.taskID, surf, func(string) bool { return true })
	}
	surfaceHash := surf.SurfaceHash()
	if target, err := url.Parse(baseURL); err == nil {
		sourceExposures.noteLeads(t.taskID, leadSource{key: surfaceKey(baseURL, workOf, surf), dir: sourceDir, host: canonicalWireHost(host), base: target.Path},
			surf, func(string) bool { return true })
	}

	candidateCells, candidateCellsCapped := sourceSurfaceCells(surf, baseURL, actor)
	candidateHash := sourceFrontierCellsHash(candidateCells)

	mode, _, _, err := backend.TaskCoverageConfig(t.taskID)
	if err != nil {
		return actool.Errorf("coverage config: " + err.Error()), nil
	}
	coverageMode := mode == db.TaskModeCoverage

	unprotectedCount := 0
	var unprotectedSamples []string
	for _, r := range surf.Routes {
		if r.AuthHint != sourceintel.AuthHintProtected {
			unprotectedCount++
			if len(unprotectedSamples) < sourceIngestMaxFactRoutes {
				loc := r.File
				if r.Line > 0 {
					loc = fmt.Sprintf("%s:%d", r.File, r.Line)
				}
				unprotectedSamples = append(unprotectedSamples, fmt.Sprintf("%s %s (%s) [%s]", r.Method, r.Path, loc, r.AuthHint))
			}
		}
	}
	sinksByKind := map[string]int{}
	var sinkSamples []string
	for _, sk := range surf.Sinks {
		sinksByKind[sk.Kind]++
		if len(sinkSamples) < sourceIngestMaxFactSinks {
			redactedSnip := sourceintel.BoundSnippet(sk.Snippet, 120)
			sinkSamples = append(sinkSamples, fmt.Sprintf("%s @ %s:%d | %s", sk.Kind, sk.File, sk.Line, redactedSnip))
		}
	}

	var entrypointSamples []string
	for _, e := range surf.Entrypoints[:min(len(surf.Entrypoints), sourceIngestMaxFactEntrypoints)] {
		entrypointSamples = append(entrypointSamples, fmt.Sprintf("%s %s %s:%d", e.Kind, e.Name, e.File, e.Line))
	}

	factNodes, listErr := backend.ListFactNodes()
	prior, matched := sourceSurfaceIngestMeta{}, false
	if listErr == nil {
		prior, matched = matchPriorSourceSurfaceIngest(factNodes, host, baseURL, surfaceHash, actor, candidateHash)
	}
	if listErr == nil && shouldShortCircuitSourceIngest(prior, matched, coverageMode, len(candidateCells), candidateHash, candidateCellsCapped) {
		frontierCapped := false
		if coverageMode {
			if full, ferr := backend.CoverageFrontierFull(t.taskID); ferr == nil {
				frontierCapped = full
			}
		}
		out := map[string]any{
			"target_host":          host,
			"base_url":             baseURL,
			"repo_name":            surf.RepoName,
			"surface_hash":         surfaceHash,
			"already_ingested":     true,
			"languages":            surf.Languages,
			"routes_total":         len(surf.Routes),
			"routes_unprotected":   unprotectedCount,
			"sinks_total":          len(surf.Sinks),
			"sinks_by_kind":        sinksByKind,
			"frontier_candidates":  len(candidateCells),
			"frontier_cells_added": 0,
			"ledger_entries_added": 0,
			"frontier_capped":      frontierCapped,
			"frontier_omitted":     false,
			"coverage_mode":        coverageMode,
			"facts_written":        0,
			"facts_existing":       1,
		}
		if len(candidateCells) > 0 && !coverageMode {
			out["frontier_skipped"] = "task is not in coverage mode"
		}
		if n := len(surf.Entrypoints); n > 0 {
			out["entrypoints_total"] = n
		}
		return jsonResult(out)
	}

	frontierAdded, ledgerAdded := 0, 0
	frontierFull, frontierOmitted, frontierSeeded := false, false, false
	frontierSkipped := ""
	switch {
	case len(candidateCells) == 0:
		// No route or sink candidates to seed.
	case !coverageMode:
		frontierSkipped = "task is not in coverage mode"
	default:
		evidence := "source_surface sha256=" + surfaceHash
		frontierAdded, ledgerAdded, frontierFull, frontierOmitted, err = backend.IngestSourceSurfaceCells(
			t.taskID, host, candidateCells, evidence, candidateCellsCapped,
		)
		if errors.Is(err, db.ErrSourceHostNotInDeclaredScope) {
			return actool.Errorf(fmt.Sprintf("target_host %q is not in the task's declared scope; ingest_source_surface never expands scope", host)), nil
		}
		if err != nil {
			return actool.Errorf("ingest source frontier: " + err.Error()), nil
		}
		frontierSeeded = true
		if candidateCellsCapped {
			frontierOmitted = true
			frontierFull = true
		}
	}

	recordedSurfaceHash, recordedFrontierHash := sourceHashesForFact(
		frontierSeeded, frontierOmitted, surfaceHash, candidateHash,
	)

	seededFlag := frontierSeeded
	meta := sourceSurfaceIngestMeta{
		TargetHost:         host,
		BaseURL:            baseURL,
		RepoName:           surf.RepoName,
		SurfaceHash:        recordedSurfaceHash,
		Actor:              actor,
		Languages:          surf.Languages,
		RoutesTotal:        len(surf.Routes),
		RoutesUnprotected:  unprotectedCount,
		SinksTotal:         len(surf.Sinks),
		SinksByKind:        sinksByKind,
		FrontierSeeded:     &seededFlag,
		FrontierHash:       recordedFrontierHash,
		FrontierCandidates: len(candidateCells),
		UnprotectedRoutes:  unprotectedSamples,
		SinkLocations:      sinkSamples,
		EntrypointsTotal:   len(surf.Entrypoints),
		Entrypoints:        entrypointSamples,
	}

	fact := factItem{
		Summary: fmt.Sprintf("%s %s (%d routes, %d unprotected, %d sinks, %d frontier candidates)",
			sourceSurfaceIngestSummaryPrefix, host, len(surf.Routes), unprotectedCount, len(surf.Sinks), len(candidateCells)),
		Detail: quotedJSON(meta),
		Source: factSourceToolOutput,
	}
	written, existing, factErrs, err := backend.RecordFacts([]factItem{fact})
	if err != nil {
		return actool.Errorf("facts: " + err.Error()), nil
	}

	out := map[string]any{
		"target_host":          host,
		"base_url":             baseURL,
		"repo_name":            surf.RepoName,
		"surface_hash":         surfaceHash,
		"already_ingested":     false,
		"languages":            surf.Languages,
		"routes_total":         len(surf.Routes),
		"routes_unprotected":   unprotectedCount,
		"sinks_total":          len(surf.Sinks),
		"sinks_by_kind":        sinksByKind,
		"frontier_candidates":  len(candidateCells),
		"frontier_cells_added": frontierAdded,
		"ledger_entries_added": ledgerAdded,
		"frontier_capped":      frontierFull,
		"frontier_omitted":     frontierOmitted,
		"coverage_mode":        coverageMode,
		"facts_written":        written,
		"facts_existing":       existing,
	}
	if frontierSkipped != "" {
		out["frontier_skipped"] = frontierSkipped
	}
	if n := len(surf.Entrypoints); n > 0 {
		out["entrypoints_total"] = n
	}
	if len(factErrs) > 0 {
		out["fact_errors"] = factErrs
	}
	return jsonResult(out)
}
