package agent

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/openapi"
	"github.com/Autumn-27/artex/sourceintel"
	"github.com/Autumn-27/artex/traffic"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	ingestOpenAPITool = "ingest_openapi_surface"

	openAPIIngestSummaryPrefix = "api description ingested:"
	openAPIMaxInput            = 8 << 20
	openAPIMaxResult           = 24_000 // bytes of JSON, also of the fact; the harness cuts a result at 30,000
	openAPIShownOperations     = 40
	openAPIFactOperations      = 20
	openAPIMaxHints            = 15
	openAPIFactHints           = 5
	openAPIHintFields          = 15
	openAPIMaxServers          = 20
)

const ingestOpenAPINote = "What the description says, not what the target does. hints name bodies worth a look: record one normal request of the operation, then call probe_body_contract with its exchange_id, the object and candidates of the hint and allow_mutations=true. fields of a hint are the documented types, for you to read. "

// openAPIExchangeStore is the part of the traffic store that this tool reads.
type openAPIExchangeStore interface {
	accessExchangeReader
	ReadEvidence(ctx context.Context, ids []string, consume func(traffic.EvidenceExchange) error) error
	DecodedResponse(id string) (raw string, ok bool)
}

type openAPIOperation struct {
	Op         string   `json:"op"`
	ID         string   `json:"id,omitempty"`
	Auth       string   `json:"auth"` // none, not documented, or the schemes
	Params     []string `json:"params,omitempty"`
	Body       string   `json:"body,omitempty"`
	BodyFields int      `json:"body_fields,omitempty"`
	Deprecated bool     `json:"deprecated,omitempty"`
	// Examples names the credentials that the description has an example or a default for.
	Examples []string `json:"credential_examples,omitempty"`
}

// openAPIHint holds the input of a probe_body_contract call for one operation. The
// exchange has to be recorded first.
type openAPIHint struct {
	Method     string            `json:"method"`
	URL        string            `json:"url"`
	Object     string            `json:"object"`
	Fields     map[string]string `json:"fields"` // name and declared type
	MoreFields int               `json:"more_fields,omitempty"`
	Candidates []string          `json:"candidates"`
}

type openAPIIngestMeta struct {
	TargetHost         string             `json:"target_host"`
	BaseURL            string             `json:"base_url"`
	DescriptionHash    string             `json:"description_hash"`
	Actor              string             `json:"actor,omitempty"`
	Title              string             `json:"title,omitempty"`
	Format             string             `json:"format"`
	OperationsTotal    int                `json:"operations_total"`
	OperationsPublic   int                `json:"operations_without_auth"`
	OperationsWrite    int                `json:"operations_write"`
	FrontierSeeded     *bool              `json:"frontier_seeded"`
	FrontierHash       string             `json:"frontier_hash,omitempty"`
	FrontierCandidates int                `json:"frontier_candidates"`
	Operations         []openAPIOperation `json:"operations,omitempty"`
	Hints              []openAPIHint      `json:"probe_body_contract_hints,omitempty"`
	ServersElsewhere   []string           `json:"servers_elsewhere,omitempty"`
	Truncated          []string           `json:"truncated,omitempty"`
}

// ingestOpenAPISurface reads an API description, seeds a coverage cell set for every
// documented operation on the checked target, as ingest_source_surface does for routes,
// and records one summary fact. It sends nothing.
func (t *ToolSet) ingestOpenAPISurface() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: ingestOpenAPITool,
		Description: "Read an OpenAPI 3 or Swagger 2.0 description (JSON or YAML) of an in-scope API in code, instead of reading it yourself. " +
			"Give path or exchange_id. In a coverage task the documented operations of the target go into the coverage frontier; a summary goes into one fact; nothing is sent. " +
			"Returns the operations, those without authentication first, and hints for probe_body_contract.",
		Schema: obj(map[string]any{
			"path":        str("saved description, relative to your working directory or in ../shared"),
			"exchange_id": str("recorded answer of this task that holds the description"),
			"target_url":  str("http(s) origin of the API, with its base path if it has one; required with path, default: the origin of the exchange"),
			"actor":       map[string]any{"type": "string", "maxLength": db.MaxCoverageActor, "description": "identity for the cells about access control"},
		}),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return t.needExploration(ingestOpenAPITool, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				if t.as == nil {
					return actool.Errorf(ingestOpenAPITool + " is not enabled: AssetStore is not initialized"), nil
				}
				if t.taskID <= 0 {
					return actool.Errorf(ingestOpenAPITool + " requires a task context"), nil
				}
				return t.runIngestOpenAPIWithBackend(ctx, in, tc, &toolSetSourceBackend{t: t})
			})(ctx, in)
		},
	})
}

func (t *ToolSet) runIngestOpenAPIWithBackend(ctx context.Context, in json.RawMessage, tc *actool.ToolContext, backend sourceIngestBackend) (actool.Result, error) {
	var a struct {
		Path       string `json:"path"`
		ExchangeID string `json:"exchange_id"`
		TargetURL  string `json:"target_url"`
		Actor      string `json:"actor"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf("invalid input: " + err.Error()), nil
	}
	a.Path, a.ExchangeID, a.TargetURL = strings.TrimSpace(a.Path), strings.TrimSpace(a.ExchangeID), strings.TrimSpace(a.TargetURL)
	actor := db.NormalizeCoverageField(strings.TrimSpace(a.Actor))
	switch {
	case (a.Path == "") == (a.ExchangeID == ""):
		return actool.Errorf("provide exactly one of path or exchange_id"), nil
	case a.Path != "" && a.TargetURL == "":
		return actool.Errorf("target_url is required with path: the http(s) origin that serves the API"), nil
	case utf8.RuneCountInString(actor) > db.MaxCoverageActor:
		return actool.Errorf(fmt.Sprintf("actor is too long (max %d)", db.MaxCoverageActor)), nil
	}

	var target *openAPITarget
	var err error
	if a.TargetURL != "" { // checked before anything is opened
		if target, err = t.checkOpenAPITarget(a.TargetURL, backend); err != nil {
			return actool.Errorf(err.Error()), nil
		}
	}
	var data []byte
	documentURL := ""
	if a.Path != "" {
		data, err = t.readOpenAPIFile(ctx, a.Path, tc)
	} else {
		data, documentURL, err = t.readOpenAPIExchange(ctx, a.ExchangeID)
	}
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if target == nil {
		if target, err = t.checkOpenAPITarget(traffic.AccessOrigin(documentURL), backend); err != nil {
			return actool.Errorf(err.Error()), nil
		}
	}
	spec, err := openapi.Parse(data, openapi.Limits{Bytes: openAPIMaxInput})
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	target.place(spec, documentURL)
	if !target.found && a.TargetURL == "" {
		env := newDataEnvelope()
		return actool.Errorf("the description names only other servers: give target_url, the origin that serves the API, if it is in scope. " +
			env.intro() + "\n\n" + env.wrap("servers", strings.Join(target.elsewhere, "\n"))), nil
	}

	encoded, _ := json.Marshal(spec)
	sum := sha256.Sum256(encoded)
	hash := hex.EncodeToString(sum[:])
	surface, onTarget := target.surface(spec)
	cells, capped := sourceSurfaceCells(surface, target.origin, actor)
	cellsHash := sourceFrontierCellsHash(cells)
	mode, _, _, err := backend.TaskCoverageConfig(t.taskID)
	if err != nil {
		return actool.Errorf("coverage config: " + err.Error()), nil
	}
	coverageMode := mode == db.TaskModeCoverage

	hints := target.hints(spec, onTarget)
	meta := openAPIIngestMeta{
		TargetHost: target.host, BaseURL: target.origin + target.basePath, DescriptionHash: hash, Actor: actor, Title: spec.Title,
		Format: spec.Format + " " + spec.Version, OperationsTotal: spec.OperationsTotal, FrontierSeeded: new(bool), FrontierCandidates: len(cells),
		Hints: hints[:min(len(hints), openAPIFactHints)], ServersElsewhere: target.elsewhere, Truncated: spec.Truncated,
	}
	documented := len(spec.SecuritySchemes) > 0
	for _, op := range onTarget {
		if op.Public {
			meta.OperationsPublic++
		}
		if openAPIWrites(op) {
			meta.OperationsWrite++
		}
	}
	slices.SortStableFunc(onTarget, func(a, b openapi.Operation) int { return openAPIRank(a) - openAPIRank(b) })
	var shown []openAPIOperation
	for _, op := range onTarget[:min(len(onTarget), openAPIShownOperations)] {
		shown = append(shown, showOpenAPIOperation(op, target.pathOf(op), documented))
	}
	meta.Operations = shown[:min(len(shown), openAPIFactOperations)]

	out := map[string]any{
		"target_host": meta.TargetHost, "base_url": meta.BaseURL, "base_path_from": target.from, "description_hash": hash,
		"title": meta.Title, "format": meta.Format, "coverage_mode": coverageMode,
		"operations_total": meta.OperationsTotal, "operations_without_auth": meta.OperationsPublic, "operations_write": meta.OperationsWrite,
		"operations_elsewhere": len(spec.Operations) - len(onTarget), "servers_not_listed": target.more, "unresolved_refs": spec.UnresolvedRefs,
		"frontier_candidates": len(cells), "frontier_cells_added": 0, "ledger_entries_added": 0, "frontier_capped": false, "frontier_omitted": false,
		"facts_written": 0, "facts_existing": 1,
	}
	for name, list := range map[string][]string{
		"servers_elsewhere": target.elsewhere, "security_schemes": showOpenAPISchemes(spec.SecuritySchemes),
		"external_refs": spec.ExternalRefs, "truncated": spec.Truncated,
	} {
		if len(list) > 0 {
			out[name] = list
		}
	}
	if len(cells) > 0 && !coverageMode {
		out["frontier_skipped"] = "task is not in coverage mode"
	}

	nodes, listErr := backend.ListFactNodes()
	done := listErr == nil && slices.ContainsFunc(nodes, func(n *db.Node) bool {
		return openAPIIngested(n, meta, coverageMode, cellsHash, capped)
	})
	out["already_ingested"] = done
	if done {
		if coverageMode {
			if full, err := backend.CoverageFrontierFull(t.taskID); err == nil {
				out["frontier_capped"] = full
			}
		}
		return openAPIResult(out, shown, hints), nil
	}

	if coverageMode && len(cells) > 0 {
		added, ledger, full, omitted, err := backend.IngestSourceSurfaceCells(t.taskID, target.host, cells, "openapi sha256="+hash, capped)
		if errors.Is(err, db.ErrSourceHostNotInDeclaredScope) {
			return actool.Errorf(openAPIOutOfScope(target.host)), nil
		}
		if err != nil {
			return actool.Errorf("ingest api frontier: " + err.Error()), nil
		}
		omitted = omitted || capped
		_, meta.FrontierHash = sourceHashesForFact(true, omitted, hash, cellsHash)
		*meta.FrontierSeeded = true
		out["frontier_cells_added"], out["ledger_entries_added"], out["frontier_capped"], out["frontier_omitted"] = added, ledger, full || capped, omitted
	}
	for len(quotedJSON(meta)) > openAPIMaxResult && len(meta.Operations)+len(meta.Hints) > 0 {
		meta.Operations, meta.Hints = shortenOpenAPILists(meta.Operations, meta.Hints)
	}
	written, existing, factErrs, err := backend.RecordFacts([]factItem{{
		Summary: fmt.Sprintf("%s %s (%d operations, %d without authentication, %d writes, %d frontier candidates)",
			openAPIIngestSummaryPrefix, target.host, meta.OperationsTotal, meta.OperationsPublic, meta.OperationsWrite, len(cells)),
		Detail: quotedJSON(meta),
		Source: factSourceToolOutput,
	}})
	if err != nil {
		return actool.Errorf("facts: " + err.Error()), nil
	}
	out["facts_written"], out["facts_existing"] = written, existing
	if len(factErrs) > 0 {
		out["fact_errors"] = factErrs
	}
	return openAPIResult(out, shown, hints), nil
}

// openAPIIngested reports whether the fact says that this description was ingested before,
// with nothing left to seed.
func openAPIIngested(n *db.Node, want openAPIIngestMeta, coverageMode bool, cellsHash string, capped bool) bool {
	detail, ok := ingestFactDetail(n, openAPIIngestSummaryPrefix)
	var m openAPIIngestMeta
	if !ok || json.Unmarshal([]byte(detail), &m) != nil {
		return false
	}
	same := m.TargetHost == want.TargetHost && m.BaseURL == want.BaseURL && m.DescriptionHash == want.DescriptionHash && m.Actor == want.Actor
	prior := sourceSurfaceIngestMeta{FrontierSeeded: m.FrontierSeeded, FrontierHash: m.FrontierHash, FrontierCandidates: m.FrontierCandidates}
	return shouldShortCircuitSourceIngest(prior, same, coverageMode, want.FrontierCandidates, cellsHash, capped)
}

// openAPIResult frames the result. The lists at its end are shortened until it fits.
func openAPIResult(out map[string]any, shown []openAPIOperation, hints []openAPIHint) actool.Result {
	for {
		out["operations"], out["operations_shown"], out["hints"] = shown, len(shown), hints
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(out); err != nil {
			return actool.Errorf(ingestOpenAPITool + ": the result could not be encoded")
		}
		if b.Len() <= openAPIMaxResult || len(shown)+len(hints) == 0 {
			env := newDataEnvelope()
			return actool.Text(ingestOpenAPINote + env.intro() + "\n\n" + env.wrap(ingestOpenAPITool, strings.TrimSpace(b.String())))
		}
		out["result_shortened"] = true
		shown, hints = shortenOpenAPILists(shown, hints)
	}
}

func shortenOpenAPILists(shown []openAPIOperation, hints []openAPIHint) ([]openAPIOperation, []openAPIHint) {
	if len(shown) > 10 || len(hints) == 0 {
		return shown[:len(shown)*3/4], hints
	}
	return shown, hints[:len(hints)*3/4]
}

// ---- input ----

func (t *ToolSet) readOpenAPIFile(ctx context.Context, path string, tc *actool.ToolContext) ([]byte, error) {
	dir := ""
	if tc != nil {
		dir = tc.WorkingDir
	}
	named, _ := json.Marshal(map[string]string{"path": path})
	if shared, moved, ok := sharedDirCall(t.workBase, dir, named); ok {
		var in struct {
			Path string `json:"path"`
		}
		_ = json.Unmarshal(moved, &in)
		dir, path = shared, in.Path
	}
	f, err := openScanOutputFor(ctx, t.workBase, dir, path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, openAPIMaxInput+1)) // Parse refuses what is longer
	if err != nil {
		return nil, errors.New("read: the file could not be read")
	}
	return data, nil
}

// readOpenAPIExchange returns the decoded body of a recorded answer and its URL.
func (t *ToolSet) readOpenAPIExchange(ctx context.Context, id string) ([]byte, string, error) {
	store, ok := WireRecorderFrom(ctx).(openAPIExchangeStore)
	if !ok {
		return nil, "", errors.New("exchange_id needs a task with traffic recording: save the description to a file and give path")
	}
	x, err := store.AccessExchange(ctx, t.taskID, id)
	if err != nil {
		return nil, "", errors.New("exchange_id cannot be read: it has to be the id of a complete exchange of this task")
	}
	if x.Answer.Whole {
		return x.Answer.Body, x.URL, nil
	}
	// AccessExchange reads no answer over 1 MiB. DecodedResponse decodes up to 4 MiB.
	incomplete := errors.New("the recorded answer is too large or could not be decoded: save the description to a file and give path")
	header := http.Header{}
	for _, h := range x.Answer.Headers {
		header.Add(h.Name, h.Value)
	}
	head := ""
	var data []byte
	err = store.ReadEvidence(ctx, []string{x.ID}, func(e traffic.EvidenceExchange) (err error) {
		head = e.RespHead
		data, err = io.ReadAll(io.LimitReader(e.Response, openAPIMaxInput+1))
		return err
	})
	if err != nil {
		return nil, "", incomplete
	}
	if encoding := strings.ToLower(strings.TrimSpace(header.Get("Content-Encoding"))); encoding != "" && encoding != "identity" {
		raw, ok := store.DecodedResponse(x.ID)
		if !ok || strings.HasSuffix(raw, "[truncated]") {
			return nil, "", incomplete
		}
		return []byte(strings.TrimPrefix(raw, head)), x.URL, nil
	}
	if strings.Contains(strings.ToLower(header.Get("Transfer-Encoding")), "chunked") {
		// RawHTTP records the chunks as they came, the proxy the body without them.
		if plain, err := io.ReadAll(httputil.NewChunkedReader(bytes.NewReader(data))); err == nil {
			data = plain
		}
	}
	return data, x.URL, nil
}

// ---- target ----

// openAPITarget is the checked origin that the cells are for.
type openAPITarget struct {
	origin, host string   // the origin without a default port
	basePath     string   // in front of every path, "" or /something
	from         string   // where the base path is from
	found        bool     // the description says that the API is on this origin
	elsewhere    []string // other servers it names
	more         int      // of them, not listed
	document     *url.URL // where the description is from
}

func openAPIOutOfScope(host string) string {
	return fmt.Sprintf("target_url %q is not in the task's declared scope; %s never expands scope", host, ingestOpenAPITool)
}

func (t *ToolSet) checkOpenAPITarget(raw string, backend sourceIngestBackend) (*openAPITarget, error) {
	if !strings.Contains(raw, "://") {
		return nil, errors.New("target_url must be an http or https URL")
	}
	base, host, err := normalizeSourceTarget(raw)
	if err != nil {
		return nil, errors.New(strings.ReplaceAll(err.Error(), "target_host", "target_url"))
	}
	declared, err := backend.HostInDeclaredScope(t.taskID, host)
	if err != nil {
		return nil, fmt.Errorf("host scope check: %w", err)
	}
	if !declared {
		return nil, errors.New(openAPIOutOfScope(host))
	}
	u, err := url.Parse(base)
	if err != nil {
		return nil, errors.New("invalid target_url")
	}
	path := u.EscapedPath()
	return &openAPITarget{origin: strings.TrimSuffix(base, path), host: host, basePath: path}, nil
}

// place decides the base path: that of target_url, else that of the first server on the
// target. Servers on other hosts are only listed.
func (g *openAPITarget) place(spec *openapi.Spec, documentURL string) {
	var err error
	if g.document, err = url.Parse(cmp.Or(documentURL, g.origin+"/")); err != nil {
		g.document = &url.URL{Path: "/"}
	}
	path, found := g.on(spec.Servers)
	g.found = found || len(spec.Servers) == 0
	switch {
	case g.basePath != "":
		g.from = "target_url"
	case found:
		g.basePath, g.from = path, "servers"
	default:
		g.from = "none"
	}
	seen := map[string]bool{}
	list := func(servers []string) {
		for _, raw := range servers {
			if _, on := g.on([]string{raw}); on || seen[raw] {
				continue
			}
			seen[raw] = true
			if len(g.elsewhere) == openAPIMaxServers {
				g.more++
				continue
			}
			g.elsewhere = append(g.elsewhere, clipRunes(raw, 200))
		}
	}
	list(spec.Servers)
	for _, op := range spec.Operations {
		list(op.Servers)
	}
}

// on returns the path of the first of the servers that is on the target. A server without
// a host is, and so is one with the host of the target and no port of its own.
func (g *openAPITarget) on(servers []string) (path string, found bool) {
	scheme, hostPort, _ := strings.Cut(g.origin, "://")
	for _, raw := range servers {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		if u.Host == "" {
			return strings.TrimRight(g.document.ResolveReference(u).EscapedPath(), "/"), true
		}
		server := canonicalHostPort(cmp.Or(u.Scheme, scheme), scanHost(u.Hostname()), u.Port())
		if server == hostPort || server == canonicalHostPort("", g.host, "") {
			return strings.TrimRight(u.EscapedPath(), "/"), true
		}
	}
	return "", false
}

// pathOf returns the path of an operation on the target.
func (g *openAPITarget) pathOf(op openapi.Operation) string {
	if own, found := g.on(op.Servers); found {
		return own + op.Path
	}
	return g.basePath + op.Path
}

// The patterns of sourceintel that derive risk hints from a route path.
var (
	openAPISensitivePathRe = regexp.MustCompile(`(?i)/(?:admin|auth|login|token|session|role|permission|user|account|profile|order|invoice|payment|billing|transfer|checkout|refund|coupon|credit|internal|settings|secret|key)(?:/|$)`)
	openAPIBusinessPathRe  = regexp.MustCompile(`(?i)/(?:order|orders|pay|payment|checkout|transfer|refund|coupon|credit|balance|wallet|cart|subscribe|billing|withdraw)(?:/|$)`)
	openAPIObjectPathRe    = regexp.MustCompile(`(?i)/(?:user|users|order|orders|account|accounts|invoice|invoices|profile|profiles|doc|docs|document|file|files|item|items|record|records|project|projects|org|tenant|ticket|message)(?:/|$)`)
)

// surface returns the operations as routes of a source surface, and the operations that
// are on the target: one with servers of its own can be elsewhere.
func (g *openAPITarget) surface(spec *openapi.Spec) (*sourceintel.Surface, []openapi.Operation) {
	s := &sourceintel.Surface{Schema: sourceintel.SchemaVersion}
	var onTarget []openapi.Operation
	for _, op := range spec.Operations {
		if _, found := g.on(op.Servers); len(op.Servers) > 0 && !found {
			continue
		}
		onTarget = append(onTarget, op)
		r := sourceintel.SourceRoute{Method: op.Method, Path: g.pathOf(op), Handler: op.ID, AuthHint: sourceintel.AuthHintProtected}
		if op.Public && len(spec.SecuritySchemes) > 0 {
			r.AuthHint = sourceintel.AuthHintPublic
		} else if op.Public { // the description does not speak about authentication
			r.AuthHint = sourceintel.AuthHintUnknown
		}
		for _, p := range op.Parameters {
			if p.In == "path" || p.In == "query" {
				r.Params = append(r.Params, p.Name)
			}
		}
		if r.AuthHint == sourceintel.AuthHintProtected || openAPISensitivePathRe.MatchString(op.Path) {
			r.RiskHints = append(r.RiskHints, "authn_authz")
		}
		if len(r.Params) > 0 || openAPIObjectPathRe.MatchString(op.Path) {
			r.RiskHints = append(r.RiskHints, "idor_bola")
		}
		if len(r.Params) > 0 || openAPIWrites(op) {
			r.RiskHints = append(r.RiskHints, "injection")
		}
		if openAPIBusinessPathRe.MatchString(op.Path) {
			r.RiskHints = append(r.RiskHints, "business_logic")
		}
		s.Routes = append(s.Routes, r)
	}
	s.Normalize(len(s.Routes), 0, 0)
	return s, onTarget
}

func openAPIWrites(op openapi.Operation) bool {
	return slices.Contains([]string{"POST", "PUT", "PATCH", "DELETE"}, op.Method)
}

// openAPIRank puts operations without authentication first, then those that write.
func openAPIRank(op openapi.Operation) int {
	rank := 0
	if !op.Public {
		rank += 2
	}
	if !openAPIWrites(op) {
		rank++
	}
	return rank
}

func showOpenAPIOperation(op openapi.Operation, path string, documented bool) openAPIOperation {
	row := openAPIOperation{Op: op.Method + " " + clipRunes(path, 200), ID: clipRunes(op.ID, 60), Deprecated: op.Deprecated}
	var needs []string
	for _, alternative := range op.Security {
		needs = append(needs, strings.Join(alternative, " + "))
	}
	if row.Auth = clipRunes(strings.Join(needs, " or "), 100); op.Public {
		row.Auth = "none"
		if !documented {
			row.Auth = "not documented"
		}
	}
	example := func(name string, has bool) {
		if has && len(row.Examples) < 5 {
			row.Examples = append(row.Examples, clipRunes(name, 80))
		}
	}
	for i, p := range op.Parameters {
		example(p.Name, p.HasExample)
		if i < 10 {
			row.Params = append(row.Params, clipRunes(p.Name, 40)+" ("+p.In+")")
		}
	}
	if more := len(op.Parameters) - 10; more > 0 {
		row.Params = append(row.Params, fmt.Sprintf("%d more", more))
	}
	if op.Body != nil {
		row.Body, row.BodyFields = clipRunes(strings.Join(op.Body.ContentTypes, ", "), 80), len(op.Body.Fields)
		for _, f := range op.Body.Fields {
			example(f.Path, f.HasExample)
		}
	}
	return row
}

func showOpenAPISchemes(schemes []openapi.SecurityScheme) []string {
	var out []string
	for _, s := range schemes[:min(len(schemes), 10)] {
		where := strings.TrimSpace(s.Scheme + " " + s.In + " " + s.Param)
		for _, f := range s.Flows {
			where += " " + f.Flow
		}
		out = append(out, clipRunes(s.Name+": "+s.Type+" "+where, 160))
	}
	if len(schemes) > 10 {
		out = append(out, fmt.Sprintf("%d more", len(schemes)-10))
	}
	return out
}

// ---- hints ----

// A name that says who owns an object, what it costs or what its owner may do.
var openAPITellingNameRe = regexp.MustCompile(`(?i)role|owner|status|state|verif|price|amount|admin|permission|privilege|scope|balance|credit|discount|total|paid|approved|active|enabled|locked|tenant|plan$|quota|limit|(?:user|account|org|organi[sz]ation|customer)_?id$|^is_`)

// openAPIResource names what a path is about: /users and /users/{id} are the same.
func openAPIResource(path string) string {
	for {
		path = strings.TrimRight(path, "/")
		i := strings.LastIndexByte(path, '/')
		if i < 0 || !strings.HasPrefix(path[i:], "/{") || !strings.HasSuffix(path, "}") {
			return path
		}
		path = path[:i]
	}
}

// hints lists the JSON bodies that probe_body_contract can look at, those with the most
// telling candidates first.
func (g *openAPITarget) hints(spec *openapi.Spec, ops []openapi.Operation) []openAPIHint {
	answers := map[string][]string{}
	for _, op := range spec.Operations {
		key := openAPIResource(op.Path)
		answers[key] = append(answers[key], op.ResponseFields...)
	}
	type rated struct {
		hint    openAPIHint
		telling int
	}
	var all []rated
	for _, op := range ops {
		if op.Body == nil || op.Method == "DELETE" || !openAPIWrites(op) || !slices.ContainsFunc(op.Body.ContentTypes, openapi.IsJSON) {
			continue
		}
		object, fields := openAPIHintObject(op.Body)
		r := rated{hint: openAPIHint{Method: op.Method, URL: g.origin + g.pathOf(op), Object: object, Fields: map[string]string{}, Candidates: []string{}}}
		names := slices.Clone(answers[openAPIResource(op.Path)])
		for _, f := range fields {
			if f.ReadOnly {
				names = append(names, f.Path)
				continue
			}
			names = slices.DeleteFunc(names, func(n string) bool { return n == f.Path })
			if len(r.hint.Fields) == openAPIHintFields {
				r.hint.MoreFields++
				continue
			}
			r.hint.Fields[f.Path] = openAPIFieldType(f)
		}
		slices.SortFunc(names, func(a, b string) int {
			ta, tb := openAPITellingNameRe.MatchString(a), openAPITellingNameRe.MatchString(b)
			if ta != tb {
				if ta {
					return -1
				}
				return 1
			}
			return strings.Compare(a, b)
		})
		for _, name := range slices.Compact(names) {
			if len(r.hint.Candidates) == contractMaxCandidates {
				break
			}
			if len(name) > 100 || strings.TrimSpace(name) == "" {
				continue // probe_body_contract refuses it
			}
			r.hint.Candidates = append(r.hint.Candidates, name)
			if openAPITellingNameRe.MatchString(name) {
				r.telling++
			}
		}
		all = append(all, r)
	}
	slices.SortStableFunc(all, func(a, b rated) int {
		return cmp.Or(b.telling-a.telling, len(b.hint.Candidates)-len(a.hint.Candidates))
	})
	out := []openAPIHint{}
	for _, r := range all[:min(len(all), openAPIMaxHints)] {
		out = append(out, r.hint)
	}
	return out
}

// openAPIHintObject returns the object of a body to look at, as probe_body_contract names
// it, and its fields: the body, the first element of a list, or the one object inside a
// body that holds nothing else.
func openAPIHintObject(body *openapi.Body) (object string, fields []openapi.Field) {
	prefix := ""
	if body.Type == "array" {
		object, prefix = "0", "[]."
	}
	inside := func(prefix string) []openapi.Field {
		var out []openapi.Field
		for _, f := range body.Fields {
			// The path of a field further inside has a dot. So can a name, which a
			// dotted object path cannot hold.
			if name, ok := strings.CutPrefix(f.Path, prefix); ok && name != "" && !strings.Contains(name, ".") {
				name, list := strings.CutSuffix(name, "[]")
				if f.Path = strings.TrimSuffix(name, "[]"); list {
					f.Type = "array of " + cmp.Or(f.Type, "any")
				}
				out = append(out, f)
			}
		}
		return out
	}
	fields = inside(prefix)
	if len(fields) == 1 && fields[0].Type == "object" {
		if inner := inside(prefix + fields[0].Path + "."); len(inner) > 0 {
			return strings.TrimPrefix(object+"."+fields[0].Path, "."), inner
		}
	}
	return object, fields
}

func openAPIFieldType(f openapi.Field) string {
	parts := []string{strings.TrimSpace(cmp.Or(f.Type, "any") + " " + clipRunes(f.Format, 30))}
	add := func(name, value string) {
		if value != "" {
			parts = append(parts, name+" "+value)
		}
	}
	if f.Required {
		parts = append(parts, "required")
	}
	add("min", f.Min)
	add("max", f.Max)
	add("min length", f.MinLength)
	add("max length", f.MaxLength)
	if f.Pattern {
		parts = append(parts, "pattern")
	}
	add("one of", clipRunes(strings.Join(f.Enum, "|"), 60))
	return strings.Join(parts, ", ")
}
