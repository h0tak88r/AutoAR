package agent

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/binaryintel"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sourceintel"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	binaryIngestTimeout    = 20 * time.Second
	binaryIngestMaxResult  = 24_000 // bytes; the harness cuts at 30,000, less its own framing
	binaryIngestMaxListed  = 40     // entries of one list in the result, before it has to shrink
	binaryIngestMaxInFact  = 10     // entries of one list in the fact
	binaryIngestMaxHosts   = 50     // hosts in the fact about other hosts
	binarySurfaceSummary   = "binary surface ingested:"
	binaryIngestReadNext   = "Read next: the skill binary-security-review tells how to judge the checks. A missing protection alone is a hardening observation, not a finding, and an import category only says what to read first."
	binaryIngestReadGhidra = " For the code: ghidra_analyze with the file in your working directory, then ghidra_attack_surface for the functions to read first, ghidra_imports and ghidra_xrefs from an import to its callers, and ghidra_decompile."
)

// binaryIngestBackend is what the tool needs of the stores.
type binaryIngestBackend interface {
	sourceIngestBackend
	AppInDeclaredScope(taskID int64, pkg string) (bool, error)
	IngestAndroidSurfaceCells(taskID int64, pkg string, cells []db.AndroidFrontierCell, evidence string, candidatesOmitted bool) (added, ledgerAdded int, capped bool, err error)
	// InsertAssets is insertAndroidAssets.
	InsertAssets(ctx context.Context, assets []assetInputItem, out map[string]any) (r actool.Result, failed int, seedErr string, err error)
}

type toolSetBinaryBackend struct{ toolSetSourceBackend }

func (b *toolSetBinaryBackend) AppInDeclaredScope(taskID int64, pkg string) (bool, error) {
	return b.t.as.AppInDeclaredScope(taskID, pkg)
}

func (b *toolSetBinaryBackend) IngestAndroidSurfaceCells(taskID int64, pkg string, cells []db.AndroidFrontierCell, evidence string, candidatesOmitted bool) (int, int, bool, error) {
	return b.t.as.IngestAndroidSurfaceCells(taskID, pkg, cells, evidence, candidatesOmitted)
}

func (b *toolSetBinaryBackend) InsertAssets(ctx context.Context, assets []assetInputItem, out map[string]any) (actool.Result, int, string, error) {
	return b.t.insertAndroidAssets(ctx, assets, out)
}

// ingestBinarySurface reads the metadata of a compiled program in the server
// process (package binaryintel; nothing is run), records it as one fact and the
// hosts outside the scope as a second one, registers its in-scope addresses as
// assets, and opens at most four cells for a declared target the program belongs to.
func (t *ToolSet) ingestBinarySurface() actool.CoreTool {
	const name = "ingest_binary_surface"
	return actool.Build(actool.Spec{
		Name: name,
		Description: "Read the metadata of a compiled program or library (ELF, PE, Mach-O) without running it: architecture, toolchain, hardening checks, imports by risk category, unusual sections, embedded addresses, secret previews.\n" +
			"Records one fact, and a second one for hosts outside the scope; registers embedded in-scope URLs and hosts as assets. With target_host or android_package (the declared scope entry the file belongs to) a coverage task also gets a few frontier cells.\n" +
			"Unpack a library from an APK or archive first. Files up to 256 MiB; call it once per file.",
		Schema: obj(map[string]any{
			"path":            str("the file, relative to your working directory, or ../shared/<file>"),
			"target_host":     str("optional: declared host or http(s) base URL that serves or ships the file"),
			"android_package": str("optional, instead of target_host: declared app package that contains the file"),
			"actor": map[string]any{
				"type":        "string",
				"maxLength":   db.MaxCoverageActor,
				"description": "optional caller identity, kept in the fact",
			},
		}, "path"),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return t.needExploration(name, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				if t.as == nil {
					return actool.Errorf(name + " is not enabled: AssetStore is not initialized"), nil
				}
				if t.taskID <= 0 {
					return actool.Errorf(name + " requires a task context"), nil
				}
				return t.runIngestBinarySurface(ctx, in, tc, &toolSetBinaryBackend{toolSetSourceBackend{t: t}})
			})(ctx, in)
		},
	})
}

// binaryTarget is what the caller says about the file.
type binaryTarget struct {
	file    string // base name
	baseURL string // with host, for a declared web target
	host    string
	pkg     string // declared Android package
	actor   string
}

func (b binaryTarget) name() string {
	if b.pkg != "" {
		return "android:" + b.pkg
	}
	return b.baseURL
}

func (t *ToolSet) runIngestBinarySurface(ctx context.Context, in json.RawMessage, tc *actool.ToolContext, backend binaryIngestBackend) (actool.Result, error) {
	workingDir := ""
	if tc != nil {
		workingDir = tc.WorkingDir
	}
	if dir, abs, ok := sharedDirCall(t.workBase, workingDir, in); ok {
		workingDir, in = dir, abs
	}
	var a struct {
		Path           string `json:"path"`
		TargetHost     string `json:"target_host"`
		AndroidPackage string `json:"android_package"`
		Actor          string `json:"actor"`
	}
	if err := json.Unmarshal(in, &a); err != nil || strings.TrimSpace(a.Path) == "" {
		return actool.Errorf("path is required"), nil
	}
	target := binaryTarget{file: path.Base(filepath.ToSlash(a.Path)), actor: db.NormalizeCoverageField(a.Actor)}
	if utf8.RuneCountInString(target.actor) > db.MaxCoverageActor {
		return actool.Errorf(fmt.Sprintf("actor is too long (max %d)", db.MaxCoverageActor)), nil
	}
	// The scope is checked before the file is opened and anything is written.
	switch host, pkg := strings.TrimSpace(a.TargetHost), strings.TrimSpace(a.AndroidPackage); {
	case host != "" && pkg != "":
		return actool.Errorf("provide target_host or android_package, not both"), nil
	case host != "":
		var err error
		if target.baseURL, target.host, err = normalizeSourceTarget(host); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		declared, err := backend.HostInDeclaredScope(t.taskID, target.host)
		if err != nil {
			return actool.Errorf("host scope check: " + err.Error()), nil
		}
		if !declared {
			return actool.Errorf(fmt.Sprintf("target_host %q is not in the task's declared scope; ingest_binary_surface never expands scope", target.host)), nil
		}
	case pkg != "":
		var err error
		if target.pkg, err = db.NormalizeAndroidPackage(pkg); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		declared, err := backend.AppInDeclaredScope(t.taskID, target.pkg)
		if err != nil {
			return actool.Errorf("app scope check: " + err.Error()), nil
		}
		if !declared {
			return actool.Errorf("app package is not in the task's declared scope; add an app scope entry for " + target.pkg), nil
		}
	}

	f, err := openScanOutputFor(ctx, t.workBase, workingDir, a.Path)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	defer f.Close()
	surface, err := analyzeBinary(ctx, f, binaryIngestTimeout)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return t.recordBinarySurface(ctx, surface, target, backend)
}

// ctxReaderAt ends a long read when the run is cancelled.
type ctxReaderAt struct {
	ctx context.Context
	r   io.ReaderAt
}

func (c ctxReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.ReadAt(p, off)
}

func analyzeBinary(ctx context.Context, f *os.File, limit time.Duration) (*binaryintel.Surface, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, errors.New("read: the file could not be read")
	}
	s, err := binaryintel.Analyze(ctxReaderAt{ctx, f}, st.Size(), binaryintel.Options{Deadline: time.Now().Add(limit)})
	switch {
	case ctx.Err() != nil:
		return nil, errors.New("cancelled while the file was read; nothing was recorded")
	case errors.Is(err, binaryintel.ErrUnknownFormat):
		return nil, errors.New("the file is not an ELF, PE or Mach-O program; unpack an archive first")
	case err != nil:
		return nil, errors.New("read: the file could not be read")
	}
	return s, nil
}

// binarySurfaceMeta is the detail of the ingest fact. A later call for the same
// file finds it by SHA256, Target and Actor.
type binarySurfaceMeta struct {
	SHA256 string `json:"sha256"`
	Target string `json:"target,omitempty"`
	Actor  string `json:"actor,omitempty"`
	File   string `json:"file"`
	Size   int64  `json:"size"`
	Format string `json:"format"`

	Programs     []string            `json:"programs"` // one per architecture
	Toolchain    []string            `json:"toolchain,omitempty"`
	Weak         []string            `json:"weak_checks,omitempty"`
	AlsoAbsent   []string            `json:"also_absent,omitempty"` // see commonlyAbsent
	Entitlements []string            `json:"weakening_entitlements,omitempty"`
	Imports      map[string][]string `json:"imports,omitempty"`
	Sections     []string            `json:"sections,omitempty"`
	Secrets      []string            `json:"secrets,omitempty"` // kind, preview, hash

	SecretsTotal     int      `json:"secrets_total"`
	EndpointsTotal   int      `json:"endpoints_total"`
	EndpointsInScope int      `json:"endpoints_in_scope"`
	Truncated        []string `json:"truncated,omitempty"`

	// Incomplete is set when the time limit cut the reading, FrontierSeeded when
	// every cell was stored, AssetsHash when every asset was. A later call is
	// skipped only when it could add nothing.
	Incomplete     bool   `json:"incomplete,omitempty"`
	FrontierSeeded bool   `json:"frontier_seeded,omitempty"`
	AssetsHash     string `json:"assets_hash,omitempty"`
}

// commonlyAbsent are checks that most sound programs do not pass, or that say
// nothing about a weakness. They are reported, but open no cell.
var commonlyAbsent = []string{"cet", "encryption", "restrict", "signature"}

var binaryVersionRe = regexp.MustCompile(`^[0-9A-Za-z.+-]{1,24}$`)

// hintName is a tool of the build. Its name is one of ours, but its version is
// text of the file: only a plain one is taken into a fact.
func hintName(h binaryintel.Hint) string {
	if v := strings.TrimPrefix(h.Version, "go"); binaryVersionRe.MatchString(v) {
		return h.Name + " " + v
	}
	return h.Name
}

func describeBinary(s *binaryintel.Surface, target binaryTarget) binarySurfaceMeta {
	m := binarySurfaceMeta{SHA256: s.SHA256, Target: target.name(), Actor: target.actor,
		File: sourceintel.BoundSnippet(target.file, 120), Size: s.Size, Format: s.Format,
		Imports: map[string][]string{}, SecretsTotal: len(s.Secrets), EndpointsTotal: len(s.Endpoints),
		Truncated: slices.Clone(s.Truncated)}
	m.Incomplete = slices.ContainsFunc(s.Warnings, func(w string) bool { return strings.HasPrefix(w, "time limit") })
	for _, im := range s.Images {
		label := ""
		if len(s.Images) > 1 {
			label = im.Arch + " "
		}
		m.Programs = append(m.Programs, fmt.Sprintf("%s %s, %d-bit, %s, symbols %s", im.Arch, im.Type, im.Bits, im.Linking, im.Symbols))
		for _, h := range im.Toolchain {
			m.Toolchain = append(m.Toolchain, h.Kind+" "+hintName(h))
		}
		for _, c := range im.Hardening {
			if c.State != binaryintel.Absent && c.State != binaryintel.Partial {
				continue
			}
			if c.Name == "safe_entitlements" {
				m.Entitlements = append(m.Entitlements, label+c.Detail)
			}
			if entry := label + c.Name + " " + c.State; slices.Contains(commonlyAbsent, c.Name) {
				m.AlsoAbsent = append(m.AlsoAbsent, entry)
			} else {
				m.Weak = append(m.Weak, entry)
			}
		}
		for _, g := range im.Imports {
			m.Imports[g.Category] = append(m.Imports[g.Category], g.Symbols...)
		}
		for _, n := range im.Sections {
			m.Sections = append(m.Sections, fmt.Sprintf("%s%s %s, %d bytes, entropy %.2f: %s",
				label, sourceintel.BoundSnippet(n.Name, 40), n.Access, n.Size, n.Entropy, strings.Join(n.Reasons, ", ")))
		}
	}
	for _, sec := range s.Secrets {
		m.Secrets = append(m.Secrets, sec.Kind+" "+sec.Preview+" sha256="+sec.SHA256)
	}
	short := func(name string, list []string) []string {
		slices.Sort(list)
		list = slices.Compact(list)
		if len(list) > binaryIngestMaxInFact {
			m.Truncated = append(m.Truncated, name)
			list = list[:binaryIngestMaxInFact]
		}
		return list
	}
	m.Toolchain, m.Sections, m.Secrets = short("toolchain", m.Toolchain), short("sections", m.Sections), short("secrets", m.Secrets)
	for category, names := range m.Imports {
		m.Imports[category] = short("imports", names)
	}
	slices.Sort(m.Truncated)
	m.Truncated = slices.Compact(m.Truncated)
	return m
}

// summary holds no free text of the file: a fact summary is read as our own words.
func (m binarySurfaceMeta) summary(s *binaryintel.Surface) string {
	var archs []string
	built := ""
	for _, im := range s.Images {
		archs = append(archs, im.Arch)
		for _, kind := range []string{"language", "compiler"} {
			for _, h := range im.Toolchain {
				if h.Kind == kind && built == "" {
					built = ", " + hintName(h)
				}
			}
		}
	}
	format := map[string]string{"elf": "ELF", "pe": "PE", "macho": "Mach-O"}[s.Format]
	return fmt.Sprintf("%s %s %s %s%s, %d weak protections, %d risky import groups, %d endpoints, %d secrets, sha256 %s",
		binarySurfaceSummary, format, strings.Join(archs, "+"), s.Images[0].Type, built,
		len(m.Weak), len(m.Imports), m.EndpointsTotal, m.SecretsTotal, m.SHA256[:12])
}

// cells asks one question per risk area about the file, never one per import: a
// seeded cell stays open until a worker decides it. The vectors are those of the
// Android ingest, so for an app both tools mean the same cell.
func (m binarySurfaceMeta) cells(target binaryTarget) []db.SourceFrontierCell {
	surface := target.name()
	if target.host != "" {
		surface = joinBaseRouteURL(target.baseURL, url.PathEscape(target.file))
	}
	var cells []db.SourceFrontierCell
	add := func(when bool, vector, risk string) {
		if when {
			cells = append(cells, db.SourceFrontierCell{Surface: db.ClampCoverageField(surface, db.MaxCoverageSurface), Vector: vector, RiskArea: risk})
		}
	}
	add(len(m.Weak) > 0 || len(m.Imports["unbounded_copy"]) > 0, "static:native", db.AndroidRiskNativeCode)
	add(len(m.Weak) > 0, "static:hardening", db.AndroidRiskInsecureConfig)
	add(m.SecretsTotal > 0, "static:secrets", db.AndroidRiskHardcodedSecret)
	add(len(m.Imports["weak_crypto"]) > 0, "static:crypto", db.AndroidRiskWeakCrypto)
	return cells
}

// binaryAddresses splits the addresses of the file into assets, for hosts in the
// declared scope, and the names of all other hosts.
func binaryAddresses(endpoints []binaryintel.Endpoint, checkScope func(host string) (bool, error)) (assets []assetInputItem, others []string, err error) {
	inScope := map[string]bool{}
	hosts, other := map[string]bool{}, map[string]bool{}
	var urls []string
	for _, e := range endpoints {
		host := scanHost(e.Host)
		declared, seen := inScope[host]
		if !seen && host != "" && !e.ThirdParty {
			if declared, err = checkScope(host); err != nil {
				return nil, nil, err
			}
			inScope[host] = declared
		}
		if !declared {
			other[cmp.Or(host, e.Host)] = true
			continue
		}
		// A URL that was cut or redacted is no address to test, but its host is one.
		if _, _, web := androidEndpointURL(e.Value); web && !strings.HasSuffix(e.Value, "...") && !strings.Contains(e.Value, "[REDACTED]") {
			urls = append(urls, e.Value)
		} else {
			hosts[host] = true
		}
	}
	if assets, _, _, err = collectAndroidEndpointAssets(urls, nil, inScope, checkScope); err != nil {
		return nil, nil, err
	}
	for _, host := range slices.Sorted(maps.Keys(hosts)) {
		if net.ParseIP(host) != nil {
			assets = append(assets, assetInputItem{Type: "ip", IP: host})
		} else {
			assets = append(assets, assetInputItem{Type: "subdomain", Domain: host})
		}
	}
	return assets, slices.Sorted(maps.Keys(other)), nil
}

func (t *ToolSet) recordBinarySurface(ctx context.Context, s *binaryintel.Surface, target binaryTarget, backend binaryIngestBackend) (actool.Result, error) {
	mode, _, _, err := backend.TaskCoverageConfig(t.taskID)
	if err != nil {
		return actool.Errorf("coverage config: " + err.Error()), nil
	}
	assets, others, err := binaryAddresses(s.Endpoints, func(host string) (bool, error) {
		return backend.HostInDeclaredScope(t.taskID, host)
	})
	if err != nil {
		return actool.Errorf("host scope check: " + err.Error()), nil
	}
	assetsHash := ""
	if len(assets) > 0 {
		raw, _ := json.Marshal(assets)
		assetsHash = fmt.Sprintf("%x", sha256.Sum256(raw))
	}
	meta := describeBinary(s, target)
	meta.EndpointsInScope = len(assets)
	cells := meta.cells(target)
	out := map[string]any{
		"target": meta.Target, "already_ingested": false, "coverage_mode": mode == db.TaskModeCoverage,
		"frontier_candidates": len(cells), "frontier_cells_added": 0, "ledger_entries_added": 0, "frontier_capped": false,
		"endpoints_in_scope": len(assets), "hosts_external": len(others),
		"assets_written": 0, "facts_written": 0, "facts_existing": 0,
	}
	seed := false
	switch {
	case len(cells) == 0:
	case mode != db.TaskModeCoverage:
		out["frontier_skipped"] = "task is not in coverage mode"
	case meta.Target == "":
		out["frontier_skipped"] = "no target given; to open frontier cells call again with target_host or android_package, a declared scope entry this file belongs to"
	default:
		seed = true
	}

	nodes, err := backend.ListFactNodes()
	if err != nil {
		return actool.Errorf("facts: " + err.Error()), nil
	}
	if slices.ContainsFunc(nodes, func(n *db.Node) bool {
		raw, ok := ingestFactDetail(n, binarySurfaceSummary)
		var prior binarySurfaceMeta
		return ok && json.Unmarshal([]byte(raw), &prior) == nil &&
			prior.SHA256 == meta.SHA256 && prior.Target == meta.Target && prior.Actor == meta.Actor &&
			!prior.Incomplete && (!seed || prior.FrontierSeeded) && prior.AssetsHash == assetsHash
	}) {
		out["already_ingested"], out["facts_existing"] = true, 1
		return t.binaryResult(out, s)
	}

	if seed {
		added, ledger, omitted, err := t.seedBinaryCells(cells, target, "binary sha256="+meta.SHA256, backend)
		if err != nil {
			return actool.Errorf("ingest binary frontier: " + err.Error()), nil
		}
		out["frontier_cells_added"], out["ledger_entries_added"], out["frontier_capped"] = added, ledger, omitted
		meta.FrontierSeeded = !omitted
	}
	if len(assets) > 0 {
		r, failed, seedErr, err := backend.InsertAssets(ctx, assets, out)
		if err != nil || r.IsError {
			return r, err
		}
		if failed == 0 && seedErr == "" {
			meta.AssetsHash = assetsHash
		}
	}
	facts := []factItem{{Summary: meta.summary(s), Detail: quotedJSON(meta), Source: factSourceToolOutput}}
	if len(others) > 0 {
		facts = append(facts, factItem{
			Summary: fmt.Sprintf("binary surface external hosts: %d outside the declared scope or of known services, sha256 %s, intel only", len(others), meta.SHA256[:12]),
			Detail: quotedJSON(map[string]any{"sha256": meta.SHA256, "total": len(others), "truncated": len(others) > binaryIngestMaxHosts,
				"hosts": others[:min(len(others), binaryIngestMaxHosts)]}),
			Source: factSourceThirdPartyIntel,
		})
	}
	written, existing, factErrs, err := backend.RecordFacts(facts)
	if err != nil {
		return actool.Errorf("facts: " + err.Error()), nil
	}
	out["facts_written"], out["facts_existing"] = written, existing
	if len(factErrs) > 0 {
		out["fact_errors"] = factErrs
	}
	return t.binaryResult(out, s)
}

// seedBinaryCells stores the cells through the ingest of the target's kind,
// which checks the scope and the coverage mode again.
func (t *ToolSet) seedBinaryCells(cells []db.SourceFrontierCell, target binaryTarget, evidence string, backend binaryIngestBackend) (added, ledger int, omitted bool, err error) {
	if target.pkg == "" {
		added, ledger, _, omitted, err = backend.IngestSourceSurfaceCells(t.taskID, target.host, cells, evidence, false)
		return added, ledger, omitted, err
	}
	var app []db.AndroidFrontierCell
	for _, c := range cells {
		app = append(app, db.AndroidFrontierCell{Surface: c.Surface, Vector: c.Vector, RiskArea: c.RiskArea})
	}
	return backend.IngestAndroidSurfaceCells(t.taskID, target.pkg, app, evidence, false)
}

// binaryResult frames the outcome and the surface as data: both can quote the
// file. The lists of the surface shrink until the text fits.
func (t *ToolSet) binaryResult(out map[string]any, s *binaryintel.Surface) (actool.Result, error) {
	note := binaryIngestReadNext
	if t.ghidraClient().Configured() {
		note += binaryIngestReadGhidra
	}
	for limit := binaryIngestMaxListed; ; limit /= 2 {
		view, cut := shortBinarySurface(s, limit)
		out["surface"] = view
		if len(cut) > 0 {
			out["shown_in_part"] = cut
		}
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(out); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if limit > 0 && b.Len() > binaryIngestMaxResult { // spares the framing of a large text
			continue
		}
		env := newDataEnvelope()
		text := note + env.intro() + "\n\n" + env.wrap("ingest_binary_surface", strings.TrimSpace(b.String()))
		if len(text) <= binaryIngestMaxResult || limit == 0 {
			return actool.Text(text), nil
		}
	}
}

// shortBinarySurface copies s with at most limit entries in each list, and gives
// the full length of every list it cut. One image is always kept.
func shortBinarySurface(s *binaryintel.Surface, limit int) (binaryintel.Surface, map[string]int) {
	view, cut := *s, map[string]int{}
	view.Endpoints = firstOf(cut, "endpoints", s.Endpoints, limit)
	view.Secrets = firstOf(cut, "secrets", s.Secrets, limit)
	// The strings are sorted by category; each keeps its first ones.
	perCategory := map[string]int{}
	view.Strings = nil
	for _, n := range s.Strings {
		if perCategory[n.Category]++; perCategory[n.Category] <= limit/4 {
			view.Strings = append(view.Strings, n)
		}
	}
	if len(view.Strings) < len(s.Strings) {
		cut["strings"] = len(s.Strings)
	}
	view.Images = slices.Clone(firstOf(cut, "images", s.Images, max(limit, 1)))
	for i := range view.Images {
		im, label := &view.Images[i], ""
		if len(s.Images) > 1 {
			label = im.Arch + " "
		}
		im.Libraries = firstOf(cut, label+"libraries", im.Libraries, limit)
		im.RunPaths = firstOf(cut, label+"run_paths", im.RunPaths, limit)
		im.Toolchain = firstOf(cut, label+"toolchain", im.Toolchain, limit)
		im.Packages = firstOf(cut, label+"packages", im.Packages, limit)
		im.Sections = firstOf(cut, label+"sections", im.Sections, limit)
		im.Exports = firstOf(cut, label+"exports", im.Exports, limit)
		im.Entitlements = firstOf(cut, label+"entitlements", im.Entitlements, limit)
		im.Imports = slices.Clone(firstOf(cut, label+"imports", im.Imports, limit))
		for j := range im.Imports {
			g := &im.Imports[j] // Total says how many there are
			g.Symbols = g.Symbols[:min(len(g.Symbols), limit)]
		}
	}
	return view, cut
}

func firstOf[T any](cut map[string]int, name string, list []T, limit int) []T {
	if len(list) <= limit {
		return list
	}
	cut[name] = len(list)
	return list[:limit]
}
