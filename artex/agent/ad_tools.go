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
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/adgraph"
	"github.com/Autumn-27/artex/db"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	ingestADTool = "ingest_ad_surface"
	adPathsTool  = "ad_attack_paths"

	adIngestSummaryPrefix = "ad surface ingested:"
	adSnapshotName        = "ad_surface.json"
	adMaxFiles            = 100
	adMaxInput            = 1 << 30 // bytes of all files of one call
	adMaxInline           = 1 << 20
	adMaxResult           = 24_000 // bytes of a result, and of the detail of the fact; the harness cuts a result at 30,000
	adFactPaths           = 10
	adMaxAccounts         = 50
	adFileErrors          = 10 // shown
)

const (
	ingestADNote = "What the exports say, not what the directory does now. A way with the status conditional still has the open points in needs. Ask ad_attack_paths for other starts, targets and objects. "
	adPathsNote  = "Computed from the exports that were ingested, not from the directory as it is now: check a step, read-only, before you rely on it. "
)

// adSlot lets one directory at a time into memory: a large one takes some hundred MiB. It
// also keeps two calls from writing the snapshot at once.
var adSlot = make(chan struct{}, 1)

func enterADSlot(ctx context.Context) (leave func(), err error) {
	select {
	case adSlot <- struct{}{}:
		return func() { <-adSlot }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// ingestADSurface reads exports of an Active Directory, keeps what the analysis needs of
// them in the shared directory of the task, seeds coverage cells and records one summary
// fact. It sends nothing.
func (t *ToolSet) ingestADSurface() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: ingestADTool,
		Description: "Read exports of an Active Directory in code, instead of reading them yourself: the JSON files of a BloodHound collector (version 4 or later, unpacked), certipy find -json, the JSON files of ldapdomaindump, and what nmap (-oX) says about SMB signing or NetExec (text or CSV) about SMB and LDAP signing. " +
			"They are added to what was ingested before. The tool computes which principals reach tier zero through memberships, permissions, delegation, certificate services and settings, and records one fact; the best ways then appear in unlocked_chains. In a coverage task it adds cells to the coverage frontier. No password, hash or key is kept, and nothing is sent. " +
			"Without a file it computes the stored directory again, for example after an account was saved with save_task_credential.",
		Schema: obj(map[string]any{
			"paths": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "maxItems": adMaxFiles,
				"description": "export files, relative to your working directory or in ../shared"},
			"content":        map[string]any{"type": "string", "description": "the text of one small export, instead of a file"},
			"unsigned_hosts": str("file with hosts that do not require SMB signing, one on each line and nothing else: such a list does not say what it is"),
			"target_host":    str("host in the declared scope that the coverage cells are for, such as the address of a domain controller; default: each domain that is itself in the declared scope"),
			"replace":        map[string]any{"type": "boolean", "description": "forget what was ingested before"},
		}),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return t.needExploration(ingestADTool, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				if t.as == nil {
					return actool.Errorf(ingestADTool + " is not enabled: AssetStore is not initialized"), nil
				}
				if t.taskID <= 0 {
					return actool.Errorf(ingestADTool + " requires a task context"), nil
				}
				accounts, err := t.ts.TaskCredentials(t.taskID)
				if err != nil {
					return actool.Errorf("saved accounts: " + err.Error()), nil
				}
				return t.runIngestAD(ctx, in, tc, &toolSetSourceBackend{t: t}, accounts)
			})(ctx, in)
		},
	})
}

type adIngestInput struct {
	Paths         []string `json:"paths"`
	Content       string   `json:"content"`
	UnsignedHosts string   `json:"unsigned_hosts"`
	TargetHost    string   `json:"target_host"`
	Replace       bool     `json:"replace"`
}

type adFileError struct {
	File  string `json:"file"`
	Error string `json:"error"`
}

// adSavedPaths are the ways from the accounts that are saved for the task.
type adSavedPaths struct {
	Accounts []string       `json:"accounts"`
	Paths    []adgraph.Path `json:"paths"`
	Total    int            `json:"total"`
	Notes    []string       `json:"notes,omitempty"`
}

// adView is a summary of the directory as a result shows it.
type adView struct {
	Saved     *adSavedPaths `json:"from_saved_accounts,omitempty"`
	Disabled  []string      `json:"saved_accounts_disabled,omitempty"`
	Shortened bool          `json:"result_shortened,omitempty"`
	adgraph.Surface
}

type adIngestResult struct {
	Hash               string        `json:"surface_sha256"`
	Snapshot           string        `json:"snapshot"`
	FilesRead          int           `json:"files_read"`
	FilesFailed        int           `json:"files_failed,omitempty"`
	FileErrors         []adFileError `json:"file_errors,omitempty"`
	AlreadyIngested    bool          `json:"already_ingested"`
	CoverageMode       bool          `json:"coverage_mode"`
	FrontierCandidates int           `json:"frontier_candidates"`
	CellsAdded         int           `json:"frontier_cells_added"`
	LedgerAdded        int           `json:"ledger_entries_added"`
	FrontierCapped     bool          `json:"frontier_capped"`
	FrontierOmitted    bool          `json:"frontier_omitted"`
	FrontierSkipped    string        `json:"frontier_skipped,omitempty"`
	FactsWritten       int           `json:"facts_written"`
	FactsExisting      int           `json:"facts_existing"`
	FactErrors         []string      `json:"fact_errors,omitempty"`
	adView
}

func (t *ToolSet) runIngestAD(ctx context.Context, in json.RawMessage, tc *actool.ToolContext, backend sourceIngestBackend, accounts []db.TaskCredential) (actool.Result, error) {
	var a adIngestInput
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf("invalid input: " + err.Error()), nil
	}
	if len(a.Paths) > adMaxFiles {
		return actool.Errorf(fmt.Sprintf("at most %d files in one call: ingest the others with another one", adMaxFiles)), nil
	}
	if len(a.Content) > adMaxInline {
		return actool.Errorf("content is too long: save the export to a file and give paths"), nil
	}
	target := ""
	if raw := strings.TrimSpace(a.TargetHost); raw != "" { // checked before anything is opened
		var err error
		if _, target, err = normalizeSourceTarget(raw); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		declared, err := backend.HostInDeclaredScope(t.taskID, target)
		if err != nil {
			return actool.Errorf("host scope check: " + err.Error()), nil
		}
		if !declared {
			return actool.Errorf(fmt.Sprintf("target_host %q is not in the task's declared scope; %s never expands scope", target, ingestADTool)), nil
		}
	}

	leave, err := enterADSlot(ctx)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	defer leave()
	files := t.adFiles(ctx, a, tc)
	c := adgraph.NewCollector(adgraph.Limits{})
	if !a.Replace {
		stored, err := t.loadADSnapshot(ctx)
		if err == nil {
			c = stored
		} else if len(files) == 0 || !errors.Is(err, errNoADSnapshot) {
			return actool.Errorf(err.Error()), nil
		}
	} else if len(files) == 0 {
		return actool.Errorf("replace needs the exports to read: give paths or content"), nil
	}
	out := adIngestResult{Snapshot: "../" + sharedDirName + "/" + adSnapshotName}
	left, partial := int64(adMaxInput), false
	for _, f := range files {
		src, err := f.read(ctx, c, &left)
		if ctx.Err() != nil {
			return actool.Errorf(ctx.Err().Error()), nil
		}
		partial = partial || src.Records > 0 // a file that ends early
		if err == nil {
			out.FilesRead++
		} else if out.FilesFailed++; len(out.FileErrors) < adFileErrors {
			out.FileErrors = append(out.FileErrors, adFileError{File: clipRunes(f.name, 200), Error: clipRunes(err.Error(), 300)})
		}
	}
	if len(files) > 0 && out.FilesRead == 0 && !partial {
		failed := map[string]any{"files_failed": out.FilesFailed, "file_errors": out.FileErrors}
		return adResult(ingestADTool, "no export was read, and nothing was stored. ", true, failed, func() bool {
			more := out.shortenErrors()
			failed["file_errors"], failed["result_shortened"] = out.FileErrors, true
			return more
		}), nil
	}

	g, err := c.Graph(ctx)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if out.Surface, err = g.Surface(ctx); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	ids, names, disabled := savedADAccounts(g, accounts)
	out.Disabled = disabled
	if len(ids) > 0 {
		ways, err := g.Paths(ctx, adgraph.Query{From: ids})
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		out.Saved = &adSavedPaths{Accounts: names, Paths: ways.Paths, Total: ways.Total, Notes: ways.Notes}
		out.Edges = maps.Clone(out.Edges)
		maps.Copy(out.Edges, ways.Edges)
	}
	if err := t.saveADSnapshot(ctx, c); err != nil {
		return actool.Errorf("the directory data could not be stored: " + err.Error()), nil
	}
	same := out.Surface
	same.Sources, same.LeftOut = nil, nil // the same file read twice says nothing new
	encoded, _ := json.Marshal([]any{same, out.Saved})
	sum := sha256.Sum256(encoded)
	out.Hash = hex.EncodeToString(sum[:])

	if err := out.seed(backend, t.taskID, target); err != nil {
		return actool.Errorf("ingest directory frontier: " + err.Error()), nil
	}
	nodes, err := backend.ListFactNodes()
	if err != nil {
		return actool.Errorf("facts: " + err.Error()), nil
	}
	written, existing, factErrs, err := backend.RecordFacts([]factItem{out.fact(target, out.replaces(nodes, target))})
	if err != nil {
		return actool.Errorf("facts: " + err.Error()), nil
	}
	out.FactsWritten, out.FactsExisting, out.FactErrors, out.AlreadyIngested = written, existing, factErrs, existing > 0
	return adResult(ingestADTool, ingestADNote, false, &out, out.shorten), nil
}

// ---- files ----

// adFile is one export that a call names.
type adFile struct {
	name     string
	open     func() (io.ReadCloser, int64, error) // and its size
	unsigned bool
}

func (t *ToolSet) adFiles(ctx context.Context, a adIngestInput, tc *actool.ToolContext) []adFile {
	dir := ""
	if tc != nil {
		dir = tc.WorkingDir
	}
	named := func(path string, unsigned bool) adFile {
		return adFile{name: path, unsigned: unsigned, open: func() (io.ReadCloser, int64, error) {
			dir, path := dir, path
			call, _ := json.Marshal(map[string]string{"path": path})
			if shared, moved, ok := sharedDirCall(t.workBase, dir, call); ok {
				var in struct {
					Path string `json:"path"`
				}
				_ = json.Unmarshal(moved, &in)
				dir, path = shared, in.Path
			}
			f, err := openScanOutputFor(ctx, t.workBase, dir, path)
			if err != nil {
				return nil, 0, err
			}
			fi, err := f.Stat()
			if err != nil {
				f.Close()
				return nil, 0, err
			}
			return f, fi.Size(), nil
		}}
	}
	var out []adFile
	for _, path := range a.Paths {
		out = append(out, named(path, false))
	}
	if strings.TrimSpace(a.UnsignedHosts) != "" {
		out = append(out, named(a.UnsignedHosts, true))
	}
	if strings.TrimSpace(a.Content) != "" {
		out = append(out, adFile{name: "content", open: func() (io.ReadCloser, int64, error) {
			return io.NopCloser(strings.NewReader(a.Content)), int64(len(a.Content)), nil
		}})
	}
	return out
}

func (f adFile) read(ctx context.Context, c *adgraph.Collector, left *int64) (adgraph.Source, error) {
	r, size, err := f.open()
	if err != nil {
		return adgraph.Source{}, err
	}
	defer r.Close()
	if *left -= size; *left < 0 {
		return adgraph.Source{}, fmt.Errorf("the files of one call may have %d MiB together: ingest this one with another call", adMaxInput>>20)
	}
	read := c.Read
	if f.unsigned {
		read = c.ReadUnsigned
	}
	return read(ctx, f.name, r)
}

var errNoADSnapshot = errors.New("no export of a directory was ingested in this task: call " + ingestADTool + " with the files first")

// adSnapshotDir gives the shared directory of the task and makes it when it is not there.
func (t *ToolSet) adSnapshotDir() string {
	ensureSharedDir(t.workBase, t.taskID)
	return filepath.Join(t.workBase, "tasks", strconv.FormatInt(t.taskID, 10), sharedDirName)
}

// loadADSnapshot gives what the calls before collected. Every worker of the task can change
// the file, so it is read like an export.
func (t *ToolSet) loadADSnapshot(ctx context.Context) (*adgraph.Collector, error) {
	f, err := openScanOutputFor(ctx, t.workBase, t.adSnapshotDir(), adSnapshotName)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errNoADSnapshot
	}
	if err != nil {
		return nil, fmt.Errorf("the stored directory data cannot be opened: %w", err)
	}
	defer f.Close()
	c := adgraph.NewCollector(adgraph.Limits{})
	return c, c.Restore(ctx, f)
}

// saveADSnapshot writes a new file next to the old one and then puts it in its place.
func (t *ToolSet) saveADSnapshot(ctx context.Context, c *adgraph.Collector) (err error) {
	const next = adSnapshotName + ".new"
	dir := t.adSnapshotDir()
	var w *workRoot
	var f *os.File
	if idErr := RunAsRunIdentity(ctx, func() {
		if w, err = openWorkRoot(t.workBase, dir); err != nil {
			return
		}
		if err = w.Remove(next); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return
		}
		f, err = w.OpenFile(next, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o664)
	}); idErr != nil {
		return idErr
	}
	if w != nil {
		defer w.Close()
	}
	if err != nil {
		return err
	}
	size := &countWriter{w: f}
	err = c.Save(size)
	if err = cmp.Or(err, f.Close()); err == nil && size.n > scanMaxFileBytes {
		err = errors.New("it is too large")
	}
	if idErr := RunAsRunIdentity(ctx, func() {
		if err == nil {
			err = w.Rename(next, adSnapshotName)
		}
		if err != nil {
			_ = w.Remove(next)
		}
	}); idErr != nil {
		return idErr
	}
	return err
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// ---- summary ----

// savedADAccounts gives the IDs and names of the saved accounts that the directory has. An
// account counts only when what was saved names the domain too: a login of a web
// application can have the name of somebody in the directory. One that the exports show as
// disabled cannot sign in, so it is no start: its name is in disabled.
func savedADAccounts(g *adgraph.Graph, accounts []db.TaskCredential) (ids, names, disabled []string) {
	for _, a := range accounts {
		name := strings.TrimSpace(a.Username)
		if !strings.ContainsAny(name, `\@`) {
			host, _ := parseCredDomain(a.Domain)
			if host == "" {
				continue
			}
			name = host + `\` + name
		}
		id, label, ok := g.Account(name)
		if ok && g.Disabled(id) {
			if !slices.Contains(disabled, label) {
				disabled = append(disabled, label)
			}
		} else if ok && !slices.Contains(ids, id) {
			ids, names = append(ids, id), append(names, label)
		}
		if len(ids) == adMaxAccounts {
			break
		}
	}
	return ids, names, disabled
}

// adDomainOf gives the domain in the name of an object as a host name, or nothing.
func adDomainOf(name string, domains []adgraph.DomainView) string {
	best := ""
	for _, d := range domains {
		if len(d.Name) > len(best) && (name == d.Name || strings.HasSuffix(name, "@"+d.Name) || !strings.Contains(name, "@") && strings.HasSuffix(name, "."+d.Name)) {
			best = d.Name
		}
	}
	if best = strings.ToLower(best); !adDomainRe.MatchString(best) {
		return ""
	}
	return best
}

// cells gives the coverage cells of each domain: one for each category of step on a way to
// tier zero, and one for settings that make the domain weaker. With a target all of them
// are for that host.
func (r *adIngestResult) cells(target string) map[string][]db.SourceFrontierCell {
	out := map[string][]db.SourceFrontierCell{}
	add := func(name, vector, risk string) {
		host := cmp.Or(target, adDomainOf(name, r.Domains))
		cell := db.SourceFrontierCell{Surface: host, Vector: "ad:" + vector, RiskArea: risk}
		if host != "" && !slices.Contains(out[host], cell) {
			out[host] = append(out[host], cell)
		}
	}
	ways := slices.Concat(r.Paths, r.Exposed)
	if r.Saved != nil {
		ways = slices.Concat(r.Saved.Paths, ways)
	}
	for _, p := range ways {
		for _, s := range p.Steps {
			if category := r.Edges[s.Edge].Category; category != adgraph.Membership && category != "" {
				add(s.To, string(category), "privilege_escalation")
			}
		}
	}
	for _, e := range r.Exposures {
		for _, name := range e.Names {
			add(name, "settings", "misconfig")
		}
	}
	return out
}

// seed adds the cells to the coverage frontier, those of a domain only when it is in the
// declared scope.
func (r *adIngestResult) seed(backend sourceIngestBackend, taskID int64, target string) error {
	mode, _, _, err := backend.TaskCoverageConfig(taskID)
	if err != nil {
		return err
	}
	r.CoverageMode = mode == db.TaskModeCoverage
	cells := r.cells(target)
	inScope := 0
	for _, host := range slices.Sorted(maps.Keys(cells)) {
		r.FrontierCandidates += len(cells[host])
		if !r.CoverageMode {
			continue
		}
		added, ledger, full, omitted, err := backend.IngestSourceSurfaceCells(taskID, host, cells[host], "ad_surface sha256="+r.Hash, false)
		if errors.Is(err, db.ErrSourceHostNotInDeclaredScope) {
			continue
		}
		if err != nil {
			return err
		}
		inScope++
		r.CellsAdded += added
		r.LedgerAdded += ledger
		r.FrontierCapped = r.FrontierCapped || full
		r.FrontierOmitted = r.FrontierOmitted || omitted
	}
	switch {
	case len(cells) == 0:
	case !r.CoverageMode:
		r.FrontierSkipped = "task is not in coverage mode"
	case inScope == 0:
		r.FrontierSkipped = "no domain of the exports is in the declared scope: give target_host, a host in the scope that stands for them"
	case inScope < len(cells):
		r.FrontierSkipped = "domains that are not in the declared scope got no cell"
	}
	return nil
}

// adFact is what the detail of the summary fact holds; adPathLeads reads it again.
type adFact struct {
	Hash         string         `json:"surface_sha256"`
	Snapshot     string         `json:"snapshot"`
	TargetHost   string         `json:"target_host,omitempty"`
	Replaces     int64          `json:"replaces,omitempty"` // the summary before, which said something else
	Domains      []string       `json:"domains"`
	Objects      map[string]int `json:"objects"`
	PathsTotal   int            `json:"paths_total"`
	SavedTotal   int            `json:"paths_from_saved_accounts,omitempty"`
	ExposedTotal int            `json:"exposed_total"`
	Exposures    map[string]int `json:"exposures"`
	Paths        []adFactPath   `json:"paths"`
	Cut          []string       `json:"cut,omitempty"`
}

type adFactPath struct {
	Start       string       `json:"start"`
	Saved       bool         `json:"saved_account,omitempty"`
	Holder      string       `json:"member_of,omitempty"` // has the first step, when start does not have it itself
	Target      string       `json:"target"`
	Conditional bool         `json:"conditional,omitempty"`
	Steps       []adFactStep `json:"steps"`
}

type adFactStep struct {
	Edge string `json:"edge"`
	To   string `json:"to"`
}

var adDomainRe = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,62}\.)*[a-z0-9_-]{1,63}$`)

// replaces gives the newest summary when it says something else. The new one names it, so that
// it is recorded also when the directory is again what an older summary said: the leads come
// from the newest one.
func (r *adIngestResult) replaces(nodes []*db.Node, target string) int64 {
	var newest int64
	var last adFact
	for _, n := range nodes {
		var f adFact
		if detail, ok := ingestFactDetail(n, adIngestSummaryPrefix); ok && n.ID > newest && json.Unmarshal([]byte(detail), &f) == nil {
			newest, last = n.ID, f
		}
	}
	if last.Hash == r.Hash && last.TargetHost == target {
		return last.Replaces
	}
	return newest
}

// adPlatformWords tells whether a name has words in it that only the platform uses. A fact
// that shows one is kept as text of a target (inspectPlatformVoice) and opens no lead, so
// one such name would take all of them away.
func adPlatformWords(names ...string) bool {
	return (&ToolSet{}).inspectPlatformVoice(0, false, names...) != (platformVoiceVerdict{})
}

func (r *adIngestResult) fact(target string, replaces int64) factItem {
	f := adFact{
		Hash: r.Hash, Snapshot: r.Snapshot, TargetHost: target, Replaces: replaces, Domains: []string{}, Objects: r.Objects,
		PathsTotal: r.PathsTotal, ExposedTotal: r.ExposedTotal, Exposures: map[string]int{}, Paths: []adFactPath{}, Cut: r.Cut,
	}
	var domains []string // a summary is no place for any other text of an export
	for _, d := range r.Domains {
		if adPlatformWords(d.Name) {
			continue
		}
		name := strings.ToLower(d.Name)
		if d.Collected && adDomainRe.MatchString(name) {
			domains = append(domains, name)
		}
		f.Domains = append(f.Domains, d.Name)
	}
	weak := 0
	for _, e := range r.Exposures {
		f.Exposures[e.Title] = e.Count
		weak += e.Count
	}
	add := func(paths []adgraph.Path, saved bool) {
		for _, p := range paths {
			way := adFactPath{Start: p.Start, Saved: saved, Target: p.Target, Conditional: p.Status != "complete"}
			if p.Member != "" {
				way.Start, way.Holder = p.Member, p.Start
			}
			names := []string{p.Start, p.Member, p.Target}
			for _, s := range p.Steps {
				way.Steps, names = append(way.Steps, adFactStep{Edge: s.Edge, To: s.To}), append(names, s.To)
			}
			if adPlatformWords(names...) {
				continue
			}
			// A way that a saved account has can be one of every account too: then the same principal holds it.
			if len(f.Paths) < adFactPaths && !slices.ContainsFunc(f.Paths, func(o adFactPath) bool {
				return cmp.Or(o.Holder, o.Start) == p.Start && slices.Equal(o.Steps, way.Steps)
			}) {
				f.Paths = append(f.Paths, way)
			}
		}
	}
	if r.Saved != nil {
		f.SavedTotal = r.Saved.Total
		add(r.Saved.Paths, true)
	}
	add(r.Paths, false)
	for len(quotedJSON(f)) > adMaxResult && len(f.Paths)+len(f.Domains) > 0 {
		f.Paths, f.Domains = f.Paths[:len(f.Paths)*3/4], f.Domains[:len(f.Domains)*3/4]
	}
	what := strings.Join(domains[:min(3, len(domains))], ", ")
	if more := len(domains) - 3; more > 0 {
		what += fmt.Sprintf(" and %d more", more)
	}
	objects := 0
	for _, n := range r.Objects {
		objects += n
	}
	ways := fmt.Sprintf("%d from every ordinary account", r.PathsTotal)
	if r.Saved != nil {
		ways += fmt.Sprintf(", %d from the saved accounts", r.Saved.Total)
	}
	return factItem{
		Summary: fmt.Sprintf("%s %s (%d objects; weak settings: %d; ways to tier zero: %s)", adIngestSummaryPrefix, cmp.Or(what, "a directory"), objects, weak, ways),
		Detail:  quotedJSON(f),
		Source:  factSourceToolOutput,
	}
}

// ---- results ----

// adResult frames v as data, because names in it come from the directory. shorten takes
// something off v, and gives false when nothing is left to take.
func adResult(tool, note string, failed bool, v any, shorten func() bool) actool.Result {
	for {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(v); err != nil {
			return actool.Errorf(tool + ": the result could not be encoded")
		}
		env := newDataEnvelope()
		text := note + env.intro() + "\n\n" + env.wrap(tool, strings.TrimSpace(b.String()))
		if len(text) > adMaxResult && shorten != nil && shorten() {
			continue
		}
		if failed {
			return actool.Errorf(text)
		}
		return actool.Text(text)
	}
}

// shorten takes something off the lists, first off those that a reader misses least.
func (v *adView) shorten() bool {
	v.Shortened = true
	saved := &adSavedPaths{}
	if v.Saved != nil {
		saved = v.Saved
	}
	names := 0
	for _, e := range v.Exposures {
		names = max(names, len(e.Names))
	}
	switch {
	case names > 3:
		for i := range v.Exposures {
			e := &v.Exposures[i]
			e.Names = e.Names[:min(3, len(e.Names))]
		}
	case len(v.Sources) > 5:
		v.Sources = v.Sources[:len(v.Sources)/2]
	case len(v.Domains) > 5:
		v.Domains = v.Domains[:len(v.Domains)/2]
	case len(saved.Accounts) > 5:
		saved.Accounts = saved.Accounts[:len(saved.Accounts)/2]
	case len(v.Disabled) > 5:
		v.Disabled = v.Disabled[:len(v.Disabled)/2]
	case len(v.Exposed) > 0:
		v.Exposed = v.Exposed[:len(v.Exposed)-1]
	case len(v.Paths) > 0 && len(v.Paths) >= len(saved.Paths):
		v.Paths = v.Paths[:len(v.Paths)-1]
	case len(saved.Paths) > 0:
		saved.Paths = saved.Paths[:len(saved.Paths)-1]
	case len(v.Exposures) > 0:
		v.Exposures = v.Exposures[:len(v.Exposures)-1]
	case len(v.Sources)+len(v.Domains)+len(saved.Accounts)+len(v.Disabled) > 0: // long names, five of each
		v.Sources, v.Domains = v.Sources[:len(v.Sources)/2], v.Domains[:len(v.Domains)/2]
		saved.Accounts, v.Disabled = saved.Accounts[:len(saved.Accounts)/2], v.Disabled[:len(v.Disabled)/2]
	default:
		return false
	}
	v.Edges = usedADEdges(v.Edges, v.Paths, v.Exposed, saved.Paths)
	return true
}

func (r *adIngestResult) shorten() bool { return r.adView.shorten() || r.shortenErrors() }

// shortenErrors takes off half of the file errors. FilesFailed still counts all of them.
func (r *adIngestResult) shortenErrors() bool {
	n := len(r.FileErrors)
	r.FileErrors = r.FileErrors[:n/2]
	return n > 0
}

// usedADEdges gives the texts of the edges that are on the ways.
func usedADEdges(edges map[string]adgraph.EdgeText, lists ...[]adgraph.Path) map[string]adgraph.EdgeText {
	out := map[string]adgraph.EdgeText{}
	for _, p := range slices.Concat(lists...) {
		for _, s := range p.Steps {
			if text, ok := edges[s.Edge]; ok {
				out[s.Edge] = text
			}
		}
	}
	return out
}

// ---- queries ----

type adPathsInput struct {
	View         string   `json:"view"`
	From         []string `json:"from"`
	To           string   `json:"to"`
	Categories   []string `json:"categories"`
	CompleteOnly bool     `json:"complete_only"`
	Limit        int      `json:"limit"`
	Node         string   `json:"node"`
	Direction    string   `json:"direction"`
}

// adAttackPaths answers questions about the directory that ingest_ad_surface stored.
func (t *ToolSet) adAttackPaths() actool.CoreTool {
	var categories []string
	for _, c := range adgraph.Categories {
		categories = append(categories, string(c))
	}
	return readTool(adPathsTool,
		"Ask about the Active Directory that ingest_ad_surface stored for this task: which ways lead from some principals to an object, what each step allows, what is still open and how to close it. It reads the stored data only. "+
			"view=paths (default) gives the shortest ways; view=exposed the other principals that have a way of their own; view=node one object with its settings and its edges in both directions; view=summary the summary again, without the ways of the saved accounts.",
		obj(map[string]any{
			"view": map[string]any{"type": "string", "enum": []string{"paths", "exposed", "node", "summary"}},
			"from": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "maxItems": adMaxAccounts,
				"description": `principals to start from: NAME@DOMAIN, DOMAIN\name, a host name or an SID; default: the accounts saved for this task that the directory has and does not show as disabled, or else the groups that hold every ordinary account. view=exposed leaves them out, by default always those groups`},
			"to": str("object to reach; default: everything in tier zero"),
			"categories": map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": append(categories, "adcs", "relay")},
				"description": "use only edges of these categories; on a way memberships always count, with view=node they are the category membership"},
			"complete_only": map[string]any{"type": "boolean", "description": "leave out edges with an open point (not with node)"},
			"limit":         intp("number of ways (default 10, at most 50), or of edges for each direction with view=node (default 50, at most 200)"),
			"node":          str("view=node: the object"),
			"direction":     map[string]any{"type": "string", "enum": []string{"in", "out"}, "description": "view=node: only edges to it, or only edges from it"},
		}),
		t.needExploration(adPathsTool, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.taskID <= 0 {
				return actool.Errorf(adPathsTool + " requires a task context"), nil
			}
			accounts, err := t.ts.TaskCredentials(t.taskID)
			if err != nil {
				return actool.Errorf("saved accounts: " + err.Error()), nil
			}
			return t.runADPaths(ctx, in, accounts)
		}))
}

type adPathsResult struct {
	Saved    []string `json:"saved_accounts,omitempty"`
	Disabled []string `json:"saved_accounts_disabled,omitempty"`
	adgraph.Paths
	Shortened bool `json:"result_shortened,omitempty"`
}

type adNodeResult struct {
	adgraph.NodeView
	Shortened bool `json:"result_shortened,omitempty"`
}

func (t *ToolSet) runADPaths(ctx context.Context, in json.RawMessage, accounts []db.TaskCredential) (actool.Result, error) {
	var a adPathsInput
	if len(bytes.TrimSpace(in)) > 0 {
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf("invalid input: " + err.Error()), nil
		}
	}
	if a.View == "" {
		if a.View = "paths"; strings.TrimSpace(a.Node) != "" {
			a.View = "node"
		}
	}
	if len(a.From) > adMaxAccounts {
		return actool.Errorf(fmt.Sprintf("at most %d principals in from", adMaxAccounts)), nil
	}
	q := adgraph.Query{From: a.From, To: strings.TrimSpace(a.To), Complete: a.CompleteOnly, Limit: a.Limit}
	for _, name := range a.Categories {
		c, ok := adgraph.ParseCategory(name)
		if !ok {
			return actool.Errorf(fmt.Sprintf("%q is no category", clipRunes(name, 60))), nil
		}
		q.Categories = append(q.Categories, c)
	}

	leave, err := enterADSlot(ctx)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	defer leave()
	c, err := t.loadADSnapshot(ctx)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	g, err := c.Graph(ctx)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	// A message can have names of the directory in it.
	fail := func(err error) (actool.Result, error) {
		text := []rune(err.Error())
		out := map[string]any{"error": string(text)}
		return adResult(adPathsTool, "there is no answer. ", true, out, func() bool {
			text = text[:len(text)/2]
			out["error"], out["result_shortened"] = string(text), true
			return len(text) > 0
		}), nil
	}
	switch a.View {
	case "paths", "exposed":
		out := adPathsResult{}
		ask := g.Paths
		if a.View == "exposed" {
			ask = g.Exposed
		} else if len(q.From) == 0 {
			q.From, out.Saved, out.Disabled = savedADAccounts(g, accounts)
		}
		if out.Paths, err = ask(ctx, q); err != nil {
			return fail(err)
		}
		return adResult(adPathsTool, adPathsNote, false, &out, func() bool {
			ways := out.Paths.Paths
			out.Shortened = true
			switch {
			case len(out.Saved) > 5:
				out.Saved = out.Saved[:len(out.Saved)/2]
			case len(out.Disabled) > 5:
				out.Disabled = out.Disabled[:len(out.Disabled)/2]
			case len(ways) > 0:
				out.Paths.Paths = ways[:len(ways)*4/5]
				out.Edges = usedADEdges(out.Edges, out.Paths.Paths)
			case len(out.Saved)+len(out.Disabled) > 0:
				out.Saved, out.Disabled = out.Saved[:len(out.Saved)/2], out.Disabled[:len(out.Disabled)/2]
			default:
				return false
			}
			return true
		}), nil
	case "node":
		out := adNodeResult{}
		if out.NodeView, err = g.Node(ctx, a.Node, a.Direction, q.Categories, a.Limit); err != nil {
			return fail(err)
		}
		return adResult(adPathsTool, adPathsNote, false, &out, func() bool {
			out.Shortened = true
			switch {
			case len(out.In)+len(out.Out) == 0:
				return false
			case len(out.In) >= len(out.Out):
				out.In = out.In[:len(out.In)*4/5]
			default:
				out.Out = out.Out[:len(out.Out)*4/5]
			}
			return true
		}), nil
	case "summary":
		s, err := g.Surface(ctx)
		if err != nil {
			return fail(err)
		}
		out := adView{Surface: s}
		return adResult(adPathsTool, adPathsNote, false, &out, out.shorten), nil
	}
	return actool.Errorf("view must be paths, exposed, node or summary"), nil
}
