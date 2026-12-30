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
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/cloudgraph"
	"github.com/Autumn-27/artex/db"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	ingestCloudTool = "ingest_cloud_surface"
	cloudPathsTool  = "cloud_attack_paths"

	cloudIngestSummaryPrefix = "cloud surface ingested:"
	cloudSnapshotName        = "cloud_surface.json"
	cloudMaxFiles            = 100
	cloudMaxInput            = 1 << 30 // bytes of all files of one call
	cloudMaxInline           = 1 << 20
	cloudMaxResult           = 24_000 // bytes of a result, and of the detail of the fact; the harness cuts a result at 30,000
	cloudFactPaths           = 10
	cloudMaxStarts           = 50
	cloudFileErrors          = 10 // shown
)

const (
	ingestCloudNote = "What the exports say, not what the accounts and clusters do now. A way with the status conditional still has the open points in check. Ask cloud_attack_paths for other starts, targets and identities. "
	cloudPathsNote  = "Computed from the exports that were ingested, not from the accounts and clusters as they are now: check a step, read-only, before you rely on it. "
)

// cloudSlot lets one graph at a time into memory: a large one takes some hundred MiB. It also
// keeps two calls from writing the snapshot at once.
var cloudSlot = make(chan struct{}, 1)

func enterCloudSlot(ctx context.Context) (leave func(), err error) {
	select {
	case cloudSlot <- struct{}{}:
		return func() { <-cloudSlot }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// ingestCloudSurface reads exports of cloud accounts and Kubernetes clusters, keeps what the
// analysis needs of them in the shared directory of the task, seeds coverage cells and records
// one summary fact. It sends nothing.
func (t *ToolSet) ingestCloudSurface() actool.CoreTool {
	const subject = "what the export is about, when it does not say it itself: the ARN of the principal of a policy simulation or of a list of attached policies, the account, unit or root of a list of organization policies, the resource of an IAM policy of Google Cloud, the application of a list of federated credentials"
	const cluster = "name of the Kubernetes cluster that the export is of: no export of Kubernetes says it. Use the name, ARN or resource ID that the exports of the cloud have for it"
	return actool.Build(actool.Spec{
		Name: ingestCloudTool,
		Description: "Read permission exports of AWS, Google Cloud, Azure / Entra ID and Kubernetes in code, instead of reading them yourself: the JSON or YAML that the command lines of the providers and kubectl print (account authorization details, policies, role bindings and assignments, trust, workloads with their identities, RBAC objects, pods). " +
			"They are added to what was ingested before. The tool computes which identities and workloads reach administrator rights through permissions, trust, workload identities and pod settings, also from a cluster into a cloud account and back, and records one fact; the best ways then appear in unlocked_chains. " +
			"The answers of a policy simulation or an access review confirm single permissions. In a coverage task it adds cells to the coverage frontier. The content of secrets, environment variables and keys is dropped while reading, and nothing is sent.",
		Schema: obj(map[string]any{
			"exports": map[string]any{"type": "array", "maxItems": cloudMaxFiles, "description": "the export files",
				"items": obj(map[string]any{
					"path":    str("file, relative to your working directory or in ../shared"),
					"subject": str(subject),
					"cluster": str(cluster),
				}, "path")},
			"content":     map[string]any{"type": "string", "description": "the text of one small export, instead of a file"},
			"subject":     str("subject of content, and of each file without one of its own"),
			"cluster":     str("cluster of content, and of each file without one of its own"),
			"target_host": str("host in the declared scope that the coverage cells are for, such as the API server of the cluster or an application that runs in the account; without it no cell is added"),
			"replace":     map[string]any{"type": "boolean", "description": "forget what was ingested before"},
		}),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return t.needExploration(ingestCloudTool, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				if t.as == nil {
					return actool.Errorf(ingestCloudTool + " is not enabled: AssetStore is not initialized"), nil
				}
				if t.taskID <= 0 {
					return actool.Errorf(ingestCloudTool + " requires a task context"), nil
				}
				return t.runIngestCloud(ctx, in, tc, &toolSetSourceBackend{t: t})
			})(ctx, in)
		},
	})
}

type cloudExport struct {
	Path    string `json:"path"`
	Subject string `json:"subject"`
	Cluster string `json:"cluster"`
}

type cloudIngestInput struct {
	Exports    []cloudExport `json:"exports"`
	Content    string        `json:"content"`
	Subject    string        `json:"subject"`
	Cluster    string        `json:"cluster"`
	TargetHost string        `json:"target_host"`
	Replace    bool          `json:"replace"`
}

type cloudFileError struct {
	File  string `json:"file"`
	Error string `json:"error"`
}

// cloudView is the summary of all exports as a result shows it.
type cloudView struct {
	Shortened bool `json:"result_shortened,omitempty"`
	cloudgraph.Surface
}

type cloudIngestResult struct {
	Hash               string           `json:"surface_sha256"`
	Snapshot           string           `json:"snapshot"`
	FilesRead          int              `json:"files_read"`
	FilesFailed        int              `json:"files_failed,omitempty"`
	FileErrors         []cloudFileError `json:"file_errors,omitempty"`
	AlreadyIngested    bool             `json:"already_ingested"`
	CoverageMode       bool             `json:"coverage_mode"`
	FrontierCandidates int              `json:"frontier_candidates"`
	CellsAdded         int              `json:"frontier_cells_added"`
	LedgerAdded        int              `json:"ledger_entries_added"`
	FrontierCapped     bool             `json:"frontier_capped"`
	FrontierOmitted    bool             `json:"frontier_omitted"`
	FrontierSkipped    string           `json:"frontier_skipped,omitempty"`
	FactsWritten       int              `json:"facts_written"`
	FactsExisting      int              `json:"facts_existing"`
	FactErrors         []string         `json:"fact_errors,omitempty"`
	cloudView
}

func (t *ToolSet) runIngestCloud(ctx context.Context, in json.RawMessage, tc *actool.ToolContext, backend sourceIngestBackend) (actool.Result, error) {
	var a cloudIngestInput
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf("invalid input: " + err.Error()), nil
	}
	if len(a.Exports) > cloudMaxFiles {
		return actool.Errorf(fmt.Sprintf("at most %d files in one call: ingest the others with another one", cloudMaxFiles)), nil
	}
	if len(a.Content) > cloudMaxInline {
		return actool.Errorf("content is too long: save the export to a file and give its path"), nil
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
			return actool.Errorf(fmt.Sprintf("target_host %q is not in the task's declared scope; %s never expands scope", target, ingestCloudTool)), nil
		}
	}

	leave, err := enterCloudSlot(ctx)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	defer leave()
	files := t.cloudFiles(ctx, a, tc)
	c := cloudgraph.NewCollector(cloudgraph.Limits{})
	if !a.Replace {
		stored, err := t.loadCloudSnapshot(ctx)
		if err == nil {
			c = stored
		} else if len(files) == 0 || !errors.Is(err, errNoCloudSnapshot) {
			return actool.Errorf(err.Error()), nil
		}
	} else if len(files) == 0 {
		return actool.Errorf("replace needs the exports to read: give exports or content"), nil
	}
	out := cloudIngestResult{Snapshot: "../" + sharedDirName + "/" + cloudSnapshotName}
	left, partial := int64(cloudMaxInput), false
	for _, f := range files {
		src, err := f.read(ctx, c, &left)
		partial = partial || src.Records > 0 // a file that ends early
		if err == nil {
			out.FilesRead++
		} else if out.FilesFailed++; len(out.FileErrors) < cloudFileErrors {
			out.FileErrors = append(out.FileErrors, cloudFileError{File: clipRunes(f.origin.Name, 200), Error: clipRunes(err.Error(), 1000)})
		}
	}
	if len(files) > 0 && out.FilesRead == 0 && !partial {
		failed := map[string]any{"files_failed": out.FilesFailed, "file_errors": out.FileErrors}
		return cloudResult(ingestCloudTool, "no export was read, and nothing was stored. ", true, failed, func() bool {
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
	if err := t.saveCloudSnapshot(ctx, c); err != nil {
		return actool.Errorf("the cloud data could not be stored: " + err.Error()), nil
	}
	same := out.Surface
	same.Sources, same.LeftOut, same.Notes = nil, nil, nil // the same file read twice says nothing new
	encoded, _ := json.Marshal(same)
	sum := sha256.Sum256(encoded)
	out.Hash = hex.EncodeToString(sum[:])

	if err := out.seed(backend, t.taskID, target); err != nil {
		return actool.Errorf("ingest cloud frontier: " + err.Error()), nil
	}
	facts, err := backend.ListFactNodes()
	if err != nil {
		return actool.Errorf("facts: " + err.Error()), nil
	}
	written, existing, factErrs, err := backend.RecordFacts([]factItem{out.fact(target, replacedCloudSummary(facts, out.Hash, target))})
	if err != nil {
		return actool.Errorf("facts: " + err.Error()), nil
	}
	out.FactsWritten, out.FactsExisting, out.FactErrors, out.AlreadyIngested = written, existing, factErrs, existing > 0
	return cloudResult(ingestCloudTool, ingestCloudNote, false, &out, out.shorten), nil
}

// ---- files ----

// cloudFile is one export that a call names.
type cloudFile struct {
	origin cloudgraph.Origin
	open   func() (io.ReadCloser, int64, error) // and its size
}

func (t *ToolSet) cloudFiles(ctx context.Context, a cloudIngestInput, tc *actool.ToolContext) []cloudFile {
	workDir := ""
	if tc != nil {
		workDir = tc.WorkingDir
	}
	var out []cloudFile
	for _, e := range a.Exports {
		origin := cloudgraph.Origin{Name: e.Path, Subject: cmp.Or(strings.TrimSpace(e.Subject), strings.TrimSpace(a.Subject)), Cluster: cmp.Or(strings.TrimSpace(e.Cluster), strings.TrimSpace(a.Cluster))}
		out = append(out, cloudFile{origin: origin, open: func() (io.ReadCloser, int64, error) {
			dir, path := workDir, e.Path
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
		}})
	}
	if strings.TrimSpace(a.Content) != "" {
		origin := cloudgraph.Origin{Name: "content", Subject: strings.TrimSpace(a.Subject), Cluster: strings.TrimSpace(a.Cluster)}
		out = append(out, cloudFile{origin: origin, open: func() (io.ReadCloser, int64, error) {
			return io.NopCloser(strings.NewReader(a.Content)), int64(len(a.Content)), nil
		}})
	}
	return out
}

func (f cloudFile) read(ctx context.Context, c *cloudgraph.Collector, left *int64) (cloudgraph.Source, error) {
	r, size, err := f.open()
	if err != nil {
		return cloudgraph.Source{}, err
	}
	defer r.Close()
	if *left -= size; *left < 0 {
		return cloudgraph.Source{}, fmt.Errorf("the files of one call may have %d MiB together: ingest this one with another call", cloudMaxInput>>20)
	}
	src, err := c.Read(ctx, f.origin, r)
	if err == nil && src.Records == 0 && src.Hint != "" {
		err = errors.New(src.Hint) // such as: name the subject
	}
	return src, err
}

var errNoCloudSnapshot = errors.New("no export of a cloud account or a cluster was ingested in this task: call " + ingestCloudTool + " with the files first")

// cloudSnapshotDir gives the shared directory of the task and makes it when it is not there.
func (t *ToolSet) cloudSnapshotDir() string {
	ensureSharedDir(t.workBase, t.taskID)
	return filepath.Join(t.workBase, "tasks", strconv.FormatInt(t.taskID, 10), sharedDirName)
}

// loadCloudSnapshot gives what the calls before collected. Every worker of the task can change
// the file, so it is read like an export.
func (t *ToolSet) loadCloudSnapshot(ctx context.Context) (*cloudgraph.Collector, error) {
	f, err := openScanOutputFor(ctx, t.workBase, t.cloudSnapshotDir(), cloudSnapshotName)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errNoCloudSnapshot
	}
	if err != nil {
		return nil, fmt.Errorf("the stored cloud data cannot be opened: %w", err)
	}
	defer f.Close()
	c := cloudgraph.NewCollector(cloudgraph.Limits{})
	return c, c.Restore(ctx, f)
}

// saveCloudSnapshot writes a new file next to the old one and then puts it in its place.
func (t *ToolSet) saveCloudSnapshot(ctx context.Context, c *cloudgraph.Collector) (err error) {
	const next = cloudSnapshotName + ".new"
	dir := t.cloudSnapshotDir()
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
	size := int64(0)
	err = c.Save(f)
	if fi, statErr := f.Stat(); err == nil {
		if err = statErr; err == nil {
			size = fi.Size()
		}
	}
	if err = cmp.Or(err, f.Close()); err == nil && size > scanMaxFileBytes {
		err = errors.New("it is too large")
	}
	if idErr := RunAsRunIdentity(ctx, func() {
		if err == nil {
			err = w.Rename(next, cloudSnapshotName)
		}
		if err != nil {
			_ = w.Remove(next)
		}
	}); idErr != nil {
		return idErr
	}
	return err
}

// ---- summary ----

// ways gives the paths that the summary shows, those that somebody has now first.
func (r *cloudIngestResult) ways() []cloudgraph.Path {
	return slices.Concat(r.Paths, r.Cross, r.Exposed)
}

// cells gives the coverage cells for a host: one for each provider whose permissions are on a
// way to administrator rights, and one for settings that weaken an account or a cluster.
func (r *cloudIngestResult) cells(host string) []db.SourceFrontierCell {
	var out []db.SourceFrontierCell
	add := func(vector, risk string) {
		cell := db.SourceFrontierCell{Surface: host, Vector: "cloud:" + vector, RiskArea: risk}
		if !slices.Contains(out, cell) {
			out = append(out, cell)
		}
	}
	for _, p := range r.ways() {
		for _, s := range p.Steps {
			if text, ok := r.Edges[s.Edge]; ok {
				add(string(text.Provider), "privilege_escalation")
			}
		}
	}
	if len(r.Exposures) > 0 {
		add("settings", "misconfig")
	}
	return out
}

// seed adds the cells to the coverage frontier of the host that stands for the exports. A
// cloud account is no host, so without one there is nothing to add them to.
func (r *cloudIngestResult) seed(backend sourceIngestBackend, taskID int64, target string) error {
	mode, _, _, err := backend.TaskCoverageConfig(taskID)
	if err != nil {
		return err
	}
	r.CoverageMode = mode == db.TaskModeCoverage
	cells := r.cells(target)
	r.FrontierCandidates = len(cells)
	switch {
	case len(cells) == 0:
		return nil
	case !r.CoverageMode:
		r.FrontierSkipped = "task is not in coverage mode"
		return nil
	case target == "":
		r.FrontierSkipped = "give target_host, a host in the declared scope that stands for the accounts and clusters"
		return nil
	}
	r.CellsAdded, r.LedgerAdded, r.FrontierCapped, r.FrontierOmitted, err = backend.IngestSourceSurfaceCells(taskID, target, cells, "cloud_surface sha256="+r.Hash, false)
	return err
}

// cloudFact is what the detail of the summary fact holds; cloudPathLeads reads it again.
type cloudFact struct {
	Hash           string          `json:"surface_sha256"`
	Snapshot       string          `json:"snapshot"`
	TargetHost     string          `json:"target_host,omitempty"`
	Replaces       int64           `json:"replaces,omitempty"` // the fact that was the newest summary: a return to an older state is a new fact
	Objects        map[string]int  `json:"objects"`
	Administrators int             `json:"administrators"`
	PathsTotal     int             `json:"paths_total"`
	ExposedTotal   int             `json:"exposed_total"`
	CrossTotal     int             `json:"cross_boundary_total"`
	Exposures      map[string]int  `json:"exposures"`
	Paths          []cloudFactPath `json:"paths"`
	Cut            []string        `json:"cut,omitempty"`
}

type cloudFactPath struct {
	Start  string          `json:"start"`
	Others int             `json:"others,omitempty"` // of the same kind with the same first step
	Target string          `json:"target"`
	Status string          `json:"status"`
	Steps  []cloudFactStep `json:"steps"`
}

type cloudFactStep struct {
	Edge string `json:"edge"`
	To   string `json:"to"`
}

func (r *cloudIngestResult) fact(target string, replaces int64) factItem {
	f := cloudFact{
		Hash: r.Hash, Snapshot: r.Snapshot, TargetHost: target, Replaces: replaces, Objects: r.Objects, Administrators: r.Administrators.Count, PathsTotal: r.PathsTotal,
		ExposedTotal: r.ExposedTotal, CrossTotal: r.CrossTotal, Exposures: map[string]int{}, Paths: []cloudFactPath{}, Cut: r.Cut,
	}
	weak := 0
	for _, e := range r.Exposures {
		f.Exposures[e.Title] = e.Count
		weak += e.Count
	}
	for _, p := range r.ways() {
		way := cloudFactPath{Start: p.Start, Others: p.Others, Target: p.Target, Status: p.Status}
		for _, s := range p.Steps {
			// Pods are replaced all the time. With the workload in their place the way stays the same one.
			if to := cmp.Or(s.Of, s.To); to != s.From {
				way.Steps = append(way.Steps, cloudFactStep{Edge: s.Edge, To: to})
			}
		}
		// A name that reads like the platform would make the whole fact text of a target.
		if voice := (&ToolSet{}).inspectPlatformVoice(0, false, quotedJSON(way)); voice.forged || voice.smuggled {
			continue
		}
		// A way into another provider can be among the others too.
		if len(f.Paths) < cloudFactPaths && !slices.ContainsFunc(f.Paths, func(o cloudFactPath) bool { return o.Start == way.Start && slices.Equal(o.Steps, way.Steps) }) {
			f.Paths = append(f.Paths, way)
		}
	}
	for len(quotedJSON(f)) > cloudMaxResult && len(f.Paths) > 0 {
		f.Paths = f.Paths[:len(f.Paths)-1]
	}
	if len(quotedJSON(f)) > cloudMaxResult { // only a snapshot that somebody changed has so much
		f.Objects, f.Cut = nil, nil
	}
	// A summary is no place for text of an export, so it has the providers and no names.
	objects, providers := 0, map[string]bool{}
	for kind, n := range r.Objects {
		provider, _, _ := strings.Cut(kind, " ")
		objects, providers[provider] = objects+n, true
	}
	return factItem{
		Summary: fmt.Sprintf("%s %s (%d objects; weak settings: %d; ways to administrator rights: %d from the callers and from outside, %d from others, %d between providers)",
			cloudIngestSummaryPrefix, cmp.Or(strings.Join(slices.Sorted(maps.Keys(providers)), ", "), "nothing"), objects, weak, r.PathsTotal, r.ExposedTotal, r.CrossTotal),
		Detail: quotedJSON(f),
		Source: factSourceToolOutput,
	}
}

// ---- results ----

// cloudResult frames v as data, because names in it come from the exports. shorten takes
// something off v, and gives false when nothing is left to take.
func cloudResult(tool, note string, failed bool, v any, shorten func() bool) actool.Result {
	for {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(v); err != nil {
			return actool.Errorf(tool + ": the result could not be encoded")
		}
		env := newDataEnvelope()
		text := note + env.intro() + "\n\n" + env.wrap(tool, strings.TrimSpace(b.String()))
		if len(text) > cloudMaxResult && shorten != nil && shorten() {
			continue
		}
		if failed {
			return actool.Errorf(text)
		}
		return actool.Text(text)
	}
}

// shorten takes something off the lists, first off those that a reader misses least.
func (v *cloudView) shorten() bool {
	v.Shortened = true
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
		v.Sources = v.Sources[len(v.Sources)-len(v.Sources)/2:] // the last ones are new
	case len(v.Administrators.Names) > 3:
		v.Administrators.Names = v.Administrators.Names[:3]
	case len(v.Exposed) > 0:
		v.Exposed = v.Exposed[:len(v.Exposed)-1]
	case len(v.Cross) > 0 && len(v.Cross) >= len(v.Paths):
		v.Cross = v.Cross[:len(v.Cross)-1]
	case len(v.Paths) > 0:
		v.Paths = v.Paths[:len(v.Paths)-1]
	case len(v.Exposures) > 0:
		v.Exposures = v.Exposures[:len(v.Exposures)-1]
	case len(v.Sources) > 0: // from here on only for a snapshot that somebody changed
		v.Sources = v.Sources[:0]
	case len(v.Objects)+len(v.LeftOut)+len(v.Cut)+len(v.Notes) > 0:
		v.Objects, v.LeftOut, v.Cut, v.Notes = nil, nil, nil, nil
	default:
		return false
	}
	v.Edges = usedCloudEdges(v.Edges, v.Paths, v.Exposed, v.Cross)
	return true
}

// usedCloudEdges gives the texts of the edges that are on the ways.
func usedCloudEdges(edges map[string]cloudgraph.EdgeText, lists ...[]cloudgraph.Path) map[string]cloudgraph.EdgeText {
	out := map[string]cloudgraph.EdgeText{}
	for _, p := range slices.Concat(lists...) {
		for _, s := range p.Steps {
			if text, ok := edges[s.Edge]; ok {
				out[s.Edge] = text
			}
		}
	}
	return out
}

func (r *cloudIngestResult) shorten() bool { return r.cloudView.shorten() || r.shortenErrors() }

// shortenErrors takes off half of the file errors, which are long only when the paths are.
func (r *cloudIngestResult) shortenErrors() bool {
	n := len(r.FileErrors)
	r.FileErrors = r.FileErrors[:n/2]
	return n > 0
}

// ---- queries ----

type cloudPathsInput struct {
	View         string   `json:"view"`
	From         []string `json:"from"`
	To           string   `json:"to"`
	Provider     string   `json:"provider"`
	CompleteOnly bool     `json:"complete_only"`
	Limit        int      `json:"limit"`
	Node         string   `json:"node"`
	Direction    string   `json:"direction"`
}

var cloudProviders = []string{string(cloudgraph.AWS), string(cloudgraph.GCP), string(cloudgraph.Azure), string(cloudgraph.Kubernetes), string(cloudgraph.Cross)}

// cloudAttackPaths answers questions about the graph that ingest_cloud_surface stored.
func (t *ToolSet) cloudAttackPaths() actool.CoreTool {
	return readTool(cloudPathsTool,
		"Ask about the cloud accounts and Kubernetes clusters that ingest_cloud_surface stored for this task: which ways lead from an identity, a pod or a service account to administrator rights or to another identity, with the exact statement, binding or setting behind each step, what is still open, which steps a deny, a boundary or an organization policy blocks, and how to close a way. It reads the stored data only. "+
			"The status of a step or a way is verified_by_policy_sim, static_snapshot or conditional. view=paths (default) gives the shortest ways; view=exposed the other identities and workloads that have a way of their own; view=node one identity, workload or resource with its edges in both directions; view=summary the whole summary again.",
		obj(map[string]any{
			"view": map[string]any{"type": "string", "enum": []string{"paths", "exposed", "node", "summary"}},
			"from": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "maxItems": cloudMaxStarts,
				"description": "identities, pods or service accounts to start from, by a name as an answer shows it, an ARN, an email address or an ID; default: whoever made the exports, and everyone outside. view=exposed: the ones to leave out"},
			"to": str("identity, account, project, subscription or cluster to reach; default: every administrator"),
			"provider": map[string]any{"type": "string", "enum": cloudProviders,
				"description": "view=paths and exposed: only targets of this provider; cross-boundary: targets of another provider than the start. view=node: only permissions of this provider"},
			"complete_only": map[string]any{"type": "boolean", "description": "leave out steps with an open point"},
			"limit":         intp("number of ways (default 10, at most 50), or of edges for each direction with view=node (default 50, at most 200)"),
			"node":          str("view=node: the identity, workload or resource"),
			"direction":     map[string]any{"type": "string", "enum": []string{"in", "out"}, "description": "view=node: only edges to it, or only edges from it"},
		}),
		t.needExploration(cloudPathsTool, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.taskID <= 0 {
				return actool.Errorf(cloudPathsTool + " requires a task context"), nil
			}
			return t.runCloudPaths(ctx, in)
		}))
}

type cloudPathsResult struct {
	cloudgraph.Paths
	Shortened bool `json:"result_shortened,omitempty"`
}

// shorten takes something off the lists. The last way stays as long as it can.
func (r *cloudPathsResult) shorten() bool {
	ways := r.Paths.Paths
	r.Shortened = true
	if n := len(r.Blocked); n > 5 || n > 1 && len(ways) < 2 { // they are long only for strange names
		r.Blocked = r.Blocked[:n/2]
		return true
	}
	if len(ways) == 0 { // the notes are long only for a snapshot that somebody changed
		more := len(r.Notes)+len(r.Blocked) > 0
		r.Notes, r.Blocked = nil, nil
		return more
	}
	if len(ways) == 1 { // without the reasons of its last steps it still says more than nothing
		steps := ways[0].Steps
		for i := range slices.Backward(steps) {
			if steps[i].Because != nil {
				steps[i].Because = nil
				return true
			}
		}
	}
	r.Paths.Paths = ways[:len(ways)*4/5]
	r.Edges = usedCloudEdges(r.Edges, r.Paths.Paths)
	return true
}

type cloudNodeResult struct {
	cloudgraph.NodeView
	Shortened bool `json:"result_shortened,omitempty"`
}

func (t *ToolSet) runCloudPaths(ctx context.Context, in json.RawMessage) (actool.Result, error) {
	var a cloudPathsInput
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
	if len(a.From) > cloudMaxStarts {
		return actool.Errorf(fmt.Sprintf("at most %d identities in from", cloudMaxStarts)), nil
	}
	if a.Provider != "" && !slices.Contains(cloudProviders, a.Provider) {
		return actool.Errorf("provider must be one of " + strings.Join(cloudProviders, ", ")), nil
	}
	provider := cloudgraph.Provider(a.Provider)

	leave, err := enterCloudSlot(ctx)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	defer leave()
	c, err := t.loadCloudSnapshot(ctx)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	g, err := c.Graph(ctx)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	// A message can have names of the exports in it.
	fail := func(err error) (actool.Result, error) {
		return cloudResult(cloudPathsTool, "there is no answer. ", true, map[string]string{"error": err.Error()}, nil), nil
	}
	switch a.View {
	case "paths", "exposed":
		out := cloudPathsResult{}
		ask := g.Paths
		if a.View == "exposed" {
			ask = g.Exposed
		}
		if out.Paths, err = ask(ctx, cloudgraph.Query{From: a.From, To: strings.TrimSpace(a.To), Provider: provider, Complete: a.CompleteOnly, Limit: a.Limit}); err != nil {
			return fail(err)
		}
		return cloudResult(cloudPathsTool, cloudPathsNote, false, &out, out.shorten), nil
	case "node":
		out := cloudNodeResult{}
		if out.NodeView, err = g.Node(ctx, a.Node, a.Direction, provider, a.Limit); err != nil {
			return fail(err)
		}
		return cloudResult(cloudPathsTool, cloudPathsNote, false, &out, func() bool {
			out.Shortened = true
			switch {
			case len(out.Blocked) > 5 || len(out.In)+len(out.Out) == 0:
				more := len(out.Blocked) > 0
				out.Blocked = out.Blocked[:len(out.Blocked)/2]
				return more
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
		out := cloudView{Surface: s}
		return cloudResult(cloudPathsTool, cloudPathsNote, false, &out, out.shorten), nil
	}
	return actool.Errorf("view must be paths, exposed, node or summary"), nil
}
