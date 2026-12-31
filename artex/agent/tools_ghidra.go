package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/ghidra"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// Ghidra tools. The sidecar (ghidra-headless-rest) is optional: ARTEX_GHIDRA_URL
// enables it. Analysis is asynchronous — ghidra_analyze uploads a binary from
// the run directory and returns a job id, then ghidra_job polls it and the
// read tools query the finished job.
//
// Static analysis only. The sidecar never executes the uploaded file, and
// nothing here does either.

const (
	ghidraMaxToolBytes   = 96 << 10
	ghidraMaxFilterBytes = 256
	ghidraMaxOwnedJobs   = 1024
)

var ghidraPollTimeout = 90 * time.Second

func validateGhidraFilter(name, v string) (string, error) {
	v = strings.TrimSpace(v)
	if len(v) > ghidraMaxFilterBytes {
		return "", errors.New(name + " exceeds maximum length of 256 bytes")
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return "", errors.New(name + " contains control characters")
		}
	}
	return v, nil
}

func clampNonNegative(n int) int {
	if n < 0 {
		return 0
	}
	return n
}

func (t *ToolSet) ghidraClient() *ghidra.Client { return ghidra.FromEnv() }

// DropUnconfiguredGhidraTools removes the ghidra_* tools when ARTEX_GHIDRA_URL
// is unset so workers do not carry 12 unusable tool schemas on every turn.
// WorkerTools() still includes them for DB catalog seeding (toolcatalog.go).
func (t *ToolSet) DropUnconfiguredGhidraTools(tools []actool.CoreTool) []actool.CoreTool {
	if t.ghidraClient().Configured() {
		return tools
	}
	out := tools[:0:0]
	for _, tool := range tools {
		if strings.HasPrefix(tool.Name(), "ghidra_") {
			continue
		}
		out = append(out, tool)
	}
	return out
}

// ghidraOwners remembers which task uploaded which job. The sidecar has no notion
// of a task and answers a repeated upload with the job of whoever came first, so
// cancelling by id alone could stop the analysis of another task. It belongs to
// the process because a ToolSet lives for one worker run.
var ghidraOwners struct {
	sync.Mutex
	jobs map[string]*ghidraJobOwner
}

type ghidraJobOwner struct {
	starter    int64          // the task whose upload started the job, 0 when unknown or non-task
	starterSet bool           // true once any non-cached upload recorded the starter
	tasks      map[int64]bool // every task that uploaded this binary, 0 for a run without a task
}

// recordGhidraUpload notes the answer to an upload of taskID.
func recordGhidraUpload(taskID int64, res json.RawMessage) {
	var up struct {
		JobID       string `json:"job_id"`
		CacheHit    bool   `json:"cache_hit"`
		ReusedJobID string `json:"reused_job_id"`
	}
	err := json.Unmarshal(res, &up)
	jobID := strings.TrimSpace(up.JobID)
	reusedID := strings.TrimSpace(up.ReusedJobID)
	started := err == nil && !up.CacheHit && reusedID == ""
	ghidraOwners.Lock()
	defer ghidraOwners.Unlock()
	if ghidraOwners.jobs == nil {
		ghidraOwners.jobs = map[string]*ghidraJobOwner{}
	}
	for _, id := range []string{jobID, reusedID} {
		if id == "" {
			continue
		}
		job := ghidraOwners.jobs[id]
		if job == nil {
			// Nothing is evicted: a forgotten second task would allow a wrong cancel.
			if len(ghidraOwners.jobs) >= ghidraMaxOwnedJobs {
				continue
			}
			job = &ghidraJobOwner{tasks: map[int64]bool{}}
			ghidraOwners.jobs[id] = job
		}
		if started && !job.starterSet {
			job.starter = taskID
			job.starterSet = true
		}
		job.tasks[taskID] = true
	}
}

// ghidraCancelRefusal says why taskID may not cancel a job, or "" when it may.
func ghidraCancelRefusal(taskID int64, jobID string) string {
	ghidraOwners.Lock()
	defer ghidraOwners.Unlock()
	job := ghidraOwners.jobs[jobID]
	if taskID <= 0 || job == nil || job.starter != taskID {
		return "Not cancelled: this task is not known to have started this job. It can belong to another task, be the earlier job of a repeated upload, or have been started before ARTEX was last restarted."
	}
	if len(job.tasks) > 1 {
		return "Not cancelled: another task uploaded the same binary and uses this job too."
	}
	return ""
}

func ghidraUploadedBy(taskID int64, jobID string) bool {
	ghidraOwners.Lock()
	defer ghidraOwners.Unlock()
	job := ghidraOwners.jobs[jobID]
	return taskID > 0 && job != nil && job.tasks[taskID]
}

func ghidraUnavailable(err error) (actool.Result, error) {
	if errors.Is(err, ghidra.ErrNotConfigured) {
		return actool.Errorf("Ghidra is not configured: set ARTEX_GHIDRA_URL to the ghidra-headless-rest sidecar (for example http://ghidra:9090) and restart ARTEX"), nil
	}
	return actool.Errorf("Ghidra request failed: " + err.Error()), nil
}

// clipToolJSON keeps a large result inside a useful prompt budget without
// hiding that it was cut: the model is told how to narrow the query instead of
// silently reading a truncated document as complete.
func clipToolJSON(raw json.RawMessage) string {
	if len(raw) <= ghidraMaxToolBytes {
		return string(raw)
	}
	return cutRunes(string(raw), ghidraMaxToolBytes) + "\n... result truncated at " + strconv.Itoa(ghidraMaxToolBytes) + " bytes; narrow the query with offset/limit or a search term"
}

func (t *ToolSet) ghidraStatus() actool.CoreTool {
	return readTool(
		"ghidra_status",
		"Check the Ghidra reverse-engineering sidecar: health, version and advertised capabilities. Call it once before the first ghidra_* tool in a task; if it reports that the service is not configured, tell the operator instead of retrying.",
		obj(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			c := t.ghidraClient()
			if !c.Configured() {
				return ghidraUnavailable(ghidra.ErrNotConfigured)
			}
			ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			health, err := c.Health(ctx)
			if err != nil {
				return ghidraUnavailable(err)
			}
			out := map[string]any{"url": c.BaseURL(), "health": json.RawMessage(health)}
			if version, err := c.Version(ctx); err == nil {
				out["version"] = json.RawMessage(version)
			}
			if caps, err := c.Capabilities(ctx); err == nil {
				out["capabilities"] = json.RawMessage(caps)
			}
			return jsonResult(out)
		})
}

// writeToolTC is writeTool for a handler that needs the ToolContext, here the
// run's working directory: the uploaded file is opened with the same confinement
// as the file tools, so a model-supplied path cannot reach another run's tree.
func writeToolTC(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run:         run,
	})
}

func (t *ToolSet) ghidraAnalyze() actool.CoreTool {
	return writeToolTC(
		"ghidra_analyze",
		"Upload a binary from your working directory (or ../shared for files shared across workers of this task) to the Ghidra sidecar and start static analysis. Returns {job_id, status}. The file is analyzed, never executed. Use it on artifacts you already downloaded (APK/JAR native libraries, desktop binaries, firmware components); it is not a remote-analysis service and cannot read a path outside your run directory or task shared directory.",
		obj(map[string]any{
			"path": str("path of the binary, relative to your working directory (or ../shared/<file>)"),
		}, "path"),
		func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Path string `json:"path"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			c := t.ghidraClient()
			if !c.Configured() {
				return ghidraUnavailable(ghidra.ErrNotConfigured)
			}
			if strings.ContainsRune(a.Path, '\x00') || len(a.Path) > 4096 {
				return actool.Errorf("invalid path"), nil
			}
			root := ""
			if tc != nil {
				root = tc.WorkingDir
			}
			if dir, abs, ok := sharedDirCall(t.workBase, root, in); ok {
				var rewritten struct {
					Path string `json:"path"`
				}
				if err := json.Unmarshal(abs, &rewritten); err == nil {
					root, a.Path = dir, rewritten.Path
				}
			}
			f, err := openScanOutputFor(ctx, t.workBase, root, a.Path)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer f.Close()
			ctx, cancel := context.WithTimeout(ctx, ghidra.UploadTimeout)
			defer cancel()
			res, err := c.Upload(ctx, baseName(a.Path), f)
			if err != nil {
				return ghidraUnavailable(err)
			}
			recordGhidraUpload(t.taskID, res)
			return actool.Text(clipToolJSON(res)), nil
		})
}

// baseName keeps the uploaded file name while refusing to send a whole path.
func baseName(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	if i := strings.LastIndex(p, "/"); i >= 0 {
		p = p[i+1:]
	}
	if p == "" {
		return "artifact.bin"
	}
	return p
}

var ghidraJobPollInterval = 2 * time.Second

func ghidraJobRunning(raw json.RawMessage) bool {
	var st struct {
		Status string `json:"status"`
	}
	if json.Unmarshal(raw, &st) != nil {
		return false
	}
	s := strings.ToLower(strings.TrimSpace(st.Status))
	return s == "queued" || s == "running"
}

func (t *ToolSet) ghidraJob() actool.CoreTool {
	return readTool(
		"ghidra_job",
		"Wait server-side for a Ghidra analysis job to finish (or return status immediately when wait_seconds=0). Default wait_seconds=60, max 300; returns status (queued|running|done|failed|cancelled|interrupted), progress and metadata without burning turns polling. When it returns done, query results with ghidra_functions, ghidra_decompile, ghidra_strings or ghidra_attack_surface.",
		obj(map[string]any{
			"job_id":       str("job id returned by ghidra_analyze"),
			"wait_seconds": intp("optional seconds to wait server-side for completion (default 60, max 300, 0 = instant check)"),
		}, "job_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				JobID       string `json:"job_id"`
				WaitSeconds *int   `json:"wait_seconds"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			c := t.ghidraClient()
			if !c.Configured() {
				return ghidraUnavailable(ghidra.ErrNotConfigured)
			}
			waitSecs := 60
			if a.WaitSeconds != nil {
				waitSecs = clampNonNegative(*a.WaitSeconds)
				if waitSecs > 300 {
					waitSecs = 300
				}
			}
			deadline := time.Now().Add(time.Duration(waitSecs) * time.Second)
			reqCtx, cancel := context.WithTimeout(ctx, max(ghidraPollTimeout, time.Duration(waitSecs)*time.Second+15*time.Second))
			defer cancel()
			backoff := ghidraJobPollInterval
			for {
				res, err := c.Job(reqCtx, a.JobID)
				if err != nil {
					return ghidraUnavailable(err)
				}
				if waitSecs == 0 || !ghidraJobRunning(res) || !time.Now().Before(deadline) {
					return actool.Text(clipToolJSON(res)), nil
				}
				sleep := min(backoff, time.Until(deadline))
				if sleep <= 0 {
					return actool.Text(clipToolJSON(res)), nil
				}
				timer := time.NewTimer(sleep)
				select {
				case <-reqCtx.Done():
					timer.Stop()
					if ctx.Err() != nil {
						return ghidraUnavailable(ctx.Err())
					}
					return actool.Text(clipToolJSON(res)), nil
				case <-timer.C:
				}
				backoff = min(backoff*2, 5*time.Second)
			}
		})
}

func (t *ToolSet) ghidraFunctions() actool.CoreTool {
	return readTool(
		"ghidra_functions",
		"List functions of a finished Ghidra job, optionally filtered by name, display name or address. Use it to locate the entry points worth decompiling instead of pulling the whole program.",
		obj(map[string]any{
			"job_id": str("job id of a finished analysis"),
			"search": str("optional name, display name or address filter"),
			"offset": intp("pagination offset"),
			"limit":  intp("page size, at most 200"),
		}, "job_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				JobID  string `json:"job_id"`
				Search string `json:"search"`
				Offset int    `json:"offset"`
				Limit  int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			search, err := validateGhidraFilter("search", a.Search)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			ctx, cancel := context.WithTimeout(ctx, ghidraPollTimeout)
			defer cancel()
			res, err := t.ghidraClient().Functions(ctx, a.JobID, search, clampNonNegative(a.Offset), clampPage(a.Limit, 200))
			if err != nil {
				return ghidraUnavailable(err)
			}
			return actool.Text(clipToolJSON(res)), nil
		})
}

func (t *ToolSet) ghidraDecompile() actool.CoreTool {
	return readTool(
		"ghidra_decompile",
		"Decompile one function of a finished Ghidra job to C-like pseudocode. Addresses may be padded or unpadded (0x401000 and 0x00401000 resolve to the same function). Decompilation is evidence for your reasoning, not proof of a vulnerability.",
		obj(map[string]any{
			"job_id": str("job id of a finished analysis"),
			"addr":   str("function address, hex, for example 0x401000"),
		}, "job_id", "addr"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				JobID string `json:"job_id"`
				Addr  string `json:"addr"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
			defer cancel()
			res, err := t.ghidraClient().Decompile(ctx, a.JobID, a.Addr)
			if err != nil {
				return ghidraUnavailable(err)
			}
			return actool.Text(clipToolJSON(res)), nil
		})
}

func (t *ToolSet) ghidraStrings() actool.CoreTool {
	return readTool(
		"ghidra_strings",
		"List printable strings extracted from a finished Ghidra job. Use it for embedded endpoints, keys, debug flags and test accounts; filter by minimum length rather than dumping everything.",
		obj(map[string]any{
			"job_id":     str("job id of a finished analysis"),
			"min_length": intp("minimum string length, default 4"),
			"offset":     intp("pagination offset"),
			"limit":      intp("page size, at most 200"),
		}, "job_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				JobID     string `json:"job_id"`
				MinLength int    `json:"min_length"`
				Offset    int    `json:"offset"`
				Limit     int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			ctx, cancel := context.WithTimeout(ctx, ghidraPollTimeout)
			defer cancel()
			res, err := t.ghidraClient().Strings(ctx, a.JobID, clampNonNegative(a.MinLength), clampNonNegative(a.Offset), clampPage(a.Limit, 200))
			if err != nil {
				return ghidraUnavailable(err)
			}
			return actool.Text(clipToolJSON(res)), nil
		})
}

func (t *ToolSet) ghidraAttackSurface() actool.CoreTool {
	return readTool(
		"ghidra_attack_surface",
		"Rank functions of a finished Ghidra job by the sidecar's deterministic attack-surface score (parsing, memory safety, command execution, crypto, indirect calls, JNI). Use it to choose what to review first. The score is a review prior, not a vulnerability verdict: confirm anything you report with the decompiled code and a fact.",
		obj(map[string]any{
			"job_id":    str("job id of a finished analysis"),
			"band":      str("optional severity band: critical, high, medium or low"),
			"category":  str("optional category filter, for example memory or command"),
			"min_score": intp("optional minimum score"),
			"offset":    intp("pagination offset"),
			"limit":     intp("page size, at most 100"),
		}, "job_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				JobID    string `json:"job_id"`
				Band     string `json:"band"`
				Category string `json:"category"`
				MinScore int    `json:"min_score"`
				Offset   int    `json:"offset"`
				Limit    int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			band, err := validateGhidraFilter("band", a.Band)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			category, err := validateGhidraFilter("category", a.Category)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			ctx, cancel := context.WithTimeout(ctx, ghidraPollTimeout)
			defer cancel()
			res, err := t.ghidraClient().SecurityFunctions(ctx, a.JobID, band, category, "", clampNonNegative(a.MinScore), clampNonNegative(a.Offset), clampPage(a.Limit, 100))
			if err != nil {
				return ghidraUnavailable(err)
			}
			return actool.Text(clipToolJSON(res)), nil
		})
}

func (t *ToolSet) ghidraSummary() actool.CoreTool {
	return readTool(
		"ghidra_summary",
		"Get the sidecar's summary of a finished Ghidra job: an overview of the program to read before the larger lists. It is one document without paging.",
		obj(map[string]any{
			"job_id": str("job id of a finished analysis"),
		}, "job_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				JobID string `json:"job_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			ctx, cancel := context.WithTimeout(ctx, ghidraPollTimeout)
			defer cancel()
			res, err := t.ghidraClient().Summary(ctx, a.JobID)
			if err != nil {
				return ghidraUnavailable(err)
			}
			return actool.Text(clipToolJSON(res)), nil
		})
}

func (t *ToolSet) ghidraImports() actool.CoreTool {
	return readTool(
		"ghidra_imports",
		"List the imported symbols of a finished Ghidra job. Use it to see what a program can do (network, files, crypto, process execution), above all when its own functions have no names.",
		obj(map[string]any{
			"job_id": str("job id of a finished analysis"),
			"offset": intp("pagination offset"),
			"limit":  intp("page size, default 50, at most 200"),
		}, "job_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				JobID  string `json:"job_id"`
				Offset int    `json:"offset"`
				Limit  int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			ctx, cancel := context.WithTimeout(ctx, ghidraPollTimeout)
			defer cancel()
			res, err := t.ghidraClient().Imports(ctx, a.JobID, clampNonNegative(a.Offset), clampPage(a.Limit, 200))
			if err != nil {
				return ghidraUnavailable(err)
			}
			return actool.Text(clipToolJSON(res)), nil
		})
}

func (t *ToolSet) ghidraXrefs() actool.CoreTool {
	return readTool(
		"ghidra_xrefs",
		"List the cross references of one address in a finished Ghidra job, in both directions: what refers to it and what it refers to. Use it to follow a function to its callers and callees. All references come in one answer, without paging.",
		obj(map[string]any{
			"job_id": str("job id of a finished analysis"),
			"addr":   str("address, hex, for example 0x401000"),
		}, "job_id", "addr"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				JobID string `json:"job_id"`
				Addr  string `json:"addr"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			ctx, cancel := context.WithTimeout(ctx, ghidraPollTimeout)
			defer cancel()
			res, err := t.ghidraClient().Xrefs(ctx, a.JobID, a.Addr)
			if err != nil {
				return ghidraUnavailable(err)
			}
			return actool.Text(clipToolJSON(res)), nil
		})
}

func (t *ToolSet) ghidraJobs() actool.CoreTool {
	return readTool(
		"ghidra_jobs",
		"List the Ghidra jobs of the binaries this task uploaded, for example to find a job id again. Every other job in the answer of the shared sidecar (other tasks, or uploaded before ARTEX was last restarted) is only counted in left_out.",
		obj(map[string]any{
			"limit": intp("how many jobs of the sidecar to look at, default 50, at most 200"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Limit int `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			ctx, cancel := context.WithTimeout(ctx, ghidraPollTimeout)
			defer cancel()
			res, err := t.ghidraClient().Jobs(ctx, clampPage(a.Limit, 200))
			if err != nil {
				return ghidraUnavailable(err)
			}
			own, leftOut, ok := ownGhidraJobs(t.taskID, res)
			if !ok {
				return actool.Errorf("The sidecar answered with a job list in an unknown form. It is not shown because it can describe jobs of other tasks. Use ghidra_job with the job id that ghidra_analyze returned."), nil
			}
			out, err := json.Marshal(struct {
				Jobs    []json.RawMessage `json:"jobs"`
				LeftOut int               `json:"left_out"`
			}{own, leftOut})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(clipToolJSON(out)), nil
		})
}

// ownGhidraJobs keeps the entries of GET /v1/jobs that taskID uploaded and counts
// the others. ok is false when the answer is no list of entries with a job id.
func ownGhidraJobs(taskID int64, res json.RawMessage) (own []json.RawMessage, leftOut int, ok bool) {
	var list struct {
		Items []json.RawMessage `json:"items"`
		Jobs  []json.RawMessage `json:"jobs"`
	}
	if json.Unmarshal(res, &list) != nil {
		return nil, 0, false
	}
	entries := list.Items
	if entries == nil {
		entries = list.Jobs
	}
	if entries == nil {
		return nil, 0, false
	}
	own = []json.RawMessage{}
	for _, raw := range entries {
		var e struct {
			JobID string `json:"job_id"`
		}
		if json.Unmarshal(raw, &e) != nil {
			return nil, 0, false
		}
		id := strings.TrimSpace(e.JobID)
		if id == "" {
			return nil, 0, false
		}
		if ghidraUploadedBy(taskID, id) {
			own = append(own, raw)
		} else {
			leftOut++
		}
	}
	return own, leftOut, true
}

func (t *ToolSet) ghidraCancel() actool.CoreTool {
	return writeTool(
		"ghidra_cancel",
		"Cancel a queued or running Ghidra analysis that this task started with ghidra_analyze, for example after uploading the wrong file. The sidecar is shared: a job that another task started or also uploaded is refused, and so is a job from before ARTEX was last restarted. A job that has already ended answers HTTP 409.",
		obj(map[string]any{
			"job_id": str("job id returned by ghidra_analyze"),
		}, "job_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				JobID string `json:"job_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			c := t.ghidraClient()
			if !c.Configured() {
				return ghidraUnavailable(ghidra.ErrNotConfigured)
			}
			id := strings.TrimSpace(a.JobID)
			if refusal := ghidraCancelRefusal(t.taskID, id); refusal != "" {
				return actool.Errorf(refusal), nil
			}
			ctx, cancel := context.WithTimeout(ctx, ghidraPollTimeout)
			defer cancel()
			res, err := c.Cancel(ctx, id)
			if err != nil {
				return ghidraUnavailable(err)
			}
			if len(res) == 0 {
				return actool.Text("The sidecar accepted the cancel request; ghidra_job shows the state of the job."), nil
			}
			return actool.Text(clipToolJSON(res)), nil
		})
}

func clampPage(limit, maxLimit int) int {
	switch {
	case limit <= 0:
		return 50
	case limit > maxLimit:
		return maxLimit
	}
	return limit
}
