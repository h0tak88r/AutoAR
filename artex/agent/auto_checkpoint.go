package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// factSubtypeAutoCheckpoint tags the checkpoint the platform writes for an intent
// that ended unfinished without one. record_fact has no subtype field, so an agent
// cannot write or imitate it.
const factSubtypeAutoCheckpoint = db.FactSubtypeAutoCheckpoint

const (
	autoCheckpointMaxCalls = 5
	autoCheckpointMaxFiles = 10
	autoCheckpointCallLen  = 160
	autoCheckpointFileLen  = 100
	// A longer command is named without its text: it is not worth redacting to
	// keep its first autoCheckpointCallLen characters.
	autoCheckpointMaxInput = 16 << 10
	// Bounds of the two scans: directory entries, and pages of recorded steps.
	autoCheckpointMaxEntries = 5000
	autoCheckpointPage       = 200
	autoCheckpointMaxPages   = 5
)

// CheckpointUnfinished records what an intent that just ended exhausted, blocked or
// stopped by the planner left behind, when its worker recorded no checkpoint
// itself: why it stopped, the files in its work directory and its last tool calls.
// Nothing is asked of a model. It returns 0 when there is nothing to hand over: the
// worker left a checkpoint, or it neither ran a tool nor left a file.
//
// The text comes from the worker's inputs and file names, so it is stored as an
// unverified inference that proves no goal, redacted like a checkpoint a worker
// writes, and reaches the planner inside the data envelope like any other fact.
func (w *Worker) CheckpointUnfinished(ts *db.ExplorationStore, taskID, intentID int64, stop string) (int64, error) {
	factIDs, err := ts.FactsYielded(intentID)
	if err != nil {
		return 0, err
	}
	facts, err := ts.NodesByIDs(factIDs)
	if err != nil {
		return 0, err
	}
	var previous []int64
	for _, f := range facts {
		switch {
		case f.State != "confirmed":
		case isAutoCheckpoint(f):
			previous = append(previous, f.ID)
		case holdsCheckpoint(f):
			return 0, nil
		}
	}
	calls, err := lastWorkCalls(ts, intentID)
	if err != nil {
		return 0, err
	}
	runDir := filepath.Join(w.workDir, "tasks", strconv.FormatInt(taskID, 10), "i"+strconv.FormatInt(intentID, 10))
	files, more := leftFiles(taskID, w.workDir, runDir)
	if len(calls) == 0 && len(files) == 0 {
		return 0, nil
	}
	id, err := ts.AddNodeWithLinks(db.KindFact, map[string]any{
		"subtype":    factSubtypeAutoCheckpoint,
		"summary":    fmt.Sprintf("Automatic checkpoint of intent #%d, which stopped before its work was finished", intentID),
		"outcome":    "incomplete",
		"checkpoint": autoCheckpointText(stop, promptWorkDir(runDir), files, more, calls),
		"source":     factSourceInference,
		"provenance": factProvenanceUnverified,
		"confidence": "inferred",
	}, 5, "confirmed", "system", nil, db.NodeLink{From: intentID, Rel: db.RelYields})
	if err != nil {
		return 0, err
	}
	// The intent was run again and did not finish again: the new checkpoint covers both.
	for _, old := range previous {
		if err := ts.SetNodeState(old, "dismissed"); err != nil {
			return id, err
		}
	}
	return id, nil
}

func autoCheckpointText(stop, dir string, files []string, more bool, calls []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Stopped: %s.\nWork directory: %s\n", stop, dir)
	if len(files) > 0 {
		b.WriteString("Files left there, newest first: " + strings.Join(files, ", "))
		if more {
			b.WriteString(", and more")
		}
		b.WriteString("\n")
	} else {
		b.WriteString("No file was left there.\n")
	}
	b.WriteString("Next step: read those files with shell commands and continue from the last calls, without repeating what already worked.")
	if len(calls) > 0 {
		b.WriteString("\nLast tool calls, oldest first:\n- " + strings.Join(calls, "\n- "))
	}
	return quoteHookRefusals(b.String())
}

func isAutoCheckpoint(n *db.Node) bool {
	var p struct {
		Subtype string `json:"subtype"`
	}
	return json.Unmarshal(n.Payload, &p) == nil && p.Subtype == factSubtypeAutoCheckpoint
}

// holdsCheckpoint reports whether a fact is a checkpoint the planner's
// continuation search returns (db.PlanningContinuations).
func holdsCheckpoint(n *db.Node) bool {
	var p struct {
		Outcome    string `json:"outcome"`
		Checkpoint string `json:"checkpoint"`
	}
	return json.Unmarshal(n.Payload, &p) == nil && strings.TrimSpace(p.Checkpoint) != "" &&
		p.Outcome != "verified" && p.Outcome != "negative"
}

// lastWorkCalls describes the last tool calls an intent executed, oldest first.
// Calls that only read or write the platform's own records left no work behind.
func lastWorkCalls(ts *db.ExplorationStore, intentID int64) ([]string, error) {
	records := platformRecordTools()
	var calls []string
	err := eachRecordedCall(ts, intentID, func(c recordedCall) bool {
		if !records[strings.ToLower(c.name)] {
			calls = append(calls, describeCall(c.name, c.input)+c.result)
		}
		return len(calls) < autoCheckpointMaxCalls
	})
	slices.Reverse(calls)
	return calls, err
}

// How a recorded call ended, as a checkpoint line says it.
const (
	callEnded    = ""
	callFailed   = " [failed]"
	callNoResult = " [cut off, no result]"
)

type recordedCall struct {
	useID, name string
	input       []byte
	result      string
}

// eachRecordedCall visits the tool calls an intent executed, newest first, until
// visit returns false. Calls the platform refused did not run, nor did a call whose
// arguments were cut off, so both are left out.
func eachRecordedCall(ts *db.ExplorationStore, intentID int64, visit func(recordedCall) bool) error {
	refused, results := map[string]bool{}, map[string]string{}
	before := int64(0)
	for range autoCheckpointMaxPages {
		page, more, err := ts.ActivityPage(db.ActivitySessionFilter{NodeID: &intentID}, before, autoCheckpointPage)
		if err != nil {
			return err
		}
		for _, a := range slices.Backward(page) {
			if a.Kind == "tool_result" {
				var m struct {
					Hook        bool `json:"hook_refused"`
					Platform    bool `json:"platform_refused"`
					Interrupted bool `json:"interrupted"`
				}
				_ = json.Unmarshal(a.Metadata, &m)
				refused[a.ToolUseID] = m.Hook || m.Platform
				results[a.ToolUseID] = callEnded
				if a.IsError {
					results[a.ToolUseID] = callFailed
					if m.Interrupted || strings.TrimSpace(a.Summary) == interruptedToolResult {
						results[a.ToolUseID] = callNoResult
					}
				}
				continue
			}
			if a.Kind != "tool_use" {
				continue
			}
			result, done := results[a.ToolUseID]
			skip := refused[a.ToolUseID]
			// Some providers use an id again: an older call has its own result.
			delete(results, a.ToolUseID)
			delete(refused, a.ToolUseID)
			if skip {
				continue
			}
			detail, err := ts.ActivityDetail(a.ID)
			if err != nil {
				return err
			}
			c := recordedCall{useID: a.ToolUseID, name: a.Tool, input: []byte(detail), result: callNoResult}
			if cutCallOf(c.input) != nil {
				continue
			}
			if inner, in, ok := intercept.UnwrapExtraTool(c.name, c.input); ok {
				c.name, c.input = inner, in
			}
			if done {
				c.result = result
			}
			if !visit(c) {
				return nil
			}
		}
		if !more || len(page) == 0 {
			break
		}
		before = page[0].ID
	}
	return nil
}

// platformRecordTools are the worker tools (lower case) whose calls are no work to
// resume. Ghidra, the ingest tools and the source tools analyse files, so they stay out
// of it.
func platformRecordTools() map[string]bool {
	out := map[string]bool{"todowrite": true, "sleep": true, "ask_operator": true, "compress": true}
	for _, tool := range (&ToolSet{}).WorkerTools() {
		name := strings.ToLower(tool.Name())
		if strings.HasPrefix(name, "code_") || name == "git_diff_surface" {
			continue
		}
		// py_exec runs programs as Bash does, so its calls are work.
		if name != "py_exec" && !strings.HasPrefix(name, "ghidra_") && !strings.HasPrefix(name, "ingest_") {
			out[name] = true
		}
	}
	// These change the list of tunnels. list_pivots and ad_attack_paths only answer questions.
	for _, name := range []string{"register_pivot", "remove_pivot"} {
		delete(out, name)
	}
	return out
}

// describeCall names a tool call with the one input that says what it did. Other
// inputs (request headers, bodies, text typed into a shell) are left out: they are
// where credentials go.
func describeCall(name string, input []byte) string {
	var in map[string]any
	_ = json.Unmarshal(input, &in)
	keys := []string{"command", "url", "file_path", "path"}
	if name == pyExecToolName {
		keys = []string{"code"} // in another tool this can be a one-time code
	}
	for _, key := range keys {
		if s, _ := in[key].(string); strings.TrimSpace(s) != "" {
			return checkpointPiece(name, 60) + ": " + checkpointPiece(s, autoCheckpointCallLen)
		}
	}
	return checkpointPiece(name, 60)
}

// checkpointPiece makes one untrusted string fit a checkpoint line. It is redacted
// whole and cut after: a cut could separate a secret from what identifies it.
func checkpointPiece(s string, limit int) string {
	if len(s) > autoCheckpointMaxInput {
		return "(too long to quote)"
	}
	s = redactCheckpointText(strings.ToValidUTF8(s, "?"))
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) > limit {
		s = string([]rune(s)[:limit]) + "..."
	}
	return s
}

// leftFiles lists the non-empty files of a run directory, newest first; more tells
// that there are others. Only names and sizes are read, through the same confined
// root and identity as the file tools: the agent's shell can write there, and behind
// the scope guard no other user can look into it. Command output spilled by the
// platform and hidden directories are left out.
func leftFiles(taskID int64, base, runDir string) (files []string, more bool) {
	type left struct {
		name string
		size int64
		mod  time.Time
	}
	var found []left
	_ = RunAsRunIdentity(WithRunInfo(context.Background(), RunInfo{TaskID: taskID}), func() {
		root, err := openWorkRoot(base, runDir)
		if err != nil {
			return // no run directory, or one that is not safe to read
		}
		defer root.Close()
		entries := 0
		_ = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // unreadable: skip it, list the rest
			}
			if entries++; entries > autoCheckpointMaxEntries {
				more = true
				return fs.SkipAll
			}
			if d.IsDir() {
				if p != "." && (p == "cmd-output" || strings.HasPrefix(d.Name(), ".")) {
					return fs.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			if info, err := d.Info(); err == nil && info.Size() > 0 {
				found = append(found, left{p, info.Size(), info.ModTime()})
			}
			return nil
		})
	})
	slices.SortStableFunc(found, func(a, b left) int { return b.mod.Compare(a.mod) })
	if len(found) > autoCheckpointMaxFiles {
		found, more = found[:autoCheckpointMaxFiles], true
	}
	for _, f := range found {
		files = append(files, fmt.Sprintf("%s (%d bytes)", checkpointPiece(f.name, autoCheckpointFileLen), f.size))
	}
	return files, more
}

// withoutCheckpointOnly drops the intents whose only facts are automatic
// checkpoints: such a fact proves nothing that could be registered as a finding.
func withoutCheckpointOnly(ts *db.ExplorationStore, rows []db.FactOnlyIntent) []db.FactOnlyIntent {
	return slices.DeleteFunc(rows, func(r db.FactOnlyIntent) bool {
		ids, err := ts.FactsYielded(r.IntentID)
		if err != nil {
			return false
		}
		facts, err := ts.NodesByIDs(ids)
		return err == nil && len(facts) > 0 && !slices.ContainsFunc(facts, func(f *db.Node) bool { return !isAutoCheckpoint(f) })
	})
}
