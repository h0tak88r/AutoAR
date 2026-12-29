package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

func newStagedServer(t *testing.T) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	return &Server{m: &Manager{dir: dir}}, dir
}

// sandboxModeForTest puts the process in sandbox mode for one test, where the
// task run directory is mounted at /workspace inside the worker, and restores
// the default afterwards.
func sandboxModeForTest(t *testing.T) {
	t.Helper()
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { agent.SetSandboxExecutor(nil) })
}

// A file attached in the new-task form is staged under drafts/<id>/uploads, and
// the description carries that absolute path. The worker only mounts its own
// task directory, so the file has to move into the run directory and the path
// has to be rewritten to one inside /workspace.
func TestPromoteStagedUploadsCopiesIntoTheRunDirectory(t *testing.T) {
	sandboxModeForTest(t)
	s, dir := newStagedServer(t)
	staged := filepath.Join(dir, "drafts", "dr_ab12", "uploads", "report.txt")
	if err := os.MkdirAll(filepath.Dir(staged), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged, []byte("quarterly numbers"), 0o644); err != nil {
		t.Fatal(err)
	}
	description := "Analyse the attached file " + staged + " and summarise it."

	out, err := s.promoteStagedUploads(7, description)
	if err != nil {
		t.Fatalf("promote: %v", err)
	}
	if strings.Contains(out, staged) {
		t.Fatalf("staging path survived: %s", out)
	}
	if !strings.Contains(out, "/workspace/main/uploads/report.txt") {
		t.Fatalf("rewritten path missing: %s", out)
	}
	if !strings.HasPrefix(out, "Analyse the attached file ") || !strings.HasSuffix(out, " and summarise it.") {
		t.Fatalf("surrounding text was rewritten: %s", out)
	}
	got, err := os.ReadFile(filepath.Join(dir, "tasks", "7", "main", "uploads", "report.txt"))
	if err != nil {
		t.Fatalf("promoted file missing: %v", err)
	}
	if string(got) != "quarterly numbers" {
		t.Fatalf("promoted content = %q", got)
	}
}

// A description that names no staging path is returned untouched, and nothing is
// created under tasks/.
func TestPromoteStagedUploadsLeavesOrdinaryDescriptionsAlone(t *testing.T) {
	t.Parallel()
	s, dir := newStagedServer(t)
	description := "Scan https://target.lab.local/api and report the findings."
	out, err := s.promoteStagedUploads(9, description)
	if err != nil {
		t.Fatalf("promote: %v", err)
	}
	if out != description {
		t.Fatalf("description rewritten: %s", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "tasks")); !os.IsNotExist(err) {
		t.Fatalf("a run directory was created for a description with no attachment")
	}
}

// A staged path whose file is gone, or that names a directory, keeps its original
// text and is reported: the task must still be created, but the operator has to
// know the attachment did not come along.
func TestPromoteStagedUploadsReportsWhatItCouldNotPromote(t *testing.T) {
	t.Parallel()
	s, dir := newStagedServer(t)
	missing := filepath.Join(dir, "drafts", "dr_x", "uploads", "gone.txt")
	if err := os.MkdirAll(filepath.Dir(missing), 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := s.promoteStagedUploads(11, "see "+missing)
	if err == nil {
		t.Fatal("a missing attachment was reported as promoted")
	}
	if out != "see "+missing {
		t.Fatalf("a path that could not be promoted was rewritten: %s", out)
	}
}

// A symlink staged in the draft that points outside the workspace is not
// followed: the workspace root refuses it, the path stays as it was, and no copy
// of the outside file appears in the run directory.
func TestPromoteStagedUploadsRefusesASymlinkOutOfTheWorkspace(t *testing.T) {
	t.Parallel()
	s, dir := newStagedServer(t)
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("not yours"), 0o600); err != nil {
		t.Fatal(err)
	}
	uploads := filepath.Join(dir, "drafts", "dr_sym", "uploads")
	if err := os.MkdirAll(uploads, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(uploads, "link.txt")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	out, err := s.promoteStagedUploads(13, "see "+filepath.Join(uploads, "link.txt"))
	if err == nil {
		t.Fatal("a symlink out of the workspace was promoted")
	}
	if out != "see "+filepath.Join(uploads, "link.txt") {
		t.Fatalf("path rewritten despite the refusal: %s", out)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "tasks", "13", "main", "uploads", "link.txt")); !os.IsNotExist(statErr) {
		t.Fatalf("the outside file was copied into the run directory")
	}
}

// The rewritten description has to reach the database: a later worker reads the
// task row, not the value this process happened to hold at creation time.
func TestPromoteTaskUploadsPersistsTheRewrittenDescriptionPG(t *testing.T) {
	sandboxModeForTest(t)
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	dir := t.TempDir()
	s := &Server{m: &Manager{pg: d, dir: dir}}
	staged := filepath.Join(dir, "drafts", "dr_pg1", "uploads", "evidence.txt")
	if err := os.MkdirAll(filepath.Dir(staged), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged, []byte("rows"), 0o644); err != nil {
		t.Fatal(err)
	}
	pt, err := d.CreateTask("read "+staged, "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, pt.ID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, pt.ExplorationID)
	})
	if got := s.promoteTaskUploads(pt.ID, pt.Description); !strings.Contains(got, "/workspace/main/uploads/evidence.txt") {
		t.Fatalf("returned description = %q", got)
	}
	stored, err := d.GetTask(pt.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stored.Description, "/workspace/main/uploads/evidence.txt") || strings.Contains(stored.Description, "drafts") {
		t.Fatalf("stored description = %q", stored.Description)
	}
	if _, err := os.Stat(filepath.Join(dir, "tasks", strconv.FormatInt(pt.ID, 10), "main", "uploads", "evidence.txt")); err != nil {
		t.Fatalf("promoted file missing: %v", err)
	}
	// The exploration root carries the description the planner and worker read,
	// so it has to move with the task row.
	rootDesc, _, err := d.Exploration(pt.ExplorationID).Root()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rootDesc, "/workspace/main/uploads/evidence.txt") || strings.Contains(rootDesc, "drafts") {
		t.Fatalf("exploration description = %q", rootDesc)
	}
}

// The upload endpoint keeps the name the browser sent, so a staged name can
// carry a space, a comma, brackets and quotes. Reading the names from the
// staging directory is what promotes "annual report (final), v2.txt" whole
// instead of stopping at the first space and opening a file that is not there.
func TestPromoteStagedUploadsKeepsANameWithSpaces(t *testing.T) {
	sandboxModeForTest(t)
	s, dir := newStagedServer(t)
	name := "annual report (final), v2.txt"
	staged := filepath.Join(dir, "drafts", "dr_sp1", "uploads", name)
	if err := os.MkdirAll(filepath.Dir(staged), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged, []byte("numbers"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := s.promoteStagedUploads(11, "Read "+staged+" and report.")
	if err != nil {
		t.Fatalf("promote: %v", err)
	}
	if strings.Contains(out, "drafts") {
		t.Fatalf("staging path survived: %s", out)
	}
	if !strings.Contains(out, "/workspace/main/uploads/"+name) {
		t.Fatalf("rewritten path missing: %s", out)
	}
	if !strings.HasSuffix(out, " and report.") {
		t.Fatalf("surrounding text was rewritten: %s", out)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "tasks", "11", "main", "uploads", name)); err != nil || string(got) != "numbers" {
		t.Fatalf("promoted file = %q, %v", got, err)
	}
}

// Two drafts can stage files of the same name, and the run directory holds one
// uploads/ directory: the second source gets a destination of its own instead of
// truncating the first, and each reference keeps pointing at its own file.
func TestPromoteStagedUploadsKeepsSameNamedSourcesApart(t *testing.T) {
	sandboxModeForTest(t)
	s, dir := newStagedServer(t)
	var refs []string
	for _, draft := range []string{"dr_one", "dr_two"} {
		staged := filepath.Join(dir, "drafts", draft, "uploads", "report.txt")
		if err := os.MkdirAll(filepath.Dir(staged), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(staged, []byte(draft), 0o644); err != nil {
			t.Fatal(err)
		}
		refs = append(refs, staged)
	}
	out, err := s.promoteStagedUploads(12, "Compare "+refs[0]+" with "+refs[1]+".")
	if err != nil {
		t.Fatalf("promote: %v", err)
	}
	if strings.Contains(out, "drafts") {
		t.Fatalf("a staging path survived: %s", out)
	}
	first, err := os.ReadFile(filepath.Join(dir, "tasks", "12", "main", "uploads", "report.txt"))
	if err != nil {
		t.Fatalf("first promoted file missing: %v", err)
	}
	second, err := os.ReadFile(filepath.Join(dir, "tasks", "12", "main", "uploads", "dr_two-report.txt"))
	if err != nil {
		t.Fatalf("second promoted file missing: %v", err)
	}
	if string(first) != "dr_one" || string(second) != "dr_two" {
		t.Fatalf("promoted content = %q and %q", first, second)
	}
	if !strings.Contains(out, "/workspace/main/uploads/report.txt") || !strings.Contains(out, "/workspace/main/uploads/dr_two-report.txt") {
		t.Fatalf("references were not rewritten to their own destinations: %s", out)
	}
}

// Outside sandbox mode Bash runs on the host and nothing is mounted at
// /workspace, so the promoted file has to be named by its host path there.
func TestPromoteStagedUploadsUsesTheHostPathWithoutSandbox(t *testing.T) {
	t.Parallel()
	s, dir := newStagedServer(t)
	staged := filepath.Join(dir, "drafts", "dr_loc", "uploads", "notes.txt")
	if err := os.MkdirAll(filepath.Dir(staged), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged, []byte("notes"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := s.promoteStagedUploads(14, "Read "+staged+".")
	if err != nil {
		t.Fatalf("promote: %v", err)
	}
	hostPath := filepath.Join(dir, "tasks", "14", "main", "uploads", "notes.txt")
	if !strings.Contains(out, hostPath) {
		t.Fatalf("rewritten path = %q, want the host path %q", out, hostPath)
	}
	if strings.Contains(out, "/workspace") {
		t.Fatalf("a container path was written for a run with no mount: %s", out)
	}
	if _, err := os.Stat(hostPath); err != nil {
		t.Fatalf("promoted file missing: %v", err)
	}
}

// Promotion runs inside creation, before the task is published to readers, so a
// request that can already reach the task never sees the staging path and never
// races the rewrite.
func TestCreateTaskPromotesBeforePublishingPG(t *testing.T) {
	sandboxModeForTest(t)
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	dir := t.TempDir()
	s := &Server{m: &Manager{pg: d, dir: dir, tasks: map[string]*Task{}}}
	staged := filepath.Join(dir, "drafts", "dr_ord", "uploads", "brief.txt")
	if err := os.MkdirAll(filepath.Dir(staged), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged, []byte("brief"), 0o644); err != nil {
		t.Fatal(err)
	}
	task, err := s.m.createTaskWithContext(context.Background(), "read "+staged, "goal", db.TaskCreateOptions{}, func(t *Task) {
		id, convErr := strconv.ParseInt(t.ID, 10, 64)
		if convErr != nil || id <= 0 {
			return
		}
		if rewritten := s.promoteTaskUploads(id, t.Description); rewritten != t.Description {
			t.Description = rewritten
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		var expID int64
		_ = d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, task.ID).Scan(&expID)
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
		if expID != 0 {
			_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
		}
	})
	if strings.Contains(task.Description, "drafts") {
		t.Fatalf("created task still carries the staging path: %q", task.Description)
	}
	published, ok := s.m.Task(task.ID)
	if !ok || published == nil {
		t.Fatal("task was not published")
	}
	if strings.Contains(published.Description, "drafts") || !strings.Contains(published.Description, "/workspace/main/uploads/brief.txt") {
		t.Fatalf("published task description = %q", published.Description)
	}
}

// Only a file the description names is promoted: a file staged in the draft and
// then removed from the text before creation must not appear in the run
// directory the worker owns.
func TestPromoteStagedUploadsCopiesOnlyReferencedFiles(t *testing.T) {
	sandboxModeForTest(t)
	s, dir := newStagedServer(t)
	uploads := filepath.Join(dir, "drafts", "dr_two2", "uploads")
	if err := os.MkdirAll(uploads, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"kept.txt", "dropped.txt"} {
		if err := os.WriteFile(filepath.Join(uploads, name), []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out, err := s.promoteStagedUploads(15, "Read "+filepath.Join(uploads, "kept.txt")+".")
	if err != nil {
		t.Fatalf("promote: %v", err)
	}
	if strings.Contains(out, "dropped.txt") {
		t.Fatalf("an unreferenced file was rewritten into the description: %s", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "tasks", "15", "main", "uploads", "kept.txt")); err != nil {
		t.Fatalf("the referenced file was not promoted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "tasks", "15", "main", "uploads", "dropped.txt")); !os.IsNotExist(err) {
		t.Fatalf("an unreferenced file was copied into the run directory")
	}
}

// A name that is a prefix of another must not rewrite the longer reference: with
// report.txt promoted and report.txt.bak missing, the missing one keeps its
// staging path and is reported, so the worker is not handed a path that does not
// exist.
func TestPromoteStagedUploadsDoesNotRewriteInsideAMissingReference(t *testing.T) {
	sandboxModeForTest(t)
	s, dir := newStagedServer(t)
	uploads := filepath.Join(dir, "drafts", "dr_pfx", "uploads")
	if err := os.MkdirAll(uploads, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(uploads, "report.txt"), []byte("rows"), 0o644); err != nil {
		t.Fatal(err)
	}
	present := filepath.Join(uploads, "report.txt")
	missing := present + ".bak"
	out, err := s.promoteStagedUploads(16, "Compare "+present+" with "+missing+".")
	if err == nil {
		t.Fatal("the missing reference was reported as promoted")
	}
	if !strings.Contains(out, "/workspace/main/uploads/report.txt") {
		t.Fatalf("the present file was not rewritten: %s", out)
	}
	if !strings.Contains(out, missing) {
		t.Fatalf("the missing reference was rewritten anyway: %s", out)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "tasks", "16", "main", "uploads", "report.txt.bak")); !os.IsNotExist(statErr) {
		t.Fatal("a path was rewritten to a copy that does not exist")
	}
}

// A name the upload endpoint accepts can start with a character a character
// class would have excluded, and a missing one of those still has to be
// reported: the worker must not be handed a staging path that does not exist.
func TestPromoteStagedUploadsReportsAMissingNameWithLeadingPunctuation(t *testing.T) {
	sandboxModeForTest(t)
	s, dir := newStagedServer(t)
	uploads := filepath.Join(dir, "drafts", "dr_q", "uploads")
	if err := os.MkdirAll(uploads, 0o755); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(uploads, `"gone.txt`)
	out, err := s.promoteStagedUploads(17, "See "+missing)
	if err == nil {
		t.Fatal("a missing attachment whose name starts with a quote was reported as promoted")
	}
	if out != "See "+missing {
		t.Fatalf("a path that could not be promoted was rewritten: %s", out)
	}
}

// A creation waiting for the creation gate has to honor its request context: a
// client that goes away must not keep the goroutine, and any company gate it
// holds, waiting for the creation in progress.
func TestCreateTaskHonorsContextWhileWaitingForTheCreationGate(t *testing.T) {
	t.Parallel()
	m := &Manager{}
	m.lockCreate()
	defer m.unlockCreate()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := m.createTaskWithContext(ctx, "waiting", "goal", db.TaskCreateOptions{}, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("create task: got %v, want context cancellation", err)
	}
}

// An uploaded basename cannot contain a slash, so a leftover reference stops at
// one: a description of repeated staging prefixes must not make every reference
// scan the rest of the text.
func TestPromoteStagedUploadsStopsALeftoverNameAtASlash(t *testing.T) {
	t.Parallel()
	s, dir := newStagedServer(t)
	staged := filepath.Join(dir, "drafts", "dr_ab12", "uploads")
	if err := os.MkdirAll(staged, 0o755); err != nil {
		t.Fatal(err)
	}
	// Built without filepath.Join, which would clean the ".." away.
	desc := strings.Repeat(staged+"/../../../tasks/1/main/pipe ", 8)
	_, err := s.promoteStagedUploads(7, desc)
	if err == nil {
		t.Fatal("a description full of staging prefixes promoted without a report")
	}
	if strings.Contains(err.Error(), "tasks/1/main") {
		t.Fatalf("a leftover name spanned slashes: %v", err)
	}
}
