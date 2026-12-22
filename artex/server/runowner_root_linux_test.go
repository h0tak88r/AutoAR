package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/scopeguard"
)

// ownedRuns is an engine whose hunts have a user and folders of their own.
type ownedRuns struct {
	t    *testing.T
	priv ExecPrivilege
	data string
}

func newOwnedRuns(t *testing.T) *ownedRuns {
	f := newExecRootFixture(t)
	t.Cleanup(func() { runHomes = ""; ownBase.Store(nil); agent.SetRunFileIdentity(nil) })
	r := &ownedRuns{t: t, priv: f.priv, data: f.data}
	r.priv.PerRun = true
	return r
}

func (r *ownedRuns) start() {
	r.t.Helper()
	if err := PrepareExecPrivilege(&r.priv, r.data, "", ""); err != nil {
		r.t.Fatal(err)
	}
}

// of is what forOwner answers for o in the slot net.
func (r *ownedRuns) of(o scopeguard.Owner, net, source uint32) ExecPrivilege {
	p := r.priv
	p.NetGID = net
	p.UID, _ = o.UID()
	p.FileGID, p.SourceGID, p.Home = p.UID, source, runHome(o)
	return p
}

// sh runs script as p the way MCP servers and, with the same shim, shells start.
func (r *ownedRuns) sh(p ExecPrivilege, script string) (string, error) {
	r.t.Helper()
	command, args, err := execDropCommand(p, "sh", []string{"-c", script})
	if err != nil {
		r.t.Fatal(err)
	}
	c := exec.Command(command, args...)
	c.Dir = "/"
	c.Env = os.Environ()
	for k, v := range withExecKeep(p, map[string]string{"X": "1"}) {
		c.Env = append(c.Env, k+"="+v)
	}
	out, err := c.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func runCtx(o scopeguard.Owner) context.Context {
	ri := agent.RunInfo{TaskID: o.TaskID}
	if o.ConversationID > 0 {
		ri.SessionID = "conv-" + strconv.FormatInt(o.ConversationID, 10)
	}
	return agent.WithRunInfo(context.Background(), ri)
}

func TestHuntsCannotTouchEachOther(t *testing.T) {
	r := newOwnedRuns(t)
	r.start()
	one, two, chat, retest := scopeguard.Owner{TaskID: 1}, scopeguard.Owner{TaskID: 2}, scopeguard.Owner{ConversationID: 2}, scopeguard.Owner{ConversationID: 9}
	work := agent.EnsureRunDir(r.data, 2, 7)
	mainDir := agent.EnsureRunDir(r.data, 2, 0)
	session := agent.EnsureSessionDir(r.data, "conv-2")
	spill := agent.TaskToolOutputDir(r.data, 2, work)
	if err := os.WriteFile(filepath.Join(spill, "out.txt"), []byte("saved output"), 0o600); err != nil {
		t.Fatal(err)
	}
	h2 := r.of(two, 20002, 0)

	// The second hunt's own work, as its worker and its main agent do it.
	if out, err := r.sh(h2, "cd "+work+" && mkdir -p sub && echo note | tee sub/note.txt poc.sh ../main/n ~/.rc $TMPDIR/t && cat "+spill+"/out.txt; id -u; echo $TMPDIR"); err != nil || !strings.HasPrefix(out, "note\n") {
		t.Fatalf("the hunt's own work: %q, %v", out, err)
	}
	if err := agent.RunAsRunIdentity(runCtx(two), func() {
		if err := os.WriteFile(filepath.Join(work, "tool.txt"), []byte("x"), 0o666); err != nil {
			t.Errorf("the file tools in the hunt's folder: %v", err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if out, err := r.sh(h2, "echo more >> "+work+"/tool.txt"); err != nil {
		t.Errorf("a shell changes what the file tools wrote: %q", out)
	}
	hooks := agent.SpillHooks(nil, spill)
	hooks.PostToolUse(context.Background(), "Bash", nil, []byte("persisted-output"), false)
	if out, err := r.sh(h2, "cat "+spill+"/out.txt"); err != nil || out != "saved output" {
		t.Errorf("the saved output of its commands: %q, %v", out, err)
	}
	if out, err := r.sh(h2, "echo x > "+spill+"/out.txt"); err == nil {
		t.Errorf("it changes what the server saved: %q", out)
	}
	if out, err := r.sh(r.of(chat, 20003, 0), "echo hi > "+session+"/c.txt"); err != nil {
		t.Errorf("a chat in its folder: %q", out)
	}

	upload := filepath.Join(r.data, draftsDir, "5f1c0a52", "uploads")
	if err := errors.Join(os.MkdirAll(upload, 0o755), os.WriteFile(filepath.Join(upload, "brief.txt"), []byte("brief"), 0o644)); err != nil {
		t.Fatal(err)
	}
	if out, err := r.sh(h2, "cat "+upload+"/brief.txt"); err != nil || out != "brief" {
		t.Errorf("a file uploaded with the hunt: %q, %v", out, err)
	}
	if out, err := r.sh(r.of(one, 20001, 0), "ls "+filepath.Join(r.data, draftsDir)); err == nil {
		t.Errorf("a hunt lists the uploads for others: %q", out)
	}

	sleeper := exec.Command("sleep", "60")
	sleeper.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: h2.UID, Gid: 20002}}
	if err := sleeper.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sleeper.Process.Kill(); _ = sleeper.Wait() })
	pid := sleeper.Process.Pid

	// Chat 2 has the number of hunt 2 and nothing else in common with it.
	for name, p := range map[string]ExecPrivilege{"hunt 1": r.of(one, 20001, 0), "chat 2": r.of(chat, 20003, 0), "the browser of hunt 2": func() ExecPrivilege {
		b := r.priv
		b.NetGID = 20004
		b.UID, _ = scopeguard.Owner{TaskID: 2, Browser: true}.UID()
		return b
	}()} {
		home := filepath.Join(r.data, runHomesDir, "2")
		for _, cmd := range []string{
			"cat " + work + "/poc.sh", "ls " + work, "ls " + filepath.Dir(work), "echo x > " + work + "/planted", "echo x >> " + work + "/poc.sh",
			"echo x > " + mainDir + "/planted", "cat " + spill + "/out.txt", "cat " + home + "/.rc", "echo x > " + home + "/.bashrc", "ls " + home + "/tmp",
			fmt.Sprintf("kill -0 %d", pid), fmt.Sprintf("cat /proc/%d/environ", pid), fmt.Sprintf(": < /proc/%d/mem", pid), fmt.Sprintf("ls /proc/%d/cwd/", pid),
		} {
			if out, err := r.sh(p, cmd); err == nil {
				t.Errorf("%s: %s: %q", name, cmd, out)
			}
		}
	}
	if out, err := r.sh(r.of(one, 20001, 0), "cat "+session+"/c.txt"); err == nil {
		t.Errorf("a hunt reads a chat's folder: %q", out)
	}
	if err := agent.RunAsRunIdentity(runCtx(one), func() {
		if _, err := os.ReadFile(filepath.Join(work, "poc.sh")); err == nil {
			t.Error("the file tools of hunt 1 read a file of hunt 2")
		}
	}); err != nil {
		t.Fatal(err)
	}

	// A retest works with the files of the hunt that found it, and no other's.
	src, _ := two.UID()
	if out, err := r.sh(r.of(retest, 20005, src), "cat "+work+"/poc.sh "+work+"/sub/note.txt"); err != nil || out != "note\nnote" {
		t.Errorf("a retest of the hunt's finding: %q, %v", out, err)
	}
	src, _ = one.UID()
	if out, err := r.sh(r.of(retest, 20005, src), "cat "+work+"/poc.sh"); err == nil {
		t.Errorf("a retest of another hunt's finding: %q", out)
	}

	removeRunHome(two)
	if _, err := os.Stat(filepath.Join(r.data, runHomesDir, "2")); !os.IsNotExist(err) {
		t.Errorf("the home of a deleted hunt: %v", err)
	}
}

// Folders of an earlier version are shared by all hunts. The first start gives
// them to their owners, whatever lies in them, and the next one finds them so.
func TestFoldersFromBeforeTheUpdate(t *testing.T) {
	r := newOwnedRuns(t)
	if err := PrepareExecPrivilege(&ExecPrivilege{Enabled: true, UID: DefaultExecUID, GID: DefaultExecGID}, r.data, "", ""); err != nil {
		t.Fatal(err)
	}
	var dirs []string
	for _, id := range []int64{1, 2} {
		work := agent.EnsureRunDir(r.data, id, 7)
		dirs = append(dirs, work)
		if out, err := r.sh(ExecPrivilege{Enabled: true, UID: DefaultExecUID, GID: DefaultExecGID, NetGID: 20000}, "umask 002; cd "+work+` && mkdir -m 700 private && echo s > private/key && chmod 600 private/key && echo x > a && ln a b && ln -s /etc/shadow link && mkfifo pipe`); err != nil {
			t.Fatalf("%q, %v", out, err)
		}
		// In the task directory itself, from the oldest layout.
		if err := os.MkdirAll(filepath.Join(r.data, "tasks", fmt.Sprint(id), "uploads"), 0o775); err != nil {
			t.Fatal(err)
		}
		// A long path does not fit into a socket address.
		if err := os.Chdir(work); err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("unix", "ctl.sock")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
	}
	if err := os.Chdir("/"); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(r.data, runHomesDir, "1")
	if err := os.MkdirAll(home, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".netrc"), []byte("n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(filepath.Join(home, ".netrc"), DefaultExecUID, 20000); err != nil {
		t.Fatal(err)
	}
	for start, net := range []uint32{20001, 20002} { // another slot after a restart
		r.start()
		one := r.of(scopeguard.Owner{TaskID: 1}, net, 0)
		if out, err := r.sh(one, "cd "+dirs[0]+" && cat private/key a b ~/.netrc && echo y >> a && touch new private/new ../uploads/new"); err != nil {
			t.Errorf("start %d, its own files: %q, %v", start, out, err)
		}
		if out, err := r.sh(one, "cat "+dirs[1]+"/a"); err == nil {
			t.Errorf("start %d, the other hunt's files: %q", start, out)
		}
		if out, err := r.sh(one, "ls "+r.data+"/tasks/2"); err == nil {
			t.Errorf("start %d, the other hunt's folder: %q", start, out)
		}
	}
	if fi, err := os.Stat("/etc/shadow"); err != nil || fi.Sys().(*syscall.Stat_t).Uid != 0 {
		t.Errorf("a link was followed: %v", err)
	}

	// An archive keeps no owners.
	task := filepath.Join(r.data, "tasks", "1")
	if err := filepath.WalkDir(task, func(p string, _ os.DirEntry, _ error) error { return os.Lchown(p, 0, 0) }); err != nil {
		t.Fatal(err)
	}
	if err := shareRestoredTaskDir(r.priv, task); err != nil {
		t.Fatal(err)
	}
	if out, err := r.sh(r.of(scopeguard.Owner{TaskID: 1}, 20003, 0), "cd "+dirs[0]+" && echo z >> new && cat private/key"); err != nil {
		t.Errorf("after a restore: %q, %v", out, err)
	}
}

// A pause ends every process of the hunt, also one that hid from the walk over
// child processes, and leaves those of others alone.
func TestPauseFindsProcessesByUser(t *testing.T) {
	r := newOwnedRuns(t)
	r.start()
	enableLocalKillSubreaper()
	count := func(id int64) int {
		return len(findLocalTaskPIDs(filepath.Join(r.data, "tasks", fmt.Sprint(id)), r.priv))
	}
	for _, id := range []int64{1, 2} {
		if out, err := r.sh(r.of(scopeguard.Owner{TaskID: id}, uint32(20000+id), 0), "cd / && env -i setsid sleep 300 >/dev/null 2>&1 &"); err != nil {
			t.Fatalf("%q, %v", out, err)
		}
	}
	for end := time.Now().Add(5 * time.Second); count(1) != 1 || count(2) != 1; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d and %d processes, want 1 and 1", count(1), count(2))
		}
	}
	t.Cleanup(func() { _ = KillLocalTaskProcesses(filepath.Join(r.data, "tasks", "2"), r.priv) })
	if err := KillLocalTaskProcesses(filepath.Join(r.data, "tasks", "1"), r.priv); err != nil {
		t.Fatal(err)
	}
	if count(1) != 0 || count(2) != 1 {
		t.Errorf("after the pause of hunt 1: %d and %d processes, want 0 and 1", count(1), count(2))
	}
}
