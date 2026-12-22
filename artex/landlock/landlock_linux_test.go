//go:build linux

package landlock_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Autumn-27/artex/landlock"
	"golang.org/x/sys/unix"
)

const (
	roleEnv  = "ARTEX_LANDLOCK_TEST_ROLE"
	rootEnv  = "ARTEX_LANDLOCK_TEST_ROOT"
	ownerEnv = "ARTEX_LANDLOCK_TEST_OWNER"
	// marker is written by the escaped descendant after its parent is gone.
	markerFile = "descendant.txt"
	markerHeld = "restricted after parent exit"
	markerLost = "policy was widened for the detached child"
)

func TestDirectoryGrantValidation(t *testing.T) {
	if landlock.ABI() < 1 {
		if os.Getenv("ARTEX_LANDLOCK_TEST") == "1" {
			t.Fatal(landlock.ErrUnsupported)
		}
		t.Skip(landlock.ErrUnsupported)
	}
	// TMPDIR may itself be inside a protected root.
	dir, err := os.MkdirTemp("/tmp", "landlock-grant-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	file := filepath.Join(dir, "fixture")
	writeFile(t, file, "data")
	link := filepath.Join(dir, "link")
	if err := os.Symlink("/proc", link); err != nil {
		t.Fatal(err)
	}
	// Restriction is permanent. Retire each test thread when its goroutine exits.
	apply := func(p landlock.Policy) error {
		result := make(chan error, 1)
		go func() {
			runtime.LockOSThread()
			result <- landlock.Restrict(p)
		}()
		return <-result
	}
	base := landlock.Rule{Path: file, Access: landlock.Read}
	if err := apply(landlock.Policy{Rules: []landlock.Rule{base}}); err != nil {
		t.Fatalf("base file rule: %v", err)
	}
	intermediate := filepath.Join(file, "child")
	missing := filepath.Join(dir, "missing")
	for _, path := range []string{intermediate, missing} {
		if err := apply(landlock.Policy{Rules: []landlock.Rule{{Path: path, Access: landlock.Read}}}); err != nil {
			t.Fatalf("optional base path %q: %v", path, err)
		}
	}
	for _, tc := range []struct {
		name, path string
		want       error
	}{
		{"directory", dir, nil},
		{"regular file", file, unix.ENOTDIR},
		{"intermediate file", intermediate, unix.ENOTDIR},
		{"absent directory grants nothing", missing, nil},
		{"final symlink", link, unix.ELOOP},
		{"intermediate symlink", filepath.Join(link, "sys"), unix.ELOOP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := landlock.WorkerPolicyWith([]landlock.Rule{{Path: tc.path, Access: landlock.Read}})
			if err != nil {
				t.Fatal(err)
			}
			if err := apply(p); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

// TestPolicyEnforcesReadWriteExecute is the kernel-level regression test for
// the allowlist: the normal path, the three denial paths and inheritance by a
// detached child. It is skipped where Landlock is unavailable (macOS, old
// kernels, sandboxes that block the syscalls); set ARTEX_LANDLOCK_TEST=1 to make
// that a failure instead, for example in a dedicated Linux kernel job.
func TestPolicyEnforcesReadWriteExecute(t *testing.T) {
	switch os.Getenv(roleEnv) {
	case "restricted":
		restrictedRole(t)
		return
	case "descendant":
		descendantRole(t)
		return
	}

	if abi := landlock.ABI(); abi < 1 {
		if os.Getenv("ARTEX_LANDLOCK_TEST") == "1" {
			t.Fatalf("ARTEX_LANDLOCK_TEST=1 but Landlock is unavailable: %v", landlock.ErrUnsupported)
		}
		t.Skip("Landlock is unavailable on this kernel; set ARTEX_LANDLOCK_TEST=1 to require it")
	} else {
		t.Logf("Landlock ABI %d", abi)
	}

	root := t.TempDir()
	// A fixture inside a system read grant would make the negative
	// assertions meaningless. Preserve custom temp roots everywhere else.
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range systemDirs {
		if strings.HasPrefix(realRoot, dir.Path+"/") {
			root, err = os.MkdirTemp("/tmp", "landlock-test-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.RemoveAll(root) })
			break
		}
	}
	workspace := filepath.Join(root, "workspace")
	staging := filepath.Join(root, "staging")
	executable := filepath.Join(root, "executable")
	readonly := filepath.Join(root, "readonly")
	private := filepath.Join(root, "private")
	for _, dir := range []string{workspace, staging, executable, readonly, private} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(workspace, "visible"), "visible")
	writeFile(t, filepath.Join(private, "secret"), "private")

	// Two copies of the static test binary isolate the execute decision: one
	// file sits in a read+execute rule, the other in a read-only rule.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	executableCopy := filepath.Join(executable, "attachment")
	readonlyCopy := filepath.Join(readonly, "attachment")
	for _, path := range []string{executableCopy, readonlyCopy} {
		if err := os.WriteFile(path, binary, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// The same accesses must work without the policy, otherwise the denials
	// below would prove nothing.
	if b, err := os.ReadFile(filepath.Join(private, "secret")); err != nil || string(b) != "private" {
		t.Fatalf("baseline private read: %q, %v", b, err)
	}
	if err := os.WriteFile(filepath.Join(executable, "probe"), []byte("x"), 0o600); err != nil {
		t.Fatalf("baseline write next to the executable: %v", err)
	}
	for _, path := range []string{executableCopy, readonlyCopy} {
		if err := runAttachment(path); err != nil {
			t.Fatalf("baseline execution of %s (use an executable TMPDIR): %v", path, err)
		}
	}

	// The restricted child starts a detached descendant; becoming a subreaper
	// lets this test reap it even in a container without an init process.
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	defer unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0)

	cmd := fixture("restricted", root, "")
	cmd.WaitDelay = 15 * time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("restricted test: %v\n%s", err, out)
	}
	t.Logf("restricted exit 0\n%s", out)

	// Reap the detached descendant (reparented to this subreaper).
	deadline := time.Now().Add(20 * time.Second)
reap:
	for {
		var status unix.WaitStatus
		pid, werr := unix.Wait4(-1, &status, unix.WNOHANG, nil)
		switch {
		case werr == unix.EINTR:
			continue
		case werr == unix.ECHILD:
			break reap
		case werr != nil:
			t.Fatalf("wait for the detached descendant: %v", werr)
		case pid > 0:
			if !status.Exited() || status.ExitStatus() != 0 {
				t.Fatalf("detached descendant status %v", status)
			}
		default:
			if time.Now().After(deadline) {
				t.Fatal("the detached descendant did not exit")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	got, err := os.ReadFile(filepath.Join(workspace, markerFile))
	if err != nil {
		t.Fatalf("the detached descendant could not write its marker: %v", err)
	}
	if strings.TrimSpace(string(got)) != markerHeld {
		t.Fatalf("detached descendant marker = %q, want %q", got, markerHeld)
	}
}

// restrictedRole applies the policy and checks every access from inside the
// domain. It must stay on one OS thread: the restriction is per-thread until
// the exec that makes it permanent for the new program.
func restrictedRole(t *testing.T) {
	root := os.Getenv(rootEnv)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	rules := testRules(root, exe)
	// Landlock is per-thread until the exec that makes it part of the process,
	// so keep this goroutine on one thread and start children from it.
	runtime.LockOSThread()
	if err := landlock.Restrict(landlock.Policy{Rules: rules}); err != nil {
		t.Fatalf("restrict: %v", err)
	}

	// Normal path: the workspace stays readable and writable.
	if b, err := os.ReadFile(filepath.Join(root, "workspace", "visible")); err != nil || string(b) != "visible" {
		t.Fatalf("allowed read: %q, %v", b, err)
	}
	if err := os.WriteFile(filepath.Join(root, "workspace", "new"), []byte("x"), 0o600); err != nil {
		t.Fatalf("allowed write: %v", err)
	}
	// Overwriting an existing file opens it with O_TRUNC. On ABI 3+ the kernel
	// checks TRUNCATE separately from write, so a writable directory has to
	// grant both; a policy that grants only write passes on ABI 1 and fails on
	// Linux 6.2+.
	if err := os.WriteFile(filepath.Join(root, "workspace", "visible"), []byte("replaced"), 0o600); err != nil {
		t.Fatalf("overwrite an existing file in a writable directory: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(root, "workspace", "visible")); err != nil || string(b) != "replaced" {
		t.Fatalf("read back the overwritten file: %q, %v", b, err)
	}
	f2, err := os.OpenFile(filepath.Join(root, "workspace", "new"), os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		t.Fatalf("open an existing file with O_TRUNC: %v", err)
	}
	f2.Close()
	// A same-directory rename needs no REFER right on any ABI.
	if err := os.Rename(filepath.Join(root, "workspace", "new"), filepath.Join(root, "workspace", "renamed")); err != nil {
		t.Fatalf("rename inside one directory: %v", err)
	}
	// Moving between two writable directories is the REFER right (ABI 2+). On
	// ABI 1 the kernel refuses the reparenting with EXDEV, which is why the
	// support table recommends ABI 2+ for atomic cross-directory moves.
	renameErr := os.Rename(filepath.Join(root, "workspace", "renamed"), filepath.Join(root, "staging", "moved"))
	if abi := landlock.ABI(); abi < 2 {
		if !errors.Is(renameErr, unix.EXDEV) {
			t.Fatalf("cross-directory rename on ABI %d: expected EXDEV, got %v", abi, renameErr)
		}
	} else if renameErr != nil {
		t.Fatalf("cross-directory rename on ABI %d: %v", abi, renameErr)
	}

	// Denied read: a file with no rule anywhere in the policy.
	if _, err := os.ReadFile(filepath.Join(root, "private", "secret")); !errors.Is(err, unix.EACCES) {
		t.Fatalf("private read: expected EACCES, got %v", err)
	}
	if _, err := os.ReadDir(filepath.Join(root, "private")); !errors.Is(err, unix.EACCES) {
		t.Fatalf("private list: expected EACCES, got %v", err)
	}

	// A granted execute right still works.
	attachment := filepath.Join(root, "executable", "attachment")
	if err := runAttachment(attachment); err != nil {
		t.Fatalf("execution inside an execute rule: %v", err)
	}

	// Denied write: the executable's directory is read+execute only. The file
	// itself must still be readable, so the write denial is about WRITE_FILE
	// and not about access to the inode.
	if _, err := os.ReadFile(attachment); err != nil {
		t.Fatalf("the rule should keep the attachment readable: %v", err)
	}
	checkWriteDenied := func(stage string) {
		t.Helper()
		f, err := os.OpenFile(attachment, os.O_WRONLY, 0)
		if err == nil {
			f.Close()
		}
		if !errors.Is(err, unix.EACCES) {
			t.Fatalf("%s: expected EACCES, got %v", stage, err)
		}
	}
	checkWriteDenied("write next to the executable")

	// Denied execute: the copy is readable, but its rule grants no EXECUTE.
	if err := runAttachment(filepath.Join(root, "readonly", "attachment")); !errors.Is(err, unix.EACCES) {
		t.Fatalf("execute without the right: expected EACCES, got %v", err)
	}

	// A later, wider policy cannot widen an existing domain. This is the
	// "a retry does not gain authority" property at the kernel level.
	wider := landlock.Policy{Rules: append(testRules(root, exe),
		landlock.Rule{Path: root, Access: landlock.Read | landlock.Write | landlock.Execute},
		landlock.Rule{Path: exe, Access: landlock.Read | landlock.Write | landlock.Execute},
	)}
	if err := landlock.Restrict(wider); err != nil {
		t.Fatalf("second restrict: %v", err)
	}
	if _, err := os.ReadFile(filepath.Join(root, "private", "secret")); !errors.Is(err, unix.EACCES) {
		t.Fatalf("private read after a wider policy: expected EACCES, got %v", err)
	}
	checkWriteDenied("write after a wider policy")

	// Start a detached child before exiting. It must inherit both domains.
	child := fixture("descendant", root, strconv.Itoa(os.Getpid()))
	child.Stdout, child.Stderr = os.Stdout, os.Stderr
	child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := child.Start(); err != nil {
		t.Fatalf("start detached descendant: %v", err)
	}

	// Missing paths are skipped and grant nothing: a policy made only of paths
	// this system does not have narrows the domain to deny everything.
	if err := landlock.Restrict(landlock.Policy{Rules: []landlock.Rule{
		{Path: filepath.Join(root, "does-not-exist"), Access: landlock.Read},
	}}); err != nil {
		t.Fatalf("restrict with a missing path: %v", err)
	}
	if _, err := os.ReadFile(filepath.Join(root, "workspace", "visible")); !errors.Is(err, unix.EACCES) {
		t.Fatalf("read after a deny-all policy: expected EACCES, got %v", err)
	}
}

// descendantRole runs in a new session after its restricted parent has exited.
func descendantRole(t *testing.T) {
	root := os.Getenv(rootEnv)
	if sid, err := unix.Getsid(0); err != nil || sid != os.Getpid() {
		t.Fatalf("not a session leader: sid %d, %v", sid, err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for strconv.Itoa(os.Getppid()) == os.Getenv(ownerEnv) {
		if time.Now().After(deadline) {
			t.Fatal("the restricted parent did not exit")
		}
		time.Sleep(time.Millisecond)
	}

	marker := markerHeld
	if _, err := os.ReadFile(filepath.Join(root, "private", "secret")); !errors.Is(err, unix.EACCES) {
		marker = markerLost
	}
	if err := os.WriteFile(filepath.Join(root, "workspace", markerFile), []byte(marker), 0o600); err != nil {
		t.Fatalf("write marker from the detached descendant: %v", err)
	}
}

var systemDirs = []landlock.Rule{
	{Path: "/lib", Access: landlock.Read | landlock.Execute},
	{Path: "/lib64", Access: landlock.Read | landlock.Execute},
	{Path: "/usr", Access: landlock.Read | landlock.Execute},
	{Path: "/etc", Access: landlock.Read},
}

// testRules is the policy under test. Besides the three fixture directories it
// grants the system toolchain, because a test binary built with -race is
// dynamically linked and its loader lives in /lib.
func testRules(root, exe string) []landlock.Rule {
	return append([]landlock.Rule{
		{Path: filepath.Join(root, "workspace"), Access: landlock.Read | landlock.Write | landlock.Execute},
		{Path: filepath.Join(root, "staging"), Access: landlock.Read | landlock.Write | landlock.Execute},
		{Path: filepath.Join(root, "executable"), Access: landlock.Read | landlock.Execute},
		{Path: filepath.Join(root, "readonly"), Access: landlock.Read},
		// The test binary starts the detached descendant after the policy is
		// in place, so it needs its own execute rule.
		{Path: exe, Access: landlock.Read | landlock.Execute},
	}, systemDirs...)
}

func fixture(role, root, owner string) *exec.Cmd {
	exe, err := os.Executable()
	if err != nil {
		panic(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestPolicyEnforcesReadWriteExecute$", "-test.v", "-test.timeout=30s")
	cmd.Env = []string{
		roleEnv + "=" + role,
		rootEnv + "=" + root,
		ownerEnv + "=" + owner,
	}
	cmd.Stdin = os.Stdin
	return cmd
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func runAttachment(path string) error {
	cmd := exec.Command(path, "-test.list=^$")
	cmd.Env = []string{}
	// nil streams make os/exec open /dev/null; give the child the test's own
	// descriptors so a denial cannot be confused with an I/O setup failure.
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}
