package landlock

import (
	"reflect"
	"strings"
	"testing"
)

// TestWorkerPolicyTable pins every rule of the worker allowlist against a
// literal table. Any path or right added, removed or changed has to change this
// test too, which is what makes a data-only security decision reviewable: the
// diff of the policy is the diff of this table.
func TestWorkerPolicyTable(t *testing.T) {
	want := []Rule{
		// The agent's own areas.
		{Path: "/workspace", Access: Read | Write | Execute},
		// /tmp is mounted noexec in the Docker worker; withholding Execute here
		// keeps it that way where it is not.
		{Path: "/tmp", Access: Read | Write},
		{Path: "/home/exec", Access: Read | Write | Execute},
		// Interpreters, toolchains, shared libraries and preinstalled tools.
		{Path: "/usr", Access: Read | Execute},
		{Path: "/bin", Access: Read | Execute},
		{Path: "/sbin", Access: Read | Execute},
		{Path: "/lib", Access: Read | Execute},
		{Path: "/lib32", Access: Read | Execute},
		{Path: "/lib64", Access: Read | Execute},
		{Path: "/libx32", Access: Read | Execute},
		{Path: "/opt", Access: Read | Execute},
		// The worker image bakes the repository's skills read-only here (#977).
		{Path: "/app/skills", Access: Read | Execute},
		// Operator extra bind sources, read-only, outside /workspace.
		{Path: "/mnt/extra", Access: Read | Execute},
		// Python's write-through bytecode prefix (see WorkerPolicy).
		{Path: "/usr/local/lib/artex-pycache", Access: Read | Write},
		// Read-only system state.
		{Path: "/etc", Access: Read},
		{Path: "/proc", Access: Read},
		{Path: "/sys", Access: Read},
		{Path: "/dev", Access: Read},
		{Path: "/run", Access: Read},
		{Path: "/var", Access: Read},
		// Character devices a shell and the toolchain write to.
		{Path: "/dev/null", Access: Write},
		{Path: "/dev/zero", Access: Write},
		{Path: "/dev/full", Access: Write},
		{Path: "/dev/random", Access: Write},
		{Path: "/dev/urandom", Access: Write},
		{Path: "/dev/tty", Access: Write},
		{Path: "/dev/ptmx", Access: Write},
		{Path: "/dev/pts", Access: Read | Write},
		{Path: "/dev/kvm", Access: Read | Write},
	}
	policy := WorkerPolicy()
	if err := policy.Validate(); err != nil {
		t.Fatalf("WorkerPolicy is invalid: %v", err)
	}
	if !reflect.DeepEqual(policy.Rules, want) {
		t.Fatalf("WorkerPolicy rules changed:\n got %v\nwant %v", policy.Rules, want)
	}
}

// TestWorkerPolicyInheritedRights covers the rights the kernel derives from an
// ancestor rule rather than from the rule itself. Landlock unions the rights
// granted along the path, so the documentation has to describe the effective
// set, not only the explicit rules (see the pycache comment in WorkerPolicy).
func TestWorkerPolicyInheritedRights(t *testing.T) {
	p := WorkerPolicy()
	for _, tc := range []struct {
		path string
		want Access
	}{
		// /usr grants execute above the pycache prefix.
		{path: "/usr/local/lib/artex-pycache/workspace", want: Read | Write | Execute},
		// /dev is read-only, but its device rules add write (and read for pts/kvm).
		{path: "/dev/null", want: Read | Write},
		{path: "/dev/shm", want: Read},
		{path: "/dev/pts/0", want: Read | Write},
		// A path under the skills directory is readable and executable.
		{path: "/app/skills/patch-diff/SKILL.md", want: Read | Execute},
		// /app itself and /data are not granted anything.
		{path: "/app/keys/jwt.key", want: 0},
		{path: "/data/apps", want: 0},
		{path: "/root/.ssh/id_ed25519", want: 0},
	} {
		if got := p.Effective(tc.path); got != tc.want {
			t.Errorf("effective rights on %s = %s, want %s", tc.path, got, tc.want)
		}
	}
}

// TestWorkerPolicyWritableDirs pins the directories the denial hint names.
func TestWorkerPolicyWritableDirs(t *testing.T) {
	p := WorkerPolicy()
	writable := WorkerWritableDirs()
	if want := []string{"/home/exec", "/tmp", "/workspace"}; !reflect.DeepEqual(writable, want) {
		t.Fatalf("WorkerWritableDirs() = %v, want %v", writable, want)
	}
	for _, dir := range writable {
		if !contains(p.Paths(Read|Write), dir) {
			t.Errorf("%s is named writable but has no read+write rule", dir)
		}
	}
	// /tmp stays non-executable even though the policy names it writable.
	if contains(p.Paths(Execute), "/tmp") {
		t.Error("/tmp must not be executable")
	}
	// Read-only system state stays read-only: /dev must not become writable just
	// because a few character devices are.
	for _, path := range []string{"/etc", "/proc", "/sys", "/dev", "/var", "/run"} {
		if contains(p.Paths(Write), path) {
			t.Errorf("%s must not be writable", path)
		}
		if !contains(p.Paths(Read), path) {
			t.Errorf("%s must stay readable", path)
		}
	}
	// Only the dedicated extra-bind prefix may live under /mnt.
	for _, rule := range p.Rules {
		if strings.HasPrefix(rule.Path, "/mnt") && !strings.HasPrefix(rule.Path, "/mnt/extra") {
			t.Errorf("unexpected /mnt rule %s", rule.Path)
		}
	}
	if contains(p.Paths(Write), "/mnt/extra") {
		t.Error("/mnt/extra must not be writable")
	}
	// The image's built-in skills stay readable and executable at their
	// dedicated path, without opening /app itself.
	if !contains(p.Paths(Read|Execute), "/app/skills") {
		t.Error("/app/skills must stay readable and executable")
	}
	if contains(p.Paths(Write), "/app/skills") {
		t.Error("/app/skills must not be writable")
	}
	for _, path := range []string{"/app", "/data", "/root", "/dev/shm", "/home", "/srv", "/media"} {
		for _, access := range []Access{Read, Write, Execute, Read | Write | Execute} {
			if contains(p.Paths(access), path) {
				t.Errorf("%s must not be granted %s in the worker policy", path, access)
			}
		}
	}
}

func contains(list []string, want string) bool {
	for _, got := range list {
		if got == want {
			return true
		}
	}
	return false
}

// TestValidateGrantPath pins what an extra grant may name: an absolute, clean
// directory outside the refused roots, and nothing else.
func TestValidateGrantPath(t *testing.T) {
	for _, bad := range []string{
		"", "srv/data", "/", "/data", "/data/x", "/app/keys", "/root", "/proc/1",
		"/sys/kernel", "/dev/shm", "/srv/../etc", "/srv/trailing/",
	} {
		if _, err := ValidateGrantPath(bad); err == nil {
			t.Errorf("ValidateGrantPath(%q) accepted a refused path", bad)
		}
	}
	for _, good := range []string{"/srv/datasets", "/opt/tool/cache", "/mnt/extra/kb", "/var/lib/tool"} {
		got, err := ValidateGrantPath(good)
		if err != nil || got != good {
			t.Errorf("ValidateGrantPath(%q) = %q, %v", good, got, err)
		}
	}
}

func TestWorkerPolicyRejectsExecuteGrants(t *testing.T) {
	for _, access := range []Access{Execute, Read | Execute, Write | Execute, Read | Write | Execute} {
		for _, path := range []string{"/srv/datasets", "/tmp", "/usr"} {
			if _, err := WorkerPolicyWith([]Rule{{Path: path, Access: access}}); err == nil {
				t.Errorf("accepted extra %s grant on %s", access, path)
			}
		}
	}
}

// TestWorkerPolicyWith merges grants into the base allowlist without dropping
// the base rights or duplicating a path.
func TestWorkerPolicyWith(t *testing.T) {
	p, err := WorkerPolicyWith([]Rule{
		{Path: "/srv/datasets", Access: Read},
		{Path: "/srv/datasets", Access: Write},
		{Path: "/tmp", Access: Read},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/tmp", "/srv/datasets"} {
		var matches []Access
		for _, rule := range p.Rules {
			if rule.Path == path {
				if !rule.directoryOnly {
					t.Errorf("merged grant for %s lost its directory constraint", path)
				}
				matches = append(matches, rule.Access)
			}
		}
		if len(matches) != 1 || matches[0] != Read|Write {
			t.Errorf("rules for %s = %v, want a single read+write rule", path, matches)
		}
	}
	if _, err := WorkerPolicyWith([]Rule{{Path: "/data/x", Access: Read}}); err == nil {
		t.Fatal("WorkerPolicyWith accepted a refused path")
	}
	for i := range p.Rules {
		if p.Rules[i].Path == "/srv/datasets" {
			p.Rules[i].Path = "/data/x"
		}
	}
	if err := p.Validate(); err == nil {
		t.Fatal("policy validation accepted a grant changed to a protected path")
	}
}
