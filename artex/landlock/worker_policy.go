package landlock

import (
	"fmt"
	pkgpath "path"
	"strings"
)

// The allowlist ARTEX applies to agent commands inside an artex-worker
// container, as data: which paths a command may read, write and execute, and
// nothing else. artex-exec-wrap applies it with Restrict, and artex-runner
// selects the mode; keeping the decision itself separate lets a reviewer read
// the whole of it - every path, every right - line by line.

// workerWritableDirs are the normal working directories the worker policy lets
// the agent write. They are what denial messages and documentation name first;
// the policy also makes the image's pycache prefix and a few character devices
// writable, because the toolchain needs them, and neither is a place a command is
// expected to keep its work.
var workerWritableDirs = []string{"/home/exec", "/tmp", "/workspace"}

// WorkerWritableDirs returns a copy of the normal working directories the worker
// policy makes writable for the agent, sorted.
func WorkerWritableDirs() []string {
	return append([]string(nil), workerWritableDirs...)
}

// WorkerPolicy grants rights to filesystem hierarchies. The rules do not
// track mount provenance. Keep panel data and other tasks' files outside
// the worker, including any extra binds.
//
// Rights accumulate along a path. For example, the bytecode cache inherits
// execute access from /usr. Mount options and file permissions can restrict
// access further. The table below lists the explicit grants.
//
// Rules for paths absent from the image are skipped.
func WorkerPolicy() Policy {
	return Policy{Rules: []Rule{
		// The agent's own write areas.
		{Path: "/workspace", Access: Read | Write | Execute},
		// /tmp is mounted noexec in the worker; withholding Execute here keeps
		// that true for a custom image that mounts it executable.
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
		// The worker image bakes the repository's skills read-only here so the
		// Skill tool's base directory and ${SKILL_DIR} references resolve inside
		// the worker (#977). /app is not otherwise reachable: the panel's keys,
		// config and data live on other paths and stay denied.
		{Path: "/app/skills", Access: Read | Execute},
		// The runner mounts operator-configured extra bind sources read-only
		// under this dedicated prefix. They stay unwritable; execute is kept so
		// a mounted tool directory remains usable.
		{Path: "/mnt/extra", Access: Read | Execute},
		// Python's pycache prefix is write-through for the three writable source
		// trees only: the runner mounts a sized tmpfs on each subtree, so the
		// parent itself is still the read-only rootfs. The rule grants read and
		// write; execute is inherited from /usr above, so these directories are
		// effectively RWX. Landlock cannot take that back (rights accumulate
		// along the path), the directories only ever hold bytecode, and the
		// Docker worker mounts them noexec. On Kubernetes the emptyDirs carry no
		// noexec flag, so a file dropped there could be executed; it still cannot
		// reach any path outside this policy.
		{Path: "/usr/local/lib/artex-pycache", Access: Read | Write},
		// Read-only system state.
		{Path: "/etc", Access: Read},
		{Path: "/proc", Access: Read},
		{Path: "/sys", Access: Read},
		{Path: "/dev", Access: Read},
		{Path: "/run", Access: Read},
		{Path: "/var", Access: Read},
		// Character devices that every shell and tool expects to write to.
		// /dev itself stays read-only, so /dev/shm cannot be used to stage
		// a writable file.
		{Path: "/dev/null", Access: Write},
		{Path: "/dev/zero", Access: Write},
		{Path: "/dev/full", Access: Write},
		{Path: "/dev/random", Access: Write},
		{Path: "/dev/urandom", Access: Write},
		{Path: "/dev/tty", Access: Write},
		{Path: "/dev/ptmx", Access: Write},
		// Pseudo-terminal slaves (script, ssh -t) and the KVM device the
		// operator can hand to a worker for an Android emulator.
		{Path: "/dev/pts", Access: Read | Write},
		{Path: "/dev/kvm", Access: Read | Write},
	}}
}

// grantRefusedRoots may never be granted through an extra path grant. The worker
// policy already denies them, and a grant is exactly how an operator could
// accidentally reopen panel data, keys or the kernel trees.
var grantRefusedRoots = []string{"/app", "/data", "/keys", "/root", "/proc", "/sys", "/dev"}

// ValidateGrantPath normalizes one extra path an operator approved for a task:
// absolute, clean, not a filesystem root, and outside the refused roots. It is
// the same check the panel applies before recording a request and the wrapper
// applies before enforcing one, so a grant cannot differ between the two.
func ValidateGrantPath(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" || !strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("landlock: grant path %q must be absolute", p)
	}
	if strings.ContainsRune(p, 0) || len(p) > 255 {
		return "", fmt.Errorf("landlock: grant path is invalid")
	}
	clean := pkgpath.Clean(p)
	if clean != p {
		return "", fmt.Errorf("landlock: grant path %q is not clean (want %q)", p, clean)
	}
	if clean == "/" {
		return "", fmt.Errorf("landlock: the filesystem root cannot be granted")
	}
	for _, root := range grantRefusedRoots {
		if clean == root || strings.HasPrefix(clean, root+"/") {
			return "", fmt.Errorf("landlock: %s may not be granted", clean)
		}
	}
	return clean, nil
}

// WorkerPolicyWith extends the worker allowlist with read and write grants.
// Each granted directory must exist when Restrict installs the policy.
// Only the base policy can grant execution.
// A grant on a path that already has a rule merges into it (rights union), so a
// grant can only add the rights it names.
func WorkerPolicyWith(grants []Rule) (Policy, error) {
	p := WorkerPolicy()
	for _, g := range grants {
		clean, err := ValidateGrantPath(g.Path)
		if err != nil {
			return Policy{}, err
		}
		if !g.Access.Valid() || g.Access&Execute != 0 {
			return Policy{}, fmt.Errorf("landlock: grant on %s has invalid access %d", clean, g.Access)
		}
		merged := false
		for i := range p.Rules {
			if p.Rules[i].Path == clean {
				p.Rules[i].Access |= g.Access
				p.Rules[i].directoryOnly = true
				merged = true
				break
			}
		}
		if !merged {
			p.Rules = append(p.Rules, Rule{Path: clean, Access: g.Access, directoryOnly: true})
		}
	}
	return p, nil
}
