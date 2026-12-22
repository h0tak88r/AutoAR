// Package landlock applies a kernel-enforced filesystem allowlist to the
// calling thread and to everything it starts afterwards.
//
// Landlock (Linux 5.13+) lets an unprivileged process restrict itself: rights
// that are not granted through a path rule are denied for the restricting thread
// and for everything it starts, including children that call setsid,
// double-fork, escape their process group or outlive their parent. The
// restriction cannot be lifted, and applying another policy later can only
// narrow it further. It belongs to the thread until an exec makes it part of the
// new program, which is why a caller that continues into exec locks the OS
// thread first (see Restrict).
//
// Linux 5.13 (ABI 1) is enough to enforce a policy. ABI 2 (5.19) adds the REFER
// right used for renames and links across directories, and ABI 3 (6.2) adds
// TRUNCATE. Even in required mode, ABI 1 and 2 do not mediate truncation.
// Deployments that require truncation control need ABI 3 or newer. Network rules
// (ABI 4), device ioctls (ABI 5) and the signal/abstract-socket scopes are not
// restricted by this package.
//
// This package is the mechanism: it knows nothing about what ARTEX allows. The
// allowlist for worker commands lives in WorkerPolicy, and artex-exec-wrap is
// what applies it to agent commands.
package landlock

import (
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
)

// ErrUnsupported reports that the running kernel cannot enforce a policy.
var ErrUnsupported = errors.New("landlock: not supported by this kernel (need Linux 5.13+ with CONFIG_SECURITY_LANDLOCK)")

// Access is a bit set of the filesystem rights a rule grants.
type Access uint8

const (
	// Read allows opening files for reading and listing directories.
	Read Access = 1 << iota
	// Write allows creating, modifying, truncating, renaming and removing
	// entries, and writing files, beneath the rule path.
	Write
	// Execute allows executing a file beneath the rule path.
	Execute
)

func (a Access) String() string {
	var parts []string
	if a&Read != 0 {
		parts = append(parts, "read")
	}
	if a&Write != 0 {
		parts = append(parts, "write")
	}
	if a&Execute != 0 {
		parts = append(parts, "execute")
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "+")
}

// Valid reports whether a is a non-empty combination of known rights.
func (a Access) Valid() bool {
	return a != 0 && a&^(Read|Write|Execute) == 0
}

// Rule grants Access to Path and everything beneath it. A rule can only grant
// rights; anything not granted anywhere in the policy stays denied.
type Rule struct {
	Path   string
	Access Access
	// WorkerPolicyWith marks extra directory grants, including ones merged
	// into a base rule. Base rules alone may also refer to files.
	directoryOnly bool
}

// Policy is an allowlist. Rights may come from a path or its ancestors.
type Policy struct {
	Rules []Rule
}

// Validate rejects rules that cannot describe an absolute path or a known set
// of rights. Duplicate paths are allowed: the kernel merges them.
func (p Policy) Validate() error {
	for i, r := range p.Rules {
		if !strings.HasPrefix(r.Path, "/") {
			return fmt.Errorf("landlock: rule %d has a relative path %q", i, r.Path)
		}
		if clean := path.Clean(r.Path); clean != r.Path {
			return fmt.Errorf("landlock: rule %d path %q is not clean (want %q)", i, r.Path, clean)
		}
		// A caller may have edited the rule since WorkerPolicyWith built it.
		if r.directoryOnly {
			if _, err := ValidateGrantPath(r.Path); err != nil {
				return err
			}
		}
		if !r.Access.Valid() {
			return fmt.Errorf("landlock: rule %d (%s) has invalid access %d", i, r.Path, r.Access)
		}
	}
	return nil
}

// ManifestEntry is one path of a policy: the rights its own rule grants
// explicitly, and the rights it ends up with once the rules on its ancestors are
// unioned in (Landlock checks a right against the path and every rule above it).
type ManifestEntry struct {
	Path      string
	Explicit  Access
	Effective Access
}

// Manifest lists each rule path once, sorted by path. It combines grants on
// the same path and includes ancestor grants in Effective. This describes
// the policy alone. It cannot confirm enforcement or actual file access.
func (p Policy) Manifest() []ManifestEntry {
	out := make([]ManifestEntry, 0, len(p.Rules))
	seen := make(map[string]bool, len(p.Rules))
	for _, r := range p.Rules {
		if seen[r.Path] {
			continue
		}
		seen[r.Path] = true
		entry := ManifestEntry{Path: r.Path}
		for _, other := range p.Rules {
			if r.Path == other.Path || strings.HasPrefix(r.Path, strings.TrimSuffix(other.Path, "/")+"/") {
				entry.Effective |= other.Access
				if r.Path == other.Path {
					entry.Explicit |= other.Access
				}
			}
		}
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// Effective returns the policy rights granted on path and its ancestors.
func (p Policy) Effective(path string) Access {
	var got Access
	for _, r := range p.Rules {
		if path == r.Path || strings.HasPrefix(path, strings.TrimSuffix(r.Path, "/")+"/") {
			got |= r.Access
		}
	}
	return got
}

// Paths returns the rule paths that grant every right in want, sorted, without
// duplicates.
func (p Policy) Paths(want Access) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range p.Rules {
		if r.Access&want != want || seen[r.Path] {
			continue
		}
		seen[r.Path] = true
		out = append(out, r.Path)
	}
	sort.Strings(out)
	return out
}
