// Package landlock describes a kernel-enforced filesystem allowlist: a list of
// paths with the rights a process may exercise beneath them.
//
// A policy is an allowlist, not a deny list: a right that no rule grants is
// denied, so an empty policy is a valid (deny-everything) policy and adding a
// rule can only ever grant access, never take it away. Rights granted by a rule
// accumulate with the rights granted by a rule on a parent directory, which is
// why a policy is read as a whole rather than rule by rule: Paths reports the
// explicit grants, Effective the effective ones, and Manifest both.
package landlock

import (
	"fmt"
	"path"
	"sort"
	"strings"
)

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
