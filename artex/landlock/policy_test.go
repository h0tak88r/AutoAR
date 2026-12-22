package landlock

import (
	"reflect"
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		policy  Policy
		wantErr string
	}{
		{name: "empty policy is a deny-all allowlist", policy: Policy{}},
		{name: "absolute path", policy: Policy{Rules: []Rule{{Path: "/workspace", Access: Read}}}},
		{name: "relative path", policy: Policy{Rules: []Rule{{Path: "workspace", Access: Read}}}, wantErr: "relative path"},
		{name: "unclean path", policy: Policy{Rules: []Rule{{Path: "/workspace/", Access: Read}}}, wantErr: "not clean"},
		{name: "unknown access bit", policy: Policy{Rules: []Rule{{Path: "/workspace", Access: Read | 1<<6}}}, wantErr: "invalid access"},
		{name: "zero access", policy: Policy{Rules: []Rule{{Path: "/workspace"}}}, wantErr: "invalid access"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.policy.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Validate() = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestAccessString(t *testing.T) {
	tests := map[Access]string{
		0:                      "none",
		Read:                   "read",
		Read | Write:           "read+write",
		Read | Write | Execute: "read+write+execute",
		Write | Execute:        "write+execute",
	}
	for access, want := range tests {
		if got := access.String(); got != want {
			t.Errorf("Access(%d).String() = %q, want %q", access, got, want)
		}
	}
}

// TestPaths pins the explicit-grant query the denial messages and documentation
// use. It reports only rules that carry the whole combination; a child rule does
// not inherit a parent's rights in this view (the kernel does that, see the
// enforcement tests).
func TestPaths(t *testing.T) {
	p := Policy{Rules: []Rule{
		{Path: "/workspace", Access: Read | Write | Execute},
		{Path: "/home/exec", Access: Read | Write | Execute},
		{Path: "/tmp", Access: Read | Write},
		{Path: "/usr", Access: Read | Execute},
	}}
	if got, want := p.Paths(Read|Write|Execute), []string{"/home/exec", "/workspace"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Paths(RWE) = %v, want %v", got, want)
	}
	if got, want := p.Paths(Read|Write), []string{"/home/exec", "/tmp", "/workspace"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Paths(RW) = %v, want %v", got, want)
	}
	// Paths(want) asks for rules that grant at least want, so a rule with all
	// three rights answers a Write|Execute query too.
	if got, want := p.Paths(Write|Execute), []string{"/home/exec", "/workspace"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Paths(WE) = %v, want %v", got, want)
	}
	if got := p.Paths(Read); !reflect.DeepEqual(got, []string{"/home/exec", "/tmp", "/usr", "/workspace"}) {
		t.Fatalf("Paths(R) = %v, want every readable rule sorted", got)
	}
}

// TestManifest checks sorted output, combined rules on the same path and
// inheritance from ancestors. A shared prefix alone grants no rights.
func TestManifest(t *testing.T) {
	p := Policy{Rules: []Rule{
		{Path: "/workspace", Access: Read},
		{Path: "/usr/local/lib/artex-pycache", Access: Read | Write},
		{Path: "/database/x", Access: Read},
		{Path: "/usr", Access: Read | Execute},
		{Path: "/workspace", Access: Write | Execute},
		{Path: "/data", Access: Read | Write},
	}}
	got := p.Manifest()
	want := []ManifestEntry{
		{Path: "/data", Explicit: Read | Write, Effective: Read | Write},
		{Path: "/database/x", Explicit: Read, Effective: Read},
		{Path: "/usr", Explicit: Read | Execute, Effective: Read | Execute},
		{Path: "/usr/local/lib/artex-pycache", Explicit: Read | Write, Effective: Read | Write | Execute},
		{Path: "/workspace", Explicit: Read | Write | Execute, Effective: Read | Write | Execute},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Manifest() = %+v, want %+v", got, want)
	}
}

// TestEffective pins the path query the path-access tool uses to answer "is this
// already allowed": an explicit rule, an ancestor's rights, and a sibling that
// only shares a prefix.
func TestEffective(t *testing.T) {
	p := Policy{Rules: []Rule{
		{Path: "/usr", Access: Read | Execute},
		{Path: "/workspace", Access: Read | Write | Execute},
	}}
	for _, tc := range []struct {
		path string
		want Access
	}{
		{"/usr/local/lib", Read | Execute},
		{"/workspace/a/b", Read | Write | Execute},
		{"/usr2", 0},
		{"/etc/passwd", 0},
	} {
		if got := p.Effective(tc.path); got != tc.want {
			t.Errorf("Effective(%q) = %s, want %s", tc.path, got, tc.want)
		}
	}
}
