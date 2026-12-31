//go:build unix

package main

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/landlock"
)

func TestParseExecArgs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		args       []string
		wantMode   string
		wantGrants []landlock.Rule
		wantMS     int
		wantArgv   []string
		wantError  string
	}{
		{
			// No flag keeps the pre-Landlock behaviour: an administrator's MCP
			// image carries an older caller, and a hand-run wrapper must not
			// suddenly confine itself or fail.
			name:     "no flag keeps the legacy behaviour",
			args:     []string{"60000", "--", "bash", "-c", "id"},
			wantMode: landlockOff,
			wantMS:   60000,
			wantArgv: []string{"bash", "-c", "id"},
		},
		{
			name:     "explicit required",
			args:     []string{"--landlock=required", "1000", "--", "id"},
			wantMode: landlockRequired,
			wantMS:   1000,
			wantArgv: []string{"id"},
		},
		{
			name:     "explicit enforce",
			args:     []string{"--landlock=enforce", "1000", "--", "id"},
			wantMode: landlockEnforce,
			wantMS:   1000,
			wantArgv: []string{"id"},
		},
		{
			name:     "explicit off",
			args:     []string{"--landlock=off", "1000", "--", "id"},
			wantMode: landlockOff,
			wantMS:   1000,
			wantArgv: []string{"id"},
		},
		{
			name:      "unknown mode is refused",
			args:      []string{"--landlock=warn", "1000", "--", "id"},
			wantError: "invalid --landlock=warn",
		},
		{
			name:      "missing separator",
			args:      []string{"1000", "id"},
			wantError: "expected <timeout_ms>",
		},
		{
			name:      "missing argv",
			args:      []string{"1000", "--"},
			wantError: "expected <timeout_ms>",
		},
		{
			name:     "invalid timeout keeps the default",
			args:     []string{"--landlock=enforce", "soon", "--", "id"},
			wantMode: landlockEnforce,
			wantMS:   600000,
			wantArgv: []string{"id"},
		},
		{
			name:     "operator grants ride along",
			args:     []string{"--landlock=enforce", "--allow-read=/srv/data", "--allow-write=/opt/cache", "1000", "--", "id"},
			wantMode: landlockEnforce,
			wantGrants: []landlock.Rule{
				{Path: "/srv/data", Access: landlock.Read},
				{Path: "/opt/cache", Access: landlock.Write},
			},
			wantMS:   1000,
			wantArgv: []string{"id"},
		},
		{
			name:      "a refused grant is an error",
			args:      []string{"--landlock=enforce", "--allow-read=/data/panel", "1000", "--", "id"},
			wantError: "may not be granted",
		},
		{
			name:      "a relative grant is an error",
			args:      []string{"--allow-read=srv/data", "1000", "--", "id"},
			wantError: "must be absolute",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mode, grants, timeoutMS, argv, err := parseExecArgs(tc.args)
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("parseExecArgs(%q) error = %v, want %q", tc.args, err, tc.wantError)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseExecArgs(%q): %v", tc.args, err)
			}
			if mode != tc.wantMode || timeoutMS != tc.wantMS || !reflect.DeepEqual(argv, tc.wantArgv) {
				t.Fatalf("parseExecArgs(%q) = %q, %d, %q; want %q, %d, %q",
					tc.args, mode, timeoutMS, argv, tc.wantMode, tc.wantMS, tc.wantArgv)
			}
			if !reflect.DeepEqual(grants, tc.wantGrants) {
				t.Fatalf("parseExecArgs(%q) grants = %v, want %v", tc.args, grants, tc.wantGrants)
			}
		})
	}
}

// TestUnenforceablePolicy pins the compatibility rule: enforce must never turn a
// host without Landlock into a failing task, while required must fail closed.
// Each is a single labelled stderr line: a two-line diagnostic reads like a
// command error in a task transcript.
func TestUnenforceablePolicy(t *testing.T) {
	t.Parallel()
	err := landlock.ErrUnsupported
	enforce := unenforceablePolicy(landlockEnforce, err)
	if strings.Contains(enforce, "\n") {
		t.Fatalf("enforce note must be one line: %q", enforce)
	}
	if !strings.Contains(enforce, "landlock policy not applied") || !strings.Contains(enforce, "WARNING") {
		t.Fatalf("enforce must mark the degradation: %q", enforce)
	}
	if !strings.Contains(enforce, "without filesystem confinement") || !strings.Contains(enforce, "ARTEX_LANDLOCK=required") {
		t.Fatalf("enforce must say the command runs unconfined and how to fail closed: %q", enforce)
	}
	if strings.Contains(enforce, "refusing") {
		t.Fatalf("enforce must not refuse the command: %q", enforce)
	}
	required := unenforceablePolicy(landlockRequired, err)
	if strings.Contains(required, "\n") || !strings.Contains(required, "refusing to run the command") {
		t.Fatalf("required must fail closed in one line: %q", required)
	}
	if !strings.Contains(required, err.Error()) {
		t.Fatalf("required must name the cause: %q", required)
	}
}
