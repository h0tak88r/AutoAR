package intercept

import "testing"

// A version suffix is stripped only when a letter precedes it: Python's
// "python3.11", the "sqlite3" binary and the "mkfs.ext4" helper all reduce to
// their base program, but a name that is only digits and dots is kept as is.
func TestArgvProgramNameVersionSuffix(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ in, want string }{
		{"python3.11", "python"},
		{"/usr/bin/python3.11", "python"},
		{"sqlite3", "sqlite"},
		{"mkfs.ext4", "mkfs"},
		{"nmap.exe", "nmap"},
		{"X", "x"},
		{"7z", "7z"},
		{"3.11", "3.11"},
		{".", "."},
		{"", "."},
	} {
		if got := argvProgramName(tc.in); got != tc.want {
			t.Errorf("argvProgramName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
