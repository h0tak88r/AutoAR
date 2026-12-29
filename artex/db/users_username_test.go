package db

import (
	"strings"
	"testing"
)

// validUsername is the store-side twin of the users table CHECK constraints:
// it must accept a trimmed, bounded, printable name and refuse a blank, an
// oversized or a control-character one before the INSERT can fail on a
// constraint.
func TestValidUsername(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		username string
		wantErr  bool
	}{
		{"plain", "ARTEX", false},
		{"inner space", "Alice Smith", false},
		{"unicode", "é" + strings.Repeat("a", UsernameMaxChars-1), false},
		{"exactly max", strings.Repeat("a", UsernameMaxChars), false},
		{"empty", "", true},
		{"over max", strings.Repeat("a", UsernameMaxChars+1), true},
		{"tab", "tab\tuser", true},
		{"newline", "line\nuser", true},
		{"nul", "nul\x00user", true},
		{"del", "del\x7fuser", true},
		{"invalid utf8", "bad\xffuser", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validUsername(tc.username)
			if tc.wantErr && err == nil {
				t.Fatalf("validUsername(%q) = nil, want an error", tc.username)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("validUsername(%q) = %v, want nil", tc.username, err)
			}
			if tc.wantErr && err != nil && !strings.Contains(err.Error(), "invalid user") {
				t.Fatalf("validUsername(%q) = %v, want an ErrUserInvalid wrap", tc.username, err)
			}
		})
	}
}
