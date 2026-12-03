package bbcatalog

import (
	"testing"

	"github.com/h0tak88r/AutoAR/internal/accounts"
)

// visibilityName prefers the label, then username, then email, so an account
// added without a label still records which programs it can see (an empty label
// used to drop it silently from the accounts line).
func TestVisibilityName(t *testing.T) {
	cases := []struct {
		name string
		acct accounts.Account
		want string
	}{
		{"label wins", accounts.Account{Label: "0x88", Username: "h0tak88r", Email: "a@b.co"}, "0x88"},
		{"username fallback", accounts.Account{Label: "  ", Username: "samii", Email: "a@b.co"}, "samii"},
		{"email last resort", accounts.Account{Label: "", Username: "", Email: "hunter@example.com"}, "hunter@example.com"},
		{"all empty", accounts.Account{}, ""},
		{"trims", accounts.Account{Label: "  main  "}, "main"},
	}
	for _, c := range cases {
		if got := visibilityName(c.acct); got != c.want {
			t.Errorf("%s: visibilityName() = %q, want %q", c.name, got, c.want)
		}
	}
}
