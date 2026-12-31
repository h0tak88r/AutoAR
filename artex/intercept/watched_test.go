package intercept

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The text rules against DELETE step back for commands while the proxy checks
// their requests, and only then; the operator's own version of one stays.
func TestDeleteRulesWhileRequestsAreWatched(t *testing.T) {
	d := targetTestDB(t)
	i := New(d)
	watched := true
	i.SetRequestsWatched(func() bool { return watched })
	denied := func(tool, cmd string) bool {
		t.Helper()
		dec, ok := i.Match(tool, commandCall(t, map[string]string{"command": cmd}))
		_, main := i.MatchBuiltin(tool, commandCall(t, map[string]string{"command": cmd}))
		if (ok && dec.Action == "deny") != main {
			t.Fatalf("%s %s: worker and main agent differ", tool, cmd)
		}
		return main
	}
	for _, cmd := range []string{
		`curl -X DELETE https://app.example.com/api/items/5`,
		`python3 -c 'import requests; requests.delete("https://app.example.com/api/items/5")'`,
		`node -e 'fetch("https://app.example.com/api/items/5", {method: "DELETE"})'`,
		`curl -d id=5 https://app.example.com/item/delete`,
		`curl -X POST https://app.example.com/cart/clear`,
	} {
		watched = true
		if denied("Bash", cmd) {
			t.Errorf("watched, but refused: %s", cmd)
		}
		if !denied("WebFetch", cmd) {
			t.Errorf("a tool nobody watches may send %s", cmd)
		}
		watched = false
		if !denied("Bash", cmd) {
			t.Errorf("not watched, but let through: %s", cmd)
		}
	}
	for _, watched = range []bool{true, false} {
		code := commandCall(t, map[string]string{"code": `http.delete("https://app.example.com/api/items/5")`})
		if _, hit := i.MatchBuiltin("py_exec", code); hit == watched {
			t.Errorf("py_exec, watched %v: refused %v", watched, hit)
		}
	}
	watched = true
	if !denied("Bash", `rm -rf /`) {
		t.Error("another rule is gone too")
	}
	const name = "[built-in] curl / wget sending DELETE requests"
	edit := func(pattern string) {
		if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2`, pattern, name); err != nil {
			t.Error(err)
		}
	}
	edit(`-X\s+DELETE`)
	defer edit(db.BuiltinDeleteRules[name])
	i = New(d)
	i.SetRequestsWatched(func() bool { return true })
	if !denied("Bash", `curl -X DELETE https://app.example.com/api/items/5`) {
		t.Error("the operator's own rule is left out")
	}
}
