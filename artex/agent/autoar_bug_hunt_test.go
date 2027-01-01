package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// In the mode Bug hunt no low becomes a finding or a reason to look at the next route. In the
// mode Pentest, and for a task of ARTEX, all stays as it was.
func TestBugHuntLeavesOutLows(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("bug hunt", "bug hunt", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetTaskID(task.ID)
	switchTo := func(on bool) {
		t.Helper()
		if err := d.SetBugHunt(context.Background(), task.ID, on, "tester", "192.0.2.1"); err != nil {
			t.Fatal(err)
		}
	}
	n := 0
	report := func(severity, more string) (refused bool, text string) {
		t.Helper()
		n++
		before := len(findingNodes(t, ts))
		res := callGuardTool(t, ts.addFinding(), fmt.Sprintf(`{"vulnclass":"Class %d","name":"Flaw %d in /route%d","severity":%q,"summary":"GET /route%d shows it"%s}`, n, n, n, severity, n, more))
		if added := len(findingNodes(t, ts)) - before; res.IsError == (added == 1) {
			t.Errorf("%s: error %v, %d findings added: %s", severity, res.IsError, added, res.Flatten())
		}
		return res.IsError, res.Flatten()
	}
	const high = `,"cvss_vector":"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"`

	if refused, text := report("low", ""); refused || bugHuntBlock(ts.ts) != "" {
		t.Errorf("a hunt that nobody switched refuses a low: %s", text)
	}
	switchTo(true)
	for _, severity := range []string{"low", "Low", "info", "informational"} {
		if refused, text := report(severity, ""); !refused || !strings.Contains(text, "mode Bug hunt") || !strings.Contains(text, "medium or worse result") {
			t.Errorf("%s in a bug hunt: %v %s", severity, refused, text)
		}
	}
	for _, severity := range []string{"medium", "high", "critical"} {
		if refused, text := report(severity, ""); refused {
			t.Errorf("%s in a bug hunt is refused: %s", severity, text)
		}
	}
	if refused, text := report("low", high); !refused || !strings.Contains(text, "do not agree") {
		t.Errorf("a low whose vector is high: %v %s", refused, text)
	}
	if block := bugHuntBlock(ts.ts); !strings.Contains(block, "Mode of this hunt: Bug hunt") || !strings.Contains(block, "step to something worse") {
		t.Errorf("the agents read %q", block)
	}
	all := findingNodes(t, ts)
	if kept := ts.worthSweeping(all); len(kept) != len(all)-1 { // the low from before the change
		t.Errorf("%d of %d findings are looked for elsewhere", len(kept), len(all))
	}
	switchTo(false)
	if refused, text := report("low", ""); refused || bugHuntBlock(ts.ts) != "" {
		t.Errorf("a pentest refuses a low: %s", text)
	}
	if all = findingNodes(t, ts); len(ts.worthSweeping(all)) != len(all) {
		t.Error("a pentest leaves lows out of its sweeps")
	}
}

// What is always a low is none of the findings of a bug hunt, whatever severity it is given, until
// its vector says that it leads to something worse. The severity and the vector both count.
func TestWhyLow(t *testing.T) {
	const (
		small  = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N" // 3.1
		medium = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N" // 4.3
		high   = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N" // 6.5
	)
	for _, c := range []struct{ class, name, severity, vector, want string }{
		{"xs-leak", "XS-Leak popup commit-time state oracle - GET /search on app.example.com", "low", small, "by itself"},
		{"xs-leak", "XS-Leak popup commit-time state oracle - GET /search on app.example.com", "low", medium, "by itself"},
		{"xs-leak", "XS-Leak popup commit-time state oracle - GET /search on app.example.com", "medium", medium, "by itself"},
		{"xs-leak", "XS-Leak in /search lets a site read the private notes of a visitor", "medium", high, ""},
		{"Information disclosure", "Timing oracle on /login tells whether an account exists", "high", "", "by itself"},
		{"Information disclosure", "Username enumeration in the password reset", "medium", "", "by itself"},
		{"Misconfiguration", "Missing security headers on app.example.com", "medium", "", "by itself"},
		{"Misconfiguration", "Missing X-XSS-Protection on app.example.com", "medium", "", "by itself"},
		{"Misconfiguration", "Strict-Transport-Security not set", "medium", "", "by itself"},
		{"Misconfiguration", "Session cookie without HttpOnly flag", "medium", "", "by itself"},
		{"Information disclosure", "nginx version disclosure", "medium", "", "by itself"},
		{"XSS", "Self-XSS in the profile name", "medium", "", "by itself"},
		{"XSS", "Self-XSS in the profile name, stored for an admin through a shared link", "high", high, ""},

		{"SQL injection", "SQL injection in /items, read with a timing oracle", "high", "", ""},
		{"Cryptography", "Padding oracle on /share decrypts tokens", "medium", "", ""},
		{"CSRF", "CSRF on /email, the session cookie without SameSite attribute", "medium", "", ""},
		{"XSS", "Stored XSS in comments, no CSP", "medium", "", ""},
		{"Information disclosure", "Stack trace on /debug shows database credentials", "high", "", ""},
		{"Broken authentication", "Missing Authorization header is accepted by /api/orders", "high", "", ""},
		{"IDOR", "IDOR in /api/orders/{id}", "medium", medium, ""},
		{"IDOR", "IDOR in /api/orders/{id}", "medium", "not a vector", ""},

		{"Class", "A flaw", "low", "", "Do not send this again with a higher severity"},
		{"Class", "A flaw", "info", small, "Do not send this again with a higher severity"},
		{"Class", "A flaw", "low", medium, "the severity (low) and the cvss_vector (4.3, medium) do not agree"},
		{"Class", "A flaw", "medium", small, "the severity (medium) and the cvss_vector (3.1, low) do not agree"},
	} {
		var vector json.RawMessage
		if c.vector != "" {
			vector, _ = json.Marshal(c.vector)
		}
		why := whyLow(c.class, c.name, c.severity, vector)
		if (why == "") != (c.want == "") || !strings.Contains(why, c.want) || why != "" && (!strings.Contains(why, "nothing was registered") || !strings.Contains(why, "one fact")) {
			t.Errorf("%s, %q, %s %s: %q, want %q", c.class, c.name, c.severity, c.vector, why, c.want)
		}
	}
}

// A report that calls itself a variant of a finding goes to that finding.
func TestVariantJoins(t *testing.T) {
	for text, want := range map[string]int64{
		"Cache key confusion route variant of finding #9976 - GET /b": 9976,
		"Variant of #12":                    12,
		"a variant of finding_id=7":         7,
		"a variant of the root finding 31.": 31,
		"Invariant of the 3 routes":         0,
		"A new variant of CVE-2026-1234":    0,
	} {
		if got := namedVariant(db.RecordFindingInput{Summary: text}); got != want {
			t.Errorf("%q is a variant of %d, want %d", text, got, want)
		}
	}
	was := db.RecordFindingInput{VulnClass: "Misconfiguration", Name: "Edge rules skip encoded paths on a.example.com", Severity: "medium"}
	in := db.RecordFindingInput{VulnClass: "Misconfiguration", Name: "Edge rules skip encoded paths, variant of finding #5 on a.example.com", Severity: "medium"}
	for name, c := range map[string]struct {
		change func(in, was *db.RecordFindingInput)
		want   bool
	}{
		"another route":  {func(_, _ *db.RecordFindingInput) {}, true},
		"less impact":    {func(_, was *db.RecordFindingInput) { was.Severity = "High" }, true},
		"a worse impact": {func(in, _ *db.RecordFindingInput) { in.Severity = "high" }, false},
		"another host":   {func(in, _ *db.RecordFindingInput) { in.Name = "Variant of finding #5 on b.example.com" }, false},
		"a route's own bug": {func(in, was *db.RecordFindingInput) {
			in.VulnClass, was.VulnClass = "IDOR", "IDOR"
		}, false},
	} {
		a, b := in, was
		c.change(&a, &b)
		if got := variantJoins(a, b); got != c.want {
			t.Errorf("%s: joins = %v", name, got)
		}
	}
}

// In a bug hunt a variant is added to the finding it names, also with force_register. In a pentest
// it is recorded as before.
func TestVariantInTheModes(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	for _, on := range []bool{true, false} {
		task, err := d.CreateTaskWithOptions("variants", "variants", db.TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.DeleteFindingsByTask(task.ID)
			_ = d.DeleteTask(task.ID)
		})
		if err := d.SetBugHunt(context.Background(), task.ID, on, "tester", "192.0.2.1"); err != nil {
			t.Fatal(err)
		}
		ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
		ts.SetTaskID(task.ID)
		report := func(name, more string) string {
			t.Helper()
			res := callGuardTool(t, ts.addFinding(), fmt.Sprintf(`{"vulnclass":"Misconfiguration","name":%q,"severity":"medium","summary":"seen on https://a.example.test"%s}`, name, more))
			if res.IsError {
				t.Fatal(res.Flatten())
			}
			return res.Flatten()
		}
		report("Edge rules skip encoded paths - GET /a", "")
		first := findingNodes(t, ts)[0]
		for i, more := range []string{"", `,"force_register":true`} {
			text := report(fmt.Sprintf("Edge rules skip encoded paths, route variant of finding #%d - GET /b%d", first.ID, i), more)
			if joined := strings.Contains(text, "a variant is not recorded as a finding of its own"); joined != on {
				t.Errorf("bug hunt %v, %q: %s", on, more, text)
			}
		}
		want := 3
		if on {
			want = 1
		}
		if got := len(findingNodes(t, ts)); got != want {
			t.Errorf("bug hunt %v: %d findings, want %d", on, got, want)
		}
	}
}

// Without a hunt, or when its mode cannot be read, nothing is left out.
func TestBugHuntIsOffWhenUnknown(t *testing.T) {
	if bugHunt(nil) || bugHuntBlock(nil) != "" {
		t.Error("agents without a hunt are in the mode Bug hunt")
	}
	d := testDB(t)
	ts := NewToolSet(d.Exploration(1<<40), "worker")
	if bugHunt(ts.ts) {
		t.Error("a hunt that does not exist is in the mode Bug hunt")
	}
	_ = d.Close()
	if _, low := ts.lowNotReported("Class", "Flaw", "low", nil); low {
		t.Error("a low is lost when the mode cannot be read")
	}
}
