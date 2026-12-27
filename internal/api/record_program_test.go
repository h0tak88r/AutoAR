package api

import (
	"slices"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// An agent works under a name of its own for the program. What it sends over MCP is filed under
// the stored program that has the host in scope, so that the next hunt on that one knows it.
func TestRecordsOfAnUnknownProgramAreFiledByHost(t *testing.T) {
	huntTestDB(t)
	yes := []importScopeInput{{Asset: "shared.example", Type: "URL"}, {Asset: "github.com", Type: "URL"}}
	if res, err := importPrograms([]importProgramInput{{Name: "Gamma", Handle: "gamma", Platform: "HackerOne", URL: "https://hackerone.com/gamma", Scope: yes},
		{Name: "Delta Corp", Handle: "delta", Platform: "HackerOne", URL: "https://hackerone.com/delta", Scope: yes[:1]}}, "test"); err != nil || res[0].Error+res[1].Error != "" {
		t.Fatalf("import: %+v %v", res, err)
	}
	const said = `AutoAR knows no program "acme-old", so this is filed under h1 acme`
	for _, c := range []struct{ name, program, platform, host, want string }{
		{"an unknown name", "acme-old", "", "https://app.acme.example/v1/orders", "h1 acme"},
		{"an unknown name on a platform", "acme-old", "bc", "shop.example", "h1 acme"},
		{"a host out of scope", "acme-old", "", "careers.acme.example", "other acme-old"},
		{"a host of nobody", "acme-old", "", "nobody.example", "other acme-old"},
		{"a host of two programs", "acme-old", "", "shared.example", "other acme-old"},
		{"a host of many", "acme-old", "", "github.com", "other acme-old"},
		{"hostless", "acme-old", "", "", "other acme-old"},
		{"a known program", "beta", "", "app.acme.example", "other beta"},
		{"a known program by its title", "Delta Corp", "h1", "app.acme.example", "h1 Delta Corp"},
	} {
		title := "Bug: " + c.name
		args := map[string]any{"title": title, "program": c.program, "platform": c.platform, "host": c.host}
		one, isErr := mcpToolText(t, mcpCallTool("create_finding", args))
		args["title"] = title + " in a batch"
		var batch bulkAddResult
		mcpToolJSON(t, "bulk_add_findings", map[string]any{"findings": []any{args}, "allow_duplicates": true}, &batch)
		if isErr || len(batch.Rows) != 1 || batch.Created != 1 {
			t.Fatalf("%s: %s %+v", c.name, one, batch)
		}
		refiled := c.want == "h1 acme"
		if strings.Contains(one, said) != refiled || strings.Contains(batch.Rows[0].Filed, said) != refiled || (batch.Rows[0].Filed != "") != refiled {
			t.Errorf("%s: the answers are %q and %q", c.name, one, batch.Rows[0].Filed)
		}
		list, _, err := db.ListFindings(db.FindingFilter{Q: title, Limit: 10})
		if err != nil || len(list) != 2 {
			t.Fatalf("%s: %d findings, %v", c.name, len(list), err)
		}
		for _, f := range list {
			if got := f.Platform + " " + f.Program; got != c.want {
				t.Errorf("%s: %q is filed under %q, want %q", c.name, f.Title, got, c.want)
			}
		}
	}

	// On the page a person wrote the name, and it stays.
	if res := runBulkAdd([]bulkFindingIn{{Title: "By hand", Program: "acme-old", Host: "app.acme.example"}}, bulkFindingIn{}, true, false, false); res.Rows[0].Program != "acme-old" || res.Rows[0].Filed != "" {
		t.Errorf("by hand: %+v", res.Rows)
	}
	// A report was sent to a program, whatever AutoAR calls it.
	if text, isErr := mcpToolText(t, mcpCallTool("create_finding", map[string]any{"title": "Reported", "program": "acme-old", "platform": "h1", "host": "shop.example",
		"report_ref": "https://hackerone.com/reports/1000001"})); isErr || strings.Contains(text, "filed under") {
		t.Errorf("a reported one: %s", text)
	}

	var cells coverageRecordResult
	mcpToolJSON(t, "record_coverage", map[string]any{"defaults": map[string]any{"program": "acme-old"}, "rows": []any{
		map[string]any{"host": "api.acme.example", "class": "idor", "result": "clean"},
		map[string]any{"host": "nobody.example", "class": "idor", "result": "clean"},
		map[string]any{"host": "app.acme.example", "class": "xss", "result": "clean", "program": "beta"},
	}}, &cells)
	if len(cells.Rows) != 3 || !strings.Contains(cells.Rows[0].Filed, said) || cells.Rows[1].Filed+cells.Rows[2].Filed != "" {
		t.Fatalf("coverage: %+v", cells)
	}
	mine, _, err := db.ListHuntCoverage(db.HuntCoverageFilter{Program: "acme"})
	if err != nil || len(mine) != 1 || mine[0].Host != "api.acme.example" || mine[0].Platform != "h1" {
		t.Errorf("cells of acme: %+v, %v", mine, err)
	}
	known := huntTestProgram(t, "h1", "acme").known([]string{"*.acme.example", "shop.example"})
	if len(known.Clean) != 1 || !slices.ContainsFunc(known.Reported, func(s string) bool { return strings.HasPrefix(s, "Bug: an unknown name (") }) {
		t.Errorf("a hunt on acme starts with %q and %q", known.Reported, known.Clean)
	}
}
