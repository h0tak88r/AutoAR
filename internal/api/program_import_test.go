package api

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/bbcatalog/fakeplatform"
	"github.com/h0tak88r/AutoAR/internal/db"
)

const testScopeCSV = `identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission,availability_requirement,confidentiality_requirement,integrity_requirement,max_severity,system_tags,created_at,updated_at
*.acme.example,WILDCARD,"",true,true,,,,critical,,2026-03-09 07:03:53 UTC,2026-03-09 07:03:53 UTC
acme.example,URL,"",true,true,,,,critical,,2026-03-09 07:04:23 UTC,2026-03-09 07:04:23 UTC
careers.acme.example,URL,"",false,false,,,,critical,,2026-06-09 11:22:45 UTC,2026-06-09 11:25:19 UTC
https://apps.apple.com/us/app/acme/id1000000001,APPLE_STORE_APP_ID,"",true,true,,,,critical,,2026-11-05 17:28:12 UTC,2026-11-05 17:28:12 UTC
`

func TestParseScopeCSV(t *testing.T) {
	rows, err := parseScopeCSV("\ufeff" + testScopeCSV)
	if err != nil || len(rows) != 4 {
		t.Fatalf("rows = %+v, %v", rows, err)
	}
	if rows[2].Asset != "careers.acme.example" || rows[2].InScope == nil || *rows[2].InScope {
		t.Errorf("out-of-scope row = %+v", rows[2])
	}
	if rows[3].Type != "APPLE_STORE_APP_ID" || !*rows[3].InScope {
		t.Errorf("app row = %+v", rows[3])
	}
	if _, err := parseScopeCSV("foo,bar\n1,2\n"); err == nil {
		t.Error("CSV without an asset column accepted")
	}
}

func TestProgramImportMCP(t *testing.T) {
	r, adminTok := mcpTestSetup(t)
	_, memberTok := mcpMemberIssue(t, "import-member")
	call := func(tok string, args map[string]any) (string, bool) {
		_, out := mcpCall(t, r, tok, "tools/call", map[string]any{"name": "program_import", "arguments": args}, 1)
		return mcpRPCText(t, out)
	}
	programs := []any{
		map[string]any{"name": "Acme Private", "platform": "HackerOne", "url": "https://hackerone.com/acme_private",
			"policy": "No automated scanners. Use your @wearehackerone.com alias.", "scope_csv": testScopeCSV},
		map[string]any{"name": "Beta VDP", "bounty": false, "scope": []any{
			map[string]any{"asset": "*.beta.example"}, map[string]any{"asset": "admin.beta.example", "in_scope": false}}},
		map[string]any{"name": "", "handle": ""}, // invalid: reported, does not stop the others
	}

	text, isErr := call(adminTok, map[string]any{"action": "import", "programs": programs})
	if isErr {
		t.Fatalf("admin import: %s", text)
	}
	var res struct{ Results []importResult }
	if err := json.Unmarshal([]byte(text), &res); err != nil || len(res.Results) != 3 {
		t.Fatalf("results: %s", text)
	}
	if r0 := res.Results[0]; r0.Handle != "acme_private" || r0.InScope != 3 || r0.OutOfScope != 1 || !r0.Policy || !r0.Created {
		t.Errorf("acme result = %+v", r0)
	}
	if r1 := res.Results[1]; r1.Handle != "beta_vdp" || r1.InScope != 1 || r1.OutOfScope != 1 {
		t.Errorf("beta result = %+v", r1)
	}
	if res.Results[2].Error == "" {
		t.Error("empty program accepted")
	}
	// Web scope reaches the catalog (finding attribution, race pass); app ids do not.
	if res.Results[0].CatalogHosts != 3 || res.Results[1].CatalogHosts != 2 {
		t.Errorf("catalog hosts = %d, %d", res.Results[0].CatalogHosts, res.Results[1].CatalogHosts)
	}
	if m := raceProgramsForHost("x.acme.example"); len(m) != 1 || m[0].Source != "manual:h1" || m[0].Handle != "acme_private" || !m[0].InScope {
		t.Errorf("catalog match for x.acme.example = %+v", m)
	}
	if m := raceProgramsForHost("careers.acme.example"); len(m) != 1 || m[0].InScope {
		t.Errorf("catalog match for careers.acme.example = %+v", m)
	}
	for host, want := range map[string]string{"x.acme.example": "in", "acme.example": "in", "careers.acme.example": "out",
		"admin.beta.example": "out", "www.beta.example": "in", "unrelated.example": "unknown"} {
		sc := triageScopeFor(host)
		if sc.Status != want {
			t.Errorf("scope_check %s = %+v, want %s", host, sc, want)
		}
		if want == "in" && !strings.Contains(sc.Program, "acme_private") && !strings.Contains(sc.Program, "beta_vdp") {
			t.Errorf("scope_check %s program = %q", host, sc.Program)
		}
	}

	// Scope reaches the inventory, the drawer and the policy store.
	all, web := programScopeAssets(importedPlatform, "acme_private")
	if len(all) != 3 || len(web) != 2 {
		t.Errorf("scope all=%v web=%v", all, web)
	}
	if pol, ok, _ := db.GetProgramPolicy(importedPlatform, "acme_private"); !ok || !strings.Contains(pol.Policy, "No automated scanners") {
		t.Errorf("policy = %+v %v", pol, ok)
	}
	// The Programs page lists them under "manual" and in "all", never under a platform.
	if got := withImportedPrograms(nil, "all"); len(got) != 2 {
		t.Errorf("all listing = %d rows", len(got))
	}
	if got := withImportedPrograms(nil, "h1"); len(got) != 0 {
		t.Errorf("h1 listing includes imported rows: %v", got)
	}
	// A real platform sync never removes imported scope.
	if err := replaceProgramScopes("h1", []db.ProgramScopeAsset{{Platform: "h1", Handle: "other", Asset: "x.example", InScope: true}}); err != nil {
		t.Fatal(err)
	}
	if all, _ := programScopeAssets(importedPlatform, "acme_private"); len(all) != 3 {
		t.Errorf("h1 sync touched imported scope: %v", all)
	}

	// Re-import replaces scope (careers removed, new asset added); policy-only update keeps scope.
	text, _ = call(adminTok, map[string]any{"action": "import", "programs": []any{
		map[string]any{"name": "Acme Private", "scope": []any{map[string]any{"asset": "*.acme.example"}, map[string]any{"asset": "new.acme.example"}}}}})
	if !strings.Contains(text, `"created": false`) {
		t.Errorf("re-import: %s", text)
	}
	if all, _ := programScopeAssets(importedPlatform, "acme_private"); len(all) != 2 {
		t.Errorf("re-imported scope = %v", all)
	}
	if sc := triageScopeFor("careers.acme.example"); sc.Status != "in" {
		t.Errorf("re-import did not replace catalog scope: careers = %+v", sc)
	}
	call(adminTok, map[string]any{"action": "import", "programs": []any{map[string]any{"name": "Acme Private", "policy": "Updated policy"}}})
	if all, _ := programScopeAssets(importedPlatform, "acme_private"); len(all) != 2 {
		t.Errorf("policy-only update changed scope: %v", all)
	}
	for _, rec := range loadImportedPrograms() {
		if rec.Handle == "acme_private" && (rec.Platform != "HackerOne" || rec.URL != "https://hackerone.com/acme_private" || !rec.Bounty) {
			t.Errorf("re-import without platform/url lost them: %+v", rec)
		}
	}

	// Members do here what they do on the Programs page.
	if text, isErr := call(memberTok, map[string]any{"action": "import", "programs": []any{map[string]any{"name": "Beta VDP", "policy": "Be kind"}}}); isErr || !strings.Contains(text, `"created": false`) {
		t.Errorf("member changes a program: %v %s", isErr, text)
	}
	if text, isErr := call(memberTok, map[string]any{"action": "list"}); isErr || !strings.Contains(text, "beta_vdp") {
		t.Errorf("member list: %v %s", isErr, text)
	}
	if text, isErr := call(adminTok, map[string]any{"action": "delete", "handle": "beta_vdp"}); !isErr || !strings.Contains(text, "confirm") {
		t.Errorf("delete said once: %s", text)
	}
	if text, isErr := call(memberTok, map[string]any{"action": "delete", "handle": "beta_vdp", "confirm": "beta_vdp"}); isErr {
		t.Fatalf("member delete: %s", text)
	}
	if all, _ := programScopeAssets(importedPlatform, "beta_vdp"); len(all) != 0 {
		t.Errorf("deleted program still has scope: %v", all)
	}
	if sc := triageScopeFor("www.beta.example"); sc.Status != "unknown" {
		t.Errorf("deleted program still in the catalog: %+v", sc)
	}
	if got := loadImportedPrograms(); len(got) != 1 || got[0].Handle != "acme_private" {
		t.Errorf("remaining = %+v", got)
	}
}

// HackerOne also lists hosts as "API". They are hosts like any other, in and out of
// scope. An API that is only a name is none, and one page of a host brings neither that
// host in or out nor the site of many it may be on.
func TestImportKeepsAPIHosts(t *testing.T) {
	mcpTestSetup(t)
	const scope = "identifier,asset_type,eligible_for_submission\n" +
		"www.example.com,URL,true\n" +
		"api.example.com,API,true\n" +
		"https://API2.example.com:8443/,API,true\n" +
		"*.api.example.org,API,true\n" +
		"acme.github.io,API,true\n" +
		"203.0.113.10,API,true\n" +
		"old-api.example.com,API,false\n" +
		// pages
		"https://pay.example.net/v2/,API,true\n" +
		"https://github.com/acme/api-docs,API,true\n" +
		"https://raw.githubusercontent.com/acme/api/main/openapi.yaml,API,true\n" +
		"https://s3.amazonaws.com/acme-docs/openapi.json,API,true\n" +
		"POST https://api.example.com/v1/login,API,false\n" +
		"https://203.0.113.10/admin,API,false\n" +
		// names
		"Acme Public API,API,true\n" +
		"Acme API (https://docs.example.net/api),API,true\n" +
		"orders-v1.2,API,true\n" +
		"orders-v1.2-beta,API,true\n" +
		"Node.js,API,true\n" +
		"github.io,API,true\n"
	for _, platform := range []string{"HackerOne", "Self-hosted"} {
		res, err := importPrograms([]importProgramInput{{Name: "Acme", Platform: platform, ScopeCSV: scope}}, "test")
		if err != nil || res[0].Error != "" || res[0].InScope != 16 || res[0].OutOfScope != 3 || res[0].CatalogHosts != 7 {
			t.Fatalf("%s: %+v %v", platform, res, err)
		}
		for host, want := range map[string]string{
			"www.example.com":           "in",
			"api.example.com":           "in",
			"api2.example.com":          "in",
			"eu.api.example.org":        "in",
			"acme.github.io":            "in",
			"203.0.113.10":              "in",
			"old-api.example.com":       "out",
			"dev.example.com":           "unknown", // the hosts that are listed, no others
			"pay.example.net":           "unknown",
			"docs.example.net":          "unknown",
			"github.com":                "unknown",
			"raw.githubusercontent.com": "unknown",
			"s3.amazonaws.com":          "unknown",
			"other.github.io":           "unknown",
			"orders-v1.2":               "unknown",
			"orders-v1.2-beta":          "unknown",
			"node.js":                   "unknown",
		} {
			if sc := triageScopeFor(host); sc.Status != want {
				t.Errorf("%s: %s = %+v, want %s", platform, host, sc, want)
			}
		}
	}
}

func TestScopeCheckReadsInventoryFirst(t *testing.T) {
	mcpTestSetup(t)
	// The operator's synced scope: a wildcard the public catalog does not list.
	if err := replaceProgramScopes("h1", []db.ProgramScopeAsset{
		{Platform: "h1", Handle: "acme", Asset: "*.acme-private.example", AssetType: "WILDCARD", InScope: true},
		{Platform: "h1", Handle: "acme", Asset: "forums.acme-private.example", AssetType: "URL", InScope: false},
		{Platform: "h1", Handle: "acme", Asset: "com.acme.app", AssetType: "GOOGLE_PLAY_APP_ID", InScope: true},
	}); err != nil {
		t.Fatal(err)
	}
	// A catalog-only program still answers through the catalog.
	if _, _, err := db.AddManualCatalogProgram("bc", db.CatalogProgram{Handle: "other"}, []db.CatalogDomain{{Domain: "*.other.example", InScope: true}}); err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]db.ProgramScopeAsset{
		"api.acme-private.example":             {Platform: "h1", Handle: "acme", InScope: true},
		"https://a.b.acme-private.example/x?y": {Platform: "h1", Handle: "acme", InScope: true},
		"forums.acme-private.example":          {Platform: "h1", Handle: "acme", InScope: false},
		"acme-private.example":                 {}, // a wildcard does not cover its apex
		"com.acme.app":                         {}, // app ids are not hosts
		"www.other.example":                    {Platform: "catalog", InScope: true},
	} {
		sc := triageScopeFor(host)
		switch {
		case want.Platform == "":
			if sc.Status != "unknown" {
				t.Errorf("%s = %+v, want unknown", host, sc)
			}
		case want.Platform == "catalog":
			if sc.Status != "in" || !strings.Contains(sc.Program, "other") {
				t.Errorf("%s = %+v, want in via the catalog", host, sc)
			}
		default:
			status := map[bool]string{true: "in", false: "out"}[want.InScope]
			if sc.Status != status || sc.Program != "h1 acme" {
				t.Errorf("%s = %+v, want %s h1 acme", host, sc, status)
			}
		}
	}
	// A removed asset no longer answers.
	if err := replaceProgramScopes("h1", nil); err != nil {
		t.Fatal(err)
	}
	if sc := triageScopeFor("api.acme-private.example"); sc.Status != "unknown" {
		t.Errorf("removed scope still answers: %+v", sc)
	}
}

// An imported copy of a synced program adds the policy's exclusions: the two
// are one program, so its out-of-scope entry wins over the synced wildcard.
// Unrelated programs still don't veto each other.
func TestScopeCheckMergesImportedCopyWithSyncedProgram(t *testing.T) {
	r, adminTok := mcpTestSetup(t)
	if err := replaceProgramScopes("h1", []db.ProgramScopeAsset{
		{Platform: "h1", Handle: "acme", Asset: "*.acme-games.example", AssetType: "WILDCARD", InScope: true},
		{Platform: "h1", Handle: "saas", Asset: "*.acme-games.example", AssetType: "WILDCARD", InScope: true},
		{Platform: "h1", Handle: "other", Asset: "shop.acme-games.example", AssetType: "URL", InScope: false},
	}); err != nil {
		t.Fatal(err)
	}
	_, out := mcpCall(t, r, adminTok, "tools/call", map[string]any{"name": "program_import", "arguments": map[string]any{
		"action": "import", "programs": []any{map[string]any{"name": "Acme", "handle": "acme", "platform": "HackerOne",
			"scope": []any{map[string]any{"asset": "*.acme-games.example"}, map[string]any{"asset": "wiki.acme-games.example", "in_scope": false}}}}}}, 1)
	if text, isErr := mcpRPCText(t, out); isErr {
		t.Fatalf("import: %s", text)
	}
	if sc := triageScopeFor("wiki.acme-games.example"); sc.Status != "in" || sc.Program != "h1 saas" {
		// saas also covers it: in-scope there, so in (not acme's exclusion).
		t.Errorf("wiki with a second covering program = %+v", sc)
	}
	if err := replaceProgramScopes("h1", []db.ProgramScopeAsset{
		{Platform: "h1", Handle: "acme", Asset: "*.acme-games.example", AssetType: "WILDCARD", InScope: true},
		{Platform: "h1", Handle: "other", Asset: "shop.acme-games.example", AssetType: "URL", InScope: false},
	}); err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]string{
		"wiki.acme-games.example": "out h1 acme", // the import's exclusion wins over the synced wildcard
		"api.acme-games.example":  "in h1 acme",
		"shop.acme-games.example": "in h1 acme", // another program's exclusion does not veto
	} {
		if sc := triageScopeFor(host); sc.Status+" "+sc.Program != want {
			t.Errorf("%s = %+v, want %s", host, sc, want)
		}
	}
	// What the platform removes is not in scope any more, whatever the copy says.
	if err := db.ReplaceProgramScopeFor("h1", "acme", []db.ProgramScopeAsset{{Asset: "www.acme.example", AssetType: "URL", InScope: true}}); err != nil {
		t.Fatal(err)
	}
	if sc := triageScopeFor("api.acme-games.example"); sc.Status != "unknown" {
		t.Errorf("a host the platform removed = %+v", sc)
	}
}

// A program imported again with less has less: what was left out is not hunted and not in
// scope any more, also when a start came in between or the program moved to another platform.
func TestImportAgainWithLess(t *testing.T) {
	fakeplatform.OpenDB(t)
	_, e := freshHuntSetup(t)
	for _, step := range []struct {
		platform string
		hosts    []string
	}{
		{"HackerOne", []string{"app.acme.example", "old.acme.example"}}, {"HackerOne", []string{"app.acme.example"}},
		{"Bugcrowd", []string{"app.acme.example", "new.acme.example"}}, {"Self-hosted", []string{"new.acme.example"}},
	} {
		p := importProgramInput{Name: "Acme", Handle: "acme", Platform: step.platform}
		want := ""
		for _, h := range step.hosts {
			p.Scope = append(p.Scope, importScopeInput{Asset: h, Type: "URL"})
			want += "allow exact_domain " + h + "\n"
		}
		if res, err := importPrograms([]importProgramInput{p}, "test"); err != nil || res[0].Error != "" {
			t.Fatal(res, err)
		}
		for _, h := range []string{"app.acme.example", "old.acme.example", "new.acme.example"} {
			if sc := triageScopeFor(h); (sc.Status == "in") != slices.Contains(step.hosts, h) {
				t.Errorf("%+v: scope check of %s = %+v", step, h, sc)
			}
		}
		if code, _, raw := huntReq(t, "member", "POST", "/api/hunt/engine/tasks", map[string]any{"platform": "manual", "handle": "acme"}); code != 201 {
			t.Fatalf("%+v: %d %s", step, code, raw)
		}
		if got := huntRules(e.created[len(e.created)-1]); got != want {
			t.Errorf("%+v: the hunt's rules are %q", step, got)
		}
		if _, err := db.BackfillProgramScopeAssets(); err != nil { // as every start does
			t.Fatal(err)
		}
	}
}

// A mid-label wildcard (boards.*.example) next to a leading wildcard used to
// share its inventory key and overwrite it: an out-of-scope boards.* made the
// whole *.example out of scope. Each keeps its own row and verdict now.
func TestScopeCheckMidLabelWildcard(t *testing.T) {
	r, adminTok := mcpTestSetup(t)
	_, out := mcpCall(t, r, adminTok, "tools/call", map[string]any{"name": "program_import", "arguments": map[string]any{
		"action": "import", "programs": []any{map[string]any{"name": "Acme Games", "handle": "acme_games", "scope": []any{
			map[string]any{"asset": "*.acme-arena.example/*", "type": "URL"},
			map[string]any{"asset": "boards.*.acme-arena.example", "type": "URL", "in_scope": false},
			map[string]any{"asset": "api-*.acme-edge.example", "type": "URL"},
		}}}}}, 1)
	if text, isErr := mcpRPCText(t, out); isErr {
		t.Fatalf("import: %s", text)
	}
	for host, want := range map[string]string{
		"status.acme-arena.example":      "in",
		"boards.na.acme-arena.example":   "out",
		"boards.acme-arena.example":      "in", // boards.* needs a label in place of the *
		"api-eu.acme-edge.example":       "in",
		"www.acme-edge.example":          "unknown", // api-* does not widen to *.acme-edge.example
		"x.boards.na.acme-arena.example": "in",      // * is a single label
	} {
		if sc := triageScopeFor(host); sc.Status != want {
			t.Errorf("%s = %+v, want %s", host, sc, want)
		}
	}
	for asset, want := range map[string]string{
		"*.acme-arena.example/*":      "*.acme-arena.example",
		"boards.*.acme-arena.example": "boards.*.acme-arena.example",
		"https://api-*.acme.example/": "https://api-*.acme.example/",
	} {
		if got := db.ProgramScopeAssetKey(db.ProgramScopeAsset{Asset: asset, AssetType: "URL"}); got != want {
			t.Errorf("key(%s) = %q, want %q", asset, got, want)
		}
	}
}

// Startup mirrors an imported program's catalog copy ("manual:h1") into the
// inventory. That copy loses mid-label exclusions, so it must be judged as the
// same program as the import, not as a third program that says in scope.
func TestScopeCheckMergesManualCatalogCopy(t *testing.T) {
	r, adminTok := mcpTestSetup(t)
	_, out := mcpCall(t, r, adminTok, "tools/call", map[string]any{"name": "program_import", "arguments": map[string]any{
		"action": "import", "programs": []any{map[string]any{"name": "Acme Mirror", "handle": "acme_mirror", "platform": "HackerOne",
			"url": "https://hackerone.com/acme_mirror", "scope": []any{
				map[string]any{"asset": "*.acme-mirror.example/*", "type": "URL"},
				map[string]any{"asset": "boards.*.acme-mirror.example", "type": "URL", "in_scope": false},
			}}}}}, 1)
	if text, isErr := mcpRPCText(t, out); isErr {
		t.Fatalf("import: %s", text)
	}
	if _, err := db.BackfillProgramScopeAssets(); err != nil {
		t.Fatalf("backfill: %v", err)
	}
	rows, _ := db.ProgramScopeAssetsCoveringHost("boards.na.acme-mirror.example")
	var copied bool
	for _, a := range rows {
		copied = copied || strings.HasPrefix(a.Platform, "manual:")
	}
	if !copied {
		t.Fatalf("backfill made no manual:* inventory copy: %+v", rows)
	}
	for host, want := range map[string]string{
		"boards.na.acme-mirror.example": "out",
		"status.acme-mirror.example":    "in",
	} {
		if sc := triageScopeFor(host); sc.Status != want || sc.Program != "h1 acme_mirror" {
			t.Errorf("%s = %+v, want %s from h1 acme_mirror", host, sc, want)
		}
	}
}
