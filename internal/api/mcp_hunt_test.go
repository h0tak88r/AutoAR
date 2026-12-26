package api

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// mcpToolJSON calls a tool and decodes the JSON object in its text result
// (after any "N row(s):" lead-in line).
func mcpToolJSON(t *testing.T, name string, args map[string]any, into any) string {
	t.Helper()
	text, isErr := mcpToolText(t, mcpCallTool(name, args))
	if isErr {
		t.Fatalf("%s %v: %s", name, args, text)
	}
	body := text
	if i := strings.IndexAny(text, "{["); i >= 0 {
		body = text[i:]
	}
	if err := json.Unmarshal([]byte(body), into); err != nil {
		t.Fatalf("%s result is not JSON: %v\n%s", name, err, text)
	}
	return text
}

// Evidence given to the finding tools must be stored on the finding and come
// back from get_finding — it used to be accepted by no tool at all, so an
// agent's proof ended up squeezed into notes or lost.
func TestMCPFindingEvidence(t *testing.T) {
	withTestDB(t)

	// create_finding: text evidence.
	text, isErr := mcpToolText(t, mcpCallTool("create_finding", map[string]any{
		"title": "IDOR on invoices", "host": "api.example.com", "severity": "high",
		"evidence": "GET /v2/invoices/1002 as account A -> 200, body holds account B's address",
	}))
	if isErr || !strings.Contains(text, "#1") {
		t.Fatalf("create_finding: %s", text)
	}
	f, err := db.GetFinding(1)
	if err != nil || !strings.Contains(f.Evidence, "account B's address") {
		t.Fatalf("evidence not stored: %+v err=%v", f, err)
	}
	// The list stays light: evidence is only on the single-finding read.
	listText, _ := mcpToolText(t, mcpCallTool("list_findings", map[string]any{}))
	if strings.Contains(listText, "account B's address") {
		t.Error("list_findings carries evidence; it should be get_finding only")
	}
	getText, _ := mcpToolText(t, mcpCallTool("get_finding", map[string]any{"id": float64(1)}))
	if !strings.Contains(getText, "account B's address") {
		t.Errorf("get_finding does not return the evidence: %.300s", getText)
	}

	// bulk_add_findings: structured evidence is stored as JSON; the dry run
	// reports how much would be stored and writes nothing.
	rows := []any{
		map[string]any{"title": "SSRF in webhook test", "host": "https://hooks.example.com/x", "severity": "medium",
			"evidence": map[string]any{"request": "POST /hooks/test", "response_status": float64(200), "saw": "internal banner"}},
		map[string]any{"title": "No evidence row", "host": "hooks.example.com"},
	}
	var dry bulkAddResult
	mcpToolJSON(t, "bulk_add_findings", map[string]any{"findings": rows, "dry_run": true}, &dry)
	if dry.Created != 0 || len(dry.Rows) != 2 || dry.Rows[0].EvidenceChars == 0 || dry.Rows[1].EvidenceChars != 0 {
		t.Fatalf("dry run = %+v", dry)
	}
	var res bulkAddResult
	mcpToolJSON(t, "bulk_add_findings", map[string]any{"findings": rows}, &res)
	if res.Created != 2 || res.Errors != 0 {
		t.Fatalf("bulk add = %+v", res)
	}
	got, err := db.GetFinding(res.Rows[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	var ev map[string]any
	if json.Unmarshal([]byte(got.Evidence), &ev) != nil || ev["saw"] != "internal banner" {
		t.Errorf("structured evidence not stored as JSON: %q", got.Evidence)
	}
	if got.Host != "hooks.example.com" {
		t.Errorf("host = %q", got.Host)
	}

	// update_finding replaces it; omitting the field leaves it alone.
	if text, isErr := mcpToolText(t, mcpCallTool("update_finding", map[string]any{"id": float64(1), "notes": "retested"})); isErr {
		t.Fatalf("update_finding notes: %s", text)
	}
	if f, _ := db.GetFinding(1); !strings.Contains(f.Evidence, "account B's address") {
		t.Errorf("an edit without evidence wiped it: %q", f.Evidence)
	}
	if text, isErr := mcpToolText(t, mcpCallTool("update_finding", map[string]any{"id": float64(1), "evidence": "second replay, same result"})); isErr {
		t.Fatalf("update_finding evidence: %s", text)
	}
	if f, _ := db.GetFinding(1); f.Evidence != "second replay, same result" {
		t.Errorf("evidence not replaced: %q", f.Evidence)
	}

	// Oversized evidence is cut to the cap, not refused and not stored whole.
	big := strings.Repeat("A", db.MaxFindingEvidence+500)
	mcpToolText(t, mcpCallTool("create_finding", map[string]any{"title": "big evidence", "evidence": big}))
	rowsAll, _, _ := db.ListFindings(db.FindingFilter{Q: "big evidence"})
	if len(rowsAll) != 1 {
		t.Fatalf("big-evidence finding not found")
	}
	if f, _ := db.GetFinding(rowsAll[0].ID); len(f.Evidence) != db.MaxFindingEvidence {
		t.Errorf("stored evidence = %d bytes, want the %d cap", len(f.Evidence), db.MaxFindingEvidence)
	}
}

func TestMCPCoverage(t *testing.T) {
	withTestDB(t)

	// The corpus knows four live hosts and one dead one under example.com.
	for _, h := range []string{"api.example.com", "app.example.com", "shop.example.com", "www.example.com"} {
		if err := db.InsertSubdomain("example.com", h, true, "", "https://"+h, 0, 200); err != nil {
			t.Fatalf("seed %s: %v", h, err)
		}
	}
	if err := db.InsertSubdomain("example.com", "old.example.com", false, "", "", 0, 0); err != nil {
		t.Fatal(err)
	}

	var rec coverageRecordResult
	mcpToolJSON(t, "coverage", map[string]any{
		"action":   "record",
		"defaults": map[string]any{"agent": "model-a", "session": "s1", "source": "agent-bus"},
		"rows": []any{
			map[string]any{"host": "api.example.com", "area": "/v2/invoices/{id}", "class": "IDOR", "result": "clean", "detail": "403 across accounts"},
			map[string]any{"host": "api.example.com", "area": "/v2/export", "class": "idor", "result": "finding", "detail": "export id not checked"},
			map[string]any{"area": "https://app.example.com/login", "class": "sqli", "result": "blocked", "reason": "waf", "detail": "Cloudflare challenge"},
			map[string]any{"host": "app.example.com", "class": "xss", "result": "maybe"},
			"not an object",
		},
	}, &rec)
	if rec.Total != 5 || rec.Created != 3 || rec.Errors != 2 {
		t.Fatalf("record = %+v", rec)
	}
	if rec.Rows[2].Host != "app.example.com" {
		t.Errorf("host not taken from the URL in area: %+v", rec.Rows[2])
	}

	// A later, weaker report on a concluded cell is kept out and says so.
	mcpToolJSON(t, "coverage", map[string]any{"action": "record", "rows": []any{
		map[string]any{"host": "api.example.com", "area": "/v2/invoices/{id}", "class": "idor", "result": "blocked", "reason": "mfa"},
	}}, &rec)
	if rec.Kept != 1 || rec.Rows[0].Action != "kept" || rec.Rows[0].Result != "clean" {
		t.Errorf("weaker result must be kept out: %+v", rec)
	}

	var cells []db.HuntCoverage
	listText := mcpToolJSON(t, "coverage", map[string]any{"action": "list", "target": "example.com", "class": "idor"}, &cells)
	if len(cells) != 2 || !strings.HasPrefix(listText, "2 cell(s) (total 2)") {
		t.Fatalf("list idor = %d cells: %.120s", len(cells), listText)
	}
	if cells[0].Agent != "model-a" || cells[0].Session != "s1" || cells[0].Source != "agent-bus" {
		t.Errorf("defaults not applied: %+v", cells[0])
	}

	// Summary: one class tested in two areas of a host shows the finding.
	var sum struct {
		Cells    int            `json:"cells"`
		Hosts    int            `json:"hosts"`
		ByResult map[string]int `json:"by_result"`
		PerHost  []struct {
			Host    string            `json:"host"`
			Cells   int               `json:"cells"`
			Classes map[string]string `json:"classes"`
		} `json:"per_host"`
	}
	mcpToolJSON(t, "coverage", map[string]any{"action": "summary", "target": "example.com"}, &sum)
	if sum.Cells != 3 || sum.Hosts != 2 || sum.ByResult["clean"] != 1 || sum.ByResult["finding"] != 1 || sum.ByResult["blocked"] != 1 {
		t.Fatalf("summary = %+v", sum)
	}
	if sum.PerHost[0].Host != "api.example.com" || sum.PerHost[0].Classes["idor"] != "finding" || sum.PerHost[0].Cells != 2 {
		t.Errorf("per-host summary = %+v", sum.PerHost[0])
	}

	// Gaps: live hosts nobody touched, and per class the hosts with no
	// conclusion — a blocked attempt is still a gap; the dead host is not listed.
	var gaps struct {
		LiveHosts     int      `json:"live_hosts"`
		TestedHosts   int      `json:"tested_hosts"`
		UntestedCount int      `json:"untested_count"`
		Untested      []string `json:"untested_hosts"`
		Missing       map[string]struct {
			Count int      `json:"count"`
			Hosts []string `json:"hosts"`
		} `json:"missing"`
	}
	mcpToolJSON(t, "coverage", map[string]any{"action": "gaps", "target": "example.com", "classes": []any{"IDOR", "sqli"}}, &gaps)
	if gaps.LiveHosts != 4 || gaps.TestedHosts != 2 || gaps.UntestedCount != 2 ||
		strings.Join(gaps.Untested, ",") != "shop.example.com,www.example.com" {
		t.Fatalf("gaps = %+v", gaps)
	}
	if strings.Join(gaps.Missing["idor"].Hosts, ",") != "app.example.com,shop.example.com,www.example.com" {
		t.Errorf("idor gaps = %+v", gaps.Missing["idor"])
	}
	if gaps.Missing["sqli"].Count != 4 {
		t.Errorf("sqli: a blocked attempt must still count as a gap: %+v", gaps.Missing["sqli"])
	}

	// A target the corpus does not know is explained, not reported as "0 gaps".
	text, isErr := mcpToolText(t, mcpCallTool("coverage", map[string]any{"action": "gaps", "target": "unknown.test"}))
	if isErr || !strings.Contains(text, "no live hosts are stored") {
		t.Errorf("unknown target: %s", text)
	}
	if _, isErr := mcpToolText(t, mcpCallTool("coverage", map[string]any{"action": "gaps"})); !isErr {
		t.Error("gaps without a target should be an error")
	}
	if _, isErr := mcpToolText(t, mcpCallTool("coverage", map[string]any{"action": "record"})); !isErr {
		t.Error("record without rows should be an error")
	}
}

func TestMCPFoundSecrets(t *testing.T) {
	withTestDB(t)
	const key = "AKIAIOSFODNN7EXAMPLEKEY"
	const pass = "correct-horse-battery"

	text, isErr := mcpToolText(t, mcpCallTool("found_secrets", map[string]any{
		"action": "add", "kind": "api_key", "name": "AWS key in config.js",
		"location": "https://cdn.example.com/config.js", "login": "svc-deploy", "secret": key,
	}))
	if isErr || !strings.Contains(text, "stored found secret #1") {
		t.Fatalf("add: %s", text)
	}
	if strings.Contains(text, key) {
		t.Errorf("add echoed the value: %s", text)
	}
	// The same value again is not duplicated.
	text, _ = mcpToolText(t, mcpCallTool("found_secrets", map[string]any{
		"action": "add", "kind": "api_key", "name": "again", "host": "cdn.example.com", "login": "svc-deploy", "secret": key,
	}))
	if !strings.Contains(text, "already stored as found secret #1") || strings.Contains(text, key) {
		t.Errorf("duplicate add: %s", text)
	}
	mcpToolText(t, mcpCallTool("found_secrets", map[string]any{
		"action": "add", "kind": "password", "name": "admin panel login", "host": "admin.example.com", "login": "admin", "secret": pass,
	}))
	if _, isErr := mcpToolText(t, mcpCallTool("found_secrets", map[string]any{"action": "add", "name": "no value"})); !isErr {
		t.Error("add without a secret should be an error")
	}

	// list: redacted. A key shows a 4-char prefix and its length; a password
	// shows its length only; no login either way.
	var rows []foundSecretRow
	listText := mcpToolJSON(t, "found_secrets", map[string]any{"action": "list", "target": "example.com"}, &rows)
	if len(rows) != 2 {
		t.Fatalf("list = %d rows: %s", len(rows), listText)
	}
	for _, leak := range []string{key, pass, "svc-deploy", key[:8]} {
		if strings.Contains(listText, leak) {
			t.Errorf("list leaked %q: %s", leak, listText)
		}
	}
	byKind := map[string]foundSecretRow{}
	for _, r := range rows {
		byKind[r.Kind] = r
	}
	if byKind["api_key"].Preview != "AKIA…(23 chars)" || !byKind["api_key"].HasLogin || byKind["api_key"].Host != "cdn.example.com" || byKind["api_key"].Seen != 2 {
		t.Errorf("api_key row = %+v", byKind["api_key"])
	}
	if byKind["password"].Preview != "(21 chars)" {
		t.Errorf("password preview = %q", byKind["password"].Preview)
	}

	// update records the verification and still returns no value.
	text, isErr = mcpToolText(t, mcpCallTool("found_secrets", map[string]any{
		"action": "update", "id": float64(1), "status": "valid", "access": "sts:GetCallerIdentity as deploy role", "finding_id": float64(7),
	}))
	if isErr || strings.Contains(text, key) || !strings.Contains(text, `"status": "valid"`) {
		t.Errorf("update: %s", text)
	}
	if _, isErr := mcpToolText(t, mcpCallTool("found_secrets", map[string]any{"action": "update", "id": float64(1), "status": "owned"})); !isErr {
		t.Error("update with a bad status should be an error")
	}

	// reveal returns the value, and only reveal does.
	var full db.FoundSecret
	mcpToolJSON(t, "found_secrets", map[string]any{"action": "reveal", "id": float64(1)}, &full)
	if full.Secret != key || full.Login != "svc-deploy" || full.Status != "valid" || full.FindingID != 7 {
		t.Errorf("reveal = %+v", full)
	}
	if _, isErr := mcpToolText(t, mcpCallTool("found_secrets", map[string]any{"action": "reveal", "id": float64(999)})); !isErr {
		t.Error("reveal of an unknown id should be an error")
	}

	// delete removes exactly one row.
	if text, isErr := mcpToolText(t, mcpCallTool("found_secrets", map[string]any{"action": "delete", "id": float64(2), "confirm": "2"})); isErr {
		t.Fatalf("delete: %s", text)
	}
	if _, total, _ := db.ListFoundSecrets(db.FoundSecretFilter{}); total != 1 {
		t.Errorf("after delete total = %d, want 1", total)
	}
	if _, isErr := mcpToolText(t, mcpCallTool("found_secrets", map[string]any{"action": "delete"})); !isErr {
		t.Error("delete without an id should be an error")
	}

	// The audit log records add / reveal / delete by name, never by value.
	events, err := db.ListAuditEvents(50, "mcp", "")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range events {
		seen[e.Action] = true
		if strings.Contains(e.Target+e.Detail, key) || strings.Contains(e.Target+e.Detail, pass) {
			t.Errorf("audit event carries a secret value: %+v", e)
		}
	}
	for _, want := range []string{"found_secret.add", "found_secret.reveal", "found_secret.delete"} {
		if !seen[want] {
			t.Errorf("no %s audit event (got %v)", want, seen)
		}
	}
}

// An agent often writes the value into the name or the location too. Lists and
// the audit log hide it there; reveal still shows where exactly it was.
func TestMCPFoundSecretHiddenInEveryField(t *testing.T) {
	withTestDB(t)
	const key, pin = "fixture/value+not=a-real-key", "4711"
	for _, in := range []map[string]any{
		{"kind": "token", "name": "Reset token " + key, "host": "app.example.com", "secret": key,
			"location": "https://app.example.com/reset?token=" + url.QueryEscape(key) + "&lang=en", "access": key + " opens /me", "note": "sent as X-Token: " + key},
		{"kind": "password", "name": "Door PIN " + pin, "location": "https://door47110.example.com/pin", "secret": pin, "note": "PIN=" + pin},
	} {
		in["action"] = "add"
		if text, isErr := mcpToolText(t, mcpCallTool("found_secrets", in)); isErr {
			t.Fatal(text)
		}
	}
	list := mcpToolJSON(t, "found_secrets", map[string]any{"action": "list"}, &[]foundSecretRow{})
	for _, leak := range []string{key, url.QueryEscape(key), "PIN " + pin, "PIN=" + pin} {
		if strings.Contains(list, leak) {
			t.Errorf("the list shows %q: %s", leak, list)
		}
	}
	for _, keep := range []string{"Reset token ", "https://app.example.com/reset?token=", "lang=en", " opens /me", "https://door47110.example.com/pin"} {
		if !strings.Contains(list, keep) {
			t.Errorf("the list lost %q: %s", keep, list)
		}
	}
	var full db.FoundSecret
	mcpToolJSON(t, "found_secrets", map[string]any{"action": "reveal", "id": float64(1)}, &full)
	if full.Secret != key || !strings.Contains(full.Location, url.QueryEscape(key)) {
		t.Errorf("reveal = %+v", full)
	}
	mcpCallTool("found_secrets", map[string]any{"action": "delete", "id": float64(1), "confirm": "1"})
	events, err := db.ListAuditEvents(50, "", "")
	if err != nil || len(events) != 4 {
		t.Fatalf("%d audit events, %v", len(events), err)
	}
	for _, ev := range events {
		if strings.Contains(ev.Target+ev.Detail, key) || strings.Contains(ev.Target+ev.Detail, " "+pin) {
			t.Errorf("the audit entry %s holds the value: %s", ev.Action, ev.Target)
		}
	}
}

// A list shows no value and no usable piece of one, however the text beside it
// writes the value and wherever that text was cut.
func TestMCPFoundSecretsListHidesEveryForm(t *testing.T) {
	withTestDB(t)
	odd := "Zm9v/YmFy+cX V4!" + strings.Repeat("q=", 8)
	long := "eyJ" + strings.Repeat("Qx/9", 1100)
	upper := url.QueryEscape(odd)
	lower := strings.NewReplacer("%2F", "%2f", "%2B", "%2b", "%3D", "%3d").Replace(upper)
	for name, in := range map[string]db.FoundSecret{
		"upper case":    {Secret: odd, Location: "https://a.example/f?sig=" + upper},
		"lower case":    {Secret: odd, Location: "https://b.example/f?sig=" + lower},
		"browser":       {Secret: odd, Location: "https://c.example/f?sig=" + strings.NewReplacer("+", "%20", "%21", "!").Replace(upper)},
		"cut location":  {Secret: long, Location: "https://d.example/cb#id_token=" + long},
		"cut, encoded":  {Secret: long, Location: "https://e.example/cb?t=" + strings.ToLower(url.QueryEscape("/")) + strings.ReplaceAll(url.QueryEscape(long), "%2F", "%2f")},
		"cut elsewhere": {Secret: long, Access: strings.Repeat("a", 1500) + long, Note: strings.Repeat("n", 3000) + " " + long, Location: "x"},
		"cut name":      {Secret: long, Name: "Token " + long, Location: "y"},
	} {
		if in.Name == "" {
			in.Name = name
		}
		in.Host = strings.ReplaceAll(strings.ReplaceAll(name, ",", ""), " ", "-") + ".example"
		id, _, err := db.AddFoundSecret(in)
		if err != nil {
			t.Fatal(name, err)
		}
		list, _ := mcpToolText(t, mcpCallTool("found_secrets", map[string]any{"action": "list", "target": in.Host}))
		target, err := db.GetFoundSecret(id)
		if err != nil {
			t.Fatal(err)
		}
		for _, piece := range []string{"YmFy", "qq", "q%3", "Qx/9Qx", "Qx%2f9Qx", "Qx%2F9Qx"} {
			if strings.Contains(list+foundSecretTarget(target), piece) {
				t.Errorf("%s: the list shows %q: %.400s", name, piece, list)
			}
		}
		if !strings.Contains(list, `\u003cthe value\u003e`) {
			t.Errorf("%s: nothing is hidden: %.400s", name, list)
		}
	}
	// A whole text that ends like the value begins is not cut.
	id, _, err := db.AddFoundSecret(db.FoundSecret{Name: "Stripe key", Host: "f.example", Secret: "sk_test_" + strings.Repeat("q", 12), Note: "It begins with sk_test_"})
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := db.GetFoundSecret(id); redactFoundSecret(s).Note != "It begins with sk_test_" {
		t.Errorf("note = %q", redactFoundSecret(s).Note)
	}
}

// Who edits a text starts from the masked one. What the mask stands for is kept.
func TestMCPFoundSecretEditKeepsWhatWasHidden(t *testing.T) {
	withTestDB(t)
	const mask = "<the value>"
	words := "Sign in at /admin/ as admin, the admin panel is open"
	odd := "Zm9v/YmFy+cXV4cXV4"
	long := "eyJ" + strings.Repeat("Qx/9", 900)
	for _, c := range []struct {
		name, secret, note string
		edit               func(shown string) string
		want               string
	}{
		{"a sentence more", "admin", words, func(s string) string { return s + " Tried 22 Dec." }, words + " Tried 22 Dec."},
		{"a word less", "admin", words, func(s string) string { return strings.Replace(s, "Sign in", "Log in", 1) }, strings.Replace(words, "Sign in", "Log in", 1)},
		{"encoded", odd, "GET /f?sig=" + url.QueryEscape(odd), func(s string) string { return "Works: " + s }, "Works: GET /f?sig=" + url.QueryEscape(odd)},
		{"nothing", odd, "X-Key: " + odd, func(s string) string { return s }, "X-Key: " + odd},
		{"written by hand", odd, "Send it as a header", func(string) string { return "Send " + mask + " as a header" }, "Send " + mask + " as a header"},
		{"emptied", "admin", words, func(string) string { return "" }, ""},
		{"no room for the value", long, "X-Key: " + long + strings.Repeat("n", 300), func(s string) string { return s + strings.Repeat("m", 200) },
			"X-Key: " + mask + strings.Repeat("n", 300) + strings.Repeat("m", 200)},
	} {
		id, _, err := db.AddFoundSecret(db.FoundSecret{Kind: "password", Name: "Login of admin", Host: strings.ReplaceAll(c.name, " ", "-") + ".example", Secret: c.secret, Note: c.note})
		if err != nil {
			t.Fatal(err)
		}
		s, err := db.GetFoundSecret(id)
		if err != nil {
			t.Fatal(err)
		}
		shown := redactFoundSecret(s)
		if text, isErr := mcpToolText(t, mcpCallTool("found_secrets", map[string]any{"action": "update", "id": float64(id), "note": c.edit(shown.Note), "name": shown.Name})); isErr {
			t.Errorf("%s: %s", c.name, text)
		}
		if s, _ = db.GetFoundSecret(id); s.Note != c.want || s.Name != "Login of admin" {
			t.Errorf("%s: %q is now %.200q, want %.200q", c.name, s.Name, s.Note, c.want)
		}
	}
}
