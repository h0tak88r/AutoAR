package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestRecordFactAssetAliases(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("fact asset alias", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	assets := d.Assets()
	first, err := assets.UpsertRootDomain(db.UpsertRootDomainReq{Domain: "fact-alias-one.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	second, err := assets.UpsertRootDomain(db.UpsertRootDomainReq{Domain: "fact-alias-two.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	defer assets.DeleteByIDs([]int64{first, second})
	store := d.Exploration(task.ExplorationID)
	tools := NewToolSet(store, "worker")
	check := func(t *testing.T, id int64, want []int64) {
		t.Helper()
		rows, err := d.Query("SELECT asset_id FROM exploration_anchors WHERE node_id=$1 ORDER BY asset_id", id)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var got []int64
		for rows.Next() {
			var asset int64
			if err := rows.Scan(&asset); err != nil {
				t.Fatal(err)
			}
			got = append(got, asset)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("anchors = %v, want %v", got, want)
		}
	}
	for _, tc := range []struct{ name, fields string }{
		{"canonical", fmt.Sprintf(`"asset_ids":[%d,%d,%d]`, first, second, first)},
		{"alias", fmt.Sprintf(`"tested_asset_ids":[%d,%d]`, first, second)},
		{"equal sets", fmt.Sprintf(`"asset_ids":[%d,%d],"tested_asset_ids":[%d,%d,%d]`, first, second, second, first, first)},
		{"numeric strings", fmt.Sprintf(`"tested_asset_ids":["%d","%d"]`, first, second)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := callGuardTool(t, tools.recordFact(), fmt.Sprintf(`{"summary":%q,%s}`, tc.name, tc.fields))
			if out.IsError {
				t.Fatal(out.Flatten())
			}
			id, err := strconv.ParseInt(strings.TrimPrefix(out.Flatten(), "fact recorded: "), 10, 64)
			if err != nil {
				t.Fatal(out.Flatten(), err)
			}
			check(t, id, []int64{first, second})
		})
	}
	before := tools.Writes().Facts
	for _, fields := range []string{
		fmt.Sprintf(`"asset_ids":[%d],"tested_asset_ids":[%d]`, first, second),
		fmt.Sprintf(`"asset_ids":[],"tested_asset_ids":[%d]`, first),
		fmt.Sprintf(`"tested_asset_ids":[%d,0]`, first),
		fmt.Sprintf(`"asset_ids":[%d,-1]`, first),
		`"tested_asset_ids":[null]`,
		`"tested_asset_ids":[1.5]`,
		`"tested_asset_ids":["invalid"]`,
	} {
		out := callGuardTool(t, tools.recordFact(), `{"summary":"invalid assets",`+fields+`}`)
		if !out.IsError || !strings.Contains(out.Flatten(), "asset_ids") {
			t.Fatalf("accepted %s: %q", fields, out.Flatten())
		}
	}
	if tools.Writes().Facts != before {
		t.Fatal("invalid asset lists wrote facts")
	}

	out := callGuardTool(t, tools.recordFact(), fmt.Sprintf(`{"facts":[{"summary":"batch alias","tested_asset_ids":[%d]},{"summary":"batch conflict","asset_ids":[%d],"tested_asset_ids":[%d]},{"summary":"no inherited assets"}]}`, first, first, second))
	var batch struct {
		IDs    []int64           `json:"ids"`
		Errors map[string]string `json:"errors"`
	}
	if err := json.Unmarshal([]byte(out.Flatten()), &batch); err != nil {
		t.Fatal(out.Flatten(), err)
	}
	if len(batch.IDs) != 3 || batch.IDs[0] <= 0 || batch.IDs[1] != 0 || batch.IDs[2] <= 0 || !strings.Contains(batch.Errors["1"], "same asset IDs") {
		t.Fatalf("batch: %s", out.Flatten())
	}
	check(t, batch.IDs[0], []int64{first})
	check(t, batch.IDs[2], nil)

	before = tools.Writes().Facts
	malformed := callGuardTool(t, tools.recordFact(), fmt.Sprintf(`{"facts":[{"summary":"must not be saved"},{"summary":"bad list","tested_asset_ids":%d}]}`, first))
	if !malformed.IsError || tools.Writes().Facts != before {
		t.Fatal("malformed list caused a partial write", malformed.Flatten())
	}
}

func TestRecordFactAssetAliasSchema(t *testing.T) {
	t.Parallel()
	schema := NewToolSet(nil, "").recordFact().InputSchema()
	props := schema["properties"].(map[string]any)
	// Facts-only contract: the alias lives on the items.
	if len(props) != 1 || props["facts"] == nil {
		t.Fatalf("top level must hold facts only: %v", props)
	}
	item := props["facts"].(map[string]any)["items"].(map[string]any)
	itemProps, _ := item["properties"].(map[string]any)
	for _, name := range []string{"summary", "asset_ids", "tested_asset_ids"} {
		if itemProps[name] == nil {
			t.Fatalf("batch schema missing %s", name)
		}
	}
}

func TestRecordFactRejectsMissingAssets(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("missing fact anchors", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	assets := d.Assets()
	var ids []int64
	for _, name := range []string{"missing-fact-one.example", "missing-fact-two.example", "existing-fact.example"} {
		id, err := assets.UpsertRootDomain(db.UpsertRootDomainReq{Domain: name, TaskID: task.ID})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	defer assets.DeleteByIDs(ids)
	if _, err := assets.DeleteByIDs(ids[:2]); err != nil {
		t.Fatal(err)
	}
	tools := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	var beforeFacts int
	if err := d.QueryRow("SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact'", task.ExplorationID).Scan(&beforeFacts); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"asset_ids", "tested_asset_ids"} {
		out := callGuardTool(t, tools.recordFact(), fmt.Sprintf(`{"summary":"missing anchors","%s":[%d,%d,%d]}`, field, ids[0], ids[1], ids[2]))
		if !out.IsError || !strings.Contains(out.Flatten(), "do not exist") ||
			!strings.Contains(out.Flatten(), strconv.FormatInt(ids[0], 10)) ||
			!strings.Contains(out.Flatten(), strconv.FormatInt(ids[1], 10)) ||
			strings.Contains(out.Flatten(), "23503") || strings.Contains(out.Flatten(), "foreign key") {
			t.Fatalf("missing assets did not produce an actionable error: %s", out.Flatten())
		}
	}
	var count int
	if err := d.QueryRow("SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact'", task.ExplorationID).Scan(&count); err != nil || count != beforeFacts || tools.Writes().Facts != 0 {
		t.Fatalf("failed anchors left facts: count=%d err=%v", count, err)
	}
	out := callGuardTool(t, tools.recordFact(), fmt.Sprintf(`{"facts":[{"summary":"valid","asset_ids":[%d]},{"summary":"missing","tested_asset_ids":[%d]}]}`, ids[2], ids[0]))
	var batch struct {
		IDs    []int64           `json:"ids"`
		Errors map[string]string `json:"errors"`
	}
	if err := json.Unmarshal([]byte(out.Flatten()), &batch); err != nil {
		t.Fatal(out.Flatten(), err)
	}
	if !out.IsError || len(batch.IDs) != 2 || batch.IDs[0] <= 0 || batch.IDs[1] != 0 || !strings.Contains(batch.Errors["1"], "do not exist") || tools.Writes().Facts != 1 {
		t.Fatal("missing asset batch handling:", out.Flatten())
	}
}

func TestAddIntentRejectsMissingAssets(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("missing intent anchors", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	assets := d.Assets()
	existingID, err := assets.UpsertRootDomain(db.UpsertRootDomainReq{Domain: "intent-existing.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	deletedID, err := assets.UpsertRootDomain(db.UpsertRootDomainReq{Domain: "intent-deleted.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	defer assets.DeleteByIDs([]int64{existingID, deletedID})
	if _, err := assets.DeleteByIDs([]int64{deletedID}); err != nil {
		t.Fatal(err)
	}

	tools := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	single := callGuardTool(t, tools.addIntent(), fmt.Sprintf(`{"summary":"probe missing asset","asset_ids":[%d,%d]}`, existingID, deletedID))
	if !single.IsError || !strings.Contains(single.Flatten(), "do not exist") ||
		!strings.Contains(single.Flatten(), strconv.FormatInt(deletedID, 10)) ||
		strings.Contains(single.Flatten(), "23503") || strings.Contains(single.Flatten(), "foreign key") {
		t.Fatalf("single add_intent did not produce an actionable error: %s", single.Flatten())
	}

	batchOut := callGuardTool(t, tools.addIntent(), fmt.Sprintf(`{"intents":[{"summary":"valid intent","asset_ids":[%d]},{"summary":"missing intent","asset_ids":[%d]}]}`, existingID, deletedID))
	var batch struct {
		IDs    []int64           `json:"ids"`
		Errors map[string]string `json:"errors"`
	}
	if err := json.Unmarshal([]byte(batchOut.Flatten()), &batch); err != nil {
		t.Fatal(batchOut.Flatten(), err)
	}
	if len(batch.IDs) != 2 || batch.IDs[0] <= 0 || batch.IDs[1] != 0 ||
		!strings.Contains(batch.Errors["1"], "do not exist") ||
		strings.Contains(batch.Errors["1"], "23503") || strings.Contains(batch.Errors["1"], "foreign key") {
		t.Fatalf("batch add_intent handling: %s", batchOut.Flatten())
	}
}

func TestParseIntentAssetIDs(t *testing.T) {
	t.Parallel()
	if got, err := parseIntentAssetIDs(nil); err != nil || len(got) != 0 {
		t.Fatalf("empty input = (%v, %v), want (nil, nil)", got, err)
	}
	got, err := parseIntentAssetIDs([]json.RawMessage{
		json.RawMessage(`59`),
		json.RawMessage(`"56"`),
		json.RawMessage(`59`),
		json.RawMessage(`" 57 "`),
		json.RawMessage(`"9223372036854775807"`),
		json.RawMessage(`9223372036854775807`),
	})
	if err != nil {
		t.Fatalf("valid input failed: %v", err)
	}
	if !slices.Equal(got, []int64{59, 56, 57, 9223372036854775807}) {
		t.Fatalf("parseIntentAssetIDs = %v, want [59 56 57 9223372036854775807]", got)
	}

	for _, raw := range []string{
		`"*.dropxl.com"`,
		`"foo\nbar\u0000baz"`,
		`"9223372036854775808"`,
		`9223372036854775808`,
		`"-9223372036854775809"`,
		`0`,
		`-1`,
		`1.5`,
		`null`,
		`""`,
		`{}`,
	} {
		_, err := parseIntentAssetIDs([]json.RawMessage{json.RawMessage(`56`), json.RawMessage(raw)})
		if err == nil {
			t.Fatalf("expected error for invalid asset_id %s, got nil", raw)
		}
		if !isIntentAssetAnchorError(err) {
			t.Fatalf("error %q not recognized as intent asset anchor error", err)
		}
		var invalid *invalidIntentAssetIDsError
		if !errors.As(err, &invalid) {
			t.Fatalf("expected *invalidIntentAssetIDsError for %s, got %T", raw, err)
		}
		if !strings.Contains(err.Error(), "positive integer asset ID") ||
			strings.ContainsAny(err.Error(), "\n\r\x00") {
			t.Fatalf("unexpected error for %s: %q", raw, err.Error())
		}
		if raw == `"foo\nbar\u0000baz"` && !strings.Contains(err.Error(), `got "foo bar baz"`) {
			t.Fatalf("expected control chars to be sanitized into %q, got %q", `got "foo bar baz"`, err.Error())
		}
	}
}

func TestParseIntentParentIDsAndHypothesisID(t *testing.T) {
	t.Parallel()
	parents, err := parseIntentParentIDs([]json.RawMessage{
		json.RawMessage(`10`),
		json.RawMessage(`"11"`),
		json.RawMessage(`10`),
		json.RawMessage(`"9223372036854775807"`),
	})
	if err != nil {
		t.Fatalf("valid parent_ids failed: %v", err)
	}
	if !slices.Equal(parents, []int64{10, 11, 9223372036854775807}) {
		t.Fatalf("parseIntentParentIDs = %v, want [10 11 9223372036854775807]", parents)
	}
	for _, raw := range []string{`1.5`, `0`, `-1`, `"bad"`, `null`, `""`, `"9223372036854775808"`, `9223372036854775808`} {
		if _, err := parseIntentParentIDs([]json.RawMessage{json.RawMessage(raw)}); err == nil {
			t.Fatalf("expected parent_ids error for %s, got nil", raw)
		}
	}

	for _, validHyp := range []struct {
		raw  json.RawMessage
		want int64
	}{
		{nil, 0},
		{json.RawMessage(`null`), 0},
		{json.RawMessage(`42`), 42},
		{json.RawMessage(`"42"`), 42},
		{json.RawMessage(`"9223372036854775807"`), 9223372036854775807},
	} {
		got, err := parseIntentHypothesisID(validHyp.raw)
		if err != nil || got != validHyp.want {
			t.Fatalf("parseIntentHypothesisID(%s) = (%d, %v), want (%d, nil)", string(validHyp.raw), got, err, validHyp.want)
		}
	}
	for _, badHyp := range []string{`1.5`, `0`, `-5`, `"bad"`, `""`, `true`, `{}`, `"9223372036854775808"`, `9223372036854775808`} {
		if _, err := parseIntentHypothesisID(json.RawMessage(badHyp)); err == nil {
			t.Fatalf("expected hypothesis_id error for %s, got nil", badHyp)
		}
	}
}

func TestAddIntentStrictValidationUnderRawInput(t *testing.T) {
	t.Parallel()
	// Non-nil ExplorationStore passes needExploration; every invalid payload
	// below must be rejected by add_intent input validation before touching DB.
	tools := NewToolSet(&db.ExplorationStore{}, "planner")

	for _, tc := range []struct {
		name string
		in   string
		want string
	}{
		{"null input", `null`, "invalid add_intent input"},
		{"malformed json", `{bad`, "invalid add_intent input"},
		{"wrong priority type", `{"summary":"check","priority":"bad"}`, "invalid add_intent input"},
		{"wrong wait_for_lease type", `{"summary":"check","wait_for_lease":"yes"}`, "invalid add_intent input"},
		{"float parent_id", `{"summary":"check","parent_ids":[1.5]}`, "parent_ids[0]"},
		{"zero parent_id", `{"summary":"check","parent_ids":[0]}`, "parent_ids[0]"},
		{"null parent_id", `{"summary":"check","parent_ids":[null]}`, "parent_ids[0]"},
		{"string parent_id", `{"summary":"check","parent_ids":["bad"]}`, "parent_ids[0]"},
		{"overflow parent_id", `{"summary":"check","parent_ids":["9223372036854775808"]}`, "parent_ids[0]"},
		{"float hypothesis_id", `{"summary":"check","hypothesis_id":1.5}`, "hypothesis_id"},
		{"string hypothesis_id", `{"summary":"check","hypothesis_id":"bad"}`, "hypothesis_id"},
		{"zero hypothesis_id", `{"summary":"check","hypothesis_id":0}`, "hypothesis_id"},
		{"overflow hypothesis_id", `{"summary":"check","hypothesis_id":"9223372036854775808"}`, "hypothesis_id"},
		{"overflow asset_id string", `{"summary":"check","asset_ids":["9223372036854775808"]}`, "positive integer asset ID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := callGuardTool(t, tools.addIntent(), tc.in)
			if !res.IsError || !strings.Contains(res.Flatten(), tc.want) {
				t.Fatalf("%s: got isError=%v text=%q, want substring %q", tc.name, res.IsError, res.Flatten(), tc.want)
			}
		})
	}
}

func TestFormatValidTaskAssetsHint(t *testing.T) {
	t.Parallel()
	empty := formatValidTaskAssetsHint(nil, false)
	if !strings.Contains(empty, "no registered assets") || !strings.Contains(empty, "insert_assets") {
		t.Fatalf("unexpected empty hint: %q", empty)
	}

	port := 8443
	hint := formatValidTaskAssetsHint([]*db.Asset{
		{ID: 59, Type: "subdomain", Domain: "api.swapcard.com"},
		{ID: 56, Type: "service", Domain: "api.swapcard.com", Port: &port},
		{ID: 57, Type: "root_domain", Domain: "swapcard.com"},
	}, false)
	want := "valid assets in this task: [#56 service api.swapcard.com:8443, #57 root_domain swapcard.com, #59 subdomain api.swapcard.com]"
	if hint != want {
		t.Fatalf("hint = %q, want %q", hint, want)
	}

	// Deterministic bound at intentAssetHintLimit + control-char/byte-size sanitization.
	many := make([]*db.Asset, 0, 15)
	for i := int64(20); i >= 6; i-- {
		many = append(many, &db.Asset{
			ID:     i,
			Type:   "endpoint",
			URL:    fmt.Sprintf("https://host%d.example.test/\r\n\x00%s", i, strings.Repeat("a", 150)),
			Domain: fmt.Sprintf("host%d.example.test", i),
		})
	}
	bounded := formatValidTaskAssetsHint(many, false)
	if len(bounded) > intentAssetHintByteCap {
		t.Fatalf("bounded hint length %d exceeds cap %d: %q", len(bounded), intentAssetHintByteCap, bounded)
	}
	if strings.ContainsAny(bounded, "\r\n\x00\t") {
		t.Fatalf("bounded hint leaked control characters: %q", bounded)
	}
	if !strings.Contains(bounded, "use list_assets to search others") || !strings.Contains(bounded, "#6 endpoint ") {
		t.Fatalf("bounded hint missing sorted prefix or overflow guidance: %q", bounded)
	}

	allBlockedPartial := formatFetchedTaskAssetsHint(nil, true, false)
	if !strings.Contains(allBlockedPartial, "blocked by intercept rules") ||
		!strings.Contains(allBlockedPartial, "list_assets") ||
		strings.Contains(allBlockedPartial, "no registered assets") {
		t.Fatalf("all-blocked partial hint = %q", allBlockedPartial)
	}
	allBlockedFull := formatFetchedTaskAssetsHint(nil, true, true)
	if allBlockedFull != "use list_assets to search valid assets in this task" {
		t.Fatalf("all-blocked full hint = %q", allBlockedFull)
	}
	trulyEmpty := formatFetchedTaskAssetsHint(nil, false, false)
	if !strings.Contains(trulyEmpty, "no registered assets") {
		t.Fatalf("truly empty hint = %q", trulyEmpty)
	}
}

func TestAddIntentAcceptsRawInputAndJSONKeyOrder(t *testing.T) {
	t.Parallel()
	tool := NewToolSet(nil, "planner").addIntent()
	raw, ok := tool.(interface{ AcceptsRawInput() bool })
	if !ok || !raw.AcceptsRawInput() {
		t.Fatal("add_intent must accept raw input so non-integer asset_ids reach the actionable validator")
	}

	out := map[string]any{
		"ids":                   []int64{0, 0},
		"errors":                map[string]string{"0": "asset IDs do not exist: [1]", "1": "asset IDs do not exist: [2]"},
		"available_task_assets": "valid assets in this task: [#56 service api.swapcard.com]",
	}
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	idxAvail := strings.Index(s, `"available_task_assets"`)
	idxErrs := strings.Index(s, `"errors"`)
	if idxAvail < 0 || idxErrs < 0 || idxAvail >= idxErrs {
		t.Fatalf("expected available_task_assets before errors for truncation safety, got %s", s)
	}
}

func TestAddIntentMissingAndInvalidAssetsHintScopeIsolation(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	taskA, err := d.CreateTask("hint task A", "test scope A", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(taskA.ID)

	taskB, err := d.CreateTask("hint task B", "test scope B", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(taskB.ID)

	taskEmpty, err := d.CreateTask("hint task empty", "no assets yet", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(taskEmpty.ID)

	taskNoScope, err := d.CreateTask("hint task no scope", "attached only", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(taskNoScope.ID)

	assets := d.Assets()
	if _, err := assets.AddOperatorScope(taskA.ID, "root_domain", "scoped-a.example", "operator test scope"); err != nil {
		t.Fatal(err)
	}
	if _, err := assets.AddOperatorScope(taskB.ID, "root_domain", "scoped-b.example", "operator test scope"); err != nil {
		t.Fatal(err)
	}
	if _, err := assets.CreateTaskInterceptRule(taskA.ID, "block", "exact_domain", "blocked.scoped-a.example", "out of scope", true); err != nil {
		t.Fatal(err)
	}

	var createdIDs []int64
	defer func() {
		if len(createdIDs) > 0 {
			_, _ = assets.DeleteByIDs(createdIDs)
		}
	}()
	mustRoot := func(domain string, taskID int64) int64 {
		id, err := assets.UpsertRootDomain(db.UpsertRootDomainReq{Domain: domain, TaskID: taskID})
		if err != nil {
			t.Fatal(err)
		}
		createdIDs = append(createdIDs, id)
		return id
	}
	mustSub := func(domain string, taskID int64) int64 {
		id, err := assets.UpsertSubdomain(db.UpsertSubdomainReq{Domain: domain, TaskID: taskID})
		if err != nil {
			t.Fatal(err)
		}
		createdIDs = append(createdIDs, id)
		return id
	}

	rootA := mustRoot("scoped-a.example", taskA.ID)
	subA := mustSub("api.scoped-a.example", taskA.ID)
	blockedA := mustSub("blocked.scoped-a.example", taskA.ID)
	unapprovedA := mustRoot("unapproved-outside.example", taskA.ID)
	rootB := mustRoot("scoped-b.example", taskB.ID)
	rootNoScope := mustRoot("attached-only.example", taskNoScope.ID)
	deletedID := mustRoot("deleted-anchor.example", taskA.ID)
	if _, err := assets.DeleteByIDs([]int64{deletedID}); err != nil {
		t.Fatal(err)
	}

	toolsA := NewToolSet(d.Exploration(taskA.ExplorationID), "planner")
	toolsA.SetAssetStore(assets, d.Companies())
	toolsA.SetTaskID(taskA.ID)

	// 1. Single missing asset ID includes Task A's valid scoped assets only.
	singleMissing := callGuardTool(t, toolsA.addIntent(), fmt.Sprintf(`{"summary":"probe fabricated","asset_ids":[%d]}`, deletedID))
	singleText := singleMissing.Flatten()
	if !singleMissing.IsError ||
		!strings.Contains(singleText, "asset IDs do not exist") ||
		!strings.Contains(singleText, fmt.Sprintf("#%d root_domain scoped-a.example", rootA)) ||
		!strings.Contains(singleText, fmt.Sprintf("#%d subdomain api.scoped-a.example", subA)) {
		t.Fatalf("single missing error missing task A hint: %s", singleText)
	}
	for _, forbidden := range []string{
		fmt.Sprintf("#%d", blockedA), "blocked.scoped-a.example",
		fmt.Sprintf("#%d", unapprovedA), "unapproved-outside.example",
		fmt.Sprintf("#%d", rootB), "scoped-b.example",
		fmt.Sprintf("#%d", rootNoScope), "attached-only.example",
	} {
		if strings.Contains(singleText, forbidden) {
			t.Fatalf("single missing error leaked forbidden asset %q: %s", forbidden, singleText)
		}
	}

	// 2. Single non-integer / wildcard asset_id is rejected with valid Task A assets.
	for _, bad := range []string{`["*.dropxl.com"]`, `[0]`, `[-1]`} {
		res := callGuardTool(t, toolsA.addIntent(), fmt.Sprintf(`{"summary":"probe wildcard","asset_ids":%s}`, bad))
		txt := res.Flatten()
		if !res.IsError ||
			!strings.Contains(txt, "positive integer asset ID") ||
			!strings.Contains(txt, fmt.Sprintf("#%d root_domain scoped-a.example", rootA)) {
			t.Fatalf("invalid asset_ids %s did not return enriched error: %s", bad, txt)
		}
	}

	// 3. Batch mode emits available_task_assets ONCE at the top level before errors.
	batchOut := callGuardTool(t, toolsA.addIntent(), fmt.Sprintf(`{"intents":[
		{"summary":"valid intent","asset_ids":[%d]},
		{"summary":"missing 1","asset_ids":[%d]},
		{"summary":"missing 2","asset_ids":[%d]},
		{"summary":"wildcard","asset_ids":["*.dropxl.com"]}
	]}`, subA, deletedID, deletedID))
	rawBatch := batchOut.Flatten()
	if strings.Count(rawBatch, "valid assets in this task:") != 1 {
		t.Fatalf("batch output should list valid assets once, got: %s", rawBatch)
	}
	if strings.Index(rawBatch, `"available_task_assets"`) >= strings.Index(rawBatch, `"errors"`) {
		t.Fatalf("available_task_assets must sort before errors: %s", rawBatch)
	}
	var parsed struct {
		Available string            `json:"available_task_assets"`
		IDs       []int64           `json:"ids"`
		Errors    map[string]string `json:"errors"`
	}
	if err := json.Unmarshal([]byte(rawBatch), &parsed); err != nil {
		t.Fatal(rawBatch, err)
	}
	if len(parsed.IDs) != 4 || parsed.IDs[0] <= 0 || parsed.IDs[1] != 0 || parsed.IDs[2] != 0 || parsed.IDs[3] != 0 {
		t.Fatalf("unexpected batch ids: %+v", parsed)
	}
	if !strings.Contains(parsed.Errors["1"], "asset IDs do not exist") ||
		!strings.Contains(parsed.Errors["3"], "positive integer asset ID") ||
		!strings.Contains(parsed.Available, fmt.Sprintf("#%d subdomain api.scoped-a.example", subA)) {
		t.Fatalf("unexpected batch payload: %+v", parsed)
	}

	// 4. Empty task gets explicit no-assets guidance and leaks nothing from other tasks.
	toolsEmpty := NewToolSet(d.Exploration(taskEmpty.ExplorationID), "planner")
	toolsEmpty.SetAssetStore(assets, d.Companies())
	toolsEmpty.SetTaskID(taskEmpty.ID)
	emptyRes := callGuardTool(t, toolsEmpty.addIntent(), fmt.Sprintf(`{"summary":"recon","asset_ids":[%d]}`, deletedID))
	emptyText := emptyRes.Flatten()
	if !emptyRes.IsError || !strings.Contains(emptyText, "no registered assets") ||
		strings.Contains(emptyText, "scoped-a.example") || strings.Contains(emptyText, "scoped-b.example") {
		t.Fatalf("unexpected empty-task error: %s", emptyText)
	}

	// 5. Task without approved scope falls back strictly to QueryByTask (no cross-task leak).
	toolsNoScope := NewToolSet(d.Exploration(taskNoScope.ExplorationID), "planner")
	toolsNoScope.SetAssetStore(assets, d.Companies())
	toolsNoScope.SetTaskID(taskNoScope.ID)
	noScopeRes := callGuardTool(t, toolsNoScope.addIntent(), fmt.Sprintf(`{"summary":"recon","asset_ids":[%d]}`, deletedID))
	noScopeText := noScopeRes.Flatten()
	if !noScopeRes.IsError ||
		!strings.Contains(noScopeText, fmt.Sprintf("#%d root_domain attached-only.example", rootNoScope)) ||
		strings.Contains(noScopeText, "scoped-a.example") || strings.Contains(noScopeText, "scoped-b.example") {
		t.Fatalf("unexpected no-scope-task error: %s", noScopeText)
	}

	// 6. Unknown taskID (0) must never query global unscoped assets.
	toolsZero := NewToolSet(d.Exploration(taskA.ExplorationID), "planner")
	toolsZero.SetAssetStore(assets, d.Companies())
	zeroRes := callGuardTool(t, toolsZero.addIntent(), fmt.Sprintf(`{"summary":"recon","asset_ids":[%d]}`, deletedID))
	zeroText := zeroRes.Flatten()
	if !zeroRes.IsError || !strings.Contains(zeroText, "asset IDs do not exist") ||
		strings.Contains(zeroText, "scoped-a.example") || strings.Contains(zeroText, "scoped-b.example") {
		t.Fatalf("taskID=0 leaked assets: %s", zeroText)
	}

	// 7. Task where every registered in-scope asset is blocked must not falsely
	// claim the task has no registered assets, and must not leak blocked IDs.
	taskAllBlocked, err := d.CreateTask("hint task all blocked", "all assets blocked", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(taskAllBlocked.ID)
	if _, err := assets.AddOperatorScope(taskAllBlocked.ID, "root_domain", "all-blocked.example", "operator test scope"); err != nil {
		t.Fatal(err)
	}
	if _, err := assets.CreateTaskInterceptRule(taskAllBlocked.ID, "block", "domain_suffix", "all-blocked.example", "out of scope", true); err != nil {
		t.Fatal(err)
	}
	blocked1 := mustRoot("all-blocked.example", taskAllBlocked.ID)
	blocked2 := mustSub("api.all-blocked.example", taskAllBlocked.ID)
	toolsBlocked := NewToolSet(d.Exploration(taskAllBlocked.ExplorationID), "planner")
	toolsBlocked.SetAssetStore(assets, d.Companies())
	toolsBlocked.SetTaskID(taskAllBlocked.ID)
	blockedRes := callGuardTool(t, toolsBlocked.addIntent(), fmt.Sprintf(`{"summary":"recon","asset_ids":[%d]}`, deletedID))
	blockedText := blockedRes.Flatten()
	if !blockedRes.IsError ||
		!strings.Contains(blockedText, "blocked by intercept rules") ||
		!strings.Contains(blockedText, "list_assets") ||
		strings.Contains(blockedText, "no registered assets") {
		t.Fatalf("all-blocked task returned misleading hint: %s", blockedText)
	}
	for _, forbidden := range []string{
		fmt.Sprintf("#%d", blocked1), fmt.Sprintf("#%d", blocked2), "all-blocked.example",
	} {
		if strings.Contains(blockedText, forbidden) {
			t.Fatalf("all-blocked hint leaked blocked asset %q: %s", forbidden, blockedText)
		}
	}
}
