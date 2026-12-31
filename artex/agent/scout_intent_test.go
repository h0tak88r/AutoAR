package agent

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestScoutIntent(t *testing.T) {
	t.Parallel()
	node := func(origin string, payload map[string]any) *db.Node {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		return &db.Node{Origin: origin, Payload: raw}
	}
	for _, summary := range []string{
		"Enumerate the routes of http://shop.example/ with the common wordlist",
		"Perform initial reconnaissance of admin.example.com: technologies, headers and robots.txt",
		"Run a port scan of 10.0.0.5",
		"Map the attack surface of http://login.example:8080/",
		"Subdomain enumeration for example.com",
		"[recon] Fingerprint the web server and its versions",
		"Crawl the public pages and collect the JavaScript files",
		"Identify the open ports and services of 10.0.0.0/28",
		"Enumerate routes on https://shop.example/ and GET /cart",
		"Enumerate routes on https://graphql.example/",
		"Enumerate routes on https://mcp.example/",
		"Perform initial reconnaissance of graphql.example: headers and robots.txt",
		"Enumerate routes on `https://admin.example`",
	} {
		if !ScoutIntent(node("planner", map[string]any{"summary": summary, "asset_ids": []int{4}})) {
			t.Errorf("not taken as reconnaissance: %q", summary)
		}
	}
	for _, summary := range []string{
		"",
		"Complete the task goal: get the flag",
		"Look at the shop",
		"Exploit the SQL injection in /search",
		"Enumerate the routes, then exploit what is open",
		"Enumerate user ids on /api/orders to read other accounts",
		"Enumerate valid usernames through the password reset",
		"Discover hidden parameters and test them for SSRF",
		"Map the upload form and try a webshell",
		"Fingerprint the version and verify CVE-2021-41773",
		"Confirm the finding on /admin",
		"Use the credentials that recon found to log in",
		"Continue the chain from the leaked token to a shell",
		"Map the admin panel after login",
		"Crawl http://shop.example/admin with the session of alice",
		"Enumerate the GraphQL schema by introspection",
		"Race the coupon route",
		"Reproduce the finding from a clean state",
		"Brute-force the directory listing",
		"Enumerate routes on https://shop.example/ and sign up",
		"Enumerate routes on https://shop.example/ and sign-up",
		"Enumerate routes on https://shop.example/ and signup",
		"Enumerate routes on https://shop.example/ and log out",
		"Enumerate routes on https://shop.example/ and log-out",
		"Enumerate routes on https://shop.example/ and logout",
		"Enumerate routes on https://shop.example/ and sign out",
		"Enumerate routes on https://shop.example/ and run exploit.py",
		"Enumerate routes on https://shop.example/ and run exploit.pl",
		"Enumerate routes on admin.example.com and run exploit.py",
		"Enumerate routes and run exploit.py",
		"Crawl https://shop.example/login.php",
		"Enumerate routes on https://shop.example/ and POST /cart to add an item",
		"Enumerate routes on https://shop.example/ and PUT /items/1",
		"Enumerate routes on https://shop.example/ and PATCH /settings",
		"Enumerate routes on https://shop.example/ and send a POST request",
		"Crawl http://user:secretpass@shop.example/",
		"Enumerate routes on https://alice@shop.example/",
		"Enumerate routes on https://shop.example/graphql",
		"Enumerate routes on https://shop.example\u2014exploit",
	} {
		if ScoutIntent(node("planner", map[string]any{"summary": summary})) {
			t.Errorf("taken as reconnaissance: %q", summary)
		}
	}
	const recon = "Enumerate the routes of http://shop.example/"
	for _, origin := range []string{"", "human", "seed", db.OriginTournament, "work#1"} {
		if ScoutIntent(node(origin, map[string]any{"summary": recon})) {
			t.Errorf("origin %q taken as reconnaissance", origin)
		}
	}
	if !ScoutIntent(node("planner", map[string]any{"summary": recon, "capability_shadow_warning": "intent declares no capability gains (shadow capability ledger #613)"})) {
		t.Error("plain reconnaissance with capability_shadow_warning was not taken as reconnaissance")
	}
	for _, excluded := range []string{
		"Enumerate routes on https://shop.example/ and sign up",
		"Enumerate routes on https://shop.example/ and log out",
		"Enumerate routes on https://shop.example/ and run exploit.py",
	} {
		if ScoutIntent(node("planner", map[string]any{"summary": excluded, "capability_shadow_warning": "intent declares no capability gains (shadow capability ledger #613)"})) {
			t.Errorf("excluded summary with capability_shadow_warning taken as reconnaissance: %q", excluded)
		}
	}
	for _, key := range scoutPayloadKeys {
		if ScoutIntent(node("planner", map[string]any{"summary": recon, key: []any{"x"}})) {
			t.Errorf("an intent with %s taken as reconnaissance", key)
		}
	}
	if ScoutIntent(node("planner", map[string]any{"summary": recon, "vuln_class": "xss"})) {
		t.Error("an intent with a vulnerability class taken as reconnaissance")
	}
	if ScoutIntent(node("planner", map[string]any{"summary": "Enumerate routes on https://graphql.example/", "vector": "graphql"})) {
		t.Error("an intent with explicit payload vector=graphql taken as reconnaissance")
	}
	if ScoutIntent(nil) || ScoutIntent(&db.Node{Origin: "planner", Payload: []byte("x")}) {
		t.Error("an unreadable intent taken as reconnaissance")
	}
}

func TestScoutIntentViaAddIntent(t *testing.T) {
	ts := guardTaskStore(t)
	tsx := NewToolSet(ts, "planner")
	ResetCapabilityStrictMode()
	t.Cleanup(ResetCapabilityStrictMode)
	SetCapabilityStrictMode(false)

	createIntent := func(input string) *db.Node {
		t.Helper()
		res := callGuardTool(t, tsx.addIntent(), input)
		if res.IsError {
			t.Fatalf("add_intent(%s) failed: %s", input, res.Flatten())
		}
		text := strings.TrimSpace(res.Flatten())
		idStr, ok := strings.CutPrefix(text, "intent created: ")
		if !ok {
			t.Fatalf("unexpected add_intent output: %q", text)
		}
		id, err := strconv.ParseInt(strings.TrimSpace(idStr), 10, 64)
		if err != nil || id <= 0 {
			t.Fatalf("parse intent id from %q: %v", text, err)
		}
		n, err := ts.GetNode(id)
		if err != nil || n == nil {
			t.Fatalf("GetNode(%d): %v", id, err)
		}
		return n
	}

	// Plain recon intent created via add_intent gets capability_shadow_warning in shadow mode
	// and must still qualify for the scout profile.
	plainNode := createIntent(`{"summary":"Enumerate the routes of http://shop.example/"}`)
	var plainPayload map[string]any
	if err := json.Unmarshal(plainNode.Payload, &plainPayload); err != nil {
		t.Fatalf("unmarshal plain payload: %v", err)
	}
	if warn, _ := plainPayload["capability_shadow_warning"].(string); warn == "" {
		t.Fatalf("expected capability_shadow_warning in shadow mode payload, got %v", plainPayload)
	}
	if !ScoutIntent(plainNode) {
		t.Fatalf("plain recon intent created via add_intent did not qualify for ScoutIntent: %s", string(plainNode.Payload))
	}

	// Recon-worded intent tied to a hypothesis must persist hypothesis_id and stay on normal profile.
	hypRes := callGuardTool(t, tsx.upsertHypothesis(), `{
		"hypothesis":"Hidden admin endpoints exist under /api",
		"direction":"Enumerate the routes of http://shop.example/api",
		"status":"open"
	}`)
	if hypRes.IsError {
		t.Fatalf("upsert_hypothesis failed: %s", hypRes.Flatten())
	}
	var hyp struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(hypRes.Flatten()), &hyp); err != nil || hyp.ID <= 0 {
		t.Fatalf("parse hypothesis id: %v (%s)", err, hypRes.Flatten())
	}

	hypNode := createIntent(fmt.Sprintf(`{"summary":"Enumerate the routes of http://shop.example/api","hypothesis_id":%d}`, hyp.ID))
	var hypPayload map[string]any
	if err := json.Unmarshal(hypNode.Payload, &hypPayload); err != nil {
		t.Fatalf("unmarshal hypothesis intent payload: %v", err)
	}
	if gotID := extractIntentHypothesisID(hypPayload); gotID != hyp.ID {
		t.Fatalf("persisted hypothesis_id = %d, want %d (payload: %s)", gotID, hyp.ID, string(hypNode.Payload))
	}
	if ScoutIntent(hypNode) {
		t.Fatalf("intent with hypothesis_id created via add_intent must not qualify for ScoutIntent: %s", string(hypNode.Payload))
	}

	// Recon-worded intent with consumes must remain excluded from ScoutIntent.
	consumesNode := createIntent(`{"summary":"Enumerate the routes of http://shop.example/internal","consumes":[{"verb":"read","object":"internal"}]}`)
	if ScoutIntent(consumesNode) {
		t.Fatalf("intent with consumes created via add_intent must not qualify for ScoutIntent: %s", string(consumesNode.Payload))
	}
}
