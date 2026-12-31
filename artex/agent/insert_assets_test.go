package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// testDB opens a DB connection, skipping if PG is unavailable.
func testDB(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	return d
}

// callInsertAssets calls the insert_assets tool with the given payload.
func callInsertAssets(t *testing.T, ts *ToolSet, payload any) map[string]any {
	t.Helper()
	raw, _ := json.Marshal(payload)
	tool := ts.insertAssets()
	res, err := tool.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("insertAssets Call error: %v", err)
	}
	text := res.Flatten()
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("unmarshal result: %v\nraw: %s", err, text)
	}
	return out
}

// =====================================================================
// TestInsertAssetsSubdomainSideEffects
// subdomain insert → auto-creates root_domain + IP assets, IP binds the domain
// =====================================================================
func TestInsertAssetsSubdomainSideEffects(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	defer d.Exec(`DELETE FROM assets WHERE domain IN ('ia-sub.sideeffect-test.com','sideeffect-test.com') OR ip='7.8.9.10'`)

	out := callInsertAssets(t, ts, map[string]any{
		"assets": []any{
			map[string]any{
				"type":         "subdomain",
				"domain":       "ia-sub.sideeffect-test.com",
				"record_type":  "A",
				"record_value": []string{"7.8.9.10"},
			},
		},
		"task_id": 999,
	})

	// no errors
	if errs, _ := out["errors"].([]any); len(errs) > 0 {
		t.Errorf("unexpected errors: %v", errs)
	}
	results, _ := out["results"].([]any)
	if len(results) == 0 {
		t.Fatal("no results returned")
	}

	// root_domain should exist
	var rootCnt int
	d.QueryRow(`SELECT COUNT(*) FROM assets WHERE type='root_domain' AND domain='sideeffect-test.com'`).Scan(&rootCnt)
	if rootCnt != 1 {
		t.Errorf("side-effect: root_domain not created, got %d", rootCnt)
	}

	// IP asset should exist with bound_domains containing our subdomain
	var ipID int64
	var boundDomains []byte
	d.QueryRow(`SELECT id, array_to_json(bound_domains)::text FROM assets WHERE type='ip' AND ip='7.8.9.10'`).Scan(&ipID, &boundDomains)
	if ipID == 0 {
		t.Error("side-effect: IP asset not created")
	}
	var domains []string
	json.Unmarshal(boundDomains, &domains)
	found := false
	for _, d := range domains {
		if d == "ia-sub.sideeffect-test.com" {
			found = true
		}
	}
	if !found {
		t.Errorf("side-effect: bound_domains should contain subdomain, got %v", domains)
	}

	// record_value stored as array
	var rvRaw []byte
	d.QueryRow(`SELECT array_to_json(record_value)::text FROM assets WHERE type='subdomain' AND domain='ia-sub.sideeffect-test.com'`).Scan(&rvRaw)
	var rv []string
	json.Unmarshal(rvRaw, &rv)
	if len(rv) == 0 || rv[0] != "7.8.9.10" {
		t.Errorf("record_value stored incorrectly: %v", rv)
	}
}

// =====================================================================
// TestInsertAssetsMultiIPSubdomain
// subdomain with multiple IPs: all IPs go into record_value[], each gets its own IP asset
// =====================================================================
func TestInsertAssetsMultiIPSubdomain(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	defer d.Exec(`DELETE FROM assets WHERE domain IN ('multi.multiip-test.io','multiip-test.io') OR ip IN ('1.1.1.1','2.2.2.2')`)

	out := callInsertAssets(t, ts, map[string]any{
		"assets": []any{
			map[string]any{
				"type":         "subdomain",
				"domain":       "multi.multiip-test.io",
				"record_type":  "A",
				"record_value": []string{"1.1.1.1", "2.2.2.2"},
			},
		},
	})

	if errs, _ := out["errors"].([]any); len(errs) > 0 {
		t.Errorf("unexpected errors: %v", errs)
	}

	// Both IPs should have IP assets
	var ip1Cnt, ip2Cnt int
	d.QueryRow(`SELECT COUNT(*) FROM assets WHERE type='ip' AND ip='1.1.1.1'`).Scan(&ip1Cnt)
	d.QueryRow(`SELECT COUNT(*) FROM assets WHERE type='ip' AND ip='2.2.2.2'`).Scan(&ip2Cnt)
	if ip1Cnt != 1 {
		t.Error("IP 1.1.1.1 asset not created")
	}
	if ip2Cnt != 1 {
		t.Error("IP 2.2.2.2 asset not created")
	}

	// record_value should contain both IPs
	var rvRaw []byte
	d.QueryRow(`SELECT array_to_json(record_value)::text FROM assets WHERE type='subdomain' AND domain='multi.multiip-test.io'`).Scan(&rvRaw)
	var rv []string
	json.Unmarshal(rvRaw, &rv)
	if len(rv) != 2 {
		t.Errorf("record_value: want 2 IPs, got %v", rv)
	}
}

// =====================================================================
// TestInsertAssetsHTTPServiceTechnologies
// HTTP service insert: technologies are stored and readable back; when an IP is present, the domain and port are written to the IP asset
// =====================================================================
func TestInsertAssetsHTTPServiceTechnologies(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	defer d.Exec(`DELETE FROM assets WHERE url='https://tech-test.example.com' OR domain IN ('tech-test.example.com','example.com') OR ip='3.4.5.6'`)

	out := callInsertAssets(t, ts, map[string]any{
		"assets": []any{
			map[string]any{
				"type":         "service",
				"url":          "https://tech-test.example.com",
				"service_ip":   "3.4.5.6",
				"technologies": []string{"Nginx", "Vue.js", "Cloudflare"},
				"status_code":  200,
				"page_title":   "Tech Test Site",
			},
		},
		"task_id": 888,
	})

	if errs, _ := out["errors"].([]any); len(errs) > 0 {
		t.Errorf("unexpected errors: %v", errs)
	}

	// technologies should be stored
	var techCnt int
	d.QueryRow(`SELECT array_length(technologies,1) FROM assets WHERE url='https://tech-test.example.com'`).Scan(&techCnt)
	if techCnt != 3 {
		t.Errorf("technologies: want 3, got %d", techCnt)
	}

	// QueryByType should return technologies correctly (verifies array_to_json scan)
	assets, err := d.Assets().QueryByType("service", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	var found *db.Asset
	for _, a := range assets {
		if a.URL == "https://tech-test.example.com" {
			found = a
			break
		}
	}
	if found == nil {
		t.Fatal("service not found via QueryByType")
	}
	if len(found.Technologies) != 3 {
		t.Errorf("QueryByType: technologies roundtrip failed, got %v", found.Technologies)
	}

	// side effect: IP asset should exist with bound_domains containing the service domain
	var ipID int64
	var bdRaw []byte
	var portCnt int
	d.QueryRow(`SELECT id, array_to_json(bound_domains)::text FROM assets WHERE type='ip' AND ip='3.4.5.6'`).Scan(&ipID, &bdRaw)
	if ipID == 0 {
		t.Error("side-effect: IP asset not created for HTTP service IP")
	}
	var bd []string
	json.Unmarshal(bdRaw, &bd)
	hasDomain := false
	for _, dom := range bd {
		if dom == "tech-test.example.com" {
			hasDomain = true
		}
	}
	if !hasDomain {
		t.Errorf("side-effect: IP bound_domains missing service domain, got %v", bd)
	}

	// side effect: IP open_ports should contain port 443
	d.QueryRow(`SELECT cardinality(open_ports) FROM assets WHERE type='ip' AND ip='3.4.5.6'`).Scan(&portCnt)
	if portCnt == 0 {
		t.Error("side-effect: IP open_ports not set for HTTP service")
	}
}

// =====================================================================
// TestInsertAssetsOtherService
// non-HTTP service: c_segment is auto-generated, and the IP asset gets open_ports and bound_domains
// =====================================================================
func TestInsertAssetsOtherService(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	defer d.Exec(`DELETE FROM assets WHERE
		(type='service' AND ip='10.20.30.40') OR
		(type='ip' AND ip='10.20.30.40') OR
		domain IN ('db.othersvc-test.com','othersvc-test.com')`)

	out := callInsertAssets(t, ts, map[string]any{
		"assets": []any{
			map[string]any{
				"type":         "service",
				"ip":           "10.20.30.40",
				"domain":       "db.othersvc-test.com",
				"port":         3306,
				"service_name": "mysql",
			},
		},
	})

	if errs, _ := out["errors"].([]any); len(errs) > 0 {
		t.Errorf("unexpected errors: %v", errs)
	}

	// c_segment should be auto-set on the service
	var cseg *string
	d.QueryRow(`SELECT c_segment::text FROM assets WHERE type='service' AND ip='10.20.30.40'`).Scan(&cseg)
	if cseg == nil || *cseg != "10.20.30.0/24" {
		t.Errorf("c_segment: want 10.20.30.0/24, got %v", cseg)
	}

	// IP side-effect: port 3306 in open_ports
	var portCnt int
	d.QueryRow(`SELECT cardinality(open_ports) FROM assets WHERE type='ip' AND ip='10.20.30.40'`).Scan(&portCnt)
	if portCnt == 0 {
		t.Error("side-effect: IP open_ports should contain port 3306")
	}

	// IP side-effect: bound_domains contains the service domain
	var bdRaw []byte
	d.QueryRow(`SELECT array_to_json(bound_domains)::text FROM assets WHERE type='ip' AND ip='10.20.30.40'`).Scan(&bdRaw)
	var bd []string
	json.Unmarshal(bdRaw, &bd)
	hasDomain := false
	for _, dom := range bd {
		if dom == "db.othersvc-test.com" {
			hasDomain = true
		}
	}
	if !hasDomain {
		t.Errorf("side-effect: IP bound_domains missing service domain, got %v", bd)
	}
}

// =====================================================================
// TestInsertAssetsMixedBatch
// mixed batch insert: multiple types in one call
// =====================================================================
func TestInsertAssetsMixedBatch(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	defer d.Exec(`DELETE FROM assets WHERE
		domain IN ('batch-sub.batch-test.org','batch-test.org') OR
		ip='55.66.77.88' OR
		url='https://batch-test.org/api' OR
		(type='endpoint' AND url='https://batch-test.org/api/users')`)

	out := callInsertAssets(t, ts, map[string]any{
		"assets": []any{
			// root_domain
			map[string]any{"type": "root_domain", "domain": "batch-test.org"},
			// subdomain with A record
			map[string]any{"type": "subdomain", "domain": "batch-sub.batch-test.org", "record_type": "A", "record_value": []string{"55.66.77.88"}},
			// HTTP service
			map[string]any{"type": "service", "url": "https://batch-test.org/api", "technologies": []string{"Go", "PostgreSQL"}, "status_code": 200},
			// endpoint
			map[string]any{"type": "endpoint", "url": "https://batch-test.org/api/users", "method": "GET"},
		},
		"task_id": 777,
	})

	if errs, _ := out["errors"].([]any); len(errs) > 0 {
		t.Errorf("unexpected errors: %v", errs)
	}
	results, _ := out["results"].([]any)
	if len(results) != 4 {
		t.Errorf("mixed batch: want 4 results, got %d", len(results))
	}

	// verify all types exist in DB
	types := []string{"root_domain", "subdomain", "service", "endpoint"}
	for _, typ := range types {
		var cnt int
		switch typ {
		case "root_domain":
			d.QueryRow(`SELECT COUNT(*) FROM assets WHERE type=$1 AND domain='batch-test.org'`, typ).Scan(&cnt)
		case "subdomain":
			d.QueryRow(`SELECT COUNT(*) FROM assets WHERE type=$1 AND domain='batch-sub.batch-test.org'`, typ).Scan(&cnt)
		case "service":
			d.QueryRow(`SELECT COUNT(*) FROM assets WHERE type=$1 AND url='https://batch-test.org/api'`, typ).Scan(&cnt)
		case "endpoint":
			d.QueryRow(`SELECT COUNT(*) FROM assets WHERE type=$1 AND url='https://batch-test.org/api/users'`, typ).Scan(&cnt)
		}
		if cnt != 1 {
			t.Errorf("mixed batch: %s not found in DB", typ)
		}
	}
}

// =====================================================================
// TestInsertAssetsDedup
// idempotent write: inserting the same asset twice returns the same ID
// =====================================================================
func TestInsertAssetsDedup(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	defer d.Exec(`DELETE FROM assets WHERE domain='dedup-ia.deduptest.net' OR domain='deduptest.net'`)

	payload := map[string]any{
		"assets": []any{
			map[string]any{"type": "root_domain", "domain": "deduptest.net"},
		},
	}

	out1 := callInsertAssets(t, ts, payload)
	out2 := callInsertAssets(t, ts, payload)

	getID := func(out map[string]any) float64 {
		results, _ := out["results"].([]any)
		if len(results) == 0 {
			return 0
		}
		m, _ := results[0].(map[string]any)
		id, _ := m["id"].(float64)
		return id
	}

	id1, id2 := getID(out1), getID(out2)
	if id1 == 0 || id1 != id2 {
		t.Errorf("dedup: want same ID on double insert, got %v vs %v", id1, id2)
	}
}

// =====================================================================
// TestInsertAssetsRejectsHostnameIPPerItem
// A batch with one entry whose ip holds a hostname → only that entry fails, the
// others are stored as usual, and the error carries the index plus the fix, so
// the agent can repair it itself next round.
// =====================================================================
func TestInsertAssetsRejectsHostnameIPPerItem(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	defer d.Exec(`DELETE FROM assets WHERE ip IN ('198.51.100.23','cdn.badip-test.com') OR domain='badip-test.com'`)

	out := callInsertAssets(t, ts, map[string]any{
		"assets": []any{
			map[string]any{"type": "root_domain", "domain": "badip-test.com"},
			map[string]any{"type": "ip", "ip": "cdn.badip-test.com"},
			map[string]any{"type": "ip", "ip": "198.51.100.23"},
		},
	})

	// The two valid entries must survive the bad one — a whole-batch failure
	// would make the agent re-send assets that were already fine.
	results, _ := out["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("results=%v, want the 2 valid assets", out["results"])
	}

	errsRaw, _ := out["errors"].([]any)
	if len(errsRaw) != 1 {
		t.Fatalf("errors=%v, want exactly the invalid entry", out["errors"])
	}
	entry, _ := errsRaw[0].(map[string]any)
	if index, _ := entry["index"].(float64); int(index) != 1 {
		t.Fatalf("error index=%v, want 1", entry["index"])
	}
	message, _ := entry["error"].(string)
	for _, want := range []string{"cdn.badip-test.com", "type=subdomain", "A/AAAA"} {
		if !strings.Contains(message, want) {
			t.Fatalf("error message %q lacks %q — agent cannot act on it", message, want)
		}
	}

	// The rejected value must not have reached the table.
	var stored int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE ip='cdn.badip-test.com'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != 0 {
		t.Fatalf("rejected hostname still stored in assets.ip (%d rows)", stored)
	}
}

func TestInsertAssetsRuleLoadFailure(t *testing.T) {
	t.Parallel()
	if out, refused := insertAssetsRuleLoadFailure(nil); refused || out.IsError {
		t.Fatalf("nil error must not refuse: refused=%v IsError=%v %q", refused, out.IsError, out.Flatten())
	}

	out, refused := insertAssetsRuleLoadFailure(errors.New("sql: database is closed"))
	text := out.Flatten()
	if !refused || !out.IsError || !strings.Contains(text, "asset intercept rules are unavailable") {
		t.Fatalf("want fail-closed refusal, refused=%v IsError=%v %q", refused, out.IsError, text)
	}
	for _, leak := range []string{"sql:", "database is closed"} {
		if strings.Contains(text, leak) {
			t.Fatalf("tool result leaked the load error: %q", text)
		}
	}
}

func TestInsertAssetsRefusesWhenInterceptRulesUnavailable(t *testing.T) {
	d := testDB(t)
	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	d.Close()

	raw, err := json.Marshal(map[string]any{
		"assets": []any{
			map[string]any{"type": "ip", "ip": "203.0.113.50"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := ts.insertAssets().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("Call error: %v", err)
	}
	text := res.Flatten()
	if !res.IsError || !strings.Contains(text, "asset intercept rules are unavailable") {
		t.Fatalf("want fail-closed refusal, IsError=%v %q", res.IsError, text)
	}
	for _, leak := range []string{"sql:", "database is closed", "pq:", "connection"} {
		if strings.Contains(strings.ToLower(text), strings.ToLower(leak)) {
			t.Fatalf("tool result leaked the load error: %q", text)
		}
	}
}

// TestAssetInterceptCandidatesIPv6URLHost: a URL host that is an IPv6 literal
// in any spelling, zone-qualified or not, is an IP candidate, so exact_ip,
// fuzzy_ip and cidr rules see it.
func TestAssetInterceptCandidatesIPv6URLHost(t *testing.T) {
	t.Parallel()
	for _, u := range []string{"http://[fe80::1%25eth0]:8080/x", "http://[FE80:0:0:0:0:0:0:1]/"} {
		_, ips, _ := assetInterceptCandidates(assetInputItem{Type: "service", URL: u})
		for _, r := range []db.AssetInterceptRule{
			{Kind: "exact_ip", Pattern: "fe80::1", Enabled: true},
			{Kind: "fuzzy_ip", Pattern: "fe80::1", Enabled: true},
			{Kind: "cidr", Pattern: "fe80::/10", Enabled: true},
		} {
			if d := db.EvaluateAssetGate([]db.AssetInterceptRule{r}, nil, nil, ips, nil); d.Allowed {
				t.Fatalf("URL %s: %s rule %s did not block, ips=%v", u, r.Kind, r.Pattern, ips)
			}
		}
	}
}

// TestInsertAssetsFuzzyIPRuleBlocksIPv6Spellings: a fuzzy_ip block rule holds
// for every spelling of the address it names, through the insert_assets
// handler, both for an ip asset and for a URL host.
func TestInsertAssetsFuzzyIPRuleBlocksIPv6Spellings(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	rule, err := d.CreateAssetInterceptRule("fuzzy_ip", "2001:db8:5e::1", "ipv6 spelling test", true)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteAssetInterceptRule(rule.ID)
	defer d.Exec(`DELETE FROM assets WHERE ip ILIKE '2001:%db8:%5e:%' OR url ILIKE 'http://[2001:%db8:%5e:%'`)

	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	items := []any{
		map[string]any{"type": "ip", "ip": "2001:db8:5e::1"},
		map[string]any{"type": "ip", "ip": "2001:db8:5e:0:0:0:0:1"},
		map[string]any{"type": "ip", "ip": "2001:0db8:005e:0000:0000:0000:0000:0001"},
		map[string]any{"type": "ip", "ip": "2001:DB8:5E::0001"},
		map[string]any{"type": "service", "url": "http://[2001:db8:5e:0::1]:8080/"},
		map[string]any{"type": "service", "url": "http://[2001:db8:5e:0:0:0:0:1%25eth0]/"},
	}
	out := callInsertAssets(t, ts, map[string]any{"assets": items})
	if results, _ := out["results"].([]any); len(results) != 0 {
		t.Fatalf("results=%v, want every spelling blocked", results)
	}
	errs, _ := out["errors"].([]any)
	if len(errs) != len(items) {
		t.Fatalf("errors=%v, want one per item", errs)
	}
	for _, e := range errs {
		entry, _ := e.(map[string]any)
		if msg, _ := entry["error"].(string); !strings.Contains(msg, "insertion forbidden") {
			t.Fatalf("item %v not refused by the block rule: %q", entry["index"], msg)
		}
	}
}

type stubPlaceholderChecker struct {
	calls    []string
	reject   bool
	err      error
	rejectFn func(raw string) (bool, error)
}

func (s *stubPlaceholderChecker) ShouldRejectPlaceholderDomain(_ int64, raw string) (bool, error) {
	s.calls = append(s.calls, raw)
	if s.rejectFn != nil {
		return s.rejectFn(raw)
	}
	return s.reject, s.err
}

func TestCheckAssetPlaceholderDomains(t *testing.T) {
	t.Parallel()
	// Fast path: non-placeholder hosts never hit the checker.
	st := &stubPlaceholderChecker{reject: true}
	host, err := checkAssetPlaceholderDomains(st, 7, assetInputItem{
		Domain:       "api.onsexprime.fr",
		BoundDomains: []string{"api.example.test"},
		URL:          "https://onsexprime.fr/redirect?next=https://example.com",
	})
	if err != nil || host != "" || len(st.calls) != 0 {
		t.Fatalf("non-placeholder hit checker: host=%q err=%v calls=%v", host, err, st.calls)
	}

	// Placeholder domain rejected returns normalized host without credentials.
	host, err = checkAssetPlaceholderDomains(st, 7, assetInputItem{
		URL: "https://user:secret@SubDomain.Example.COM:8443/login",
	})
	if err != nil || host != "subdomain.example.com" || len(st.calls) != 1 {
		t.Fatalf("placeholder rejection: host=%q err=%v calls=%v", host, err, st.calls)
	}

	// URL-specific allow rule: item.URL is passed intact (not split into bare
	// hostname), so an exact_url allow rule for https://api.example.com/login
	// allows the endpoint while unallowed Domain or BoundDomains are still rejected.
	exactURLChecker := &stubPlaceholderChecker{
		rejectFn: func(raw string) (bool, error) {
			return raw != "https://api.example.com/login", nil
		},
	}
	host, err = checkAssetPlaceholderDomains(exactURLChecker, 7, assetInputItem{
		Type: "endpoint",
		URL:  "https://api.example.com/login",
	})
	if err != nil || host != "" || len(exactURLChecker.calls) != 1 || exactURLChecker.calls[0] != "https://api.example.com/login" {
		t.Fatalf("exact_url allowed endpoint: host=%q err=%v calls=%v", host, err, exactURLChecker.calls)
	}

	host, err = checkAssetPlaceholderDomains(exactURLChecker, 7, assetInputItem{
		Type:   "endpoint",
		URL:    "https://api.example.com/login",
		Domain: "other.example.com",
	})
	if err != nil || host != "other.example.com" {
		t.Fatalf("unallowed item.Domain alongside allowed URL: host=%q err=%v, want other.example.com", host, err)
	}

	host, err = checkAssetPlaceholderDomains(exactURLChecker, 7, assetInputItem{
		Type:         "ip",
		IP:           "198.51.100.89",
		URL:          "https://api.example.com/login",
		BoundDomains: []string{"other.example.com"},
	})
	if err != nil || host != "other.example.com" {
		t.Fatalf("unallowed BoundDomains alongside allowed URL: host=%q err=%v, want other.example.com", host, err)
	}

	// Store lookup error propagates so insert_assets fails closed.
	errChecker := &stubPlaceholderChecker{err: errors.New("db offline")}
	if _, err := checkAssetPlaceholderDomains(errChecker, 7, assetInputItem{Domain: "subdomain.example.com"}); err == nil {
		t.Fatal("expected error from placeholder checker")
	}
}

// TestInsertAssetsAndAddTaskScopeRejectPlaceholderDomainsPG verifies #1583:
// on a task with declared non-example scope, RFC 2606 placeholder example
// domains copied from prompts/docs are refused per-item in insert_assets and
// add_task_scope (creating zero asset rows and zero task_scope rows), while
// real target hosts succeed and tasks explicitly scoped to example.com or
// unscoped tasks remain unaffected.
func TestInsertAssetsAndAddTaskScopeRejectPlaceholderDomainsPG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	stamp := time.Now().UnixNano()
	realRoot := fmt.Sprintf("onsexprime-%d.invalid", stamp)
	realSub := "api." + realRoot
	placeholderSub := fmt.Sprintf("sub-%d.example.com", stamp)
	placeholderURL := "https://" + placeholderSub + "/login"
	placeholderOrg := fmt.Sprintf("api-%d.example.org", stamp)
	placeholderTLD := fmt.Sprintf("foo-%d.example", stamp)
	placeholderIP := "198.51.100.88"

	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE domain IN ($1,$2,$3,$4,$5,'example.com','example.org') OR url=$6 OR ip=$7`,
			realRoot, realSub, placeholderSub, placeholderOrg, placeholderTLD, placeholderURL, placeholderIP)
	})

	// 1. Task with operator-declared non-example scope rejects placeholders.
	scopedTask, err := d.CreateTask("placeholder guard scoped", "test "+realRoot, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(scopedTask.ID) })
	if _, err := d.Assets().AddOperatorScope(scopedTask.ID, "root_domain", realRoot, "operator target"); err != nil {
		t.Fatal(err)
	}

	tsx := NewToolSet(d.Exploration(scopedTask.ExplorationID), "worker")
	tsx.SetTaskID(scopedTask.ID)
	tsx.SetAssetStore(d.Assets(), d.Companies())

	out := callInsertAssets(t, tsx, map[string]any{"assets": []any{
		map[string]any{"type": "subdomain", "domain": realSub},
		map[string]any{"type": "subdomain", "domain": placeholderSub},
		map[string]any{"type": "endpoint", "url": placeholderURL, "method": "GET"},
		map[string]any{"type": "ip", "ip": placeholderIP, "bound_domains": []string{placeholderOrg}},
		map[string]any{"type": "subdomain", "domain": placeholderTLD},
	}})
	results, _ := out["results"].([]any)
	errs, _ := out["errors"].([]any)
	if len(results) != 1 || len(errs) != 4 {
		t.Fatalf("insert_assets scoped task: results=%v errors=%v, want 1 result and 4 errors", results, errs)
	}
	for _, rawErr := range errs {
		entry, _ := rawErr.(map[string]any)
		msg, _ := entry["error"].(string)
		if !strings.Contains(msg, "RFC 2606 placeholder example domain") {
			t.Fatalf("unexpected error message for placeholder item: %q", msg)
		}
	}

	var bogusAssets int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE domain IN ($1,$2,$3) OR url=$4 OR ip=$5`,
		placeholderSub, placeholderOrg, placeholderTLD, placeholderURL, placeholderIP).Scan(&bogusAssets); err != nil {
		t.Fatal(err)
	}
	if bogusAssets != 0 {
		t.Fatalf("placeholder items leaked %d rows into assets", bogusAssets)
	}

	// add_task_scope also refuses placeholder domains (including symbolic ports
	// like :https) while accepting real hosts.
	scopeIn, _ := json.Marshal(map[string]any{"reason": "recon", "entries": []any{
		map[string]any{"kind": "subdomain", "value": placeholderSub},
		map[string]any{"kind": "subdomain", "value": "example.com:https"},
		map[string]any{"kind": "root_domain", "value": "example.org"},
		map[string]any{"kind": "exact_host", "value": placeholderTLD},
		map[string]any{"kind": "subdomain", "value": realSub},
	}})
	scopeRes := callGuardTool(t, tsx.addTaskScope(), string(scopeIn))
	var scopeOut struct {
		Added  []map[string]any  `json:"added"`
		Errors map[string]string `json:"errors"`
	}
	if err := json.Unmarshal([]byte(scopeRes.Flatten()), &scopeOut); err != nil {
		t.Fatal(err)
	}
	if len(scopeOut.Added) != 1 || len(scopeOut.Errors) != 4 {
		t.Fatalf("add_task_scope = %s, want 1 added (%s) and 4 placeholder errors", scopeRes.Flatten(), realSub)
	}
	if !strings.Contains(scopeOut.Errors["1"], `"example.com"`) {
		t.Fatalf("subdomain=example.com:https error = %q, want normalized example.com placeholder error", scopeOut.Errors["1"])
	}
	scopeRows, err := d.Assets().ListTaskScope(scopedTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range scopeRows {
		if db.IsPlaceholderExampleDomain(row.Domain) {
			t.Fatalf("placeholder domain leaked into task_scope: %+v", row)
		}
	}

	// 1b. Task with real scope + exact_host=app.example.com refuses
	// add_task_scope(kind="root_domain", value="app.example.com") because
	// AddAgentScope normalizes root_domain to "example.com", which is not covered
	// by exact_host=app.example.com.
	mixedTask, err := d.CreateTask("placeholder guard mixed exact_host", "test "+realRoot, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(mixedTask.ID) })
	if _, err := d.Assets().AddOperatorScope(mixedTask.ID, "root_domain", realRoot, "operator target"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Assets().AddOperatorScope(mixedTask.ID, "exact_host", "app.example.com", "explicit exact host"); err != nil {
		t.Fatal(err)
	}
	mixedTools := NewToolSet(d.Exploration(mixedTask.ExplorationID), "worker")
	mixedTools.SetTaskID(mixedTask.ID)
	mixedTools.SetAssetStore(d.Assets(), d.Companies())
	mixedScopeIn, _ := json.Marshal(map[string]any{"reason": "recon", "entries": []any{
		map[string]any{"kind": "root_domain", "value": "app.example.com"},
		map[string]any{"kind": "exact_host", "value": "app.example.com"},
	}})
	mixedScopeRes := callGuardTool(t, mixedTools.addTaskScope(), string(mixedScopeIn))
	var mixedScopeOut struct {
		Added  []map[string]any  `json:"added"`
		Errors map[string]string `json:"errors"`
	}
	if err := json.Unmarshal([]byte(mixedScopeRes.Flatten()), &mixedScopeOut); err != nil {
		t.Fatal(err)
	}
	if len(mixedScopeOut.Added) != 1 || len(mixedScopeOut.Errors) != 1 || !strings.Contains(mixedScopeOut.Errors["0"], `"example.com"`) {
		t.Fatalf("mixed add_task_scope = %s, want root_domain=app.example.com rejected as example.com and exact_host allowed", mixedScopeRes.Flatten())
	}
	mixedRows, err := d.Assets().ListTaskScope(mixedTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range mixedRows {
		if row.Kind == "root_domain" && row.Domain == "example.com" {
			t.Fatalf("root_domain=example.com leaked into task_scope: %+v", row)
		}
	}

	// 1c. Task with real scope + exact_url allow rule for https://api.example.com/login
	// allows that endpoint in insert_assets while still rejecting unallowed
	// item.Domain or bound_domains entries like other.example.com.
	allowedURL := fmt.Sprintf("https://api-%d.example.com/login", stamp)
	otherPlaceholder := fmt.Sprintf("other-%d.example.com", stamp)
	exactURLIP := "198.51.100.89"
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE url=$1 OR domain IN ($2,$3,'example.com') OR ip=$4`,
			allowedURL, fmt.Sprintf("api-%d.example.com", stamp), otherPlaceholder, exactURLIP)
	})
	urlAllowTask, err := d.CreateTask("placeholder guard exact_url allow", "test "+realRoot, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(urlAllowTask.ID) })
	if _, err := d.Assets().AddOperatorScope(urlAllowTask.ID, "root_domain", realRoot, "operator target"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Assets().CreateTaskInterceptRule(urlAllowTask.ID, "allow", "exact_url", allowedURL, "explicit endpoint allow", true); err != nil {
		t.Fatal(err)
	}
	urlAllowTools := NewToolSet(d.Exploration(urlAllowTask.ExplorationID), "worker")
	urlAllowTools.SetTaskID(urlAllowTask.ID)
	urlAllowTools.SetAssetStore(d.Assets(), d.Companies())
	urlAllowOut := callInsertAssets(t, urlAllowTools, map[string]any{"assets": []any{
		map[string]any{"type": "endpoint", "url": allowedURL, "method": "GET"},
		map[string]any{"type": "endpoint", "url": allowedURL, "domain": otherPlaceholder, "method": "GET"},
		map[string]any{"type": "ip", "ip": exactURLIP, "url": allowedURL, "bound_domains": []string{otherPlaceholder}},
	}})
	urlAllowResults, _ := urlAllowOut["results"].([]any)
	urlAllowErrs, _ := urlAllowOut["errors"].([]any)
	if len(urlAllowResults) != 1 || len(urlAllowErrs) != 2 {
		t.Fatalf("insert_assets exact_url allow: results=%v errors=%v, want 1 allowed endpoint and 2 rejected items", urlAllowResults, urlAllowErrs)
	}
	for _, rawErr := range urlAllowErrs {
		entry, _ := rawErr.(map[string]any)
		msg, _ := entry["error"].(string)
		if !strings.Contains(msg, otherPlaceholder) || !strings.Contains(msg, "RFC 2606 placeholder example domain") {
			t.Fatalf("unexpected error for unallowed domain alongside allowed URL: %q", msg)
		}
	}

	// 2. Task explicitly scoped to example.com allows example.com assets & scope
	// (including symbolic port syntax).
	exTask, err := d.CreateTask("placeholder guard example target", "test example.com", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(exTask.ID) })
	if _, err := d.Assets().AddOperatorScope(exTask.ID, "root_domain", "example.com", "explicit operator target"); err != nil {
		t.Fatal(err)
	}
	exTools := NewToolSet(d.Exploration(exTask.ExplorationID), "worker")
	exTools.SetTaskID(exTask.ID)
	exTools.SetAssetStore(d.Assets(), d.Companies())
	exOut := callInsertAssets(t, exTools, map[string]any{"assets": []any{
		map[string]any{"type": "subdomain", "domain": placeholderSub},
	}})
	if exErrs, _ := exOut["errors"].([]any); len(exErrs) != 0 {
		t.Fatalf("explicitly example.com-scoped task rejected %s: %v", placeholderSub, exErrs)
	}
	exScopeIn, _ := json.Marshal(map[string]any{"reason": "explicit", "kind": "subdomain", "value": "example.com:https"})
	exScopeRes := callGuardTool(t, exTools.addTaskScope(), string(exScopeIn))
	var exScopeOut struct {
		Added  []map[string]any  `json:"added"`
		Errors map[string]string `json:"errors"`
	}
	if err := json.Unmarshal([]byte(exScopeRes.Flatten()), &exScopeOut); err != nil {
		t.Fatal(err)
	}
	if len(exScopeOut.Added) != 1 || len(exScopeOut.Errors) != 0 || exScopeOut.Added[0]["domain"] != "example.com" {
		t.Fatalf("example-only task add_task_scope(example.com:https) = %s, want domain=example.com added", exScopeRes.Flatten())
	}
}
