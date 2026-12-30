package traffic

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func seedStateExchange(t *testing.T, tr *Traffic, taskID, method, rawURL string, reqHdr http.Header, reqBody []byte, status int, respHdr http.Header, respBody []byte) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	if reqHdr == nil {
		reqHdr = http.Header{}
	}
	if respHdr == nil {
		respHdr = http.Header{"Content-Type": {"application/json"}}
	}
	tr.recordViews(
		requestView{method: method, url: u, proto: "HTTP/1.1", header: reqHdr, body: reqBody},
		responseView{status: status, header: respHdr, body: respBody},
		nil, taskID, 15,
	)
	var id string
	if err := tr.DB().QueryRow(`SELECT id FROM exchanges ORDER BY rowid DESC LIMIT 1`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestStateTwinMultiStepLifecycleAndWorkflowStepSkip(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	alice := http.Header{"Authorization": {"Bearer alice-lifecycle-token"}}

	// Order 1001: full 4-step lifecycle draft -> pending -> paid -> shipped.
	ex1 := seedStateExchange(t, tr, "1", "POST", "https://api.shop.test/v1/orders",
		alice, []byte(`{"item":"laptop"}`),
		201, nil, []byte(`{"order_id":"ord_1001","status":"draft","amount":999}`))
	ex2 := seedStateExchange(t, tr, "1", "PATCH", "https://api.shop.test/v1/orders/ord_1001",
		alice, []byte(`{"status":"pending"}`),
		200, nil, []byte(`{"order_id":"ord_1001","status":"pending","amount":999}`))
	ex3 := seedStateExchange(t, tr, "1", "POST", "https://api.shop.test/v1/orders/ord_1001/pay",
		alice, []byte(`{}`),
		200, nil, []byte(`{"order_id":"ord_1001","status":"paid","amount":999}`))
	ex4 := seedStateExchange(t, tr, "1", "POST", "https://api.shop.test/v1/orders/ord_1001/ship",
		alice, []byte(`{}`),
		200, nil, []byte(`{"order_id":"ord_1001","status":"shipped","amount":999}`))

	// Order 1002: direct terminal jump draft -> shipped via PATCH skipping pending & paid.
	seedStateExchange(t, tr, "1", "POST", "https://api.shop.test/v1/orders",
		alice, []byte(`{"item":"phone"}`),
		201, nil, []byte(`{"order_id":"ord_1002","status":"draft"}`))
	jumpEx := seedStateExchange(t, tr, "1", "PATCH", "https://api.shop.test/v1/orders/ord_1002",
		alice, []byte(`{"status":"shipped"}`),
		200, nil, []byte(`{"order_id":"ord_1002","status":"shipped"}`))

	rep, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "shop.test", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatalf("StateTwin failed: %v", err)
	}
	if rep.Scanned != 6 {
		t.Fatalf("scanned = %d, want 6", rep.Scanned)
	}

	// Verify reconstructed 4-step transition graph for ord_1001.
	var ord1001 *StateTwinObject
	for i := range rep.Objects {
		if rep.Objects[i].ObjectID == "ord_1001" && rep.Objects[i].RoutePattern == "/v1/orders" {
			ord1001 = &rep.Objects[i]
			break
		}
	}
	if ord1001 == nil {
		t.Fatalf("ord_1001 missing from reconstructed objects: %+v", rep.Objects)
	}
	if ord1001.TransitionCount != 4 || len(ord1001.Transitions) != 4 {
		t.Fatalf("ord_1001 transitions = %d, want 4: %+v", len(ord1001.Transitions), ord1001.Transitions)
	}
	wantStatuses := []string{"draft", "pending", "paid", "shipped"}
	wantExIDs := []string{ex1, ex2, ex3, ex4}
	for i, trn := range ord1001.Transitions {
		if trn.ExchangeID != wantExIDs[i] {
			t.Errorf("transition[%d].ExchangeID = %q, want %q", i, trn.ExchangeID, wantExIDs[i])
		}
		if trn.ToState["status"] != wantStatuses[i] {
			t.Errorf("transition[%d].ToState[status] = %q, want %q", i, trn.ToState["status"], wantStatuses[i])
		}
		if i > 0 && trn.FromState["status"] != wantStatuses[i-1] {
			t.Errorf("transition[%d].FromState[status] = %q, want %q", i, trn.FromState["status"], wantStatuses[i-1])
		}
	}
	if ord1001.CurrentState["status"] != "shipped" {
		t.Fatalf("ord_1001 current status = %q, want shipped", ord1001.CurrentState["status"])
	}

	// Verify workflow_step_skip detectors fired: direct_terminal_jump, multi_step_lifecycle, step_endpoint_exposed.
	var sawDirectJump, sawMultiStep, sawStepShip bool
	for _, c := range rep.Candidates {
		if c.Kind != "workflow_step_skip" {
			continue
		}
		switch c.Subtype {
		case "direct_terminal_jump":
			if c.SampleID == jumpEx && c.ObjectID == "ord_1002" && c.Severity == "high" {
				sawDirectJump = true
			}
		case "multi_step_lifecycle":
			if c.RoutePattern == "/v1/orders" {
				sawMultiStep = true
			}
		case "step_endpoint_exposed":
			if c.Route == "POST /v1/orders/{id}/ship" {
				sawStepShip = true
			}
		}
	}
	if !sawDirectJump {
		t.Fatalf("missing direct_terminal_jump candidate: %+v", rep.Candidates)
	}
	if !sawMultiStep {
		t.Fatalf("missing multi_step_lifecycle candidate: %+v", rep.Candidates)
	}
	if !sawStepShip {
		t.Fatalf("missing step_endpoint_exposed candidate for /ship: %+v", rep.Candidates)
	}
}

func TestStateTwinRaceWindowCandidate(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	alice := http.Header{"Authorization": {"Bearer alice-wallet-token"}}

	// Wallet withdrawal showing exact numeric balance delta: 100 -> 60 (-40).
	seedStateExchange(t, tr, "1", "GET", "https://api.bank.test/v1/wallets/wal_42",
		alice, nil, 200, nil, []byte(`{"wallet_id":"wal_42","balance":100,"credits":10}`))
	withdrawEx := seedStateExchange(t, tr, "1", "POST", "https://api.bank.test/v1/wallets/wal_42/withdraw",
		alice, []byte(`{"amount":40}`),
		200, nil, []byte(`{"wallet_id":"wal_42","balance":60,"credits":10}`))

	// Single-use coupon redemption flipping redeemed: false -> true.
	seedStateExchange(t, tr, "1", "GET", "https://api.bank.test/v1/coupons/cpn_99",
		alice, nil, 200, nil, []byte(`{"coupon_id":"cpn_99","redeemed":false}`))
	redeemEx := seedStateExchange(t, tr, "1", "POST", "https://api.bank.test/v1/coupons/cpn_99/redeem",
		alice, []byte(`{}`),
		200, nil, []byte(`{"coupon_id":"cpn_99","redeemed":true}`))

	rep, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "bank.test", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatalf("StateTwin failed: %v", err)
	}

	var sawWithdraw, sawCoupon bool
	for _, c := range rep.Candidates {
		if c.Kind != "race_window_candidate" {
			continue
		}
		if c.SampleID == withdrawEx {
			sawWithdraw = true
			if c.RecommendedTool != "RaceHTTP" || c.Severity != "high" {
				t.Errorf("withdraw race candidate unexpected tool/severity: %+v", c)
			}
			if !strings.Contains(c.Delta, "balance: 100 -> 60 (-40)") {
				t.Errorf("withdraw delta = %q, want balance: 100 -> 60 (-40)", c.Delta)
			}
		}
		if c.SampleID == redeemEx {
			sawCoupon = true
			if c.RecommendedTool != "RaceHTTP" || !strings.Contains(c.Delta, "redeemed: false -> true") {
				t.Errorf("coupon race candidate unexpected: %+v", c)
			}
		}
	}
	if !sawWithdraw || !sawCoupon {
		t.Fatalf("missing race_window_candidate(s): withdraw=%v coupon=%v cands=%+v", sawWithdraw, sawCoupon, rep.Candidates)
	}
}

func TestStateTwinMassAssignmentCandidate(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	alice := http.Header{"Authorization": {"Bearer alice-profile-token"}}

	// 2xx GET response exposes privileged server-owned fields plus secret keys (which must be ignored).
	seedStateExchange(t, tr, "1", "GET", "https://api.app.test/v1/users/42",
		alice, nil, 200, nil,
		[]byte(`{"id":42,"name":"alice","role":"member","is_admin":false,"credits":10,"verified":false,"owner_id":42,"password_hash":"$2a$10$secret","api_key":"sk_live_never_surface"}`))

	// Baseline JSON PATCH sends only {"name":"alice_new"}.
	patchEx := seedStateExchange(t, tr, "1", "PATCH", "https://api.app.test/v1/users/42",
		http.Header{"Authorization": {"Bearer alice-profile-token"}, "Content-Type": {"application/json"}},
		[]byte(`{"name":"alice_new"}`),
		200, nil, []byte(`{"id":42,"name":"alice_new","role":"member","is_admin":false}`))

	// Baseline form-encoded PUT sends name & role (so role must NOT be flagged on PUT, while is_admin/credits/verified/owner_id must be).
	putEx := seedStateExchange(t, tr, "1", "PUT", "https://api.app.test/v1/users/42",
		http.Header{"Authorization": {"Bearer alice-profile-token"}, "Content-Type": {"application/x-www-form-urlencoded"}},
		[]byte(`name=alice_form&role=member`),
		200, nil, []byte(`{"id":42,"name":"alice_form","role":"member","is_admin":false}`))

	rep, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "app.test", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatalf("StateTwin failed: %v", err)
	}

	var sawPatch, sawPut bool
	for _, c := range rep.Candidates {
		if c.Kind != "mass_assignment_candidate" {
			continue
		}
		joined := strings.Join(c.Fields, ",")
		if strings.Contains(joined, "password") || strings.Contains(joined, "api_key") || strings.Contains(joined, "name") {
			t.Fatalf("mass_assignment_candidate included forbidden/baseline field: %v", c.Fields)
		}
		if c.SampleID == patchEx {
			sawPatch = true
			for _, want := range []string{"credits", "is_admin", "owner_id", "role", "verified"} {
				if !strings.Contains(joined, want) {
					t.Errorf("PATCH mass_assignment_candidate missing %q in %v", want, c.Fields)
				}
			}
			if c.Severity != "high" {
				t.Errorf("PATCH mass_assignment severity = %q, want high", c.Severity)
			}
		}
		if c.SampleID == putEx {
			sawPut = true
			if strings.Contains(joined, "role") {
				t.Errorf("PUT mass_assignment_candidate should not flag baseline-sent role: %v", c.Fields)
			}
			if !strings.Contains(joined, "is_admin") {
				t.Errorf("PUT mass_assignment_candidate missing is_admin in %v", c.Fields)
			}
		}
	}
	if !sawPatch || !sawPut {
		t.Fatalf("missing mass_assignment_candidate: patch=%v put=%v cands=%+v", sawPatch, sawPut, rep.Candidates)
	}
}

func TestStateTwinCrossActorStateMutationAndSessionVault(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	alice := http.Header{"Authorization": {"Bearer alice-cross-token-1111"}}
	bob := http.Header{"Authorization": {"Bearer bob-cross-token-2222"}}

	// Populate RAM-only SessionVault with two jars for api.shop.test and one jar for unrelated other.example.
	const (
		aliceVaultCookie = "SESSION_ALICE_SUPER_SECRET_VALUE_999"
		bobVaultCookie   = "SESSION_BOB_SUPER_SECRET_VALUE_888"
		otherVaultCookie = "SESSION_OTHER_SUPER_SECRET_VALUE_777"
	)
	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "alice_normal",
		Jar:   "normal",
		Sites: []string{"api.shop.test"},
		Cookies: []SessionCookie{{
			Name: "sid", Value: aliceVaultCookie, Domain: "api.shop.test", Path: "/", HostOnly: true,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "bob_incognito",
		Jar:   "incognito",
		Sites: []string{"*.shop.test"},
		Tokens: []SessionToken{{
			Host: "api.shop.test", Name: "Authorization", Value: "Bearer " + bobVaultCookie,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "foreign_site_jar",
		Jar:   "normal",
		Sites: []string{"other.example"},
		Cookies: []SessionCookie{{
			Name: "sid", Value: otherVaultCookie, Domain: "other.example", Path: "/", HostOnly: true,
		}},
	}); err != nil {
		t.Fatal(err)
	}

	// Case A: Alice creates ord_701 and Bob mutates it with 200 -> cross_actor_2xx_overlap.
	createOrd := seedStateExchange(t, tr, "1", "POST", "https://api.shop.test/v1/orders",
		alice, []byte(`{"item":"desk"}`),
		201, nil, []byte(`{"order_id":"ord_701","status":"draft"}`))
	bobMutOrd := seedStateExchange(t, tr, "1", "PATCH", "https://api.shop.test/v1/orders/ord_701",
		bob, []byte(`{"status":"cancelled"}`),
		200, nil, []byte(`{"order_id":"ord_701","status":"cancelled"}`))

	// Case B: Alice creates and mutates inv_802; no other actor tested it yet -> live_session_untested with SessionVault jars!
	seedStateExchange(t, tr, "1", "POST", "https://api.shop.test/v1/invoices",
		alice, []byte(`{"amount":50}`),
		201, nil, []byte(`{"invoice_id":"inv_802","status":"draft"}`))
	aliceMutInv := seedStateExchange(t, tr, "1", "PATCH", "https://api.shop.test/v1/invoices/inv_802",
		alice, []byte(`{"status":"pending"}`),
		200, nil, []byte(`{"invoice_id":"inv_802","status":"pending"}`))

	rep, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "shop.test", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatalf("StateTwin failed: %v", err)
	}

	raw, _ := json.Marshal(rep)
	outStr := string(raw)
	for _, secret := range []string{
		"alice-cross-token-1111", "bob-cross-token-2222",
		aliceVaultCookie, bobVaultCookie, otherVaultCookie,
		"foreign_site_jar",
	} {
		if strings.Contains(outStr, secret) {
			t.Fatalf("forbidden secret or out-of-scope jar %q leaked in output: %s", secret, outStr)
		}
	}

	if len(rep.LiveSessionJars) != 2 || rep.LiveSessionJars[0].Label != "alice_normal" || rep.LiveSessionJars[1].Label != "bob_incognito" {
		t.Fatalf("LiveSessionJars = %+v, want [alice_normal, bob_incognito]", rep.LiveSessionJars)
	}

	var sawOverlap, sawLiveUntested bool
	for _, c := range rep.Candidates {
		if c.Kind != "cross_actor_state_mutation" {
			continue
		}
		switch c.Subtype {
		case "cross_actor_2xx_overlap":
			if c.SampleID == bobMutOrd && c.ObjectID == "ord_701" && c.Severity == "high" && c.RecommendedTool == "AuthMatrix" {
				if len(c.RelatedIDs) != 1 || c.RelatedIDs[0] != createOrd {
					t.Errorf("overlap RelatedIDs = %v, want [%s]", c.RelatedIDs, createOrd)
				}
				sawOverlap = true
			}
		case "live_session_untested":
			if c.SampleID == aliceMutInv && c.ObjectID == "inv_802" && c.RecommendedTool == "AuthMatrix" {
				if strings.Join(c.SessionJars, ",") != "alice_normal,bob_incognito" {
					t.Errorf("live_session_untested SessionJars = %v, want [alice_normal bob_incognito]", c.SessionJars)
				}
				if !strings.Contains(c.NextStep, "AuthMatrix") || !strings.Contains(c.NextStep, "alice_normal") || !strings.Contains(c.NextStep, "bob_incognito") {
					t.Errorf("NextStep missing AuthMatrix jar labels: %q", c.NextStep)
				}
				sawLiveUntested = true
			}
		}
	}
	if !sawOverlap || !sawLiveUntested {
		t.Fatalf("missing cross_actor_state_mutation candidates: overlap=%v live=%v cands=%+v", sawOverlap, sawLiveUntested, rep.Candidates)
	}
}

func TestStateTwinStrictSecretAndPIIExclusion(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)

	const (
		rawJWT       = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
		rawCookie    = "sid=SUPER_SECRET_SESSION_COOKIE_VALUE_42"
		vaultSecret  = "VAULT_LIVE_SECRET_TOKEN_XYZ987654"
		apiKey       = "sk_live_51Abcdefgh1234567890"
		passwordVal  = "P@ssw0rd!Secret123"
		emailPII     = "alice.smith@corp.example"
		urlPII       = "https://internal.corp.example/secret?x=1"
		highEntToken = "A9xK2mP7qL4zR8vW9cB1"
		b64Blob      = "U2VjcmV0UGFzc3dvcmRCbG9i"
		longPII      = "John Doe lives at 123 Main Street SSN 123-45-6789"
	)

	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "vault_user",
		Jar:   "normal",
		Sites: []string{"api.pii.test"},
		Cookies: []SessionCookie{{
			Name: "sid", Value: vaultSecret, Domain: "api.pii.test", Path: "/", HostOnly: true,
		}},
	}); err != nil {
		t.Fatal(err)
	}

	hdr := http.Header{
		"Authorization": {"Bearer " + rawJWT},
		"Cookie":        {rawCookie},
		"X-Api-Key":     {apiKey},
		"Content-Type":  {"application/json"},
	}
	body := fmt.Sprintf(`{
		"order_id": "ord_555",
		"status": %q,
		"state": %q,
		"stage": %q,
		"tier": %q,
		"plan": %q,
		"phase": %q,
		"role": %q,
		"active": true,
		"approved": true,
		"balance": 250,
		"password": %q,
		"auth_status": "authenticated_secret",
		"session_state": "active_secret",
		"token_id": "tok_999999",
		"secret_key": %q,
		"auth": {"status": "nested_secret_status", "role": "nested_secret_role"}
	}`, emailPII, urlPII, rawJWT, highEntToken, b64Blob, longPII, vaultSecret, passwordVal, apiKey)

	seedStateExchange(t, tr, "1", "POST", "https://api.pii.test/v1/orders", hdr, []byte(`{"item":"widget"}`), 201, nil, []byte(body))
	seedStateExchange(t, tr, "1", "PATCH", "https://api.pii.test/v1/orders/ord_555", hdr, []byte(`{"approved":true,"password":"`+passwordVal+`"}`), 200, nil, []byte(body))

	rep, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "pii.test", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatalf("StateTwin failed: %v", err)
	}
	raw, _ := json.Marshal(rep)
	s := string(raw)

	for _, forbidden := range []string{
		rawJWT, "SUPER_SECRET_SESSION_COOKIE_VALUE_42", vaultSecret, apiKey, passwordVal,
		emailPII, urlPII, highEntToken, b64Blob, longPII, "John Doe", "123-45-6789",
		"authenticated_secret", "active_secret", "tok_999999", "nested_secret_status", "nested_secret_role",
	} {
		if strings.Contains(s, forbidden) {
			t.Fatalf("forbidden secret/PII %q leaked into StateTwinReport: %s", forbidden, s)
		}
	}

	// Safe scalar state fields MUST still be captured and match strict enum regex.
	if len(rep.Objects) == 0 {
		t.Fatalf("expected tracked safe object ord_555, got none")
	}
	for _, obj := range rep.Objects {
		for k, v := range obj.CurrentState {
			if !stSafeEnumRe.MatchString(v) {
				t.Errorf("CurrentState[%q]=%q violates safe enum regex", k, v)
			}
		}
		for _, trn := range obj.Transitions {
			for k, v := range trn.FromState {
				if !stSafeEnumRe.MatchString(v) {
					t.Errorf("FromState[%q]=%q violates safe enum regex", k, v)
				}
			}
			for k, v := range trn.ToState {
				if !stSafeEnumRe.MatchString(v) {
					t.Errorf("ToState[%q]=%q violates safe enum regex", k, v)
				}
			}
		}
	}
	if rep.Objects[0].CurrentState["balance"] != "250" || rep.Objects[0].CurrentState["active"] != "true" {
		t.Fatalf("expected safe scalars preserved, got %+v", rep.Objects[0].CurrentState)
	}
}

func TestStateTwinTaskIsolation(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	alice := http.Header{"Authorization": {"Bearer task-a-token"}}
	bob := http.Header{"Authorization": {"Bearer task-b-token"}}

	// Live SessionVault jars for task A host and task B host.
	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "task_a_jar", Jar: "normal", Sites: []string{"app-a.test"},
		Cookies: []SessionCookie{{Name: "sid", Value: "secret-a-cookie-1234", Domain: "app-a.test", Path: "/", HostOnly: true}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "task_b_jar", Jar: "incognito", Sites: []string{"app-b.test"},
		Cookies: []SessionCookie{{Name: "sid", Value: "secret-b-cookie-5678", Domain: "app-b.test", Path: "/", HostOnly: true}},
	}); err != nil {
		t.Fatal(err)
	}

	// Task 11 traffic on app-a.test and shared.test.
	seedStateExchange(t, tr, "11", "POST", "https://app-a.test/v1/orders", alice, []byte(`{"item":"a"}`), 201, nil, []byte(`{"order_id":"ord_1101","status":"draft"}`))
	seedStateExchange(t, tr, "11", "PATCH", "https://app-a.test/v1/orders/ord_1101", alice, []byte(`{"status":"approved"}`), 200, nil, []byte(`{"order_id":"ord_1101","status":"approved"}`))
	seedStateExchange(t, tr, "11", "POST", "https://shared.test/v1/orders", alice, []byte(`{"item":"a"}`), 201, nil, []byte(`{"order_id":"ord_1199","status":"draft"}`))

	// Task 22 traffic on app-b.test and shared.test.
	seedStateExchange(t, tr, "22", "POST", "https://app-b.test/v1/orders", bob, []byte(`{"item":"b"}`), 201, nil, []byte(`{"order_id":"ord_2201","status":"draft"}`))
	seedStateExchange(t, tr, "22", "PATCH", "https://app-b.test/v1/orders/ord_2201", bob, []byte(`{"status":"shipped"}`), 200, nil, []byte(`{"order_id":"ord_2201","status":"shipped"}`))
	seedStateExchange(t, tr, "22", "PATCH", "https://shared.test/v1/orders/ord_1199", bob, []byte(`{"status":"shipped"}`), 200, nil, []byte(`{"order_id":"ord_1199","status":"shipped"}`))

	// Task 11 querying shared.test must NOT see Task 22's mutation on ord_1199!
	repShared11, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "shared.test", TaskIDs: []int64{11}})
	if err != nil {
		t.Fatal(err)
	}
	if repShared11.Scanned != 1 {
		t.Fatalf("task 11 shared.test scanned = %d, want 1", repShared11.Scanned)
	}
	rawShared, _ := json.Marshal(repShared11)
	if strings.Contains(string(rawShared), "shipped") || strings.Contains(string(rawShared), "cross_actor_2xx_overlap") {
		t.Fatalf("task 11 saw task 22's traffic on shared.test: %s", string(rawShared))
	}

	// Task 11 querying app-a.test sees task_a_jar ONLY, never task_b_jar or ord_2201.
	repA11, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "app-a.test", TaskIDs: []int64{11}})
	if err != nil {
		t.Fatal(err)
	}
	rawA11, _ := json.Marshal(repA11)
	if !strings.Contains(string(rawA11), "task_a_jar") || strings.Contains(string(rawA11), "task_b_jar") || strings.Contains(string(rawA11), "ord_2201") {
		t.Fatalf("task 11 app-a.test isolation violated: %s", string(rawA11))
	}

	// Task 11 querying app-b.test sees ZERO exchanges and ZERO SessionVault jars from app-b.test!
	repB11, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "app-b.test", TaskIDs: []int64{11}})
	if err != nil {
		t.Fatal(err)
	}
	if repB11.Scanned != 0 || len(repB11.Objects) != 0 || len(repB11.Candidates) != 0 || len(repB11.LiveSessionJars) != 0 {
		t.Fatalf("task 11 querying app-b.test leaked foreign data/jars: %+v", repB11)
	}

	// Scoped tool fails closed when no task context is attached.
	noScope := tr.ScopedTools(func(context.Context) []int64 { return nil })
	tool := scopedTrafficTool(t, noScope, "traffic_state_twin")
	isErr, out := callScopedTrafficTool(t, context.Background(), tool, `{"host":"app-a.test"}`)
	if !isErr || !strings.Contains(out, "require a task context") {
		t.Fatalf("missing task context did not fail closed: err=%v out=%s", isErr, out)
	}
}

func TestStateTwinDeterminismBoundsEmptyAndMalformed(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	alice := http.Header{"Authorization": {"Bearer alice-bounds-token"}}

	// 1. Empty traffic returns clean empty report.
	emptyRep, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "empty.test", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatalf("empty StateTwin failed: %v", err)
	}
	if emptyRep.Scanned != 0 || len(emptyRep.Candidates) != 0 || len(emptyRep.Objects) != 0 {
		t.Fatalf("unexpected empty report: %+v", emptyRep)
	}
	tool := scopedTrafficTool(t, tr.ScopedTools(func(context.Context) []int64 { return []int64{1} }), "traffic_state_twin")
	isErr, out := callScopedTrafficTool(t, context.Background(), tool, `{"host":"empty.test"}`)
	if isErr || !strings.Contains(out, "No stateful object lifecycles") {
		t.Fatalf("empty tool call = err:%v %s", isErr, out)
	}

	// 2. Malformed JSON does not error; gzip-compressed valid JSON is decoded cleanly.
	seedStateExchange(t, tr, "1", "POST", "https://api.bounds.test/v1/items",
		alice, []byte(`{not valid json`), 200, nil, []byte(`{broken json`))

	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	_, _ = gzw.Write([]byte(`{"item_id":"itm_101","status":"approved","stock":10,"is_admin":false}`))
	_ = gzw.Close()
	seedStateExchange(t, tr, "1", "POST", "https://api.bounds.test/v1/items",
		alice, []byte(`{"name":"chair"}`),
		201, http.Header{"Content-Type": {"application/json"}, "Content-Encoding": {"gzip"}}, gzBuf.Bytes())

	// 3. Exceed stMaxTransitionsPerObj (32) on one object -> Transitions capped at 32 with TransitionsTruncated=true.
	for i := 1; i <= 40; i++ {
		seedStateExchange(t, tr, "1", "POST", "https://api.bounds.test/v1/wallets/wal_900/withdraw",
			alice, []byte(`{"amount":1}`),
			200, nil, []byte(fmt.Sprintf(`{"wallet_id":"wal_900","balance":%d}`, 1000-i)))
	}

	// 4. Candidate limit truncation & byte-for-byte determinism across repeated runs.
	rep1, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "bounds.test", Limit: 2, TaskIDs: []int64{1}})
	if err != nil {
		t.Fatalf("bounds StateTwin failed: %v", err)
	}
	if !rep1.Truncated || len(rep1.Candidates) != 2 || rep1.CandidateCount <= 2 {
		t.Fatalf("expected truncated=true len=2 total>2, got truncated=%v len=%d total=%d", rep1.Truncated, len(rep1.Candidates), rep1.CandidateCount)
	}
	var sawGzipObj, sawCappedWallet bool
	for _, o := range rep1.Objects {
		if o.ObjectID == "itm_101" && o.CurrentState["status"] == "approved" {
			sawGzipObj = true
		}
		if o.ObjectID == "wal_900" {
			sawCappedWallet = true
			if len(o.Transitions) != stMaxTransitionsPerObj || !o.TransitionsTruncated || o.TransitionCount != 40 {
				t.Fatalf("wal_900 transitions bound wrong: len=%d trunc=%v total=%d", len(o.Transitions), o.TransitionsTruncated, o.TransitionCount)
			}
		}
	}
	if !sawGzipObj || !sawCappedWallet {
		t.Fatalf("missing gzip or capped wallet object: gzip=%v wallet=%v objs=%+v", sawGzipObj, sawCappedWallet, rep1.Objects)
	}

	raw1, _ := json.Marshal(rep1)
	for i := range 5 {
		repN, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "bounds.test", Limit: 2, TaskIDs: []int64{1}})
		if err != nil {
			t.Fatal(err)
		}
		rawN, _ := json.Marshal(repN)
		if !bytes.Equal(raw1, rawN) {
			t.Fatalf("non-deterministic output on run %d:\nrun1=%s\nrunN=%s", i, raw1, rawN)
		}
	}
}

func TestStateTwinNestedResourceFamilyAndPortFilter(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	alice := http.Header{"Authorization": {"Bearer alice-nested-token"}}

	// Nested org resource: /v1/orgs/org_12/orders + /v1/orgs/org_12/orders/ord_99/approve must share family /v1/orgs/{id}/orders and object ord_99.
	seedStateExchange(t, tr, "1", "POST", "https://shop.test/v1/orgs/org_12/orders",
		alice, []byte(`{"item":"a"}`), 201, nil, []byte(`{"order_id":"ord_99","status":"draft"}`))
	seedStateExchange(t, tr, "1", "POST", "https://shop.test/v1/orgs/org_12/orders/ord_99/approve",
		alice, nil, 200, nil, []byte(`{"status":"approved"}`))

	// Port 8080 exchange must not mix into port 443 query.
	seedStateExchange(t, tr, "1", "POST", "http://shop.test:8080/v1/orders",
		alice, []byte(`{"item":"other"}`), 201, nil, []byte(`{"order_id":"ord_8080","status":"approved"}`))

	rep, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "https://shop.test:443", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Host != "shop.test:443" || rep.Scanned != 2 {
		t.Fatalf("port 443 report = host:%q scanned:%d, want shop.test:443 scanned:2", rep.Host, rep.Scanned)
	}
	if len(rep.Objects) != 1 || rep.Objects[0].RoutePattern != "/v1/orgs/{id}/orders" || rep.Objects[0].ObjectID != "ord_99" || rep.Objects[0].TransitionCount != 2 {
		t.Fatalf("nested object reconstruction wrong: %+v", rep.Objects)
	}
}

func TestStateTwinToolContract(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	var found bool
	for _, tool := range tr.Tools() {
		if tool.Name() != "traffic_state_twin" {
			continue
		}
		found = true
		if !tool.IsReadOnly(nil) {
			t.Fatal("traffic_state_twin must be read-only")
		}
		schemaBytes, err := json.Marshal(tool.InputSchema())
		if err != nil {
			t.Fatalf("marshal schema: %v", err)
		}
		if len(schemaBytes) > 900 {
			t.Fatalf("traffic_state_twin schema too large: %d bytes > 900", len(schemaBytes))
		}
		if len(tool.Description())+len(schemaBytes) > 900 {
			t.Fatalf("traffic_state_twin description+schema too large: %d bytes > 900", len(tool.Description())+len(schemaBytes))
		}
	}
	if !found {
		t.Fatal("traffic_state_twin missing from Traffic.Tools()")
	}
	// Also verify SeedToolMetas includes it safely without panicking.
	var seeded bool
	for _, tool := range SeedToolMetas() {
		if tool.Name() == "traffic_state_twin" {
			seeded = true
		}
	}
	if !seeded {
		t.Fatal("traffic_state_twin missing from SeedToolMetas()")
	}
}

func TestStateTwinRedactsNumericSessionVaultSecrets(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	const numericCookie = "12345678"
	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "num_jar", Jar: "normal", Sites: []string{"api.num.test"},
		Cookies: []SessionCookie{{Name: "sid", Value: numericCookie, Domain: "api.num.test", Path: "/", HostOnly: true}},
	}); err != nil {
		t.Fatal(err)
	}
	alice := http.Header{"Authorization": {"Bearer alice-num-token"}}
	seedStateExchange(t, tr, "1", "GET", "https://api.num.test/v1/wallets/42",
		alice, nil, 200, nil, []byte(`{"id":42,"balance":12345678,"status":"active"}`))

	rep, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "num.test", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rep)
	if strings.Contains(string(raw), numericCookie) {
		t.Fatalf("numeric SessionVault secret %q leaked into report: %s", numericCookie, string(raw))
	}
	if len(rep.Objects) != 1 || rep.Objects[0].ObjectID != "42" || rep.Objects[0].CurrentState["status"] != "active" {
		t.Fatalf("expected non-secret fields preserved, got %+v", rep.Objects)
	}
	if _, leaked := rep.Objects[0].CurrentState["balance"]; leaked {
		t.Fatalf("balance matching numeric SessionVault secret should be dropped: %+v", rep.Objects[0].CurrentState)
	}
}

func TestStateTwinSanitizesFallbackPathSegments(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	const (
		dottedJWT   = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
		emailSeg    = "alice@example.com"
		vaultSecret = "VAULT_PATH_SECRET_TOKEN_999"
		skPrefix    = "sk_live_abc123456"
	)
	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "path_jar", Jar: "normal", Sites: []string{"api.path.test"},
		Cookies: []SessionCookie{{Name: "sid", Value: vaultSecret, Domain: "api.path.test", Path: "/", HostOnly: true}},
	}); err != nil {
		t.Fatal(err)
	}
	alice := http.Header{"Authorization": {"Bearer alice-path-token"}}
	seedStateExchange(t, tr, "1", "POST", "https://api.path.test/v1/reset/"+dottedJWT,
		alice, []byte(`{"status":"verified"}`), 200, nil, []byte(`{"status":"verified"}`))
	seedStateExchange(t, tr, "1", "POST", "https://api.path.test/v1/users/"+emailSeg+"/activate",
		alice, nil, 200, nil, []byte(`{"status":"active"}`))
	seedStateExchange(t, tr, "1", "POST", "https://api.path.test/v1/callback/"+vaultSecret+"/confirm",
		alice, nil, 200, nil, []byte(`{"status":"confirmed"}`))
	seedStateExchange(t, tr, "1", "POST", "https://api.path.test/v1/hooks/"+skPrefix+"/approve",
		alice, nil, 200, nil, []byte(`{"status":"approved"}`))

	rep, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "path.test", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rep)
	s := string(raw)
	for _, secret := range []string{dottedJWT, emailSeg, vaultSecret, skPrefix} {
		if strings.Contains(s, secret) {
			t.Fatalf("sensitive fallback path segment %q leaked into report: %s", secret, s)
		}
	}
	if !strings.Contains(s, "{redacted}") {
		t.Fatalf("expected {redacted} placeholder for sanitized path segments: %s", s)
	}
}

func TestStateTwinOwningResourceBoundaryNotHijackedByNestedObject(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	alice := http.Header{"Authorization": {"Bearer alice-nested-obj-token"}}

	// Nested customer object comes alphabetically before top-level id/status; must NOT hijack parent order.
	seedStateExchange(t, tr, "1", "POST", "https://api.res.test/v1/orders",
		alice, []byte(`{"item":"desk"}`),
		201, nil, []byte(`{"customer":{"id":42,"status":"active","role":"vip"},"id":100,"status":"draft"}`))

	// Standard envelope wrapper {"data":{...}} MUST still unwrap cleanly.
	seedStateExchange(t, tr, "1", "POST", "https://api.res.test/v1/invoices",
		alice, []byte(`{"amount":50}`),
		201, nil, []byte(`{"data":{"invoice_id":"inv_200","status":"pending"}}`))

	rep, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "res.test", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatal(err)
	}
	var sawOrder100, sawInv200 bool
	for _, obj := range rep.Objects {
		if obj.ObjectID == "42" {
			t.Fatalf("nested customer id 42 hijacked parent order object: %+v", rep.Objects)
		}
		if obj.RoutePattern == "/v1/orders" && obj.ObjectID == "100" {
			sawOrder100 = true
			if obj.CurrentState["status"] != "draft" {
				t.Errorf("order 100 status = %q, want draft (nested customer status must not hijack)", obj.CurrentState["status"])
			}
			if _, leakedRole := obj.CurrentState["role"]; leakedRole {
				t.Errorf("nested customer role bled into parent order state: %+v", obj.CurrentState)
			}
		}
		if obj.RoutePattern == "/v1/invoices" && obj.ObjectID == "inv_200" && obj.CurrentState["status"] == "pending" {
			sawInv200 = true
		}
	}
	if !sawOrder100 || !sawInv200 {
		t.Fatalf("expected order 100 and enveloped inv_200, got %+v", rep.Objects)
	}
}

func TestStateTwinIsolatesSubdomainsAndParentResources(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	alice := http.Header{"Authorization": {"Bearer alice-iso-token"}}
	bob := http.Header{"Authorization": {"Bearer bob-iso-token"}}

	// Different subdomains with identical route and object ID must stay separate.
	seedStateExchange(t, tr, "1", "PATCH", "https://a.shop.test/v1/orders/42",
		alice, []byte(`{"status":"pending"}`), 200, nil, []byte(`{"id":42,"status":"pending"}`))
	seedStateExchange(t, tr, "1", "PATCH", "https://b.shop.test/v1/orders/42",
		bob, []byte(`{"status":"pending"}`), 200, nil, []byte(`{"id":42,"status":"pending"}`))

	// Different parent org IDs with identical child order ID must stay separate.
	seedStateExchange(t, tr, "1", "PATCH", "https://a.shop.test/v1/orgs/10/orders/42",
		alice, []byte(`{"status":"pending"}`), 200, nil, []byte(`{"id":42,"status":"pending"}`))
	seedStateExchange(t, tr, "1", "PATCH", "https://a.shop.test/v1/orgs/20/orders/42",
		bob, []byte(`{"status":"pending"}`), 200, nil, []byte(`{"id":42,"status":"pending"}`))

	rep, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "shop.test", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.TrackedObjects != 4 {
		t.Fatalf("tracked_objects = %d, want 4 distinct objects across subdomains/parents: %+v", rep.TrackedObjects, rep.Objects)
	}
	for _, c := range rep.Candidates {
		if c.Kind == "cross_actor_state_mutation" && c.Subtype == "cross_actor_2xx_overlap" {
			t.Fatalf("false cross_actor_2xx_overlap across distinct origins/parents: %+v", c)
		}
	}
}

func TestStateTwinReqStateCapIsDeterministic(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	alice := http.Header{"Authorization": {"Bearer alice-cap-token"}}

	// 28 state-bearing keys in request body with 204 No Content response (> stMaxStateFieldsPerSnap=24).
	body := `{"active":true,"admin":false,"amount":10,"approved":false,"available":5,"balance":100,"claimed":false,` +
		`"coins":2,"completed":false,"confirmed":false,"count":1,"credit":3,"credits":4,"discount":5,"enabled":true,` +
		`"finalized":false,"inventory":6,"is_active":true,"is_admin":false,"is_approved":false,"is_completed":false,` +
		`"is_confirmed":false,"is_enabled":true,"is_paid":false,"is_staff":false,"is_superuser":false,"level":1,"limit":9}`
	seedStateExchange(t, tr, "1", "PATCH", "https://api.cap.test/v1/orders/ord_300",
		alice, []byte(body), 204, nil, nil)

	rep0, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "cap.test", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep0.Objects) != 1 || len(rep0.Objects[0].CurrentState) != stMaxStateFieldsPerSnap {
		t.Fatalf("expected 1 object with %d capped fields, got %+v", stMaxStateFieldsPerSnap, rep0.Objects)
	}
	raw0, _ := json.Marshal(rep0)
	for i := range 10 {
		repN, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "cap.test", TaskIDs: []int64{1}})
		if err != nil {
			t.Fatal(err)
		}
		rawN, _ := json.Marshal(repN)
		if !bytes.Equal(raw0, rawN) {
			t.Fatalf("non-deterministic reqState cap on run %d", i)
		}
	}
}

func TestStateTwinDoesNotCommitHTTP202RequestedState(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	alice := http.Header{"Authorization": {"Bearer alice-202-token"}}

	seedStateExchange(t, tr, "1", "POST", "https://api.async.test/v1/orders",
		alice, []byte(`{"item":"chair"}`), 201, nil, []byte(`{"order_id":"ord_400","status":"draft"}`))
	seedStateExchange(t, tr, "1", "PATCH", "https://api.async.test/v1/orders/ord_400",
		alice, []byte(`{"status":"shipped"}`), 202, nil, []byte(`{"queued":true}`))

	rep, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "async.test", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Objects) != 1 || rep.Objects[0].CurrentState["status"] != "draft" {
		t.Fatalf("HTTP 202 erroneously committed requested state: %+v", rep.Objects)
	}
	for _, c := range rep.Candidates {
		if c.Kind == "workflow_step_skip" && c.Subtype == "direct_terminal_jump" {
			t.Fatalf("HTTP 202 queued response triggered false direct_terminal_jump: %+v", c)
		}
	}
}

func TestStateTwinCollectionCreationPrefersResponseOrLocationID(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	alice := http.Header{"Authorization": {"Bearer alice-create-token"}}

	// POST collection with foreign key product_id in request body; response returns created order_id.
	seedStateExchange(t, tr, "1", "POST", "https://api.create.test/v1/orders",
		alice, []byte(`{"product_id":"prod_42"}`),
		201, nil, []byte(`{"order_id":"ord_500","status":"draft"}`))

	// POST collection with foreign key product_id in request body; Location header returns created ID.
	seedStateExchange(t, tr, "1", "POST", "https://api.create.test/v1/orders",
		alice, []byte(`{"product_id":"prod_43"}`),
		201, http.Header{"Content-Type": {"application/json"}, "Location": {"/v1/orders/ord_501"}},
		[]byte(`{"status":"draft"}`))

	rep, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "create.test", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, o := range rep.Objects {
		ids[o.ObjectID] = true
	}
	if !ids["ord_500"] || !ids["ord_501"] || ids["prod_42"] || ids["prod_43"] {
		t.Fatalf("collection creation used foreign request-body ID instead of response/Location ID: %+v", rep.Objects)
	}
}

func TestStateTwinMultiStepTracksLatestMutationPastCapAndSkipsGETReplay(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	alice := http.Header{"Authorization": {"Bearer alice-cap-step-token"}}

	// Case A: >32 transitions on ord_600 ending with POST /ship at transition #35.
	seedStateExchange(t, tr, "1", "POST", "https://api.step.test/v1/orders",
		alice, []byte(`{"item":"a"}`), 201, nil, []byte(`{"order_id":"ord_600","status":"draft","balance":1000}`))
	for i := 1; i <= 33; i++ {
		seedStateExchange(t, tr, "1", "PATCH", "https://api.step.test/v1/orders/ord_600",
			alice, []byte(`{"status":"pending"}`), 200, nil, []byte(fmt.Sprintf(`{"order_id":"ord_600","status":"pending","balance":%d}`, 1000-i)))
	}
	shipEx := seedStateExchange(t, tr, "1", "POST", "https://api.step.test/v1/orders/ord_600/ship",
		alice, nil, 200, nil, []byte(`{"order_id":"ord_600","status":"shipped","balance":967}`))
	// Trailing GET snapshot must NOT replace latestMutTr as replay target!
	seedStateExchange(t, tr, "1", "GET", "https://api.step.test/v1/orders/ord_600",
		alice, nil, 200, nil, []byte(`{"order_id":"ord_600","status":"delivered","balance":967}`))

	// Case B: GET-only lifecycle on /v1/tickets (no mutating endpoints captured).
	seedStateExchange(t, tr, "1", "GET", "https://api.step.test/v1/tickets/tkt_1",
		alice, nil, 200, nil, []byte(`{"ticket_id":"tkt_1","status":"draft"}`))
	seedStateExchange(t, tr, "1", "GET", "https://api.step.test/v1/tickets/tkt_1",
		alice, nil, 200, nil, []byte(`{"ticket_id":"tkt_1","status":"completed"}`))

	rep, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "step.test", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatal(err)
	}
	var sawOrderMulti, sawTicketPassive bool
	for _, c := range rep.Candidates {
		if c.Kind != "workflow_step_skip" || c.Subtype != "multi_step_lifecycle" {
			continue
		}
		if c.RoutePattern == "/v1/orders" {
			sawOrderMulti = true
			if c.SampleID != shipEx || c.Route != "POST /v1/orders/{id}/ship" {
				t.Errorf("orders multi_step_lifecycle should track latest mutating transition past cap (#35 %s), got route=%q sample=%q", shipEx, c.Route, c.SampleID)
			}
			if strings.HasPrefix(c.Route, "GET ") {
				t.Errorf("orders multi_step_lifecycle must not recommend replaying GET: %+v", c)
			}
		}
		if c.RoutePattern == "/v1/tickets" {
			sawTicketPassive = true
			if c.RecommendedTool != "" || strings.Contains(c.NextStep, "replay GET") {
				t.Errorf("GET-only lifecycle must not recommend replaying GET: %+v", c)
			}
		}
	}
	if !sawOrderMulti || !sawTicketPassive {
		t.Fatalf("missing multi_step_lifecycle assertions: order=%v ticket=%v cands=%+v", sawOrderMulti, sawTicketPassive, rep.Candidates)
	}
}

func TestStateTwinLiveSessionJarLeadIgnoresActorCountGate(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	alice := http.Header{"Authorization": {"Bearer alice-gate-token"}}
	bob := http.Header{"Authorization": {"Bearer bob-gate-token"}}
	carol := http.Header{"Authorization": {"Bearer carol-gate-token"}}

	// Only 1 live SessionVault jar on api.gate.test, while 3 recorded actors touch ord_700 (1x 200 + 2x 403).
	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "live_jar", Jar: "incognito", Sites: []string{"api.gate.test"},
		Cookies: []SessionCookie{{Name: "sid", Value: "LIVE_GATE_COOKIE_SECRET_1234", Domain: "api.gate.test", Path: "/", HostOnly: true}},
	}); err != nil {
		t.Fatal(err)
	}
	mutEx := seedStateExchange(t, tr, "1", "PATCH", "https://api.gate.test/v1/orders/ord_700",
		alice, []byte(`{"status":"pending"}`), 200, nil, []byte(`{"order_id":"ord_700","status":"pending"}`))
	seedStateExchange(t, tr, "1", "PATCH", "https://api.gate.test/v1/orders/ord_700",
		bob, []byte(`{"status":"pending"}`), 403, nil, []byte(`{"error":"forbidden"}`))
	seedStateExchange(t, tr, "1", "PATCH", "https://api.gate.test/v1/orders/ord_700",
		carol, []byte(`{"status":"pending"}`), 403, nil, []byte(`{"error":"forbidden"}`))

	rep, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "gate.test", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatal(err)
	}
	var sawLive bool
	for _, c := range rep.Candidates {
		if c.Kind == "cross_actor_state_mutation" && c.Subtype == "live_session_untested" && c.SampleID == mutEx {
			sawLive = true
			if strings.Join(c.SessionJars, ",") != "live_jar" {
				t.Errorf("SessionJars = %v, want [live_jar]", c.SessionJars)
			}
		}
	}
	if !sawLive {
		t.Fatalf("live_session_untested was suppressed by recorded actor count: %+v", rep.Candidates)
	}
}

func TestStateTwinSanitizesIDFieldComponents(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	alice := http.Header{"Authorization": {"Bearer alice-idfield-token"}}

	// Envelope keyed by email PII and query param carrying email PII.
	seedStateExchange(t, tr, "1", "POST", "https://api.idfield.test/v1/orders",
		alice, []byte(`{"item":"a"}`), 201, nil, []byte(`{"alice@example.com":{"order_id":"ord_800","status":"draft"}}`))
	seedStateExchange(t, tr, "1", "POST", "https://api.idfield.test/v1/orders/approve?alice@example.com_id=ord_801",
		alice, nil, 200, nil, []byte(`{"status":"approved"}`))

	rep, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "idfield.test", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rep)
	if strings.Contains(string(raw), "alice@example.com") {
		t.Fatalf("email PII leaked via IDField: %s", string(raw))
	}
	var sawSanitized bool
	for _, o := range rep.Objects {
		if o.ObjectID == "ord_800" && o.IDField == "[redacted].order_id" {
			sawSanitized = true
		}
	}
	if !sawSanitized {
		t.Fatalf("expected sanitized IDField '[redacted].order_id' for ord_800, got %+v", rep.Objects)
	}
}

func TestStateTwinExactPrecisionRaceDeltaAbove2Pow53(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	alice := http.Header{"Authorization": {"Bearer alice-big-token"}}

	// 9007199254740993 and 9007199254740992 both round to 9007199254740992 in float64!
	seedStateExchange(t, tr, "1", "GET", "https://api.big.test/v1/wallets/wal_big1",
		alice, nil, 200, nil, []byte(`{"wallet_id":"wal_big1","balance":9007199254740993}`))
	withdrawEx := seedStateExchange(t, tr, "1", "POST", "https://api.big.test/v1/wallets/wal_big1/withdraw",
		alice, []byte(`{"amount":1}`), 200, nil, []byte(`{"wallet_id":"wal_big1","balance":9007199254740992}`))

	rep, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "big.test", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatal(err)
	}
	var sawExact bool
	for _, c := range rep.Candidates {
		if c.Kind == "race_window_candidate" && c.SampleID == withdrawEx {
			if c.Severity == "high" && strings.Contains(c.Delta, "balance: 9007199254740993 -> 9007199254740992 (-1)") {
				sawExact = true
			} else {
				t.Fatalf("unexpected big-int race delta: %+v", c)
			}
		}
	}
	if !sawExact {
		t.Fatalf("missing high-severity exact-precision race candidate: %+v", rep.Candidates)
	}
}
