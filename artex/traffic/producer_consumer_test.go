package traffic

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func seedFlowExchange(t *testing.T, tr *Traffic, method, rawURL string, reqHdr http.Header, reqBody []byte, status int, respHdr http.Header, respBody []byte, durationMs int64) string {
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
		nil, "1", durationMs,
	)
	var id string
	if err := tr.DB().QueryRow(`SELECT id FROM exchanges ORDER BY rowid DESC LIMIT 1`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestObjectFlowDetectsCrossActorOverlapAndUntestedBOLA(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	aliceHdr := http.Header{"Authorization": {"Bearer alice-secret-jwt-token"}}
	bobHdr := http.Header{"Authorization": {"Bearer bob-secret-jwt-token"}}

	// 1. Alice creates order ord_88421 (Producer P-API).
	prodOrderID := seedFlowExchange(t, tr, "POST", "https://api.shop.test/v1/orders",
		aliceHdr, []byte(`{"item":"laptop"}`),
		201, nil, []byte(`{"order_id":"ord_88421","status":"created","password":"SUPER_SECRET_PASSWORD","access_token":"tok_99999"}`), 25)

	// 2. Alice reads her order (Consumer C-API, same actor).
	seedFlowExchange(t, tr, "GET", "https://api.shop.test/v1/orders/ord_88421",
		aliceHdr, nil, 200, nil, []byte(`{"order_id":"ord_88421","owner":"alice"}`), 20)

	// 3. Bob accesses Alice's order and receives 200 -> cross_actor_2xx_overlap!
	bobOrderID := seedFlowExchange(t, tr, "GET", "https://api.shop.test/v1/orders/ord_88421",
		bobHdr, nil, 200, nil, []byte(`{"order_id":"ord_88421","owner":"alice"}`), 22)

	// 4. Alice creates an invoice UUID via Location header + JSON, reads it herself,
	//    but Bob has NEVER tried it -> cross_actor_untested!
	invUUID := "550e8400-e29b-41d4-a716-446655440000"
	prodInvID := seedFlowExchange(t, tr, "POST", "https://api.shop.test/v1/invoices",
		aliceHdr, []byte(`{"amount":42}`),
		201, http.Header{"Content-Type": {"application/json"}, "Location": {"/v1/invoices/" + invUUID}},
		[]byte(`{"invoice_id":"`+invUUID+`"}`), 30)
	consInvID := seedFlowExchange(t, tr, "GET", "https://api.shop.test/v1/invoices/"+invUUID,
		aliceHdr, nil, 200, nil, []byte(`{"invoice_id":"`+invUUID+`","amount":42}`), 18)

	// Query by root domain "shop.test" to verify subdomain matching too.
	rep, err := tr.ObjectFlow(context.Background(), "shop.test", 20)
	if err != nil {
		t.Fatalf("ObjectFlow failed: %v", err)
	}
	if rep.Scanned != 5 {
		t.Fatalf("scanned=%d, want 5", rep.Scanned)
	}
	if len(rep.ObservedActors) != 2 {
		t.Fatalf("observed_actors=%v, want 2 distinct actor hashes", rep.ObservedActors)
	}
	raw, _ := json.Marshal(rep)
	s := string(raw)
	for _, secret := range []string{"alice-secret-jwt-token", "bob-secret-jwt-token", "SUPER_SECRET_PASSWORD", "tok_99999"} {
		if strings.Contains(s, secret) {
			t.Fatalf("secret %q leaked into ObjectFlow report: %s", secret, s)
		}
	}

	var sawOverlap, sawUntested bool
	for _, c := range rep.Candidates {
		if c.Kind == "cross_actor_2xx_overlap" && c.ProducerSampleID == prodOrderID && c.ConsumerSampleID == bobOrderID {
			sawOverlap = true
			if c.IDField != "order_id" || c.ConsumerLocation != "path" {
				t.Errorf("unexpected overlap fields: %+v", c)
			}
		}
		if c.Kind == "cross_actor_untested" && c.ProducerSampleID == prodInvID && c.ConsumerSampleID == consInvID {
			sawUntested = true
			if len(c.UntestedActors) != 1 {
				t.Errorf("expected 1 untested actor (bob), got %v", c.UntestedActors)
			}
		}
	}
	if !sawOverlap {
		t.Fatalf("missing cross_actor_2xx_overlap candidate: %+v", rep.Candidates)
	}
	if !sawUntested {
		t.Fatalf("missing cross_actor_untested candidate: %+v", rep.Candidates)
	}
	// Deterministic ranking: cross_actor_2xx_overlap must precede cross_actor_untested.
	if rep.Candidates[0].Kind != "cross_actor_2xx_overlap" {
		t.Fatalf("expected overlap ranked first, got %s", rep.Candidates[0].Kind)
	}
}

func TestObjectFlowIDKeyRules(t *testing.T) {
	t.Parallel()
	for key, want := range map[string]bool{
		"id": true, "order_id": true, "orderId": true, "orderID": true, "ORDER_ID": true, "userid": true, "jobid": true,
		"itemid": true, "invoice-uuid": true, "parent_ref": true, "author_id": true, "authorId": true,
		// words that only end in "id"
		"valid": false, "is_valid": false, "isValid": false, "paid": false, "amountPaid": false, "android": false,
		"grid": false, "bid": false, "min_bid": false,
		// credentials, whatever they end in
		"session_id": false, "authorization": false, "auth_id": false, "token_id": false, "api_key_id": false,
		"name": false, "": false,
	} {
		if got := pcIsIDKey(key); got != want {
			t.Errorf("pcIsIDKey(%q) = %v, want %v", key, got, want)
		}
	}
	// "author" names an object, so its subtree is walked; "authorization" is skipped.
	if pcIsSecretKey("author") || !pcIsSecretKey("authorization") || !pcIsSecretKey("Authorization") {
		t.Errorf("author / authorization: %v %v", pcIsSecretKey("author"), pcIsSecretKey("authorization"))
	}
}

// A numeric value under a key that merely ends in "id" is no object ID: with
// "paid": 100 read as one, any route that later carries 100 became a
// consumer of it.
func TestObjectFlowIgnoresValuesOfNonIDKeys(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	alice := http.Header{"Authorization": {"Bearer alice-secret-jwt-token"}}
	bob := http.Header{"Authorization": {"Bearer bob-secret-jwt-token"}}
	seedFlowExchange(t, tr, "POST", "https://api.shop.test/v1/checkout", alice, []byte(`{"cart":"c"}`),
		201, nil, []byte(`{"paid":100777,"is_valid":100778,"status":"ok"}`), 25)
	seedFlowExchange(t, tr, "GET", "https://api.shop.test/v1/products/100777", bob, nil, 200, nil, []byte(`{"name":"desk"}`), 20)
	seedFlowExchange(t, tr, "GET", "https://api.shop.test/v1/products/100778", bob, nil, 200, nil, []byte(`{"name":"lamp"}`), 20)

	rep, err := tr.ObjectFlow(context.Background(), "shop.test", 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Candidates) != 0 {
		t.Fatalf("an amount and a flag were read as object IDs: %+v", rep.Candidates)
	}
}

// A state-changing consumer route gets a warning in its next step: the replay
// a candidate leads to must not hit somebody else's object with a DELETE.
func TestObjectFlowWarnsOnStateChangingConsumer(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	alice := http.Header{"Authorization": {"Bearer alice-secret-jwt-token"}}
	bob := http.Header{"Authorization": {"Bearer bob-secret-jwt-token"}}
	seedFlowExchange(t, tr, "POST", "https://api.shop.test/v1/notes", alice, []byte(`{"text":"n"}`),
		201, nil, []byte(`{"note_id":"note_55120"}`), 25)
	seedFlowExchange(t, tr, "DELETE", "https://api.shop.test/v1/notes/note_55120", alice, nil, 204, nil, nil, 20)
	seedFlowExchange(t, tr, "GET", "https://api.shop.test/v1/me", bob, nil, 200, nil, []byte(`{"name":"bob"}`), 20)

	rep, err := tr.ObjectFlow(context.Background(), "shop.test", 20)
	if err != nil {
		t.Fatal(err)
	}
	var seen bool
	for _, c := range rep.Candidates {
		if c.Kind != "cross_actor_untested" || !strings.HasPrefix(c.ConsumerRoute, "DELETE ") {
			continue
		}
		seen = true
		if !strings.Contains(c.NextStep, "changes state") {
			t.Errorf("no warning on a DELETE consumer: %q", c.NextStep)
		}
	}
	if !seen {
		t.Fatalf("no cross_actor_untested candidate on the DELETE route: %+v", rep.Candidates)
	}
}

func TestObjectFlowPortFiltering(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	alice := http.Header{"Authorization": {"Bearer alice-secret-jwt-token"}}
	bob := http.Header{"Authorization": {"Bearer bob-secret-jwt-token"}}

	// Implicit default port 443 on shop.test.
	seedFlowExchange(t, tr, "POST", "https://shop.test/v1/orders", alice, []byte(`{"item":"a"}`), 201, nil, []byte(`{"order_id":"ord_44301"}`), 20)
	seedFlowExchange(t, tr, "GET", "https://shop.test/v1/orders/ord_44301", bob, nil, 200, nil, []byte(`{"order_id":"ord_44301"}`), 20)

	// Implicit default port 80 on shop.test.
	seedFlowExchange(t, tr, "POST", "http://shop.test/v1/orders", alice, []byte(`{"item":"b"}`), 201, nil, []byte(`{"order_id":"ord_80001"}`), 20)
	seedFlowExchange(t, tr, "GET", "http://shop.test/v1/orders/ord_80001", bob, nil, 200, nil, []byte(`{"order_id":"ord_80001"}`), 20)

	// Port 8080 (prefix collision with :80), query-string ":80", and subdomain on :80 must be excluded.
	seedFlowExchange(t, tr, "POST", "http://shop.test:8080/v1/orders", alice, []byte(`{"item":"c"}`), 201, nil, []byte(`{"order_id":"ord_80801"}`), 20)
	seedFlowExchange(t, tr, "GET", "https://shop.test/v1/orders/ord_44301?ref=http://evil.test:80/", bob, nil, 200, nil, []byte(`{"order_id":"ord_44301"}`), 20)
	seedFlowExchange(t, tr, "POST", "http://sub.shop.test:80/v1/orders", alice, []byte(`{"item":"d"}`), 201, nil, []byte(`{"order_id":"ord_99901"}`), 20)

	rep80, err := tr.ObjectFlow(context.Background(), "shop.test:80", 20)
	if err != nil {
		t.Fatal(err)
	}
	if rep80.Host != "shop.test:80" || rep80.Scanned != 2 || rep80.TrackedObjectIDs != 1 {
		t.Fatalf("shop.test:80: host=%q scanned=%d tracked=%d, want host=shop.test:80 scanned=2 tracked=1", rep80.Host, rep80.Scanned, rep80.TrackedObjectIDs)
	}

	rep443, err := tr.ObjectFlow(context.Background(), "https://shop.test:443", 20)
	if err != nil {
		t.Fatal(err)
	}
	if rep443.Host != "shop.test:443" || rep443.Scanned != 3 || rep443.TrackedObjectIDs != 1 {
		t.Fatalf("shop.test:443: host=%q scanned=%d tracked=%d, want host=shop.test:443 scanned=3 tracked=1", rep443.Host, rep443.Scanned, rep443.TrackedObjectIDs)
	}
}

func TestObjectFlowToolContract(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	var found bool
	for _, tool := range tr.Tools() {
		if tool.Name() == "traffic_object_flow" {
			found = true
			if !tool.IsReadOnly(nil) {
				t.Fatal("traffic_object_flow must be read-only")
			}
		}
	}
	if !found {
		t.Fatal("traffic_object_flow missing from Traffic.Tools()")
	}
}
