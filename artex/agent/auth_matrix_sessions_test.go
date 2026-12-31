package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	vaultAliceCookie = "vault-alice-sess-99aabbccdd"
	vaultAliceAdmin  = "vault-alice-admin-77889900aa"
	vaultBobCookie   = "vault-bob-sess-1122334455"
	vaultBobJWT      = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJib2IifQ.vaultbobsig12345"
	vaultRotatedSet  = "rotated-fresh-cookie-secret-5566"
)

func TestBrowserSessionsToolRegistrationAndSafety(t *testing.T) {
	t.Parallel()
	m := newMatrixRun(t)

	hasBrowserSessions := func(ctx context.Context) bool {
		for _, c := range withWireTools(ctx, NewToolSet(nil, "worker"), nil) {
			if c.Name() == browserSessionsToolName {
				b, err := json.Marshal(c.InputSchema())
				if err != nil || strings.Contains(string(b), "null") {
					t.Errorf("browser_sessions schema invalid: %v %s", err, b)
				}
				return true
			}
		}
		return false
	}

	if hasBrowserSessions(t.Context()) {
		t.Fatal("browser_sessions should not exist without recorder")
	}
	if hasBrowserSessions(WithWireRecorder(t.Context(), &fakeWireRecorder{})) {
		t.Fatal("browser_sessions should not exist when recorder lacks sessionVaultReader")
	}
	if hasBrowserSessions(m.ctx) { // AutoAR: the original offers it here
		t.Fatal("browser_sessions is offered, but nothing fills the store it lists")
	}

	_, err := m.tr.Sessions().Upsert(traffic.SessionUpsert{
		Label: "account_b",
		Jar:   "incognito",
		Sites: []string{"127.0.0.1"},
		Cookies: []traffic.SessionCookie{
			{Name: "sid", Value: vaultBobCookie, Domain: "127.0.0.1", Path: "/", HostOnly: true, HTTPOnly: true},
		},
		Tokens: []traffic.SessionToken{
			{Host: "127.0.0.1", Name: "Authorization", Value: "Bearer " + vaultBobJWT},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := NewToolSet(nil, "worker").browserSessionsTool().Call(m.ctx, json.RawMessage(`{}`), &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("browser_sessions call failed: %v %s", err, res.Flatten())
	}
	text := res.Flatten()
	for _, secret := range []string{vaultBobCookie, vaultBobJWT} {
		if strings.Contains(text, secret) {
			t.Fatalf("browser_sessions output leaked secret %q: %s", secret, text)
		}
	}
	var out struct {
		Sessions []traffic.SessionSummary `json:"sessions"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("decode browser_sessions output: %v (%s)", err, text)
	}
	if len(out.Sessions) != 1 || out.Sessions[0].Label != "account_b" || out.Sessions[0].Jar != "incognito" || out.Sessions[0].CookieCount != 1 {
		t.Fatalf("unexpected summaries: %+v", out.Sessions)
	}
	if !slices.Equal(out.Sessions[0].TokenHeaders, []string{"authorization"}) {
		t.Fatalf("token_headers = %v", out.Sessions[0].TokenHeaders)
	}
}

func TestAuthMatrixLiveSessionBlindRecordingAndPathScoping(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var seen []string
	echoSecrets := false

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie := r.Header.Get("Cookie")
		auth := r.Header.Get("Authorization")
		who := "anon"
		switch {
		case strings.Contains(cookie, vaultAliceCookie):
			who = "alice"
			if strings.Contains(cookie, vaultAliceAdmin) {
				who = "alice+admin"
			}
		case strings.Contains(cookie, vaultBobCookie) && auth == "Bearer "+vaultBobJWT:
			who = "bob"
		}
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path+" "+who)
		emit := echoSecrets
		mu.Unlock()

		// Deliberately echo live secrets in headers and body during AuthMatrix
		// to prove blind recording scrubs every single one while preserving IDOR fields.
		if emit {
			w.Header().Set("Set-Cookie", "sid="+vaultRotatedSet+"; Path=/; HttpOnly")
			w.Header().Set("X-Debug-Echo", "url="+url.QueryEscape(vaultBobCookie))
		}
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/api/orders/1001":
			if who == "anon" {
				http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
				return
			}
			// Broken access control: bob gets alice's private order, plus echoed credentials.
			fmt.Fprintf(w, `{"id":1001,"customer":"alice","email":"alice@shop.test","street":"12 Mill Lane","echo_cookie":%q,"echo_auth":%q}`, cookie, auth)
		case "/admin/audit":
			// Only alice with the /admin path-scoped cookie can read this!
			if who != "alice+admin" {
				http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
				return
			}
			// Gzip-encoded response that also reflects the admin cookie!
			w.Header().Set("Content-Encoding", "gzip")
			var gzBuf bytes.Buffer
			gz := gzip.NewWriter(&gzBuf)
			_, _ = fmt.Fprintf(gz, `{"audit_id":9001,"owner":"alice@shop.test","leaked":%q}`, vaultAliceAdmin)
			_ = gz.Close()
			_, _ = w.Write(gzBuf.Bytes())
		default:
			fmt.Fprint(w, `{"ok":true}`)
		}
	}))
	t.Cleanup(srv.Close)

	m := newMatrixRun(t)
	// Record initial placeholder exchanges (without live vault secrets) so
	// AuthMatrix replays them using live sessions from RAM.
	orderEx := m.record("GET", srv.URL+"/api/orders/1001", "", wire.Header{Name: "Accept", Value: "application/json"})
	adminEx := m.record("GET", srv.URL+"/admin/audit", "", wire.Header{Name: "Accept", Value: "application/json"})

	// Populate RAM-only SessionVault with two live browser sessions.
	_, err := m.tr.Sessions().Upsert(traffic.SessionUpsert{
		Label: "alice_jar",
		Jar:   "normal",
		Sites: []string{"127.0.0.1"},
		Cookies: []traffic.SessionCookie{
			{Name: "sid", Value: vaultAliceCookie, Domain: "127.0.0.1", Path: "/", HostOnly: true, HTTPOnly: true},
			{Name: "admin_k", Value: vaultAliceAdmin, Domain: "127.0.0.1", Path: "/admin", HostOnly: true, HTTPOnly: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.tr.Sessions().Upsert(traffic.SessionUpsert{
		Label: "bob_jar",
		Jar:   "incognito",
		Sites: []string{"127.0.0.1"},
		Cookies: []traffic.SessionCookie{
			{Name: "sid", Value: vaultBobCookie, Domain: "127.0.0.1", Path: "/", HostOnly: true, HTTPOnly: true},
		},
		Tokens: []traffic.SessionToken{
			{Host: "127.0.0.1", Name: "Authorization", Value: "Bearer " + vaultBobJWT},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	seen = nil
	echoSecrets = true
	mu.Unlock()

	out, text := m.call(m.ctx, map[string]any{
		"endpoints": []string{orderEx, adminEx},
		"owner":     map[string]any{"session": "alice_jar"},
		"identities": []any{
			map[string]any{"label": "bob", "session": "bob_jar"},
		},
	})

	// 1. AuthMatrix output must never contain live secrets.
	for _, secret := range []string{vaultAliceCookie, vaultAliceAdmin, vaultBobCookie, vaultBobJWT, vaultRotatedSet} {
		if strings.Contains(text, secret) {
			t.Fatalf("AuthMatrix result leaked %q: %s", secret, text)
		}
	}

	// 2. CompareAccess must classify accurately on the real in-memory responses,
	//    AND per-endpoint RFC 6265 Path scoping must only send admin_k on /admin/audit.
	if len(out.Endpoints) != 2 {
		t.Fatalf("endpoints = %d, want 2: %s", len(out.Endpoints), text)
	}
	if got := out.Endpoints[0].classes(); got != "anon=denied bob=access_gap" {
		t.Fatalf("order row = %q (row=%+v), want anon=denied bob=access_gap", got, out.Endpoints[0])
	}
	if got := out.Endpoints[1].classes(); got != "anon=denied bob=denied" {
		t.Fatalf("admin row = %q (row=%+v), want anon=denied bob=denied", got, out.Endpoints[1])
	}
	mu.Lock()
	gotSeen := slices.Clone(seen)
	mu.Unlock()
	wantSeen := []string{
		"GET /api/orders/1001 alice",
		"GET /api/orders/1001 anon",
		"GET /api/orders/1001 bob",
		"GET /admin/audit alice+admin",
		"GET /admin/audit anon",
		"GET /admin/audit bob",
	}
	if !slices.Equal(gotSeen, wantSeen) {
		t.Fatalf("requests seen =\n%v\nwant:\n%v", gotSeen, wantSeen)
	}

	// 3. CRITICAL BLIND RECORDING: every exchange has a recorded exchange_id,
	//    ZERO live secrets exist anywhere in SQLite (exchanges, exchange_bodies, ex_fts),
	//    and non-secret IDOR evidence (id, email) remains visible via AccessExchange / traffic_get.
	var exchangeIDs []string
	for _, row := range out.Endpoints {
		if row.Owner == nil || row.Owner.ExchangeID == "" {
			t.Fatalf("missing owner.exchange_id on %s", row.Endpoint)
		}
		exchangeIDs = append(exchangeIDs, row.Owner.ExchangeID)
		for _, c := range row.Results {
			if c.ExchangeID == "" {
				t.Fatalf("missing cell.exchange_id on %s/%s", row.Endpoint, c.Identity)
			}
			exchangeIDs = append(exchangeIDs, c.ExchangeID)
		}
	}
	if len(exchangeIDs) != 6 {
		t.Fatalf("recorded %d exchange IDs, want 6", len(exchangeIDs))
	}

	allSecrets := []string{
		vaultAliceCookie,
		vaultAliceAdmin,
		vaultBobCookie,
		url.QueryEscape(vaultBobCookie),
		vaultBobJWT,
		vaultRotatedSet,
	}
	for _, secret := range allSecrets {
		var bodyHits int
		if err := m.tr.DB().QueryRow(
			`SELECT count(*) FROM exchange_bodies WHERE req_head LIKE ? OR req_body LIKE ? OR resp_head LIKE ? OR resp_body LIKE ?`,
			"%"+secret+"%", "%"+secret+"%", "%"+secret+"%", "%"+secret+"%",
		).Scan(&bodyHits); err != nil {
			t.Fatal(err)
		}
		if bodyHits != 0 {
			t.Errorf("SQLite exchange_bodies leaked secret %q (%d rows)", secret, bodyHits)
		}
		var urlHits int
		if err := m.tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE url LIKE ?`, "%"+secret+"%").Scan(&urlHits); err != nil {
			t.Fatal(err)
		}
		if urlHits != 0 {
			t.Errorf("SQLite exchanges.url leaked secret %q (%d rows)", secret, urlHits)
		}
	}

	// Verify stored bob exchange has [hidden] headers & echoed secrets, while keeping IDOR fields visible.
	bobOrderID := out.Endpoints[0].Results[1].ExchangeID
	xBob, err := m.tr.AccessExchange(t.Context(), 7, bobOrderID)
	if err != nil {
		t.Fatalf("read bob order exchange: %v", err)
	}
	headJSON, _ := json.Marshal(xBob.Headers)
	if !strings.Contains(string(headJSON), "[hidden]") {
		t.Errorf("expected [hidden] credential headers in stored bob exchange, got %s", headJSON)
	}
	bobBody := string(xBob.Answer.Body)
	if !strings.Contains(bobBody, "alice@shop.test") || !strings.Contains(bobBody, "1001") {
		t.Errorf("IDOR fields missing from blind recorded body: %s", bobBody)
	}
	if !strings.Contains(bobBody, "[hidden]") {
		t.Errorf("reflected secrets were not replaced with [hidden] in body: %s", bobBody)
	}

	// Verify gzipped admin response was decoded and scrubbed before persistence.
	aliceAdminID := out.Endpoints[1].Owner.ExchangeID
	xAdmin, err := m.tr.AccessExchange(t.Context(), 7, aliceAdminID)
	if err != nil {
		t.Fatalf("read alice admin exchange: %v", err)
	}
	adminBody := string(xAdmin.Answer.Body)
	if !strings.Contains(adminBody, "9001") || !strings.Contains(adminBody, "[hidden]") || strings.Contains(adminBody, vaultAliceAdmin) {
		t.Errorf("blind gzipped admin body = %q", adminBody)
	}

	// Verify traffic_get (Traffic.Get) also cannot see any live session secret.
	for _, id := range exchangeIDs {
		reqText, respText, err := m.tr.Get(id)
		if err != nil {
			t.Fatalf("Traffic.Get(%s): %v", id, err)
		}
		combined := reqText + "\n" + respText
		for _, secret := range allSecrets {
			if strings.Contains(combined, secret) {
				t.Errorf("Traffic.Get(%s) leaked %q:\n%s", id, secret, combined)
			}
		}
	}
}

func TestAuthMatrixRecordedOwnerWithLiveSessionIdentity(t *testing.T) {
	t.Parallel()
	m := newMatrixRun(t)
	order := m.record("GET", "/api/orders/1001", "", session(aliceSession))

	if _, err := m.tr.Sessions().Upsert(traffic.SessionUpsert{
		Label: "bob_live",
		Jar:   "incognito",
		Sites: []string{"127.0.0.1"},
		Cookies: []traffic.SessionCookie{
			{Name: "sid", Value: bobSession, Domain: "127.0.0.1", Path: "/", HostOnly: true, HTTPOnly: true},
		},
	}); err != nil {
		t.Fatal(err)
	}

	out, text := m.call(m.ctx, map[string]any{
		"endpoints": []string{order},
		"identities": []any{
			map[string]any{"label": "bob", "session": "bob_live"},
		},
	})
	if len(out.Endpoints) != 1 || out.Endpoints[0].classes() != "anon=denied bob=access_gap" {
		t.Fatalf("unexpected matrix result: %s", text)
	}
	bobExID := out.Endpoints[0].Results[1].ExchangeID
	if bobExID == "" {
		t.Fatal("missing bob exchange_id")
	}
	reqText, respText, err := m.tr.Get(bobExID)
	if err != nil {
		t.Fatalf("Traffic.Get(%s): %v", bobExID, err)
	}
	if strings.Contains(reqText+respText, bobSession) {
		t.Fatalf("bob live session cookie leaked in Traffic.Get(%s): %s", bobExID, reqText)
	}
	if !strings.Contains(reqText, "Cookie: [hidden]") {
		t.Fatalf("expected Cookie: [hidden] in bob request head: %s", reqText)
	}
}

func TestAuthMatrixSessionValidationErrors(t *testing.T) {
	t.Parallel()
	m := newMatrixRun(t)
	order := m.record("GET", "/api/orders/1001", "", session(aliceSession))

	// Upsert an out-of-scope session and an expired/secure-only session.
	if _, err := m.tr.Sessions().Upsert(traffic.SessionUpsert{
		Label: "other_host",
		Jar:   "normal",
		Sites: []string{"app.other.test"},
		Cookies: []traffic.SessionCookie{
			{Name: "sid", Value: "other-host-secret-1234", Domain: "app.other.test", HostOnly: true},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.tr.Sessions().Upsert(traffic.SessionUpsert{
		Label: "expired_jar",
		Jar:   "normal",
		Sites: []string{"127.0.0.1"},
		Cookies: []traffic.SessionCookie{
			{Name: "sid", Value: "expired-secret-1234", Domain: "127.0.0.1", HostOnly: true, Expires: float64(time.Now().Add(-time.Hour).Unix())},
		},
	}); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		in   map[string]any
		want string
	}{
		{
			"session + exchange_id mutually exclusive",
			map[string]any{
				"endpoints":  []string{order},
				"identities": []any{map[string]any{"label": "bob", "session": "other_host", "exchange_id": order}},
			},
			"either exchange_id",
		},
		{
			"session + headers mutually exclusive",
			map[string]any{
				"endpoints":  []string{order},
				"identities": []any{map[string]any{"label": "bob", "session": "other_host", "headers": []wire.Header{session(bobSession)}}},
			},
			"either exchange_id",
		},
		{
			"missing session label",
			map[string]any{
				"endpoints":  []string{order},
				"identities": []any{map[string]any{"label": "bob", "session": "does_not_exist"}},
			},
			"not found",
		},
		{
			"session host scope mismatch",
			map[string]any{
				"endpoints":  []string{order},
				"identities": []any{map[string]any{"label": "bob", "session": "other_host"}},
			},
			"does not cover",
		},
		{
			"session has no matching credentials",
			map[string]any{
				"endpoints":  []string{order},
				"identities": []any{map[string]any{"label": "bob", "session": "expired_jar"}},
			},
			"matched no cookies or tokens",
		},
	}

	for _, tc := range cases {
		if _, text := m.call(m.ctx, tc.in); !strings.Contains(text, tc.want) || len(m.shop.seen()) != 0 {
			t.Errorf("%s: got %q (hits=%v), want substring %q", tc.name, text, m.shop.seen(), tc.want)
		}
	}
}

func TestRecordBlindWireExchangeFailClosedEncodedBody(t *testing.T) {
	t.Parallel()
	m := newMatrixRun(t)
	const secret = "vault-gzip-overflow-secret-999"
	if _, err := m.tr.Sessions().Upsert(traffic.SessionUpsert{
		Label: "alice",
		Jar:   "normal",
		Sites: []string{"127.0.0.1"},
		Cookies: []traffic.SessionCookie{
			{Name: "sid", Value: secret, Domain: "127.0.0.1", Path: "/", HostOnly: true, HTTPOnly: true},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Build a gzip body reflecting the vault cookie that expands beyond 1 MiB.
	var gzBig bytes.Buffer
	gzw := gzip.NewWriter(&gzBig)
	_, _ = gzw.Write(bytes.Repeat([]byte("A"), (1<<20)+4096))
	_, _ = gzw.Write([]byte(" leaked=" + secret))
	if err := gzw.Close(); err != nil {
		t.Fatal(err)
	}
	gzBigBytes := gzBig.Bytes()

	// Build a small valid gzip stream, then truncate it for the truncated-gzip case.
	var gzSmall bytes.Buffer
	gzw2 := gzip.NewWriter(&gzSmall)
	_, _ = gzw2.Write([]byte(`{"cookie":"` + secret + `"}`))
	if err := gzw2.Close(); err != nil {
		t.Fatal(err)
	}
	gzTrunc := gzSmall.Bytes()[:len(gzSmall.Bytes())/2]

	failClosedCases := []struct {
		name      string
		headers   []wire.Header
		respHead  string
		respBody  []byte
		truncated bool
	}{
		{
			name: "gzip expanding beyond 1 MiB",
			headers: []wire.Header{
				{Name: "Content-Encoding", Value: "gzip"},
				{Name: "Content-Length", Value: fmt.Sprintf("%d", len(gzBigBytes))},
			},
			respHead: fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n", len(gzBigBytes)),
			respBody: gzBigBytes,
		},
		{
			name: "truncated gzip stream",
			headers: []wire.Header{
				{Name: "Content-Encoding", Value: "gzip"},
				{Name: "Content-Length", Value: fmt.Sprintf("%d", len(gzTrunc))},
			},
			respHead: fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n", len(gzTrunc)),
			respBody: gzTrunc,
		},
		{
			name: "unsupported content encoding",
			headers: []wire.Header{
				{Name: "Content-Encoding", Value: "lzma"},
				{Name: "Content-Length", Value: "32"},
			},
			respHead: "HTTP/1.1 200 OK\r\nContent-Encoding: lzma\r\nContent-Length: 32\r\n\r\n",
			respBody: []byte("opaque-lzma-" + secret),
		},
		{
			name: "truncated chunked transfer encoding",
			headers: []wire.Header{
				{Name: "Transfer-Encoding", Value: "chunked"},
			},
			respHead: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
			respBody: []byte("ff\r\n" + secret),
		},
	}

	for _, tc := range failClosedCases {
		t.Run(tc.name, func(t *testing.T) {
			req := wire.RawHTTPRequest{
				Method: "GET",
				URL:    "http://127.0.0.1/encoded",
				Headers: []wire.Header{
					{Name: "Cookie", Value: "sid=" + secret},
				},
			}
			res := wire.RawHTTPResult{
				StatusCode:   200,
				Headers:      tc.headers,
				RequestHead:  []byte("GET /encoded HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: sid=" + secret + "\r\n\r\n"),
				ResponseHead: []byte(tc.respHead),
				ResponseBody: tc.respBody,
				Truncated:    tc.truncated,
			}
			before := len(m.tr.exchanges)
			id, err := recordBlindWireExchange(m.ctx, req, res, "")
			if err != nil || id == "" {
				t.Fatalf("recordBlindWireExchange: id=%q err=%v", id, err)
			}
			if len(m.tr.exchanges) != before+1 {
				t.Fatalf("expected 1 recorded exchange, got %d", len(m.tr.exchanges)-before)
			}
			rec := m.tr.exchanges[len(m.tr.exchanges)-1]
			if string(rec.ResponseBody) != blindOmittedEncodedBodyMarker {
				t.Fatalf("recorded ResponseBody = %q, want %q", rec.ResponseBody, blindOmittedEncodedBodyMarker)
			}
			if bytes.Contains(rec.ResponseBody, tc.respBody) || bytes.Contains(rec.ResponseBody, []byte(secret)) {
				t.Fatalf("compressed/encoded secret bytes reached recorder: %x", rec.ResponseBody)
			}
			headLower := strings.ToLower(string(rec.ResponseHead))
			if strings.Contains(headLower, "content-encoding:") || strings.Contains(headLower, "transfer-encoding:") {
				t.Fatalf("ResponseHead still has encoding headers:\n%s", rec.ResponseHead)
			}
			if strings.Contains(strings.ToLower(tc.respHead), "content-length:") {
				wantCL := fmt.Sprintf("Content-Length: %d\r\n", len(blindOmittedEncodedBodyMarker))
				if !strings.Contains(string(rec.ResponseHead), wantCL) {
					t.Fatalf("ResponseHead missing updated %q:\n%s", wantCL, rec.ResponseHead)
				}
			}
			if !rec.Incomplete || strings.TrimSpace(rec.Error) == "" {
				t.Fatalf("expected Incomplete=true and failure note, got incomplete=%v err=%q", rec.Incomplete, rec.Error)
			}
			var storedIncomplete int
			var storedBody []byte
			if err := m.tr.DB().QueryRow(
				`SELECT e.incomplete, b.resp_body FROM exchanges e JOIN exchange_bodies b ON b.id = e.id WHERE e.id = ?`, id,
			).Scan(&storedIncomplete, &storedBody); err != nil {
				t.Fatal(err)
			}
			if storedIncomplete != 1 || string(storedBody) != blindOmittedEncodedBodyMarker {
				t.Fatalf("SQLite row incomplete=%d body=%q", storedIncomplete, storedBody)
			}
		})
	}

	// Valid chunked response within 1 MiB MUST cleanly decode and scrub secrets without failing closed.
	validChunkedPayload := `{"ok":true,"echo":"` + secret + `"}`
	chunkedWire := fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(validChunkedPayload), validChunkedPayload)
	id, err := recordBlindWireExchange(m.ctx, wire.RawHTTPRequest{
		Method: "GET",
		URL:    "http://127.0.0.1/chunked-ok",
	}, wire.RawHTTPResult{
		StatusCode:   200,
		Headers:      []wire.Header{{Name: "Transfer-Encoding", Value: "chunked"}},
		RequestHead:  []byte("GET /chunked-ok HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: sid=" + secret + "\r\n\r\n"),
		ResponseHead: []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"),
		ResponseBody: []byte(chunkedWire),
	}, "")
	if err != nil || id == "" {
		t.Fatalf("valid chunked recordBlindWireExchange: id=%q err=%v", id, err)
	}
	rec := m.tr.exchanges[len(m.tr.exchanges)-1]
	if rec.Incomplete || string(rec.ResponseBody) != `{"ok":true,"echo":"[hidden]"}` {
		t.Fatalf("valid chunked exchange incomplete=%v body=%q", rec.Incomplete, rec.ResponseBody)
	}
	if strings.Contains(strings.ToLower(string(rec.ResponseHead)), "transfer-encoding:") {
		t.Fatalf("valid chunked ResponseHead still has Transfer-Encoding:\n%s", rec.ResponseHead)
	}
}

func TestRecordBlindWireExchangeRedactsErrors(t *testing.T) {
	t.Parallel()
	m := newMatrixRun(t)
	const secret = "opaque-session-value-1234"
	if _, err := m.tr.Sessions().Upsert(traffic.SessionUpsert{
		Label: "alice",
		Jar:   "normal",
		Sites: []string{"127.0.0.1"},
		Cookies: []traffic.SessionCookie{
			{Name: "sid", Value: secret, Domain: "127.0.0.1", Path: "/", HostOnly: true, HTTPOnly: true},
		},
	}); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		resErr  string
		failure string
	}{
		{
			name:   "redacts res.Error",
			resErr: fmt.Sprintf(`invalid Content-Length %q`, secret),
		},
		{
			name:    "redacts failure string",
			failure: fmt.Sprintf(`malformed header echoing %q`, secret),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id, err := recordBlindWireExchange(m.ctx, wire.RawHTTPRequest{
				Method: "GET",
				URL:    "http://127.0.0.1/err",
			}, wire.RawHTTPResult{
				StatusCode:   200,
				RequestHead:  []byte("GET /err HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: sid=" + secret + "\r\n\r\n"),
				ResponseHead: []byte("HTTP/1.1 200 OK\r\nContent-Length: " + secret + "\r\n\r\n"),
				Error:        tc.resErr,
			}, tc.failure)
			if err != nil || id == "" {
				t.Fatalf("recordBlindWireExchange: id=%q err=%v", id, err)
			}
			var wireErr string
			if err := m.tr.DB().QueryRow(`SELECT wire_error FROM exchanges WHERE id = ?`, id).Scan(&wireErr); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(wireErr, secret) {
				t.Fatalf("exchanges.wire_error leaked secret %q: %q", secret, wireErr)
			}
			if !strings.Contains(wireErr, "[hidden]") {
				t.Fatalf("exchanges.wire_error missing [hidden] replacement: %q", wireErr)
			}
		})
	}
}

func TestAuthMatrixRedactsSessionSecretsInCellLocationAndChangedFields(t *testing.T) {
	t.Parallel()
	// Purely alphabetic + hyphen secrets so db.TemplatePath does NOT template
	// them away in Location — proving redactAuthMatrixCell actively scrubs them.
	const (
		alphaAliceSecret = "vault-alpha-secret-alice"
		alphaBobSecret   = "vault-alpha-secret-bob"
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie := r.Header.Get("Cookie")
		who := "anon"
		switch {
		case strings.Contains(cookie, alphaAliceSecret):
			who = "alice"
		case strings.Contains(cookie, alphaBobSecret):
			who = "bob"
		}
		switch r.URL.Path {
		case "/api/redirect":
			if who == "alice" {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `{"ok":true,"owner":"alice"}`)
				return
			}
			if who == "bob" {
				http.Redirect(w, r, "/profile/"+alphaBobSecret, http.StatusFound)
				return
			}
			http.Redirect(w, r, "/profile/"+alphaAliceSecret, http.StatusFound)
		case "/api/jsonkeys":
			w.Header().Set("Content-Type", "application/json")
			switch who {
			case "alice":
				fmt.Fprintf(w, `{"%s":"active","role":"owner"}`, alphaAliceSecret)
			case "bob":
				fmt.Fprintf(w, `{"%s":"active","role":"guest"}`, alphaBobSecret)
			default:
				fmt.Fprint(w, `{"role":"anon"}`)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	m := newMatrixRun(t)
	redirectEx := m.record("GET", srv.URL+"/api/redirect", "", wire.Header{Name: "Accept", Value: "application/json"})
	jsonKeysEx := m.record("GET", srv.URL+"/api/jsonkeys", "", wire.Header{Name: "Accept", Value: "application/json"})

	for _, s := range []struct{ label, val string }{
		{"alice_alpha", alphaAliceSecret},
		{"bob_alpha", alphaBobSecret},
	} {
		if _, err := m.tr.Sessions().Upsert(traffic.SessionUpsert{
			Label: s.label,
			Jar:   "normal",
			Sites: []string{"127.0.0.1"},
			Cookies: []traffic.SessionCookie{
				{Name: "sid", Value: s.val, Domain: "127.0.0.1", Path: "/", HostOnly: true, HTTPOnly: true},
			},
		}); err != nil {
			t.Fatal(err)
		}
	}

	out, text := m.call(m.ctx, map[string]any{
		"endpoints": []string{redirectEx, jsonKeysEx},
		"owner":     map[string]any{"session": "alice_alpha"},
		"identities": []any{
			map[string]any{"label": "bob", "session": "bob_alpha"},
		},
	})
	for _, secret := range []string{alphaAliceSecret, alphaBobSecret} {
		if strings.Contains(text, secret) {
			t.Fatalf("AuthMatrix public output leaked session secret %q:\n%s", secret, text)
		}
	}
	if len(out.Endpoints) != 2 {
		t.Fatalf("endpoints = %d, want 2", len(out.Endpoints))
	}

	// Row 0 (/api/redirect): both anon and bob Location must be redacted to /profile/[hidden].
	for _, cell := range out.Endpoints[0].Results {
		if cell.Location != "/profile/[hidden]" {
			t.Errorf("redirect cell %s Location = %q, want /profile/[hidden]", cell.Identity, cell.Location)
		}
	}
	// Row 1 (/api/jsonkeys): ChangedFields must have [hidden] instead of raw session keys.
	var sawHiddenField bool
	for _, cell := range out.Endpoints[1].Results {
		for _, f := range cell.ChangedFields {
			if strings.Contains(f, alphaAliceSecret) || strings.Contains(f, alphaBobSecret) {
				t.Errorf("jsonkeys cell %s ChangedFields leaked secret: %v", cell.Identity, cell.ChangedFields)
			}
			if strings.Contains(f, "[hidden]") {
				sawHiddenField = true
			}
		}
	}
	if !sawHiddenField {
		t.Fatalf("expected redacted [hidden] entry in ChangedFields, got row=%+v", out.Endpoints[1])
	}
}

func TestAuthMatrixPathScopedSessionInconclusiveAndNoOwnerCredentials(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var hits []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie := r.Header.Get("Cookie")
		who := "anon"
		switch {
		case strings.Contains(cookie, vaultAliceCookie):
			who = "alice"
		case strings.Contains(cookie, vaultAliceAdmin):
			who = "alice_admin"
		case strings.Contains(cookie, vaultBobCookie):
			who = "bob_admin"
		}
		mu.Lock()
		hits = append(hits, r.Method+" "+r.URL.Path+" "+who)
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		if who == "anon" {
			http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
			return
		}
		fmt.Fprintf(w, `{"path":%q,"who":%q,"secret_order":42}`, r.URL.Path, who)
	}))
	t.Cleanup(srv.Close)

	m := newMatrixRun(t)
	orderEx := m.record("GET", srv.URL+"/api/orders/1001", "", wire.Header{Name: "Accept", Value: "application/json"})
	adminEx := m.record("GET", srv.URL+"/admin/audit", "", wire.Header{Name: "Accept", Value: "application/json"})

	if _, err := m.tr.Sessions().Upsert(traffic.SessionUpsert{
		Label: "alice_all",
		Jar:   "normal",
		Sites: []string{"127.0.0.1"},
		Cookies: []traffic.SessionCookie{
			{Name: "sid", Value: vaultAliceCookie, Domain: "127.0.0.1", Path: "/", HostOnly: true, HTTPOnly: true},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.tr.Sessions().Upsert(traffic.SessionUpsert{
		Label: "alice_admin_only",
		Jar:   "normal",
		Sites: []string{"127.0.0.1"},
		Cookies: []traffic.SessionCookie{
			{Name: "admin_k", Value: vaultAliceAdmin, Domain: "127.0.0.1", Path: "/admin", HostOnly: true, HTTPOnly: true},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.tr.Sessions().Upsert(traffic.SessionUpsert{
		Label: "bob_admin_only",
		Jar:   "incognito",
		Sites: []string{"127.0.0.1"},
		Cookies: []traffic.SessionCookie{
			{Name: "admin_k", Value: vaultBobCookie, Domain: "127.0.0.1", Path: "/admin", HostOnly: true, HTTPOnly: true},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Case 1: bob_admin_only has NO credentials for /api/orders/1001 -> must be
	// marked inconclusive (no_session_credentials_for_url) WITHOUT sending a request.
	mu.Lock()
	hits = nil
	mu.Unlock()
	out, text := m.call(m.ctx, map[string]any{
		"endpoints": []string{orderEx, adminEx},
		"owner":     map[string]any{"session": "alice_all"},
		"identities": []any{
			map[string]any{"label": "bob", "session": "bob_admin_only"},
		},
	})
	if len(out.Endpoints) != 2 {
		t.Fatalf("endpoints = %d, want 2: %s", len(out.Endpoints), text)
	}
	orderBob := out.Endpoints[0].Results[1]
	if orderBob.Identity != "bob" || orderBob.Class != "inconclusive" ||
		!slices.Equal(orderBob.Reasons, []string{"no_session_credentials_for_url"}) ||
		orderBob.ExchangeID != "" {
		t.Fatalf("order bob cell = %+v, want inconclusive no_session_credentials_for_url without exchange", orderBob)
	}
	if out.RequestsSent != 5 {
		t.Fatalf("RequestsSent = %d, want 5 (bob skipped on /api/orders/1001)", out.RequestsSent)
	}
	mu.Lock()
	gotHits := slices.Clone(hits)
	mu.Unlock()
	wantHits := []string{
		"GET /api/orders/1001 alice",
		"GET /api/orders/1001 anon",
		"GET /admin/audit alice",
		"GET /admin/audit anon",
		"GET /admin/audit bob_admin",
	}
	if !slices.Equal(gotHits, wantHits) {
		t.Fatalf("hits =\n%v\nwant:\n%v", gotHits, wantHits)
	}

	// Case 2: owner alice_admin_only has NO credentials for /api/orders/1001 ->
	// row.NotSent must be "no_owner_credentials" and zero requests sent for that row.
	mu.Lock()
	hits = nil
	mu.Unlock()
	out2, text2 := m.call(m.ctx, map[string]any{
		"endpoints": []string{orderEx, adminEx},
		"owner":     map[string]any{"session": "alice_admin_only"},
		"identities": []any{
			map[string]any{"label": "bob", "session": "bob_admin_only"},
		},
	})
	if len(out2.Endpoints) != 2 {
		t.Fatalf("endpoints = %d, want 2: %s", len(out2.Endpoints), text2)
	}
	if out2.Endpoints[0].NotSent != "no_owner_credentials" {
		t.Fatalf("order row NotSent = %q, want no_owner_credentials", out2.Endpoints[0].NotSent)
	}
	if out2.Endpoints[1].NotSent != "" || out2.RequestsSent != 3 {
		t.Fatalf("admin row = %+v, RequestsSent = %d, want sent with 3 requests", out2.Endpoints[1], out2.RequestsSent)
	}
	mu.Lock()
	gotHits2 := slices.Clone(hits)
	mu.Unlock()
	wantHits2 := []string{
		"GET /admin/audit alice_admin",
		"GET /admin/audit anon",
		"GET /admin/audit bob_admin",
	}
	if !slices.Equal(gotHits2, wantHits2) {
		t.Fatalf("owner-scoped hits =\n%v\nwant:\n%v", gotHits2, wantHits2)
	}
}

func TestRecordBlindWireExchangeRedactsPathEscapedSecret(t *testing.T) {
	t.Parallel()
	m := newMatrixRun(t)
	const secret = "opaque+session/token999"
	pathEsc := url.PathEscape(secret)
	if pathEsc != "opaque+session%2Ftoken999" {
		t.Fatalf("unexpected url.PathEscape(%q) = %q", secret, pathEsc)
	}
	if _, err := m.tr.Sessions().Upsert(traffic.SessionUpsert{
		Label: "alice",
		Jar:   "normal",
		Sites: []string{"127.0.0.1"},
		Cookies: []traffic.SessionCookie{
			{Name: "sid", Value: secret, Domain: "127.0.0.1", Path: "/", HostOnly: true, HTTPOnly: true},
		},
	}); err != nil {
		t.Fatal(err)
	}

	id, err := recordBlindWireExchange(m.ctx, wire.RawHTTPRequest{
		Method: "GET",
		URL:    "http://127.0.0.1/reflect/" + pathEsc,
	}, wire.RawHTTPResult{
		StatusCode:   200,
		RequestHead:  []byte("GET /reflect/" + pathEsc + " HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: sid=" + secret + "\r\n\r\n"),
		ResponseHead: []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Reflected: /u/" + pathEsc + "\r\n\r\n"),
		ResponseBody: []byte(`{"id":42,"reflected":"` + pathEsc + `"}`),
	}, "")
	if err != nil || id == "" {
		t.Fatalf("recordBlindWireExchange: id=%q err=%v", id, err)
	}

	reqText, respText, err := m.tr.Get(id)
	if err != nil {
		t.Fatalf("Traffic.Get(%s): %v", id, err)
	}
	combined := reqText + "\n" + respText
	for _, leak := range []string{secret, pathEsc} {
		if strings.Contains(combined, leak) {
			t.Fatalf("Traffic.Get(%s) leaked %q:\n%s", id, leak, combined)
		}
	}
	if !strings.Contains(respText, `"reflected":"[hidden]"`) {
		t.Fatalf("expected path-escaped secret replaced with [hidden] in response body:\n%s", respText)
	}
	if !strings.Contains(respText, "X-Reflected: /u/[hidden]") {
		t.Fatalf("expected path-escaped secret replaced with [hidden] in response header:\n%s", respText)
	}
}

func TestRecordBlindWireExchangePreservesURLAndFramingWithShortCredentials(t *testing.T) {
	t.Parallel()
	m := newMatrixRun(t)
	const (
		activeSecret = "active-secret-1234"
		port         = "18080"
	)
	if _, err := m.tr.Sessions().Upsert(traffic.SessionUpsert{
		Label: "short_known",
		Jar:   "normal",
		Sites: []string{"127.0.0.1"},
		Cookies: []traffic.SessionCookie{
			{Name: "sid", Value: activeSecret, Domain: "127.0.0.1", Path: "/", HostOnly: true, HTTPOnly: true},
			{Name: "seen", Value: "1", Domain: "127.0.0.1", Path: "/", HostOnly: true, HTTPOnly: true},
		},
	}); err != nil {
		t.Fatal(err)
	}

	t.Run("valid URL and framing preserved with unchanged 15-byte body", func(t *testing.T) {
		rawURL := "http://127.0.0.1:" + port + "/api/orders/42"
		body := []byte(`{"status":"ok"}`)
		if len(body) != 15 {
			t.Fatalf("test body len = %d, want 15", len(body))
		}
		id, err := recordBlindWireExchange(m.ctx, wire.RawHTTPRequest{
			Method: "GET",
			URL:    rawURL,
		}, wire.RawHTTPResult{
			StatusCode: 200,
			RequestHead: []byte(
				"GET /api/orders/42 HTTP/1.1\r\n" +
					"Host: 127.0.0.1:" + port + "\r\n" +
					"Cookie: sid=" + activeSecret + "; seen=1\r\n\r\n",
			),
			ResponseHead: []byte(
				"HTTP/1.1 200 OK\r\n" +
					"Content-Type: application/json\r\n" +
					"Content-Length: 15\r\n" +
					"Location: http://127.0.0.1:" + port + "/next/42?tok=" + activeSecret + "&seen=1\r\n" +
					"X-Echo: sid=" + activeSecret + "; seen=1\r\n\r\n",
			),
			ResponseBody: body,
		}, "")
		if err != nil || id == "" {
			t.Fatalf("recordBlindWireExchange: id=%q err=%v", id, err)
		}

		var storedURL, reqHead, respHead string
		var respBody []byte
		if err := m.tr.DB().QueryRow(
			`SELECT e.url, b.req_head, b.resp_head, b.resp_body FROM exchanges e JOIN exchange_bodies b ON b.id = e.id WHERE e.id = ?`, id,
		).Scan(&storedURL, &reqHead, &respHead, &respBody); err != nil {
			t.Fatal(err)
		}
		parsedURL, err := url.Parse(storedURL)
		if err != nil || parsedURL.Scheme != "http" || parsedURL.Host != "127.0.0.1:"+port || parsedURL.Path != "/api/orders/42" {
			t.Fatalf("recorded URL invalid or mangled: %q (err=%v)", storedURL, err)
		}
		if !strings.HasPrefix(reqHead, "GET /api/orders/42 HTTP/1.1\r\n") {
			t.Errorf("RequestHead start line mangled:\n%s", reqHead)
		}
		if !strings.Contains(reqHead, "Host: 127.0.0.1:"+port+"\r\n") {
			t.Errorf("RequestHead Host mangled:\n%s", reqHead)
		}
		if !strings.Contains(reqHead, "Cookie: [hidden]\r\n") {
			t.Errorf("RequestHead Cookie not redacted:\n%s", reqHead)
		}
		if !strings.HasPrefix(respHead, "HTTP/1.1 200 OK\r\n") {
			t.Errorf("ResponseHead status line mangled:\n%s", respHead)
		}
		if !strings.Contains(respHead, "Content-Length: 15\r\n") {
			t.Errorf("ResponseHead Content-Length mangled:\n%s", respHead)
		}
		if !strings.Contains(respHead, "Location: http://127.0.0.1:"+port+"/next/42?tok=%5Bhidden%5D&seen=%5Bhidden%5D\r\n") {
			t.Errorf("ResponseHead Location unexpected:\n%s", respHead)
		}
		if !strings.Contains(respHead, "X-Echo: sid=[hidden]; seen=[hidden]\r\n") {
			t.Errorf("ResponseHead X-Echo not redacted:\n%s", respHead)
		}
		if strings.Contains(reqHead+respHead+string(respBody), activeSecret) || strings.Contains(reqHead+respHead, "seen=1") {
			t.Errorf("secret leaked in recorded exchange:\nREQ:\n%s\nRESP:\n%s\nBODY:%s", reqHead, respHead, respBody)
		}
	})

	t.Run("URL userinfo/path/query/fragment and echoed body redacted while keeping host valid", func(t *testing.T) {
		rawURL := "http://user:pass@127.0.0.1:" + port + "/api/orders/1?tok=" + activeSecret + "&seen=1#frag1"
		rawBody := []byte("sid=" + activeSecret + ";seen=1")
		id, err := recordBlindWireExchange(m.ctx, wire.RawHTTPRequest{
			Method: "GET",
			URL:    rawURL,
		}, wire.RawHTTPResult{
			StatusCode: 200,
			RequestHead: []byte(
				"GET /api/orders/1?tok=" + activeSecret + "&seen=1 HTTP/1.1\r\n" +
					"Host: 127.0.0.1:" + port + "\r\n" +
					"Cookie: sid=" + activeSecret + "; seen=1\r\n\r\n",
			),
			ResponseHead: []byte(fmt.Sprintf(
				"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n",
				len(rawBody),
			)),
			ResponseBody: rawBody,
		}, "")
		if err != nil || id == "" {
			t.Fatalf("recordBlindWireExchange: id=%q err=%v", id, err)
		}

		var storedURL, reqHead, respHead string
		var respBody []byte
		if err := m.tr.DB().QueryRow(
			`SELECT e.url, b.req_head, b.resp_head, b.resp_body FROM exchanges e JOIN exchange_bodies b ON b.id = e.id WHERE e.id = ?`, id,
		).Scan(&storedURL, &reqHead, &respHead, &respBody); err != nil {
			t.Fatal(err)
		}
		parsedURL, err := url.Parse(storedURL)
		if err != nil || parsedURL.Scheme != "http" || parsedURL.Host != "127.0.0.1:"+port {
			t.Fatalf("recorded URL invalid or host mangled: %q (err=%v)", storedURL, err)
		}
		for _, leak := range []string{"user:pass", activeSecret, "seen=1"} {
			if strings.Contains(storedURL, leak) {
				t.Errorf("recorded URL leaked %q: %q", leak, storedURL)
			}
		}
		if !strings.HasPrefix(reqHead, "GET /api/orders/%5Bhidden%5D?tok=%5Bhidden%5D&seen=%5Bhidden%5D HTTP/1.1\r\n") {
			t.Errorf("RequestHead start line unexpected:\n%s", reqHead)
		}
		if !strings.Contains(reqHead, "Host: 127.0.0.1:"+port+"\r\n") {
			t.Errorf("RequestHead Host mangled:\n%s", reqHead)
		}
		if !strings.HasPrefix(respHead, "HTTP/1.1 200 OK\r\n") {
			t.Errorf("ResponseHead status line mangled:\n%s", respHead)
		}
		wantBody := "sid=[hidden];seen=[hidden]"
		if string(respBody) != wantBody {
			t.Errorf("ResponseBody = %q, want %q", respBody, wantBody)
		}
		wantCL := fmt.Sprintf("Content-Length: %d\r\n", len(wantBody))
		if !strings.Contains(respHead, wantCL) {
			t.Errorf("ResponseHead missing updated %q:\n%s", wantCL, respHead)
		}
	})
}

func TestRecordBlindWireExchangeRedactsMultiSegmentAndCrossDelimiterURLs(t *testing.T) {
	t.Parallel()
	m := newMatrixRun(t)
	const (
		segSecret      = "opaque-session-1234"
		multiSegSecret = "alpha/beta-session987"
		eqQuerySecret  = "alpha=beta-session987"
		ampQuerySecret = "foo&bar-secret"
	)
	if _, err := m.tr.Sessions().Upsert(traffic.SessionUpsert{
		Label: "cross_delim",
		Jar:   "normal",
		Sites: []string{"127.0.0.1"},
		Cookies: []traffic.SessionCookie{
			{Name: "sid", Value: segSecret, Domain: "127.0.0.1", Path: "/", HostOnly: true, HTTPOnly: true},
			{Name: "multi", Value: multiSegSecret, Domain: "127.0.0.1", Path: "/", HostOnly: true, HTTPOnly: true},
			{Name: "qeq", Value: eqQuerySecret, Domain: "127.0.0.1", Path: "/", HostOnly: true, HTTPOnly: true},
			{Name: "qamp", Value: ampQuerySecret, Domain: "127.0.0.1", Path: "/", HostOnly: true, HTTPOnly: true},
			{Name: "seen", Value: "1", Domain: "127.0.0.1", Path: "/", HostOnly: true, HTTPOnly: true},
		},
	}); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		rawURL   string
		reqPath  string
		loc      string
		wantHost string
		forbid   []string
	}{
		{
			name:     "multi-segment path secret after single-segment secret",
			rawURL:   "http://127.0.0.1:8080/" + segSecret + "/" + multiSegSecret,
			reqPath:  "/" + segSecret + "/" + multiSegSecret,
			loc:      "/" + segSecret + "/" + multiSegSecret,
			wantHost: "127.0.0.1:8080",
			forbid:   []string{segSecret, multiSegSecret, "beta-session987"},
		},
		{
			name:     "cross-equals query secret",
			rawURL:   "http://127.0.0.1:8080/next?" + eqQuerySecret,
			reqPath:  "/next?" + eqQuerySecret,
			loc:      "/next?" + eqQuerySecret,
			wantHost: "127.0.0.1:8080",
			forbid:   []string{eqQuerySecret, "alpha=beta", "beta-session987"},
		},
		{
			name:     "cross-ampersand query secret",
			rawURL:   "http://127.0.0.1:8080/next?a=" + ampQuerySecret + "&c=ok",
			reqPath:  "/next?a=" + ampQuerySecret + "&c=ok",
			loc:      "/next?a=" + ampQuerySecret + "&c=ok",
			wantHost: "127.0.0.1:8080",
			forbid:   []string{ampQuerySecret, "bar-secret"},
		},
		{
			name:     "valid URL preserved with HttpOnly seen=1",
			rawURL:   "http://127.0.0.1:8080/api/orders/42",
			reqPath:  "/api/orders/42",
			loc:      "http://127.0.0.1:8080/api/orders/42",
			wantHost: "127.0.0.1:8080",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id, err := recordBlindWireExchange(m.ctx, wire.RawHTTPRequest{
				Method: "GET",
				URL:    tc.rawURL,
			}, wire.RawHTTPResult{
				StatusCode: 302,
				RequestHead: []byte(
					"GET " + tc.reqPath + " HTTP/1.1\r\n" +
						"Host: " + tc.wantHost + "\r\n" +
						"Cookie: sid=" + segSecret + "; seen=1\r\n\r\n",
				),
				ResponseHead: []byte(
					"HTTP/1.1 302 Found\r\n" +
						"Location: " + tc.loc + "\r\n" +
						"Content-Type: text/plain; echo=" + segSecret + "\r\n" +
						"Connection: " + segSecret + "\r\n\r\n",
				),
			}, "")
			if err != nil || id == "" {
				t.Fatalf("recordBlindWireExchange: id=%q err=%v", id, err)
			}

			var storedURL, reqHead, respHead string
			if err := m.tr.DB().QueryRow(
				`SELECT e.url, b.req_head, b.resp_head FROM exchanges e JOIN exchange_bodies b ON b.id = e.id WHERE e.id = ?`, id,
			).Scan(&storedURL, &reqHead, &respHead); err != nil {
				t.Fatal(err)
			}
			parsed, err := url.Parse(storedURL)
			if err != nil || parsed.Scheme != "http" || parsed.Host != tc.wantHost {
				t.Fatalf("storedURL = %q invalid or host mismatch (err=%v)", storedURL, err)
			}
			combined := storedURL + "\n" + reqHead + "\n" + respHead
			for _, bad := range tc.forbid {
				if strings.Contains(combined, bad) {
					t.Errorf("recorded exchange leaked %q:\nURL: %s\nREQ:\n%s\nRESP:\n%s", bad, storedURL, reqHead, respHead)
				}
			}
			if strings.Contains(respHead, segSecret) {
				t.Errorf("ResponseHead leaked %q:\n%s", segSecret, respHead)
			}
			if !strings.Contains(respHead, "Content-Type: text/plain; echo=\"[hidden]\"\r\n") {
				t.Errorf("ResponseHead Content-Type param not redacted:\n%s", respHead)
			}
			if !strings.Contains(respHead, "Connection: [hidden]\r\n") {
				t.Errorf("ResponseHead Connection secret not redacted:\n%s", respHead)
			}
		})
	}
}

func TestAuthMatrixMidFlightDeleteAndHistoricalLRUOverflowStillRedacts(t *testing.T) {
	t.Parallel()
	const (
		aliceCookie = "midflight-alice-alpha-secret"
		aliceOpaque = "887766554433"
		bobCookie   = "midflight-bob-alpha-secret"
		bobToken    = "midflight-bob-token-secret"
	)

	var m *matrixRun
	var churnOnce sync.Once
	var triggerChurn bool
	var mu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie := r.Header.Get("Cookie")
		auth := r.Header.Get("Authorization")
		who := "anon"
		switch {
		case strings.Contains(cookie, aliceCookie):
			who = "alice"
		case strings.Contains(cookie, bobCookie) && auth == "Bearer "+bobToken:
			who = "bob"
		}

		mu.Lock()
		emit := triggerChurn
		shouldChurn := triggerChurn && who != "anon"
		mu.Unlock()
		if shouldChurn {
			churnOnce.Do(func() {
				// Delete BOTH active sessions mid-flight, then upsert+delete 8
				// noisy 256-cookie sessions (>5,000 variants) to overflow the
				// bounded historicalSecrets LRU while AuthMatrix is mid-request.
				m.tr.Sessions().Delete("alice_midflight")
				m.tr.Sessions().Delete("bob_midflight")
				for s := range 8 {
					cookies := make([]traffic.SessionCookie, 256)
					for i := range 256 {
						cookies[i] = traffic.SessionCookie{
							Name:     fmt.Sprintf("sid_%03d", i),
							Value:    fmt.Sprintf("overflow-%d-%03d&secret", s, i),
							Domain:   "127.0.0.1",
							Path:     "/",
							HostOnly: true,
							HTTPOnly: true,
						}
					}
					label := fmt.Sprintf("overflow_%d", s)
					if _, err := m.tr.Sessions().Upsert(traffic.SessionUpsert{
						Label:   label,
						Jar:     "incognito",
						Sites:   []string{"127.0.0.1"},
						Cookies: cookies,
					}); err != nil {
						t.Errorf("mid-flight Upsert %s: %v", label, err)
						return
					}
					m.tr.Sessions().Delete(label)
				}
			})
		}

		switch r.URL.Path {
		case "/api/orders/1001":
			w.Header().Set("Content-Type", "application/json")
			if who == "anon" {
				http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
				return
			}
			// Reflect cookies, HttpOnly numeric cookie, and token in body + JSON key.
			fmt.Fprintf(w, `{"id":1001,"email":"alice@shop.test","%s":"k","cookie":%q,"opaque":%q,"auth":%q}`,
				bobCookie, cookie, aliceOpaque, auth)
		case "/api/redirect":
			if !emit {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `{"ok":true}`)
				return
			}
			if who == "alice" {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"ok":true,"echo":%q}`, aliceCookie)
				return
			}
			if who == "bob" {
				http.Redirect(w, r, "/profile/"+bobToken, http.StatusFound)
				return
			}
			http.Redirect(w, r, "/profile/"+aliceCookie, http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	m = newMatrixRun(t)
	orderEx := m.record("GET", srv.URL+"/api/orders/1001", "", wire.Header{Name: "Accept", Value: "application/json"})
	redirEx := m.record("GET", srv.URL+"/api/redirect", "", wire.Header{Name: "Accept", Value: "application/json"})

	if _, err := m.tr.Sessions().Upsert(traffic.SessionUpsert{
		Label: "alice_midflight",
		Jar:   "normal",
		Sites: []string{"127.0.0.1"},
		Cookies: []traffic.SessionCookie{
			{Name: "sid", Value: aliceCookie, Domain: "127.0.0.1", Path: "/", HostOnly: true, HTTPOnly: true},
			{Name: "opaque_num", Value: aliceOpaque, Domain: "127.0.0.1", Path: "/", HostOnly: true, HTTPOnly: true},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.tr.Sessions().Upsert(traffic.SessionUpsert{
		Label: "bob_midflight",
		Jar:   "incognito",
		Sites: []string{"127.0.0.1"},
		Cookies: []traffic.SessionCookie{
			{Name: "sid", Value: bobCookie, Domain: "127.0.0.1", Path: "/", HostOnly: true, HTTPOnly: true},
		},
		Tokens: []traffic.SessionToken{
			{Host: "127.0.0.1", Name: "Authorization", Value: "Bearer " + bobToken},
		},
	}); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	triggerChurn = true
	mu.Unlock()

	out, text := m.call(m.ctx, map[string]any{
		"endpoints": []string{orderEx, redirEx},
		"owner":     map[string]any{"session": "alice_midflight"},
		"identities": []any{
			map[string]any{"label": "bob", "session": "bob_midflight"},
		},
	})

	// Confirm the mid-flight delete actually happened (0 live sessions remain).
	if got := m.tr.Sessions().List(); len(got) != 0 {
		t.Fatalf("expected 0 live sessions after mid-flight delete, got %+v", got)
	}

	allSecrets := []string{aliceCookie, aliceOpaque, bobCookie, bobToken}
	for _, secret := range allSecrets {
		if strings.Contains(text, secret) {
			t.Fatalf("AuthMatrix public output leaked %q after mid-flight LRU overflow:\n%s", secret, text)
		}
	}

	// Verify redactAuthMatrixCell scrubbed Location on /api/redirect even after LRU overflow.
	if len(out.Endpoints) != 2 {
		t.Fatalf("endpoints = %d, want 2: %s", len(out.Endpoints), text)
	}
	for _, cell := range out.Endpoints[1].Results {
		if cell.Location != "/profile/[hidden]" {
			t.Errorf("redirect cell %s Location = %q, want /profile/[hidden]", cell.Identity, cell.Location)
		}
	}

	// Verify SQLite has ZERO leaked secrets and recorded bodies show [hidden].
	for _, secret := range allSecrets {
		var bodyHits int
		if err := m.tr.DB().QueryRow(
			`SELECT count(*) FROM exchange_bodies WHERE req_head LIKE ? OR req_body LIKE ? OR resp_head LIKE ? OR resp_body LIKE ?`,
			"%"+secret+"%", "%"+secret+"%", "%"+secret+"%", "%"+secret+"%",
		).Scan(&bodyHits); err != nil {
			t.Fatal(err)
		}
		if bodyHits != 0 {
			t.Errorf("SQLite exchange_bodies leaked %q (%d rows) after mid-flight delete + LRU overflow", secret, bodyHits)
		}
	}

	// Verify bob's order response body shows [hidden] and preserves IDOR evidence.
	bobOrderID := out.Endpoints[0].Results[1].ExchangeID
	if bobOrderID == "" {
		t.Fatalf("missing bob order exchange_id: %+v", out.Endpoints[0])
	}
	xBob, err := m.tr.AccessExchange(t.Context(), 7, bobOrderID)
	if err != nil {
		t.Fatalf("AccessExchange(%s): %v", bobOrderID, err)
	}
	bobBody := string(xBob.Answer.Body)
	if !strings.Contains(bobBody, `"email":"alice@shop.test"`) || !strings.Contains(bobBody, `"id":1001`) {
		t.Errorf("IDOR fields missing from blind body: %s", bobBody)
	}
	if !strings.Contains(bobBody, `[hidden]`) {
		t.Errorf("reflected secrets were not redacted to [hidden] in body: %s", bobBody)
	}
	if strings.Contains(bobBody, bobCookie) || strings.Contains(bobBody, bobToken) || strings.Contains(bobBody, aliceOpaque) {
		t.Errorf("reflected secret leaked in recorded body: %s", bobBody)
	}
}

func TestRecordBlindWireExchangeRedactsFreshResponseCredentials(t *testing.T) {
	t.Parallel()
	const (
		freshSID = "fresh-blind-sid-C-9999"
		freshTok = "fresh-blind-tok-D-8888"
	)
	jsonBody := fmt.Sprintf(`{"ok":true,"echo":%q,"access_token":%q}`, freshSID, freshTok)
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = gz.Write([]byte(jsonBody))
	_ = gz.Close()

	for _, tc := range []struct {
		name     string
		encoding string
		body     []byte
	}{
		{"plain", "", []byte(jsonBody)},
		{"gzip", "gzip", gzBuf.Bytes()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := newMatrixRun(t)
			hdrs := []wire.Header{
				{Name: "Content-Type", Value: "application/json"},
				{Name: "Set-Cookie", Value: "sid=" + freshSID + "; Path=/; HttpOnly"},
				{Name: "X-Echo", Value: freshSID},
			}
			headStr := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: sid=" + freshSID + "; Path=/; HttpOnly\r\nX-Echo: " + freshSID + "\r\n"
			if tc.encoding != "" {
				hdrs = append(hdrs, wire.Header{Name: "Content-Encoding", Value: tc.encoding})
				headStr += "Content-Encoding: " + tc.encoding + "\r\n"
			}
			headStr += fmt.Sprintf("Content-Length: %d\r\n\r\n", len(tc.body))

			id, err := recordBlindWireExchange(m.ctx, wire.RawHTTPRequest{
				Method: "GET",
				URL:    "http://127.0.0.1/rotate",
			}, wire.RawHTTPResult{
				StatusCode:   200,
				Headers:      hdrs,
				RequestHead:  []byte("GET /rotate HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
				ResponseHead: []byte(headStr),
				ResponseBody: tc.body,
			}, "")
			if err != nil || id == "" {
				t.Fatalf("recordBlindWireExchange: id=%q err=%v", id, err)
			}
			var respHead string
			var respBody []byte
			if err := m.tr.DB().QueryRow(`SELECT resp_head, resp_body FROM exchange_bodies WHERE id = ?`, id).Scan(&respHead, &respBody); err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{freshSID, freshTok} {
				if strings.Contains(respHead, secret) || strings.Contains(string(respBody), secret) {
					t.Fatalf("recorded blind exchange (%s) leaked %q:\nhead=%s\nbody=%s", tc.name, secret, respHead, respBody)
				}
			}
			if !strings.Contains(string(respBody), `"ok":true`) || !strings.Contains(string(respBody), `[hidden]`) {
				t.Fatalf("recorded blind body unexpected (%s): %s", tc.name, respBody)
			}
		})
	}
}

func TestRedactBlindResponseOmitsTruncatedPlainBody(t *testing.T) {
	t.Parallel()
	m := newMatrixRun(t)
	const freshTok = "fresh-trunc-tok-7777"
	truncBody := []byte(`{"access_token":"` + freshTok + `","padding":"unfinished`)
	hdrs := []wire.Header{
		{Name: "Content-Type", Value: "application/json"},
		{Name: "Content-Length", Value: "4096"},
	}
	res := wire.RawHTTPResult{
		StatusCode:   200,
		Headers:      hdrs,
		RequestHead:  []byte("GET /token HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
		ResponseHead: []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 4096\r\n\r\n"),
		ResponseBody: truncBody,
		Body:         truncBody,
		Truncated:    true,
	}

	shown, bodyOmitted := blindResult(m.ctx, res)
	if !bodyOmitted || !shown.Truncated {
		t.Fatalf("blindResult bodyOmitted=%v truncated=%v, want true/true", bodyOmitted, shown.Truncated)
	}
	if string(shown.ResponseBody) != blindOmittedTruncatedBodyMarker || string(shown.Body) != blindOmittedTruncatedBodyMarker {
		t.Fatalf("blindResult body = %q / %q, want %q", shown.ResponseBody, shown.Body, blindOmittedTruncatedBodyMarker)
	}
	if strings.Contains(string(shown.ResponseBody)+string(shown.ResponseHead), freshTok) {
		t.Fatalf("blindResult leaked fresh token from truncated plain JSON")
	}

	id, err := recordBlindWireExchange(m.ctx, wire.RawHTTPRequest{
		Method: "GET",
		URL:    "http://127.0.0.1/token",
	}, res, "")
	if err != nil || id == "" {
		t.Fatalf("recordBlindWireExchange: id=%q err=%v", id, err)
	}
	var storedIncomplete int
	var storedBody []byte
	if err := m.tr.DB().QueryRow(
		`SELECT e.incomplete, b.resp_body FROM exchanges e JOIN exchange_bodies b ON b.id = e.id WHERE e.id = ?`, id,
	).Scan(&storedIncomplete, &storedBody); err != nil {
		t.Fatal(err)
	}
	if storedIncomplete != 1 || string(storedBody) != blindOmittedTruncatedBodyMarker {
		t.Fatalf("SQLite row incomplete=%d body=%q", storedIncomplete, storedBody)
	}
	if bytes.Contains(storedBody, []byte(freshTok)) {
		t.Fatalf("SQLite stored truncated plain JSON secret: %q", storedBody)
	}
}
