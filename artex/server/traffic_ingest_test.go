package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/artex/traffic"
)

// ingestServer wires a Server with a live traffic store, like
// trafficEvidenceServer but without the finding plumbing.
func ingestServer(t *testing.T) (*Server, func(method, path, body string) *httptest.ResponseRecorder) {
	t.Helper()
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	m.traffic, err = traffic.Open(filepath.Join(m.dir, "traffic"), ":0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	s.archiveWG.Wait()
	<-s.side.done
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return s, func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
}

func TestTrafficIngestFlow(t *testing.T) {
	s, request := ingestServer(t)

	body := fmt.Sprintf(`{"exchanges":[
		{"method":"POST","url":"https://api.example.com/v1/login","status":200,
		 "requestHeaders":{"content-type":"application/json"},"requestBody":"{\"u\":\"u1\"}",
		 "responseHeaders":{"content-type":"application/json"},"responseBody":"{\"token\":\"t\"}"},
		{"method":"GET","url":"https://api.example.com/v1/profile","status":200,
		 "requestHeaders":{},"requestBody":"",
		 "responseHeaders":{},"responseBody":"{\"name\":\"n\"}"}
	]}`)
	w := request("POST", "/api/traffic/ingest", body)
	if w.Code != 200 {
		t.Fatalf("ingest status = %d, body = %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), `"ingested":2`) || !strings.Contains(w.Body.String(), `"failed":0`) {
		t.Fatalf("unexpected counts: %s", w.Body)
	}

	// Both entries are visible on the normal traffic API, like proxy traffic.
	w = request("GET", "/api/traffic", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "api.example.com") {
		t.Fatalf("traffic page after ingest: %d %s", w.Code, w.Body)
	}

	// One bad URL among good ones: the batch reports per-entry failure.
	mixed := `{"exchanges":[
		{"method":"GET","url":"https://good.example.com/ok","status":200,"responseBody":"ok"},
		{"method":"GET","url":"::::","status":200,"responseBody":"bad"}
	]}`
	w = request("POST", "/api/traffic/ingest", mixed)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"ingested":1`) || !strings.Contains(w.Body.String(), `"failed":1`) {
		t.Fatalf("mixed batch: %d %s", w.Code, w.Body)
	}

	// Guards: empty batch, oversized batch, oversized body truncation.
	if w = request("POST", "/api/traffic/ingest", `{"exchanges":[]}`); w.Code != 400 {
		t.Fatalf("empty batch status = %d", w.Code)
	}
	big := `{"exchanges":[` + strings.Repeat(`{"method":"GET","url":"https://x.example.com/"},`, maxIngestBatch) + `{}]}`
	if w = request("POST", "/api/traffic/ingest", big); w.Code != 400 {
		t.Fatalf("oversized batch status = %d", w.Code)
	}
	trunc := `{"exchanges":[{"method":"GET","url":"https://big.example.com/","status":200,"responseBody":"` + strings.Repeat("x", maxIngestBodySize+1024) + `"}]}`
	w = request("POST", "/api/traffic/ingest", trunc)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"ingested":1`) {
		t.Fatalf("truncating batch: %d %s", w.Code, w.Body)
	}
	if n, _ := s.m.Traffic().Count(); n != 4 { // 2 + 1 + 1
		t.Fatalf("final count = %d, want 4", n)
	}
}

func TestTrafficIngestRequiresAuth(t *testing.T) {
	s, _ := ingestServer(t)
	r := httptest.NewRequest("POST", "/api/traffic/ingest", strings.NewReader(`{"exchanges":[]}`))
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("unauthenticated ingest status = %d, want 401", w.Code)
	}
}

func TestTruncateBodyKeepsValidUTF8(t *testing.T) {
	t.Parallel()
	// "é" is 2 bytes; an odd cap lands in the middle of a rune.
	s := "a" + strings.Repeat("é", maxIngestBodySize)
	got := truncateBody(s)
	if !utf8.ValidString(got) {
		t.Fatalf("truncated body is not valid UTF-8")
	}
	if !strings.HasSuffix(got, "[truncated by ingest]") {
		t.Fatalf("missing truncation note")
	}
}

func TestIngestRejectsPanelOriginAndSessionToken(t *testing.T) {
	t.Parallel()
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })

	s := &Server{m: &Manager{traffic: tr}}
	const callerJWT = "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiJhZG1pbiJ9" + ".panel-session-secret-token" // in parts, for the secret scan

	postWith := func(host string, isTLS bool, body string, cookies ...*http.Cookie) (int, map[string]int) {
		t.Helper()
		scheme := "http"
		if isTLS {
			scheme = "https"
		}
		r := httptest.NewRequest(http.MethodPost, scheme+"://"+host+"/api/traffic/ingest", strings.NewReader(body))
		r.Host = host
		if isTLS {
			r.TLS = &tls.ConnectionState{}
		}
		r.Header.Set("Authorization", "Bearer "+callerJWT)
		r.Header.Set("Content-Type", "application/json")
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		s.ingestTraffic(w, r)
		var out map[string]int
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	post := func(host, body string) (int, map[string]int) {
		return postWith(host, false, body)
	}

	payload := fmt.Sprintf(`{"exchanges":[
		{"method":"GET","url":"http://127.0.0.1:8787/api/tasks","status":200,"requestHeaders":{"x-panel":"1"},"responseBody":"tasks"},
		{"method":"GET","url":"http://localhost:8787/api/settings","status":200,"requestHeaders":{},"responseBody":"settings"},
		{"method":"GET","url":"http://[::1]:8787/api/users","status":200,"requestHeaders":{},"responseBody":"users"},
		{"method":"GET","url":"https://target.example/leak-bearer","status":200,"requestHeaders":{"authorization":"bearer %s"},"responseBody":"ok"},
		{"method":"GET","url":"https://target.example/leak-cookie","status":200,"requestHeaders":{"Cookie":"foo=1; artex_token=%s"},"responseBody":"ok"},
		{"method":"GET","url":"chrome-extension://abcdef/popup.html","status":200,"requestHeaders":{},"responseBody":"ok"},
		{"method":"GET","url":"http://127.0.0.1:3000/login","status":200,"requestHeaders":{"Authorization":"Bearer target-app-jwt"},"responseBody":"target-local-ok"},
		{"method":"GET","url":"https://target.example/api/data","status":200,"requestHeaders":{"Authorization":"Bearer target-app-jwt"},"responseBody":"target-remote-ok"}
	]}`, callerJWT, callerJWT)

	code, counts := post("127.0.0.1:8787", payload)
	if code != http.StatusOK {
		t.Fatalf("ingest status = %d, want 200", code)
	}
	if counts["ingested"] != 2 || counts["failed"] != 6 {
		t.Fatalf("counts = %+v, want ingested=2 failed=6", counts)
	}

	// Default-port panel host (behind upstream TLS termination, r.TLS == nil)
	// rejects both implicit and explicit default-port panel URLs while keeping
	// unrelated ports accepted.
	code, counts = post("panel.corp", `{"exchanges":[
		{"method":"GET","url":"https://panel.corp/api/tasks","status":200,"responseBody":"nope"},
		{"method":"GET","url":"https://panel.corp:443/api/tasks","status":200,"responseBody":"nope-explicit-443"},
		{"method":"GET","url":"https://panel.corp:0443/api/tasks","status":200,"responseBody":"nope-padded-443"},
		{"method":"GET","url":"http://panel.corp/api/tasks","status":200,"responseBody":"nope"},
		{"method":"GET","url":"http://panel.corp:80/api/tasks","status":200,"responseBody":"nope-explicit-80"},
		{"method":"GET","url":"https://panel.corp:8443/app","status":200,"responseBody":"other-port"},
		{"method":"GET","url":"http://panel.corp:8080/app","status":200,"responseBody":"other-http-port"}
	]}`)
	if code != http.StatusOK || counts["ingested"] != 2 || counts["failed"] != 5 {
		t.Fatalf("default-port panel host (TLS nil) counts = %d %+v, want ingested=2 failed=5", code, counts)
	}

	// Direct-TLS panel host (r.TLS != nil) applies the same default-port equivalence.
	code, counts = postWith("panel.corp", true, `{"exchanges":[
		{"method":"GET","url":"https://panel.corp:443/api/tasks","status":200,"responseBody":"nope"},
		{"method":"GET","url":"http://panel.corp:80/api/tasks","status":200,"responseBody":"nope"},
		{"method":"GET","url":"https://panel.corp:8443/tls-app","status":200,"responseBody":"other-tls-port"}
	]}`)
	if code != http.StatusOK || counts["ingested"] != 1 || counts["failed"] != 2 {
		t.Fatalf("default-port panel host (TLS on) counts = %d %+v, want ingested=1 failed=2", code, counts)
	}

	// The panel's Next.js route-guard marker cookie (artex_token=1) on the ingest
	// request must not be treated as a session credential, so target exchanges
	// carrying "1" in headers/cookies still ingest while callerJWT is rejected.
	code, counts = postWith("127.0.0.1:8787", false, fmt.Sprintf(`{"exchanges":[
		{"method":"GET","url":"https://target.example/flag","status":200,"requestHeaders":{"x-enabled":"1","Cookie":"flag=1"},"responseBody":"ok"},
		{"method":"GET","url":"https://target.example/still-leaks","status":200,"requestHeaders":{"Authorization":"Bearer %s"},"responseBody":"nope"}
	]}`, callerJWT), &http.Cookie{Name: "artex_token", Value: "1"})
	if code != http.StatusOK || counts["ingested"] != 1 || counts["failed"] != 1 {
		t.Fatalf("marker-cookie ingest counts = %d %+v, want ingested=1 failed=1", code, counts)
	}

	// Confirm neither panel /api/* URLs nor callerJWT exist in exchanges, exchange_bodies, or ex_fts.
	var leakCount int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE url LIKE '%/api/tasks%' OR url LIKE '%/api/settings%' OR url LIKE '%/api/users%'`).Scan(&leakCount); err != nil {
		t.Fatal(err)
	}
	if leakCount != 0 {
		t.Fatalf("exchanges stored %d panel API rows, want 0", leakCount)
	}
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchange_bodies WHERE req_head LIKE ? OR resp_head LIKE ?`, "%"+callerJWT+"%", "%"+callerJWT+"%").Scan(&leakCount); err != nil {
		t.Fatal(err)
	}
	if leakCount != 0 {
		t.Fatalf("exchange_bodies stored %d caller JWT rows, want 0", leakCount)
	}
	rows, err := tr.Search("", 0, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 6 {
		t.Fatalf("recorded exchanges = %d, want 6 legitimate entries", len(rows))
	}
}
