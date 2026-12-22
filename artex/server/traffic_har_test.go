package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic"
)

func TestTrafficHARExportMatchesCompanyView(t *testing.T) {
	s, request := ingestServer(t)
	stamp := strconv.FormatInt(time.Now().UnixNano(), 10)
	company := func(name string) int64 {
		t.Helper()
		id, _, err := s.m.pg.Companies().UpsertCompany("HAR "+name+" "+stamp, "")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = s.m.pg.Companies().DeleteCompanyWithAssets(id, true) })
		return id
	}
	a, b, empty := company("A"), company("B"), company("empty")
	for _, asset := range []struct {
		kind, domain, ip string
		company          int64
	}{
		{"root_domain", "har-" + stamp + ".example", "", a},
		{"subdomain", "api.har-" + stamp + ".example", "", a},
		{"ip", "", "203.0.113.42", a},
		{"root_domain", "other-har-" + stamp + ".example", "", b},
	} {
		if _, err := s.m.pg.Exec(`INSERT INTO assets(type, domain, ip, company_id)
			VALUES ($1, NULLIF($2, ''), NULLIF($3, ''), $4)`, asset.kind, asset.domain, asset.ip, asset.company); err != nil {
			t.Fatal(err)
		}
	}
	hosts := []string{"har-" + stamp + ".example", "api.har-" + stamp + ".example", "203.0.113.42", "other-har-" + stamp + ".example", "unassigned.example"}
	for i, host := range hosts {
		body := fmt.Sprintf(`{"exchanges":[{"method":"GET","url":"https://%s/fixture","status":200,"responseBody":"fixture"}]}`, host)
		w := request(http.MethodPost, "/api/traffic/ingest", body)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"ingested":1`) {
			t.Fatalf("ingest %d: %d %s", i, w.Code, w.Body)
		}
	}
	for _, tc := range []struct {
		name, company string
		want          []string
	}{
		{"company A", strconv.FormatInt(a, 10), hosts[:3]},
		{"company B", strconv.FormatInt(b, 10), hosts[3:4]},
		{"company without hosts", strconv.FormatInt(empty, 10), nil},
		{"all companies", "", hosts},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := url.Values{}
			if tc.company != "" {
				q.Set("company", tc.company)
			}
			listed := request(http.MethodGet, "/api/traffic?"+q.Encode(), "")
			var list struct {
				Exchanges []TrafficExchangeDTO `json:"exchanges"`
			}
			if listed.Code != http.StatusOK || json.Unmarshal(listed.Body.Bytes(), &list) != nil {
				t.Fatalf("list: %d %s", listed.Code, listed.Body)
			}
			w := request(http.MethodGet, "/api/traffic/export/har?"+q.Encode(), "")
			var doc traffic.HAR
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &doc) != nil || doc.Log == nil {
				t.Fatalf("export: %d %s", w.Code, w.Body)
			}
			got := []string{}
			for _, entry := range doc.Log.Entries {
				u, err := url.Parse(entry.Request.URL)
				if err != nil {
					t.Fatal(err)
				}
				got = append(got, u.Hostname())
			}
			want := slices.Clone(tc.want)
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) || len(list.Exchanges) != len(want) {
				t.Fatalf("export hosts=%v list count=%d want hosts=%v", got, len(list.Exchanges), want)
			}
			if w.Header().Get("X-ARTEX-HAR-Matched") != strconv.Itoa(len(want)) {
				t.Fatalf("matched header=%q want %d", w.Header().Get("X-ARTEX-HAR-Matched"), len(want))
			}
		})
	}
}

func TestTrafficHAREndpointsRoundTripFilterAndErrors(t *testing.T) {
	s, request := ingestServer(t)

	binPayload := []byte{0x00, 0x01, 0x89, 0x50, 0xfe, 0xff}
	harIn := traffic.HAR{
		Log: &traffic.HARLog{
			Version: "1.2",
			Creator: traffic.HARCreator{Name: "TestSuite", Version: "1.0"},
			Entries: []traffic.HAREntry{
				{
					StartedDateTime: "2026-06-01T08:00:00Z",
					Request: traffic.HARRequest{
						Method:  "POST",
						URL:     "https://har-a.example/api/login",
						Headers: []traffic.HARHeader{{Name: "Content-Type", Value: "application/json"}},
						PostData: &traffic.HARPostData{
							MimeType: "application/json",
							Text:     `{"user":"alice"}`,
						},
					},
					Response: traffic.HARResponse{
						Status:  200,
						Headers: []traffic.HARHeader{{Name: "Content-Type", Value: "application/json"}},
						Content: traffic.HARContent{
							MimeType: "application/json",
							Text:     `{"ok":true}`,
						},
					},
				},
				{
					StartedDateTime: "2026-06-01T08:00:10Z",
					Request: traffic.HARRequest{
						Method:  "GET",
						URL:     "https://har-b.example/blob.bin",
						Headers: []traffic.HARHeader{},
					},
					Response: traffic.HARResponse{
						Status:  200,
						Headers: []traffic.HARHeader{{Name: "Content-Type", Value: "application/octet-stream"}},
						Content: traffic.HARContent{
							MimeType: "application/octet-stream",
							Text:     base64.StdEncoding.EncodeToString(binPayload),
							Encoding: "base64",
						},
					},
				},
			},
		},
	}
	rawIn, err := json.Marshal(harIn)
	if err != nil {
		t.Fatal(err)
	}

	// Import via HTTP endpoint.
	w := request(http.MethodPost, "/api/traffic/import/har", string(rawIn))
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/traffic/import/har status=%d body=%s", w.Code, w.Body.String())
	}
	var importRes traffic.HARImportResult
	if err := json.Unmarshal(w.Body.Bytes(), &importRes); err != nil {
		t.Fatal(err)
	}
	if importRes.Imported != 2 || importRes.Skipped != 0 || importRes.Failed != 0 {
		t.Fatalf("importRes = %+v, want 2/0/0", importRes)
	}

	// Re-import is idempotent.
	w2 := request(http.MethodPost, "/api/traffic/import/har", string(rawIn))
	if w2.Code != http.StatusOK {
		t.Fatalf("re-import status=%d body=%s", w2.Code, w2.Body.String())
	}
	var importRes2 traffic.HARImportResult
	if err := json.Unmarshal(w2.Body.Bytes(), &importRes2); err != nil {
		t.Fatal(err)
	}
	if importRes2.Imported != 0 || importRes2.Skipped != 2 || importRes2.Failed != 0 {
		t.Fatalf("re-import res = %+v, want 0/2/0", importRes2)
	}

	// Imported rows are listed on GET /api/traffic with rewritten=false and zero exchange_rewrites rows.
	wList := request(http.MethodGet, "/api/traffic?host=har-", "")
	if wList.Code != http.StatusOK {
		t.Fatalf("GET /api/traffic status=%d body=%s", wList.Code, wList.Body.String())
	}
	var listResp struct {
		Total     int                  `json:"total"`
		Exchanges []TrafficExchangeDTO `json:"exchanges"`
	}
	if err := json.Unmarshal(wList.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if listResp.Total != 2 || len(listResp.Exchanges) != 2 {
		t.Fatalf("listResp = %+v, want 2 exchanges", listResp)
	}
	for _, row := range listResp.Exchanges {
		if row.Rewritten {
			t.Fatalf("imported row %s marked rewritten", row.ID)
		}
	}
	var rwCount int
	if err := s.m.Traffic().DB().QueryRow(`SELECT COUNT(*) FROM exchange_rewrites`).Scan(&rwCount); err != nil || rwCount != 0 {
		t.Fatalf("exchange_rewrites count after HTTP HAR import = %d err=%v, want 0", rwCount, err)
	}

	// Filtered export by host returns only har-b.example with binary payload preserved as base64.
	wExp := request(http.MethodGet, "/api/traffic/export/har?host=har-b.example", "")
	if wExp.Code != http.StatusOK {
		t.Fatalf("GET /api/traffic/export/har status=%d body=%s", wExp.Code, wExp.Body.String())
	}
	if ct := wExp.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("export Content-Type = %q, want application/json", ct)
	}
	if wExp.Header().Get("X-ARTEX-HAR-Truncated") != "false" || wExp.Header().Get("X-ARTEX-HAR-Exported") != "1" || wExp.Header().Get("X-ARTEX-HAR-Matched") != "1" {
		t.Fatalf("unexpected export headers: %+v", wExp.Header())
	}
	var exported traffic.HAR
	if err := json.Unmarshal(wExp.Body.Bytes(), &exported); err != nil {
		t.Fatal(err)
	}
	if exported.Log == nil || exported.Log.Version != "1.2" || len(exported.Log.Entries) != 1 {
		t.Fatalf("filtered export = %+v", exported.Log)
	}
	entry := exported.Log.Entries[0]
	if entry.Request.URL != "https://har-b.example/blob.bin" || entry.Response.Content.Encoding != "base64" {
		t.Fatalf("exported binary entry = %+v", entry)
	}
	decoded, err := base64.StdEncoding.DecodeString(entry.Response.Content.Text)
	if err != nil || !bytes.Equal(decoded, binPayload) {
		t.Fatalf("exported binary bytes mismatch: got=%x err=%v", decoded, err)
	}

	// Both endpoints use the same time bounds, including timezone offsets.
	bounds := url.Values{"since": {"2026-06-01T10:00:05+02:00"}, "until": {"2026-06-01T03:00:10-05:00"}}
	for _, endpoint := range []string{"/api/traffic", "/api/traffic/export/har"} {
		wTime := request(http.MethodGet, endpoint+"?"+bounds.Encode(), "")
		if wTime.Code != http.StatusOK {
			t.Fatalf("%s time filter: status=%d body=%s", endpoint, wTime.Code, wTime.Body)
		}
		if endpoint == "/api/traffic" {
			if err := json.Unmarshal(wTime.Body.Bytes(), &listResp); err != nil || listResp.Total != 1 || len(listResp.Exchanges) != 1 || listResp.Exchanges[0].Host != "har-b.example" {
				t.Fatalf("time-filtered list = %+v, err=%v", listResp, err)
			}
		} else {
			var doc traffic.HAR
			if err := json.Unmarshal(wTime.Body.Bytes(), &doc); err != nil || doc.Log == nil || len(doc.Log.Entries) != 1 || doc.Log.Entries[0].Request.URL != entry.Request.URL {
				t.Fatalf("time-filtered export = %+v, err=%v", doc.Log, err)
			}
		}
		for _, name := range []string{"since", "until"} {
			// A timezone is required; never silently widen a malformed filter.
			wBad := request(http.MethodGet, endpoint+"?"+url.Values{name: {"2026-06-01T08:00:00"}}.Encode(), "")
			if wBad.Code != http.StatusBadRequest || !strings.Contains(wBad.Body.String(), name) {
				t.Fatalf("%s invalid %s: status=%d body=%s", endpoint, name, wBad.Code, wBad.Body)
			}
		}
	}

	// Re-importing the exported HAR via HTTP is idempotent.
	wReimp := request(http.MethodPost, "/api/traffic/import/har", wExp.Body.String())
	if wReimp.Code != http.StatusOK || !strings.Contains(wReimp.Body.String(), `"imported":0`) || !strings.Contains(wReimp.Body.String(), `"skipped":1`) {
		t.Fatalf("re-import exported HAR status=%d body=%s", wReimp.Code, wReimp.Body.String())
	}

	// Error cases -> 400 naming the reason.
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{"malformed", `{"log":`, "malformed JSON"},
		{"missing entries", `{"log":{"version":"1.2"}}`, "missing log.entries"},
		{"unsupported version", `{"log":{"version":"2.0","entries":[]}}`, "unsupported HAR version"},
	} {
		wErr := request(http.MethodPost, "/api/traffic/import/har", tc.body)
		if wErr.Code != http.StatusBadRequest || !strings.Contains(wErr.Body.String(), tc.want) {
			t.Fatalf("%s: status=%d body=%s, want 400 containing %q", tc.name, wErr.Code, wErr.Body.String(), tc.want)
		}
	}

	// Traffic store unavailable -> 503 on both import and export.
	sOff := &Server{m: &Manager{}}
	wOffImp := httptest.NewRecorder()
	sOff.importTrafficHAR(wOffImp, httptest.NewRequest(http.MethodPost, "/api/traffic/import/har", strings.NewReader(`{}`)))
	if wOffImp.Code != http.StatusServiceUnavailable {
		t.Fatalf("import with traffic off status=%d, want 503", wOffImp.Code)
	}
	wOffExp := httptest.NewRecorder()
	sOff.exportTrafficHAR(wOffExp, httptest.NewRequest(http.MethodGet, "/api/traffic/export/har", nil))
	if wOffExp.Code != http.StatusServiceUnavailable {
		t.Fatalf("export with traffic off status=%d, want 503", wOffExp.Code)
	}
}

func TestTrafficHAREndpointsRequireAuth(t *testing.T) {
	s, _ := ingestServer(t)

	rImp := httptest.NewRequest(http.MethodPost, "/api/traffic/import/har", strings.NewReader(`{"log":{"version":"1.2","entries":[]}}`))
	wImp := httptest.NewRecorder()
	s.Handler().ServeHTTP(wImp, rImp)
	if wImp.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated HAR import status=%d, want 401", wImp.Code)
	}

	rExp := httptest.NewRequest(http.MethodGet, "/api/traffic/export/har", nil)
	wExp := httptest.NewRecorder()
	s.Handler().ServeHTTP(wExp, rExp)
	if wExp.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated HAR export status=%d, want 401", wExp.Code)
	}
}

func TestTrafficHARExportNearCapReimportsThroughHTTPHandler(t *testing.T) {
	s, request := ingestServer(t)
	tr := s.m.Traffic()

	// Seed a binary exchange near the 20 MiB export raw cap (~19.5 MiB).
	const bodySize = 19*1024*1024 + 512*1024
	binBody := make([]byte, bodySize)
	for i := range binBody {
		binBody[i] = byte((i*17 + 0x81) & 0xff)
	}
	binBody[0] = 0x00

	rawSeed, err := json.Marshal(traffic.HAR{
		Log: &traffic.HARLog{
			Version: "1.2",
			Entries: []traffic.HAREntry{{
				StartedDateTime: "2026-06-02T00:00:00Z",
				Request:         traffic.HARRequest{Method: "GET", URL: "https://nearcap.example/bin", Headers: []traffic.HARHeader{}},
				Response: traffic.HARResponse{
					Status:  200,
					Headers: []traffic.HARHeader{{Name: "Content-Type", Value: "application/octet-stream"}},
					Content: traffic.HARContent{
						Size:     len(binBody),
						MimeType: "application/octet-stream",
						Text:     base64.StdEncoding.EncodeToString(binBody),
						Encoding: "base64",
					},
				},
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.ImportHAR(rawSeed, traffic.HARImportOptions{}); err != nil {
		t.Fatal(err)
	}

	wExp := request(http.MethodGet, "/api/traffic/export/har?host=nearcap.example", "")
	if wExp.Code != http.StatusOK {
		t.Fatalf("export status=%d", wExp.Code)
	}
	if wExp.Header().Get("X-ARTEX-HAR-Truncated") != "false" {
		t.Fatalf("expected non-truncated export, headers=%+v", wExp.Header())
	}
	if wExp.Body.Len() >= decodeMaxBytes {
		t.Fatalf("exported HAR size=%d exceeds decodeMaxBytes=%d", wExp.Body.Len(), decodeMaxBytes)
	}

	// Re-import the exact exported bytes through the HTTP handler (including
	// limitRequestBody 32 MiB middleware) — must answer 200, never 413.
	wImp := request(http.MethodPost, "/api/traffic/import/har", wExp.Body.String())
	if wImp.Code != http.StatusOK {
		t.Fatalf("re-import near-cap export via HTTP status=%d body=%s, want 200", wImp.Code, wImp.Body.String())
	}
}

// What is no text goes out as base64: a body in a HAR, a message of a WebSocket.
func TestBase64HidesPasswordsToo(t *testing.T) {
	m := &textMasker{replacer: strings.NewReplacer("hunter2-long", secretMask)}
	for _, field := range []string{"text", "payload"} {
		doc, _ := json.Marshal(map[string]any{"items": []any{map[string]any{
			"encoding": "base64", field: base64.StdEncoding.EncodeToString([]byte("\x00\xffpw=hunter2-long\x00"))}}})
		var got struct{ Items []map[string]string }
		if err := json.Unmarshal(m.json(doc), &got); err != nil {
			t.Fatal(err)
		}
		if raw, err := base64.StdEncoding.DecodeString(got.Items[0][field]); err != nil || string(raw) != "\x00\xffpw="+secretMask+"\x00" {
			t.Errorf("%s: %q %v", field, raw, err)
		}
	}
}
