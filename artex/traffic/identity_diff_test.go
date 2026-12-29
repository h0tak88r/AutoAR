package traffic

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func deflateIdentityBody(t *testing.T, body []byte, wrapped bool) []byte {
	t.Helper()
	var compressed bytes.Buffer
	var w io.WriteCloser
	if wrapped {
		w = zlib.NewWriter(&compressed)
	} else {
		fw, err := flate.NewWriter(&compressed, flate.DefaultCompression)
		if err != nil {
			t.Fatal(err)
		}
		w = fw
	}
	if _, err := w.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return compressed.Bytes()
}

func TestIdentityResponseBodyDeflate(t *testing.T) {
	t.Parallel()
	want := []byte(`{"owner":7}`)
	raw := deflateIdentityBody(t, want, false)
	wrapped := deflateIdentityBody(t, want, true)

	for _, tc := range []struct {
		name    string
		body    []byte
		wantErr bool
	}{
		{"raw", raw, false},
		{"truncated raw", raw[:len(raw)-1], true},
		{"zlib wrapped", wrapped, false},
		{"empty", nil, true},
		{"one byte", []byte{0x00}, true},
		{"corrupt raw", []byte{0x00, 0x00, 0xff}, true},
		{"corrupt zlib header", []byte{0x78, 0x9c, 0x00}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := identityResponseBody(bytes.NewReader(tc.body), "deflate")
			if (err != nil) != tc.wantErr {
				t.Fatalf("identityResponseBody() error = %v, wantErr %v", err, tc.wantErr)
			}
			if !tc.wantErr && !bytes.Equal(got, want) {
				t.Fatalf("identityResponseBody() = %q, want %q", got, want)
			}
		})
	}
}

func TestDiffIdentityRawDeflate(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	body := deflateIdentityBody(t, []byte(`{"owner":7}`), false)
	headers := map[string]string{"content-encoding": "deflate", "content-type": "application/json"}
	a := recordIdentityFixture(t, tr, ExternalExchange{ResponseBody: string(body), ResponseHeaders: headers})
	b := recordIdentityFixture(t, tr, ExternalExchange{ResponseBody: string(body), ResponseHeaders: headers})

	got, err := tr.DiffIdentity(context.Background(), a, b)
	if err != nil {
		t.Fatal(err)
	}
	if got.BodyEqual == nil || !*got.BodyEqual || len(got.Limitations) != 0 {
		t.Fatalf("identical raw-deflate responses should compare equal: %+v", got)
	}
}

func recordIdentityFixture(t *testing.T, tr *Traffic, e ExternalExchange) string {
	t.Helper()
	if e.Method == "" {
		e.Method = "GET"
	}
	if e.URL == "" {
		e.URL = "https://app.example/api/records/7"
	}
	if e.ResponseHeaders == nil {
		e.ResponseHeaders = map[string]string{"content-type": "application/json"}
	}
	if err := tr.RecordExternal(e); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := tr.DB().QueryRow(`SELECT id FROM exchanges ORDER BY rowid DESC LIMIT 1`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestDiffIdentityEvidence(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	for _, tc := range []struct {
		name, left, right string
		status            int
		equal             bool
		fields            []string
	}{
		{"same JSON with different formatting", `{"owner":7,"name":"test"}`, "{\n\"name\":\"test\",\"owner\":7}", 200, true, nil},
		{"different owner", `{"owner":7}`, `{"owner":8}`, 200, false, []string{"owner"}},
		{"large object IDs", `{"id":9007199254740992}`, `{"id":9007199254740993}`, 200, false, []string{"id"}},
		{"missing versus null", `{"field":null}`, `{}`, 200, false, []string{"field"}},
		{"access rejected", `{"owner":7}`, `{"error":"forbidden"}`, 403, false, []string{"error", "owner"}},
		{"expired session", `{"owner":7}`, `{"error":"expired"}`, 401, false, []string{"error", "owner"}},
		{"nested object diff", `{"user":{"id":1,"role":"member"},"ok":true}`, `{"user":{"id":1,"role":"admin"},"ok":true}`, 200, false, []string{"user.role"}},
		{"array length and element diff", `{"items":[{"id":1,"email":"a@test"}]}`, `{"items":[{"id":1,"email":"b@test"},{"id":2,"email":"c@test"}]}`, 200, false, []string{"items.length", "items[0].email"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := recordIdentityFixture(t, tr, ExternalExchange{RequestHeaders: map[string]string{"Authorization": "Bearer baseline-secret"}, ResponseBody: tc.left})
			b := recordIdentityFixture(t, tr, ExternalExchange{RequestHeaders: map[string]string{"Authorization": "Bearer comparison-secret"}, ResponseBody: tc.right, Status: tc.status})
			got, err := tr.DiffIdentity(context.Background(), a, b)
			if err != nil {
				t.Fatal(err)
			}
			if !got.RequestMatches || got.Credentials != "different" || got.BodyEqual == nil || *got.BodyEqual != tc.equal || !slices.Equal(got.ChangedJSONFields, tc.fields) || got.ComparisonStatus != tc.status {
				t.Fatalf("unexpected comparison: %+v", got)
			}
			if tc.status == 401 && len(got.Limitations) == 0 {
				t.Fatal("expired sessions need an explicit limitation")
			}
			raw, _ := json.Marshal(got)
			if strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "verdict") {
				t.Fatalf("result leaks credentials or fabricates an authorization verdict: %s", raw)
			}
		})
	}
}

func TestDiffIdentityComparisonLimits(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	a := recordIdentityFixture(t, tr, ExternalExchange{ResponseBody: `{"owner":7}`})
	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	_, _ = zw.Write([]byte(`{"owner":7}`))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	var oversized bytes.Buffer
	zw = gzip.NewWriter(&oversized)
	_, _ = zw.Write(bytes.Repeat([]byte("x"), identityBodyLimit+1))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		body       string
		headers    map[string]string
		status     int
		incomplete bool
	}{
		{"gzip", compressed.String(), map[string]string{"content-encoding": "gzip"}, 200, false},
		{"corrupt gzip", compressed.String()[:compressed.Len()-4], map[string]string{"content-encoding": "gzip"}, 200, true},
		{"decoded body limit", oversized.String(), map[string]string{"content-encoding": "gzip", "content-type": "application/octet-stream"}, 200, true},
		{"unsupported encoding", "data", map[string]string{"content-encoding": "unknown"}, 200, true},
		{"oversized body", strings.Repeat("x", identityBodyLimit+1), map[string]string{"content-type": "application/octet-stream"}, 200, true},
		{"stream handshake", "", nil, 101, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := recordIdentityFixture(t, tr, ExternalExchange{ResponseBody: tc.body, ResponseHeaders: tc.headers, Status: tc.status})
			got, err := tr.DiffIdentity(context.Background(), a, b)
			if err != nil {
				t.Fatal(err)
			}
			if (got.BodyEqual == nil) != tc.incomplete || (len(got.Limitations) > 0) != tc.incomplete {
				t.Fatalf("incomplete evidence must not become a body comparison: %+v", got)
			}
			if !tc.incomplete && !*got.BodyEqual {
				t.Fatalf("decoded response should match: %+v", got)
			}
		})
	}

	fields := make(map[string]int)
	for i := range identityFieldLimit + 5 {
		fields[fmt.Sprintf("field%02d", i)] = i
	}
	raw, _ := json.Marshal(fields)
	many := recordIdentityFixture(t, tr, ExternalExchange{ResponseBody: string(raw)})
	empty := recordIdentityFixture(t, tr, ExternalExchange{ResponseBody: `{}`})
	bounded, err := tr.DiffIdentity(context.Background(), many, empty)
	if err != nil || !bounded.FieldsTruncated || len(bounded.ChangedJSONFields) != identityFieldLimit {
		t.Fatalf("changed-field output is not bounded: %+v err=%v", bounded, err)
	}

	// A body spilled to disk must be compared in full, beyond traffic_get's preview.
	large := bytes.Repeat([]byte{0xff}, maxInlineBody+100)
	b := recordIdentityFixture(t, tr, ExternalExchange{ResponseBody: string(large), ResponseHeaders: map[string]string{"content-type": "application/octet-stream"}})
	large[len(large)-1] = 0xfe
	c := recordIdentityFixture(t, tr, ExternalExchange{ResponseBody: string(large), ResponseHeaders: map[string]string{"content-type": "application/octet-stream"}})
	got, err := tr.DiffIdentity(context.Background(), b, c)
	if err != nil || got.BodyEqual == nil || *got.BodyEqual {
		t.Fatalf("spilled bodies differ after the preview: %+v err=%v", got, err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_rewrites(exchange_id,seq,phase,outcome) VALUES(?,1,'request','applied')`, b); err != nil {
		t.Fatal(err)
	}
	got, err = tr.DiffIdentity(context.Background(), b, c)
	if err != nil || got.BodyEqual != nil || len(got.Limitations) == 0 {
		t.Fatalf("rewritten request cannot establish comparable originals: %+v err=%v", got, err)
	}
}

func TestDiffIdentityRequestAndToolContract(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	for _, tc := range []struct {
		name, header, left, right, relation string
	}{
		{"anonymous", "", "", "", "not_observed"},
		{"same session", "Cookie", "session=one", "session=one", "same"},
		{"different session", "Cookie", "session=one", "session=two", "different"},
		{"API key", "X-API-Key", "one", "two", "different"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var leftHeaders, rightHeaders map[string]string
			if tc.header != "" {
				leftHeaders = map[string]string{tc.header: tc.left}
				rightHeaders = map[string]string{tc.header: tc.right}
			}
			a := recordIdentityFixture(t, tr, ExternalExchange{RequestHeaders: leftHeaders})
			b := recordIdentityFixture(t, tr, ExternalExchange{RequestHeaders: rightHeaders})
			got, err := tr.DiffIdentity(context.Background(), a, b)
			if err != nil || got.Credentials != tc.relation {
				t.Fatalf("credential observation: %+v err=%v", got, err)
			}
		})
	}
	a := recordIdentityFixture(t, tr, ExternalExchange{ResponseBody: `{"owner":7}`})
	b := recordIdentityFixture(t, tr, ExternalExchange{URL: "https://app.example/api/records/8", ResponseBody: `{"owner":7}`})
	for _, other := range []ExternalExchange{
		{URL: "https://app.example/api/records/8"},
		{Method: "POST"},
		{RequestHeaders: map[string]string{"X-Tenant-ID": "other-tenant"}},
		{RequestBody: "different input"},
	} {
		id := recordIdentityFixture(t, tr, other)
		got, err := tr.DiffIdentity(context.Background(), a, id)
		if err != nil || got.RequestMatches || len(got.Limitations) == 0 {
			t.Fatalf("different requests must be explicit: %+v err=%v", got, err)
		}
	}
	var tool actool.CoreTool
	for _, candidate := range tr.Tools() {
		if candidate.Name() == "diff_identity" {
			tool = candidate
		}
	}
	if tool == nil {
		t.Fatal("diff_identity is missing from the traffic tool catalog")
	}
	if !tool.IsReadOnly(nil) {
		t.Fatal("comparison must be read-only")
	}
	before, _ := tr.Count()
	for _, tc := range []struct {
		input     string
		wantError bool
	}{
		{fmt.Sprintf(`{"baseline_id":%q,"comparison_id":%q}`, a, b), false},
		{`{}`, true},
		{`{"baseline_id":"missing","comparison_id":"other"}`, true},
		{`{"baseline_id":"same","comparison_id":"same"}`, true},
		{`invalid`, true},
	} {
		result, err := tool.Call(context.Background(), json.RawMessage(tc.input), nil)
		if err != nil {
			t.Fatal(err)
		}
		if result.IsError != tc.wantError {
			t.Fatalf("unexpected tool result for %s: %s", tc.input, result.Flatten())
		}
	}
	after, _ := tr.Count()
	if before != after {
		t.Fatal("comparison created traffic")
	}
}
