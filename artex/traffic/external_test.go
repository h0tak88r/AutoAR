package traffic

import (
	"fmt"
	"strings"
	"testing"
)

func TestRecordExternalContentTypeHeaderIsCaseInsensitive(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		key  string
	}{
		{name: "canonical", key: "Content-Type"},
		{name: "upper", key: "CONTENT-TYPE"},
		{name: "mixed", key: "cOnTeNt-TyPe"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tr, _ := openTraffic(t)
			body := strings.Repeat("%PDF-body", maxInlineBody/9+1)
			if err := tr.RecordExternal(ExternalExchange{
				Method:          "POST",
				URL:             "https://case.example/" + tc.name,
				RequestHeaders:  map[string]string{tc.key: "application/pdf"},
				RequestBody:     body,
				ResponseHeaders: map[string]string{tc.key: "application/pdf"},
				ResponseBody:    body,
			}); err != nil {
				t.Fatalf("RecordExternal: %v", err)
			}

			rows, err := tr.Search("case.example", 0, 10)
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != 1 {
				t.Fatalf("Search returned %d rows, want 1", len(rows))
			}
			if rows[0].ContentType != "application/pdf" {
				t.Fatalf("ContentType = %q, want application/pdf", rows[0].ContentType)
			}
			req, resp, err := tr.Get(rows[0].ID)
			if err != nil {
				t.Fatal(err)
			}
			binaryPreview := fmt.Sprintf("[binary application/pdf, %d bytes", len(body))
			headerLine := tc.key + ": application/pdf"
			if !strings.Contains(req, headerLine) || !strings.Contains(req, binaryPreview) {
				t.Fatalf("request did not preserve header and use binary path: %q", req)
			}
			if !strings.Contains(resp, headerLine) || !strings.Contains(resp, binaryPreview) {
				t.Fatalf("response did not preserve header and use binary path: %q", resp)
			}
		})
	}

	t.Run("conflicting casing prefers exact lowercase", func(t *testing.T) {
		t.Parallel()
		tr, _ := openTraffic(t)
		body := strings.Repeat("plain", maxInlineBody/5+1)
		headers := map[string]string{
			"content-type": "application/pdf",
			"Content-Type": "text/plain",
		}
		if err := tr.RecordExternal(ExternalExchange{
			Method:          "POST",
			URL:             "https://duplicate.example/upload",
			RequestHeaders:  headers,
			RequestBody:     body,
			ResponseHeaders: headers,
			ResponseBody:    body,
		}); err != nil {
			t.Fatalf("RecordExternal: %v", err)
		}

		rows, err := tr.Search("duplicate.example", 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 {
			t.Fatalf("Search returned %d rows, want 1", len(rows))
		}
		if rows[0].ContentType != "application/pdf" {
			t.Fatalf("ContentType = %q, want exact lowercase value application/pdf", rows[0].ContentType)
		}
		req, resp, err := tr.Get(rows[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		for side, got := range map[string]string{"request": req, "response": resp} {
			if !strings.Contains(got, "Content-Type: text/plain\n") || !strings.Contains(got, "content-type: application/pdf\n") {
				t.Fatalf("%s did not preserve conflicting header spellings: %q", side, got)
			}
			if !strings.Contains(got, "[binary application/pdf,") {
				t.Fatalf("%s did not use exact lowercase application/pdf value: %q", side, got)
			}
		}
	})

	t.Run("conflicting casing otherwise uses first sorted key", func(t *testing.T) {
		t.Parallel()
		tr, _ := openTraffic(t)
		body := strings.Repeat("plain", maxInlineBody/5+1)
		headers := map[string]string{
			"cOnTeNt-TyPe": "application/pdf",
			"Content-Type": "text/plain",
		}
		if err := tr.RecordExternal(ExternalExchange{
			Method:          "POST",
			URL:             "https://sorted-duplicate.example/upload",
			RequestHeaders:  headers,
			RequestBody:     body,
			ResponseHeaders: headers,
			ResponseBody:    body,
		}); err != nil {
			t.Fatalf("RecordExternal: %v", err)
		}

		rows, err := tr.Search("sorted-duplicate.example", 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 {
			t.Fatalf("Search returned %d rows, want 1", len(rows))
		}
		if rows[0].ContentType != "text/plain" {
			t.Fatalf("ContentType = %q, want first sorted key's value text/plain", rows[0].ContentType)
		}
		req, resp, err := tr.Get(rows[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		for side, got := range map[string]string{"request": req, "response": resp} {
			if !strings.Contains(got, "Content-Type: text/plain\n") || !strings.Contains(got, "cOnTeNt-TyPe: application/pdf\n") {
				t.Fatalf("%s did not preserve conflicting header spellings: %q", side, got)
			}
			if strings.Contains(got, "[binary ") {
				t.Fatalf("%s did not use first sorted Content-Type value: %q", side, got)
			}
		}
	})
}

func TestRecordExternalPreservesCapturedHeaderName(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	if err := tr.RecordExternal(ExternalExchange{
		Method:          "GET",
		URL:             "https://spelling.example/",
		RequestHeaders:  map[string]string{"x-api-key": "request-secret"},
		ResponseHeaders: map[string]string{"X-reSPonse-ID": "response-id"},
	}); err != nil {
		t.Fatalf("RecordExternal: %v", err)
	}

	rows, err := tr.Search("spelling.example", 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("Search returned %d rows, want 1", len(rows))
	}
	req, resp, err := tr.Get(rows[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(req, "x-api-key: request-secret\n") {
		t.Fatalf("request header spelling was not preserved: %q", req)
	}
	if !strings.Contains(resp, "X-reSPonse-ID: response-id\n") {
		t.Fatalf("response header spelling was not preserved: %q", resp)
	}
}

func TestRecordExternalStoresLikeProxyTraffic(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)

	big := strings.Repeat("A", 2<<20) // spills to the blob store
	err := tr.RecordExternal(ExternalExchange{
		Method:          "POST",
		URL:             "https://api.example.com/v1/login",
		Status:          200,
		RequestHeaders:  map[string]string{"content-type": "application/json", "authorization": "Bearer xyz"},
		RequestBody:     `{"user":"u1","password":"p1"}`,
		ResponseHeaders: map[string]string{"content-type": "application/json"},
		ResponseBody:    `{"token":"tok"}`,
	})
	if err != nil {
		t.Fatalf("RecordExternal small: %v", err)
	}
	if err := tr.RecordExternal(ExternalExchange{
		Method:          "GET",
		URL:             "https://api.example.com/v1/items?page=1",
		Status:          404,
		ResponseHeaders: map[string]string{"content-type": "text/html"},
		ResponseBody:    big,
	}); err != nil {
		t.Fatalf("RecordExternal spilled: %v", err)
	}

	if n, _ := tr.Count(); n != 2 {
		t.Fatalf("count = %d, want 2", n)
	}
	rows, total, err := tr.Page(PageQuery{Query: "login", RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(rows) != 1 {
		t.Fatalf("filtered page = %d rows (total %d), want 1", len(rows), total)
	}
	req, resp, err := tr.Get(rows[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(req, "POST /v1/login") || !strings.Contains(req, "Bearer xyz") || !strings.Contains(req, `"user":"u1"`) {
		t.Fatalf("request side incomplete: %q", req)
	}
	if !strings.Contains(resp, `{"token":"tok"}`) {
		t.Fatalf("response side incomplete: %q", resp)
	}

	// The spilled entry must be FTS-searchable by its body content too.
	rows, total, err = tr.Page(PageQuery{Body: strings.Repeat("A", 64), RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(rows) != 1 {
		t.Fatalf("spilled-body FTS search = %d rows (total %d), want 1", len(rows), total)
	}
}

func TestRecordExternalRejectsBadInput(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	cases := []ExternalExchange{
		{Method: "GET", URL: "not a url"},
		{Method: "GET", URL: ""},
		{Method: "", URL: "https://api.example.com/"},
		{Method: "GET\r\nX-Injected: 1", URL: "https://api.example.com/"},
		{Method: "GET", URL: "https://api.example.com/", RequestHeaders: map[string]string{"X-Bad\nName": "1"}},
		{Method: "GET", URL: "https://api.example.com/", RequestHeaders: map[string]string{"x-ok": "one\r\ntwo"}},
		{Method: "GET", URL: "https://api.example.com/", ResponseHeaders: map[string]string{"x-capture": "ok\r\nX-Forged-Header: injected"}},
		{Method: "GET", URL: "https://api.example.com/", ResponseHeaders: map[string]string{"x-nul": "a\x00b"}},
	}
	for i, c := range cases {
		if err := tr.RecordExternal(c); err == nil {
			t.Fatalf("case %d: expected an error for %+v", i, c)
		}
	}
	if n, _ := tr.Count(); n != 0 {
		t.Fatalf("rejected exchanges were stored: count=%d", n)
	}
}
