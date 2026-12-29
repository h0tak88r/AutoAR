package traffic

import (
	"fmt"
	"net/url"
	"testing"
)

func seedLikeLiteralRows(t *testing.T, tr *Traffic, rows [][2]string) {
	t.Helper()
	for i, r := range rows {
		host, rawURL := r[0], r[1]
		id := fmt.Sprintf("1-%04d", i+1)
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,'')`,
			id, i+1, host, "GET", urlTemplateOf(t, rawURL), rawURL, 200, "text/html", 0, 0); err != nil {
			t.Fatal(err)
		}
	}
}

func urlTemplateOf(t *testing.T, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	return u.EscapedPath()
}

func openLikeLiteralStore(t *testing.T) *Traffic {
	t.Helper()
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	return tr
}

func pageURLs(t *testing.T, tr *Traffic, f PageQuery) []string {
	t.Helper()
	f.RespMin, f.RespMax = -1, -1
	rows, total, err := tr.Page(f, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total != len(rows) {
		t.Fatalf("total=%d but got %d rows", total, len(rows))
	}
	var out []string
	for _, r := range rows {
		out = append(out, r.URL)
	}
	return out
}

func TestPageFiltersMatchUnderscoreAndPercentLiterally(t *testing.T) {
	t.Parallel()
	tr := openLikeLiteralStore(t)
	seedLikeLiteralRows(t, tr, [][2]string{
		{"dev_api.internal", "http://dev_api.internal/user_profile"},
		{"dev-api.internal", "http://dev-api.internal/user-profile"},
		{"files.test", "http://files.test/static/%2e%2e/etc"},
		{"files.test", "http://files.test/a2eb2e"},
	})

	cases := []struct {
		name string
		f    PageQuery
		want []string
	}{
		{"host underscore", PageQuery{Host: "dev_api"}, []string{"http://dev_api.internal/user_profile"}},
		{"path underscore", PageQuery{Path: "user_profile"}, []string{"http://dev_api.internal/user_profile"}},
		{"query underscore", PageQuery{Query: "user_profile"}, []string{"http://dev_api.internal/user_profile"}},
		{"query percent", PageQuery{Query: "%2e%2e"}, []string{"http://files.test/static/%2e%2e/etc"}},
		{"path percent", PageQuery{Path: "%2e%2e"}, []string{"http://files.test/static/%2e%2e/etc"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := pageURLs(t, tr, tc.f)
			if fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Fatalf("Page(%+v) urls=%v, want %v", tc.f, got, tc.want)
			}
		})
	}
}

func TestDeleteHostMatchesUnderscoreLiterally(t *testing.T) {
	t.Parallel()
	tr := openLikeLiteralStore(t)
	seedLikeLiteralRows(t, tr, [][2]string{
		{"dev_api.internal", "http://dev_api.internal/"},
		{"dev-api.internal", "http://dev-api.internal/"},
		{"devxapi.internal", "http://devxapi.internal/"},
	})

	n, err := tr.DeleteHost("dev_api")
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("DeleteHost(dev_api) deleted %d rows, want 1", n)
	}
	got := pageURLs(t, tr, PageQuery{})
	want := []string{"http://devxapi.internal/", "http://dev-api.internal/"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("remaining urls=%v, want %v", got, want)
	}
}

func TestSearchContainsMatchesPercentLiterally(t *testing.T) {
	t.Parallel()
	tr := openLikeLiteralStore(t)
	seedLikeLiteralRows(t, tr, [][2]string{
		{"files.test", "http://files.test/static/%2e%2e/etc"},
		{"files.test", "http://files.test/a2eb2e"},
		{"files.test", "http://files.test/search?user_id=1"},
		{"files.test", "http://files.test/search?userXid=1"},
	})

	for _, tc := range []struct {
		contains string
		want     string
	}{
		{"%2e%2e", "http://files.test/static/%2e%2e/etc"},
		{"user_id", "http://files.test/search?user_id=1"},
	} {
		rows, err := tr.query("files.test", tc.contains, "", 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range rows {
			got = append(got, r.URL)
		}
		if fmt.Sprint(got) != fmt.Sprint([]string{tc.want}) {
			t.Fatalf("query(contains=%q) urls=%v, want [%s]", tc.contains, got, tc.want)
		}
	}
}
