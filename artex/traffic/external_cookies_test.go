package traffic

import (
	"strings"
	"testing"
)

func TestRecordExternalKeepsCookiesApart(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	e := ExternalExchange{Method: "GET", URL: "https://app.example/", Status: 200,
		ResponseHeaders: map[string]string{"set-cookie": "theme=dark; Path=/\nsession=abc; Path=/"}}
	if err := tr.RecordExternal(e); err != nil {
		t.Fatal(err)
	}
	_, resp, err := tr.Get(onlyExchangeID(t, tr))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(strings.ToLower(resp), "\nset-cookie: "); n != 2 {
		t.Fatalf("%d Set-Cookie headers, want 2:\n%s", n, resp)
	}
	for _, bad := range []map[string]string{{"set-cookie": "a=1\rb"}, {"x-a": "1\nx-b: 2"}} {
		e.ResponseHeaders = bad
		if tr.RecordExternal(e) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
