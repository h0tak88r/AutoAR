package yeswehack

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestProgramsAndScopes(t *testing.T) {
	broken, second := false, `{"items":[{"slug":"vdp"},{"slug":"old","archived":true,"disabled":true}],"pagination":{"nb_pages":2}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("Authorization") != "Bearer good":
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/programs" && r.URL.Query().Get("page") == "1":
			fmt.Fprint(w, `{"items":[{"slug":"acme","title":"Acme","bounty":true,"public":true,"status":"V"},{"slug":"off","disabled":true,"status":"V"}],"pagination":{"nb_pages":2}}`)
		case r.URL.Path == "/programs" && broken:
			w.WriteHeader(http.StatusBadGateway)
		case r.URL.Path == "/programs":
			fmt.Fprint(w, second)
		case r.URL.Path == "/programs/acme":
			fmt.Fprint(w, `{"scopes":[{"scope":"www.example.com","scope_type":"web-application","asset_value":"HIGH"}],
				"out_of_scope":["blog.example.com","Anything \"else\"",{"scope":"shop.example.com"}],"rules":"Be kind"}`)
		case r.URL.Path == "/programs/odd":
			fmt.Fprint(w, `{"message":"hello"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	old := APIBase
	APIBase = srv.URL
	defer func() { APIBase = old }()

	list, err := Programs("good")
	var got []string
	for _, p := range list {
		got = append(got, p.Slug+" "+p.State())
	}
	if err != nil || !slices.Equal(got, []string{"acme active", "off paused", "vdp active", "old closed"}) || !list[0].Bounty {
		t.Fatalf("Programs = %+v, %v", list, err)
	}
	second = `{"message":"hello"}`
	if list, err = Programs("good"); err == nil || len(list) != 2 {
		t.Fatalf("a page without a list: %+v, %v; want the page before it and an error", list, err)
	}
	broken = true
	if list, err = Programs("good"); err == nil || len(list) != 2 {
		t.Fatalf("a failed page: %+v, %v; want the page before it and the failure", list, err)
	}
	in, out, body, err := Scopes("good", "acme")
	if err != nil || len(in) != 1 || in[0] != (Scope{"www.example.com", "web-application", "HIGH"}) || len(body) == 0 ||
		!slices.Equal(out, []string{"blog.example.com", `Anything "else"`, "shop.example.com"}) {
		t.Fatalf("Scopes = %+v, %q, %v", in, out, err)
	}
	if _, _, _, err := Scopes("good", "odd"); err == nil {
		t.Error("an answer without scopes is not a scope")
	}
	for token, status := range map[string]int{"bad": 401, "good": 404} {
		var e *Error
		if _, _, _, err := Scopes(token, "gone"); !errors.As(err, &e) || e.Status != status {
			t.Errorf("%s token: %v, want status %d", token, err, status)
		}
	}
}
