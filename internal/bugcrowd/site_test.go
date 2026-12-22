package bugcrowd

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestSiteProgramsAndScope(t *testing.T) {
	twice := false
	withSite(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "_bugcrowd_session=s1" {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/engagements.json":
			if r.URL.Query().Get("category") != "bug_bounty" {
				fmt.Fprint(w, `{"engagements":[],"paginationMeta":{"totalCount":0}}`)
				return
			}
			switch page := r.URL.Query().Get("page"); {
			case page == "3":
				fmt.Fprint(w, `{"engagements":[],"paginationMeta":{"totalCount":2}}`)
			case twice:
				fmt.Fprint(w, `{"engagements":[{"briefUrl":"/engagements/acme1","name":"Acme"}],"paginationMeta":{"totalCount":2}}`)
			default:
				fmt.Fprintf(w, `{"engagements":[{"briefUrl":"/engagements/acme%s","name":"Acme"}],"paginationMeta":{"totalCount":2}}`, page)
			}
		case "/engagements/acme1":
			fmt.Fprint(w, `<html><div data-react-class="ResearcherEngagementBrief" data-api-endpoints="{&quot;engagementBriefApi&quot;:{&quot;getBriefVersionDocument&quot;:&quot;/engagements/acme1/changelog/v7&quot;}}"></div></html>`)
		case "/engagements/acme1/changelog/v7.json":
			fmt.Fprint(w, `{"data":{"scope":[{"inScope":true,"targets":[{"name":"App","uri":"https://app.example.com","category":"website"}]},
				{"inScope":false,"targets":[{"name":"blog.example.com","category":"website"}]}]}}`)
		case "/engagements/terms":
			fmt.Fprint(w, `<html><div data-react-class="ResearcherEngagementCompliance"></div></html>`)
		case "/engagements/blocked":
			w.WriteHeader(403)
		default:
			w.WriteHeader(404)
		}
	})
	list, err := SiteEngagements("s1", "bug_bounty")
	if err != nil || len(list) != 2 || list[1].Get("briefUrl").Str != "/engagements/acme2" {
		t.Fatalf("list = %v, %v", list, err)
	}
	twice = true
	if list, err := SiteEngagements("s1", "bug_bounty"); err == nil || len(list) != 1 {
		t.Fatalf("the same program on both pages = %v, %v; want it once and that one is missing", list, err)
	}
	if list, err := SiteEngagements("s1", "vdp"); err != nil || len(list) != 0 {
		t.Fatalf("an empty category = %v, %v", list, err)
	}
	in, out, err := SiteScope("s1", "/engagements/acme1")
	if err != nil || len(in) != 1 || in[0].Get("uri").Str != "https://app.example.com" || len(out) != 1 {
		t.Fatalf("scope = %v %v %v", in, out, err)
	}
	if _, _, err := SiteScope("s1", "/engagements/terms"); err == nil || !strings.Contains(err.Error(), "no scope") {
		t.Errorf("a page without a scope: %v", err)
	}
	var se *SiteError
	if _, _, err := SiteScope("s1", "/engagements/gone"); !errors.As(err, &se) || se.Status != 404 {
		t.Errorf("a program that is not there: %v", err)
	}
	if _, _, err := SiteScope("s1", "/engagements/blocked"); !errors.Is(err, ErrWAF) {
		t.Errorf("the WAF: %v", err)
	}
	if _, err := SiteEngagements("old", "bug_bounty"); !errors.Is(err, ErrSessionExpired) {
		t.Errorf("an old session: %v", err)
	}
}
