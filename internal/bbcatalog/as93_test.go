package bbcatalog

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"
)

// as93From stands in for the aggregator and counts what it is asked.
func as93From(t *testing.T, answers map[string]string) map[string]int {
	t.Helper()
	asked := map[string]int{}
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		asked[r.URL.Path]++
		if a, ok := answers[r.URL.Path]; ok {
			fmt.Fprint(w, a)
			return
		}
		http.NotFound(w, r)
	}))
	old := As93API
	As93API = srv.URL
	ForgetAs93()
	t.Cleanup(func() { srv.Close(); As93API = old; ForgetAs93() })
	return asked
}

func TestAs93List(t *testing.T) {
	asked := as93From(t, map[string]string{"/programs.json": `{"meta":{"total":4},"programs":[
		{"company":"Acme","url":"https://acme.example/security","slug":"acme","rewards":["*bounty"],"domains":["*.acme.example"],"max_payout":5000,"currency":"EUR"},
		{"company":"Beta","url":"https://beta.example","slug":"beta","rewards":["*bounty"],"max_payout":"a lot"},
		{"company":"Thanks Only","url":"https://thanks.example","slug":"thanks","rewards":["*recognition"]},
		{"company":"Listed","url":"https://listed.example","slug":"listed","rewards":["*bounty"],"managed":false}]}`})
	var wg sync.WaitGroup
	for range 4 { // whoever comes during the first read gets its answer
		wg.Go(func() {
			if got, err := As93Programs(); err != nil || len(got) != 3 {
				t.Errorf("list = %+v, %v", got, err)
			}
		})
	}
	wg.Wait()
	got, _ := As93Programs()
	if asked["/programs.json"] != 1 {
		t.Errorf("the site was asked %d times", asked["/programs.json"])
	}
	if a := got[0]; a.MaxPayout != 5000 || a.Currency != "EUR" || !slices.Equal(a.Domains, []string{"*.acme.example"}) || a.Managed != nil {
		t.Errorf("acme = %+v", a)
	}
	if got[1].Slug != "beta" || got[1].MaxPayout != 0 || got[2].Managed == nil {
		t.Errorf("an odd field costs only itself: %+v", got[1:])
	}
}

func TestAs93Detail(t *testing.T) {
	answers := map[string]string{"/programs/acme.json": `{"program":{"slug":"acme","description":" Be kind. ","contact":"mailto:security@acme.example","status":"paused","rewards":["*bounty"],
		"scope":[{"target":"*.acme.example","type":"web"},{"target":7}],"domains":["www.acme.example (Main website)"],"out_of_scope":["blog.acme.example",""],"excluded_methods":["dos","automated_scanning"],
		"payout_table":{"critical":5000,"low":"none"},"max_payout":5000,"currency":"eur","allows_disclosure":false,"disclosure_timeline_days":90,"requires_account":true,"safe_harbor":"full"}}`,
		"/programs/odd.json": `{"program":[]}`}
	asked := as93From(t, answers)
	for range 2 {
		d, err := As93ProgramDetail("acme")
		if err != nil || d.Description != "Be kind." || d.Contact != "security@acme.example" || !d.Paused || !d.RequiresAccount || d.Disclosure != "false" || d.DisclosureDays != 90 || d.Currency != "EUR" {
			t.Fatalf("detail = %+v, %v", d, err)
		}
		if !slices.Equal(d.InScope, []string{"*.acme.example", "www.acme.example (Main website)"}) || !slices.Equal(d.OutOfScope, []string{"blog.acme.example"}) || len(d.ExcludedMethods) != 2 || len(d.Payout) != 1 {
			t.Errorf("scope = %+v", d)
		}
	}
	if asked["/programs/acme.json"] != 1 {
		t.Errorf("the site was asked %d times for one program", asked["/programs/acme.json"])
	}
	for _, slug := range []string{"odd", "gone", "../../admin"} {
		if d, err := As93ProgramDetail(slug); err == nil {
			t.Errorf("%s = %+v", slug, d)
		}
	}
	if asked["/admin.json"] != 0 {
		t.Error("a slug left the folder of the programs")
	}

	// A day later the site does not answer: what was read stays.
	as93DetailMu.Lock()
	kept := as93Details["acme"]
	kept.at = time.Now().Add(-as93TTL - time.Hour)
	as93Details["acme"] = kept
	as93DetailMu.Unlock()
	delete(answers, "/programs/acme.json")
	if d, err := As93ProgramDetail("acme"); err != nil || d.Description != "Be kind." {
		t.Errorf("detail of yesterday = %+v, %v", d, err)
	}
}
