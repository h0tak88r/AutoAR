// Package intigriti fetches a researcher's Intigriti programs and their scope
// through the external researcher API, replacing bbscope's client — which
// filtered the list by a stale `statusId=3` (so it returned almost nothing),
// parsed the program URL by splitting on "=" (panics on the current format),
// and called log.Fatal on any error (ending the process).
//
// The token is the same one the Settings account check validates against
// GET /external/researcher/v1/programs.
package intigriti

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/sw33tLie/bbscope/pkg/scope"
	"github.com/tidwall/gjson"
)

// Seams for tests.
var (
	APIBase                     = "https://api.intigriti.com"
	Transport http.RoundTripper = http.DefaultTransport
	retryWait                   = 2 * time.Second
	// Scope lookups run concurrently; Intigriti rate-limits, so keep it modest.
	scopeWorkers = 4
)

// Program is one entry of the program list.
type Program struct {
	ID     string
	URL    string
	Status string // active, paused, closed, draft
}

// Error is an answer other than 200.
type Error struct{ Status int }

func (e *Error) Error() string {
	switch e.Status {
	case http.StatusUnauthorized:
		return "intigriti: token rejected (401)"
	case http.StatusTooManyRequests:
		return "intigriti: rate limited"
	}
	return fmt.Sprintf("intigriti: HTTP %d", e.Status)
}

// ErrFirewall is a page of a firewall in front of the API: it wants no requests at all.
var ErrFirewall = errors.New("intigriti: a firewall page answered instead of the API")

// Status is a program's status by the platform's word for it. The number that
// comes with the word is not read: nothing here says for sure what the numbers mean, and
// a program that is taken for suspended is not hunted.
func Status(rec gjson.Result) string {
	switch strings.ToLower(rec.Get("status.value").String()) {
	case "suspended", "paused":
		return "paused"
	case "closed":
		return "closed"
	case "draft":
		return "draft"
	}
	return "active"
}

// Programs returns every program the token can see (bounty and VDP), each with
// its in/out-of-scope assets. A few programs whose scope cannot be read are left
// out: the list already succeeded.
func Programs(token string) ([]scope.ProgramData, error) {
	list, err := List(token)
	if err != nil {
		return nil, err
	}
	out := make([]scope.ProgramData, len(list))
	errs := make([]error, len(list))
	sem := make(chan struct{}, scopeWorkers)
	var wg sync.WaitGroup
	for i, p := range list {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			out[i], errs[i] = Scope(token, p.ID)
			out[i].Url = p.URL
		})
	}
	wg.Wait()
	var result []scope.ProgramData
	for i, pd := range out {
		if errs[i] == nil && pd.Url != "" {
			result = append(result, pd)
		}
	}
	if len(result) == 0 {
		return nil, errors.Join(errs...)
	}
	return result, nil
}

// List returns every program the token can see (no status filter: the account
// check uses the same unfiltered endpoint). With an error it returns the pages
// read before it.
func List(token string) ([]Program, error) {
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("intigriti: empty token")
	}
	var out []Program
	unnamed := 0
	for offset, total := 0, 1; offset < total; {
		body, err := get(token, fmt.Sprintf("/external/researcher/v1/programs?limit=500&offset=%d", offset))
		if err != nil {
			return out, err
		}
		recs := gjson.Get(body, "records")
		if !recs.IsArray() {
			return out, errors.New("intigriti: the program list did not come back")
		}
		total = int(gjson.Get(body, "maxCount").Int())
		if len(recs.Array()) == 0 && offset < total {
			return out, fmt.Errorf("intigriti: the program list ended after %d of %d", offset, total)
		}
		for _, r := range recs.Array() {
			id, page := r.Get("id").String(), programURL(r)
			if id != "" && page == "" && r.Get("webLinks.detail").String() != "" {
				unnamed++
				continue
			}
			if id != "" {
				out = append(out, Program{ID: id, URL: page, Status: Status(r)})
			}
		}
		offset += len(recs.Array())
	}
	if unnamed > 0 { // an error, so that nobody takes them for programs that are gone
		return out, fmt.Errorf("intigriti: the links of %d program(s) have a form AutoAR does not know", unnamed)
	}
	return out, nil
}

// Scope reads one program's in/out-of-scope assets.
func Scope(token, id string) (scope.ProgramData, error) {
	var pd scope.ProgramData
	body, err := get(token, "/external/researcher/v1/programs/"+url.PathEscape(id))
	if err != nil {
		return pd, err
	}
	domains := gjson.Get(body, "domains.content")
	if !domains.IsArray() {
		return pd, errors.New("intigriti: the answer has no scope (the account may have to accept the program's terms)")
	}
	domains.ForEach(func(_, v gjson.Result) bool {
		el := scope.ScopeElement{
			Target:      v.Get("endpoint").String(),
			Description: strings.ReplaceAll(v.Get("description").String(), "\n", "  "),
			Category:    v.Get("type.value").String(),
		}
		if el.Target == "" {
			return true
		}
		// tier 5 = out of scope; every other tier is in scope (bounty and
		// no-reward tiers both, so VDP assets are kept).
		if v.Get("tier.id").Int() == 5 {
			pd.OutOfScope = append(pd.OutOfScope, el)
		} else {
			pd.InScope = append(pd.InScope, el)
		}
		return true
	})
	return pd, nil
}

// programURL is the address of a record's program page. webLinks.detail holds it as a
// full address, as a "/programs/<company>/<program>/detail" path, or as a login page
// that has this path in its query ("/auth/dashboard?redirect=/programs/..."). A link
// without such a path gives "": its last part would name every program alike.
func programURL(rec gjson.Result) string {
	u, err := url.Parse(strings.TrimSpace(rec.Get("webLinks.detail").String()))
	if err != nil {
		return ""
	}
	if strings.Contains(u.Path, "/programs/") && u.Host != "" {
		u.RawQuery, u.Fragment = "", ""
		return u.String()
	}
	links := []string{u.Path}
	for _, values := range u.Query() {
		links = append(links, values...)
	}
	for _, l := range links {
		if i := strings.Index(l, "/programs/"); i >= 0 {
			path, _, _ := strings.Cut(l[i:], "?")
			return "https://app.intigriti.com/researcher" + path
		}
	}
	return ""
}

// get reads one page, trying again when Intigriti asks to slow down.
func get(token, path string) (string, error) {
	client := &http.Client{Timeout: 30 * time.Second, Transport: Transport}
	for attempt := 1; ; attempt++ {
		req, err := http.NewRequest("GET", APIBase+path, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests || strings.Contains(string(raw), "Request blocked") {
			if attempt == 3 {
				return "", &Error{Status: http.StatusTooManyRequests}
			}
			time.Sleep(time.Duration(attempt) * retryWait)
			continue
		}
		switch {
		case resp.StatusCode == http.StatusForbidden && !gjson.ValidBytes(raw):
			return "", ErrFirewall
		case resp.StatusCode != http.StatusOK:
			return "", &Error{Status: resp.StatusCode}
		case err == nil && !gjson.ValidBytes(raw):
			err = errors.New("intigriti: the answer is not JSON")
		}
		return string(raw), err
	}
}
