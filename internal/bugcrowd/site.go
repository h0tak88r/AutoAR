package bugcrowd

// Programs and their scope from bugcrowd.com itself, for accounts that have a
// session instead of an API token.

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tidwall/gjson"
	"golang.org/x/net/html"
)

// SiteError is an answer of bugcrowd.com other than 200.
type SiteError struct{ Status int }

func (e *SiteError) Error() string { return fmt.Sprintf("bugcrowd.com answered %d", e.Status) }

var (
	siteMu   sync.Mutex
	siteNext time.Time // earliest next request to the site
)

// siteGet fetches a page of bugcrowd.com with a session, Pace apart from the
// request before it: the WAF bans faster clients.
func siteGet(session, path string) ([]byte, error) {
	siteMu.Lock()
	at := siteNext
	if now := time.Now(); at.Before(now) {
		at = now
	}
	siteNext = at.Add(Pace)
	siteMu.Unlock()
	time.Sleep(time.Until(at))

	req, err := http.NewRequest(http.MethodGet, siteURL+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Cookie", CookieHeader(session))
	req.Header.Set("User-Agent", "AutoAR/1.0")
	resp, err := (&http.Client{Timeout: 30 * time.Second, Transport: Transport, CheckRedirect: stayOnBugcrowd}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotAcceptable:
		return nil, ErrWAF
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode/100 == 3 || resp.Request.URL.Host != req.URL.Host:
		return nil, ErrSessionExpired // sent to the sign-in page
	case resp.StatusCode != http.StatusOK:
		return nil, &SiteError{Status: resp.StatusCode}
	}
	return io.ReadAll(io.LimitReader(resp.Body, 32<<20))
}

// SiteEngagements lists every engagement of a category ("bug_bounty", "vdp") the
// session sees. With an error it returns the pages read before it.
func SiteEngagements(session, category string) ([]gjson.Result, error) {
	var out []gjson.Result
	for page := 1; ; page++ {
		body, err := siteGet(session, "/engagements.json?category="+category+"&sort_by=promoted&sort_direction=desc&page="+strconv.Itoa(page))
		if err != nil {
			return out, err
		}
		list := gjson.GetBytes(body, "engagements")
		if !gjson.ValidBytes(body) || !list.IsArray() {
			return out, errors.New("bugcrowd.com did not return its list of programs")
		}
		out = append(out, list.Array()...)
		if len(list.Array()) == 0 || int64(len(out)) >= gjson.GetBytes(body, "paginationMeta.totalCount").Int() {
			return out, nil
		}
	}
}

// SiteScope reads the targets of one engagement page ("/engagements/<code>"), in
// and out of scope.
func SiteScope(session, briefPath string) (in, out []gjson.Result, err error) {
	page, err := siteGet(session, briefPath)
	if err != nil {
		return nil, nil, err
	}
	version := ""
	for z := html.NewTokenizer(strings.NewReader(string(page))); version == "" && z.Next() != html.ErrorToken; {
		for _, a := range z.Token().Attr {
			if a.Key == "data-api-endpoints" {
				version = gjson.Get(a.Val, "engagementBriefApi.getBriefVersionDocument").Str
			}
		}
	}
	if !strings.HasPrefix(version, "/") {
		return nil, nil, errors.New("bugcrowd.com shows no scope on the program's page (the account may have to accept its terms or turn on two-factor authentication)")
	}
	body, err := siteGet(session, version+".json")
	if err != nil {
		return nil, nil, err
	}
	groups := gjson.GetBytes(body, "data.scope")
	if !gjson.ValidBytes(body) || !groups.IsArray() {
		return nil, nil, errors.New("bugcrowd.com did not return the program's scope")
	}
	for _, g := range groups.Array() {
		if g.Get("inScope").Bool() {
			in = append(in, g.Get("targets").Array()...)
		} else {
			out = append(out, g.Get("targets").Array()...)
		}
	}
	return in, out, nil
}
