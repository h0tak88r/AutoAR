// Package hackerone reads what a HackerOne API token sees: its programs and
// their scopes (api.hackerone.com/v1/hackers).
package hackerone

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/tidwall/gjson"
	"golang.org/x/time/rate"
)

// HackerOne publishes a limit of 50 requests per minute on the Hacker API
// structured_scopes endpoint (api.hackerone.com/getting-started-hacker-api,
// "Rate limits"; 429 when exceeded). Every such request waits on one
// process-wide limiter: H1_SCOPE_RPM, default 40 a minute, capped at 45 so other
// clients of the same token keep headroom.
const (
	defaultRPM = 40
	maxRPM     = 45
	// maxPages stops an answer that never ends (100 entries per page). Some programs list more than 3,000 assets.
	maxPages = 300
)

// Seams for tests.
var (
	APIBase = "https://api.hackerone.com"
	// Pace blocks until the next structured_scopes request may go out.
	Pace      = func() { _ = limiter.Wait(context.Background()) }
	retryWait = 2 * time.Second
)

var limiter = newLimiter(ScopeRPM())

func newLimiter(rpm int) *rate.Limiter {
	return rate.NewLimiter(rate.Every(time.Minute/time.Duration(rpm)), 1)
}

// ScopeRPM is the requests-per-minute budget for structured_scopes.
func ScopeRPM() int {
	n, err := strconv.Atoi(strings.TrimSpace(os.Getenv("H1_SCOPE_RPM")))
	if err != nil || n <= 0 {
		return defaultRPM
	}
	return min(n, maxRPM)
}

// SweepOn reports whether the server reads every program's scope around the clock
// (api.StartH1ScopeSweep). The catalog sync then leaves HackerOne to it: two readers
// would share one rate limit. H1_SCOPE_WATCH=off turns the sweep off.
func SweepOn() bool {
	return !strings.EqualFold(strings.TrimSpace(os.Getenv("H1_SCOPE_WATCH")), "off")
}

// Error is an answer other than 200.
type Error struct{ Status int }

func (e *Error) Error() string { return fmt.Sprintf("HackerOne answered %d", e.Status) }

// ErrFirewall is a page of a firewall in front of the API: it wants no requests at all.
var ErrFirewall = errors.New("a firewall page answered instead of HackerOne's API")

// Asset is one entry of a program's scope.
type Asset struct {
	Identifier  string
	Type        string
	InScope     bool // eligible for submission
	Bounty      bool
	MaxSeverity string
	Instruction string
	UpdatedAt   string
}

// ScopesURL is the first page of a program's scope.
func ScopesURL(handle string) string {
	return APIBase + "/v1/hackers/programs/" + url.PathEscape(handle) + "/structured_scopes?page%5Bsize%5D=100"
}

// Scope reads a program's complete scope, in and out. HackerOne returns 100
// entries per page in id order, so the newest are on the last page: a page that
// fails fails the whole read, a partial list is not the program's scope.
func Scope(auth, handle string) ([]Asset, error) {
	var out []Asset
	err := pages(auth, ScopesURL(handle), Pace, func(item gjson.Result) {
		a := item.Get("attributes")
		out = append(out, Asset{
			Identifier: a.Get("asset_identifier").Str, Type: a.Get("asset_type").Str,
			InScope: a.Get("eligible_for_submission").Bool(), Bounty: a.Get("eligible_for_bounty").Bool(),
			MaxSeverity: a.Get("max_severity").Str,
			Instruction: firstString(a, "instruction", "instructions"),
			UpdatedAt:   firstString(a, "updated_at", "created_at", "last_updated_at"),
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Program is one entry of the program list.
type Program struct {
	Handle string
	State  string // open, paused, ...
}

// Programs lists every program the token sees, with or without bounties and also the
// paused ones. With an error it returns the pages read before it.
func Programs(auth string) ([]Program, error) {
	var out []Program
	err := pages(auth, APIBase+"/v1/hackers/programs?page%5Bsize%5D=100", func() {}, func(item gjson.Result) {
		if h := item.Get("attributes.handle").Str; h != "" {
			out = append(out, Program{Handle: h, State: item.Get("attributes.submission_state").Str})
		}
	})
	return out, err
}

func firstString(r gjson.Result, paths ...string) string {
	for _, p := range paths {
		if s := strings.TrimSpace(r.Get(p).Str); s != "" {
			return s
		}
	}
	return ""
}

// pages calls each with every entry of a paginated answer (links.next).
func pages(auth, pageURL string, pace func(), each func(gjson.Result)) error {
	for page := 0; pageURL != ""; page++ {
		if page >= maxPages {
			return fmt.Errorf("HackerOne's answer has more than %d pages", maxPages)
		}
		if !strings.HasPrefix(pageURL, APIBase+"/") {
			return errors.New("HackerOne's next page is on another host") // never send the credential elsewhere
		}
		body, err := get(auth, pageURL, pace)
		if err != nil {
			return err
		}
		data := gjson.GetBytes(body, "data")
		if !gjson.ValidBytes(body) || !data.IsArray() {
			return errors.New("HackerOne did not return its usual data")
		}
		for _, item := range data.Array() {
			each(item)
		}
		pageURL = strings.TrimSpace(gjson.GetBytes(body, "links.next").Str)
	}
	return nil
}

// get reads one page, retrying a 429 with exponential backoff (honouring a
// short Retry-After).
func get(auth, pageURL string, pace func()) ([]byte, error) {
	client := &http.Client{Timeout: 15 * time.Second}
	backoff := retryWait
	for attempt := 1; ; attempt++ {
		pace()
		req, err := http.NewRequest(http.MethodGet, pageURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", "Basic "+auth)
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusTooManyRequests && attempt < 3:
			wait := backoff
			if s, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && s > 0 && s < 30 {
				wait = time.Duration(s) * time.Second
			}
			time.Sleep(wait)
			backoff *= 2
			continue
		case resp.StatusCode == http.StatusForbidden && !gjson.ValidBytes(body):
			return nil, ErrFirewall
		case resp.StatusCode != http.StatusOK:
			return nil, &Error{Status: resp.StatusCode}
		}
		return body, err
	}
}
