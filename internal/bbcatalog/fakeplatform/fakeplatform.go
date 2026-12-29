// Package fakeplatform stands in for HackerOne, Bugcrowd (its API), Intigriti
// and YesWeHack in tests: one server that answers as they do.
package fakeplatform

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/bugcrowd"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/hackerone"
	"github.com/h0tak88r/AutoAR/internal/intigriti"
	"github.com/h0tak88r/AutoAR/internal/yeswehack"
)

// urlEnv tells a child process of a test where the stand-in is.
const urlEnv = "AUTOAR_TEST_PLATFORMS"

// Asset is one scope entry.
type Asset struct {
	Name, Type string
	Out        bool
}

// Fake is the stand-in. Programs are named "h1|acme".
type Fake struct {
	mu       sync.Mutex
	url      string
	programs []string // in the order they were added
	scopes   map[string][]Asset
	sees     map[string]map[string]bool // token → programs
	broken   map[string]http.HandlerFunc
	paused   map[string]bool
	reads    map[string]int
	n        int
}

// New starts a stand-in and points the platforms' clients at it until the test
// ends.
func New(t testing.TB) *Fake {
	t.Helper()
	f := &Fake{scopes: map[string][]Asset{}, sees: map[string]map[string]bool{}, broken: map[string]http.HandlerFunc{}, paused: map[string]bool{}, reads: map[string]int{}}
	srv := httptest.NewServer(f)
	f.url = srv.URL
	h1, pace, it, ywh, bases, apiPace := hackerone.APIBase, hackerone.Pace, intigriti.APIBase, yeswehack.APIBase, bugcrowd.APIBases, bugcrowd.APIPace
	old, had := os.LookupEnv(urlEnv)
	os.Setenv(urlEnv, srv.URL)
	UseFromEnv()
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
		hackerone.APIBase, hackerone.Pace, intigriti.APIBase, yeswehack.APIBase, bugcrowd.APIBases, bugcrowd.APIPace = h1, pace, it, ywh, bases, apiPace
		if os.Unsetenv(urlEnv); had {
			os.Setenv(urlEnv, old)
		}
	})
	return f
}

// UseFromEnv points the clients of a test's child process at the test's stand-in.
func UseFromEnv() {
	if u := os.Getenv(urlEnv); u != "" {
		hackerone.APIBase, intigriti.APIBase, yeswehack.APIBase, bugcrowd.APIBases = u, u, u, []string{u}
		hackerone.Pace, bugcrowd.APIPace = func() {}, 0
	}
}

// Account stores an account with a token of its own and returns the token. It
// sees no program yet.
func (f *Fake) Account(t testing.TB, platform, label string) string {
	t.Helper()
	f.mu.Lock()
	f.n++
	u, _ := url.Parse(f.url)
	token := fmt.Sprintf("fixture%s%d", u.Port(), f.n)
	if platform == "bc" {
		token += ":" + strings.Repeat("s", 20)
	}
	f.sees[token] = map[string]bool{}
	f.mu.Unlock()
	if _, err := db.UpsertBBPAccount(db.BBPAccount{Platform: platform, Label: label, Username: label, Token: token, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	return token
}

// Set gives a program its scope, for the accounts with these tokens (and those
// that saw it before).
func (f *Fake) Set(program string, scope []Asset, tokens ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Contains(f.programs, program) {
		f.programs = append(f.programs, program)
	}
	f.scopes[program] = scope
	for _, token := range tokens {
		f.sees[token][program] = true
	}
}

// Remove takes a program off its platform.
func (f *Fake) Remove(program string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.programs = slices.DeleteFunc(f.programs, func(p string) bool { return p == program })
	delete(f.scopes, program)
}

// Pause makes a platform list a program as paused in its own words, and Bugcrowd hide
// its scope as well, or ends that.
func (f *Fake) Pause(program string, on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.paused[program] = on
}

// Expire makes the platform refuse a token.
func (f *Fake) Expire(token string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.sees, token)
}

// Break answers a program's scope with h instead, or with nil as before. "h1|" is
// the platform's list of programs.
func (f *Fake) Break(program string, h http.HandlerFunc) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.broken[program] = h
}

// Reads is how often a program's scope was asked for (its first page).
func (f *Fake) Reads(program string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reads[program]
}

// Status answers with a status and the platform's JSON, as an API does.
func Status(code int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(code)
		fmt.Fprintf(w, `{"errors":[{"status":%d}]}`, code)
	}
}

func (f *Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	platform, handle, token := "", "", ""
	path := strings.TrimSuffix(r.URL.Path, "/structured_scopes")
	auth := r.Header.Get("Authorization")
	switch {
	case strings.HasPrefix(path, "/v1/hackers/programs"):
		platform, handle = "h1", strings.TrimPrefix(path, "/v1/hackers/programs")
		raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(auth, "Basic "))
		_, token, _ = strings.Cut(string(raw), ":")
	case strings.HasPrefix(path, "/v1/engagements"):
		platform, handle, token = "bc", strings.TrimSuffix(strings.TrimPrefix(path, "/v1/engagements"), "/scope"), strings.TrimPrefix(auth, "Token ")
	case strings.HasPrefix(path, "/external/researcher/v1/programs"):
		platform, handle, token = "it", strings.TrimPrefix(path, "/external/researcher/v1/programs"), strings.TrimPrefix(auth, "Bearer ")
	case strings.HasPrefix(path, "/programs"):
		platform, handle, token = "ywh", strings.TrimPrefix(path, "/programs"), strings.TrimPrefix(auth, "Bearer ")
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}
	program := platform + "|" + strings.TrimPrefix(strings.TrimPrefix(handle, "/"), "id-")
	page, _ := strconv.Atoi(r.URL.Query().Get("page[number]"))
	f.mu.Lock()
	broken := f.broken[program]
	sees, ok := f.sees[token]
	var visible []string
	paused := map[string]bool{}
	for _, p := range f.programs {
		if name, mine := strings.CutPrefix(p, platform+"|"); mine && sees[p] {
			visible = append(visible, name)
			paused[name] = f.paused[p]
		}
	}
	scope, there := f.scopes[program]
	off := f.paused[program]
	if platform == "bc" && off {
		scope = []Asset{{Name: "REDACTED", Type: "website"}}
	}
	there = there && sees[program]
	if page < 2 {
		f.reads[program]++
	}
	f.mu.Unlock()
	switch {
	case broken != nil:
		broken(w, r)
	case !ok:
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"errors":[{"code":"token_expired"}]}`)
	case handle == "":
		reply(w, list(platform, visible, paused))
	case !there:
		Status(http.StatusNotFound)(w, r)
	default:
		reply(w, f.answer(platform, program, scope, max(page, 1), off))
	}
}

type obj = map[string]any

func reply(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }

func list(platform string, handles []string, paused map[string]bool) any {
	items, state := []obj{}, map[bool]string{false: "open", true: "paused"}
	for _, h := range handles {
		switch platform {
		case "h1":
			items = append(items, obj{"attributes": obj{"handle": h, "submission_state": state[paused[h]]}})
		case "bc":
			items = append(items, obj{"id": "id-" + h, "attributes": obj{"code": h, "engagement_type": "bug_bounty", "state": "in_progress" + map[bool]string{true: "_paused"}[paused[h]]}})
		case "it":
			status := "Open"
			if paused[h] {
				status = "Suspended"
			}
			items = append(items, obj{"id": "id-" + h, "status": obj{"value": status}, "maxBounty": obj{"value": 500}, "webLinks": obj{"detail": "https://app.intigriti.com/auth/dashboard?redirect=/programs/acmecorp/" + h + "/detail"}})
		case "ywh":
			items = append(items, obj{"slug": h, "status": "V", "bounty": true, "disabled": paused[h]})
		}
	}
	switch platform {
	case "it":
		return obj{"maxCount": len(items), "records": items}
	case "ywh":
		return obj{"items": items, "pagination": obj{"nb_pages": 1}}
	}
	return obj{"data": items, "links": obj{}}
}

func (f *Fake) answer(platform, program string, scope []Asset, page int, paused bool) any {
	in, out := []obj{}, []any{}
	for i, a := range scope {
		var e obj
		switch platform {
		case "h1":
			if i < (page-1)*100 || i >= page*100 {
				continue
			}
			e = obj{"id": strconv.Itoa(i), "attributes": obj{"asset_identifier": a.Name, "asset_type": a.Type, "eligible_for_submission": !a.Out,
				"eligible_for_bounty": !a.Out, "max_severity": "critical", "instruction": nil, "updated_at": "2026-12-01T10:00:00.000Z"}}
			in = append(in, e)
			continue
		case "bc":
			e = obj{"type": a.Type, "value": a.Name}
		case "it":
			tier := 2
			if a.Out {
				tier = 5
			}
			in = append(in, obj{"endpoint": a.Name, "type": obj{"value": a.Type}, "tier": obj{"id": tier}})
			continue
		case "ywh":
			if a.Out {
				out = append(out, a.Name)
				continue
			}
			e = obj{"scope": a.Name, "scope_type": a.Type}
		}
		if a.Out {
			out = append(out, e)
		} else {
			in = append(in, e)
		}
	}
	switch platform {
	case "h1":
		links := obj{}
		if page*100 < len(scope) {
			links["next"] = fmt.Sprintf("%s/v1/hackers/programs/%s/structured_scopes?page%%5Bnumber%%5D=%d&page%%5Bsize%%5D=100", f.url, strings.TrimPrefix(program, "h1|"), page+1)
		}
		return obj{"data": in, "links": links}
	case "bc":
		return obj{"data": obj{"in_scope": in, "out_of_scope": out}}
	case "it":
		return obj{"domains": obj{"content": in}}
	}
	return obj{"scopes": in, "out_of_scope": out, "disabled": paused}
}
