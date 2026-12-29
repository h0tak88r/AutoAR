package bbcatalog

import (
	"cmp"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/bugcrowd"
	"github.com/h0tak88r/AutoAR/internal/hackerone"
	"github.com/h0tak88r/AutoAR/internal/intigriti"
	"github.com/h0tak88r/AutoAR/internal/yeswehack"
	bbscope "github.com/sw33tLie/bbscope/pkg/scope"
	"github.com/tidwall/gjson"
)

// The platforms AutoAR has accounts on: which programs an account sees, and the
// complete scope of one program. Both go through AutoAR's own clients, which
// return errors; bbscope, which read whole platforms before, ends the process.

var (
	// ErrNotVisible is the platform saying that the program is not there, or not
	// for this account.
	ErrNotVisible = errors.New("the program is not there or not visible to this account")
	// ErrToken is the platform refusing the account itself.
	ErrToken = errors.New("the platform refused this account's token")
	// ErrNoAccount means that AutoAR has no account on the platform.
	ErrNoAccount = errors.New("AutoAR has no account on this platform")
	// ErrPaused is a program that takes no reports now and whose scope Bugcrowd hides.
	ErrPaused = errors.New("the program is paused")
)

// Program is one program of a platform. A list leaves its scope empty.
type Program struct {
	id     string // the platform's own id, where it asks for that instead of the handle
	Status string // active, paused, closed; "" = the platform did not say
	bbscope.ProgramData
}

func (p Program) handle() string { return handleFromURL(p.Url) }

// programStatus is the catalog's word for the state a platform names: HackerOne's
// "open" and "paused", Bugcrowd's "in_progress" and "in_progress_paused".
func programStatus(said string) string {
	said = strings.ToLower(said)
	switch {
	case said == "":
		return ""
	case strings.Contains(said, "paus"), strings.Contains(said, "suspend"):
		return "paused"
	case strings.Contains(said, "clos"), strings.Contains(said, "disabl"), strings.Contains(said, "archiv"):
		return "closed"
	}
	return "active"
}

func programAt(url string) Program { return Program{ProgramData: bbscope.ProgramData{Url: url}} }

// platform reads one platform with one account. A renewed session or token is
// put on the account.
type platform struct {
	name  string
	list  func(a *accounts.Account) ([]Program, error)              // with an error: the pages before it
	find  func(a *accounts.Account, handle string) (Program, error) // one program, for scope
	scope func(a *accounts.Account, p *Program) error
}

var platforms = map[string]platform{
	"h1":  {"HackerOne", listH1, findAt("https://hackerone.com/"), scopeH1},
	"bc":  {"Bugcrowd", listBC, findBC, scopeBC},
	"it":  {"Intigriti", listIT, findIT, scopeIT},
	"ywh": {"YesWeHack", listYWH, findAt("https://yeswehack.com/programs/"), scopeYWH},
}

// findAt finds a program by its handle alone.
func findAt(url string) func(*accounts.Account, string) (Program, error) {
	return func(_ *accounts.Account, handle string) (Program, error) { return programAt(url + handle), nil }
}

func statusOf(err error) int {
	var h1 *hackerone.Error
	var ywh *yeswehack.Error
	var it *intigriti.Error
	var site *bugcrowd.SiteError
	var api *bugcrowd.APIError
	switch {
	case errors.As(err, &h1):
		return h1.Status
	case errors.As(err, &ywh):
		return ywh.Status
	case errors.As(err, &it):
		return it.Status
	case errors.As(err, &site):
		return site.Status
	case errors.As(err, &api):
		return api.Status
	}
	return 0
}

// refused says what a refusal means: of a list it is about the account, of one
// program's scope about the program.
func refused(err error, list bool) error {
	if errors.Is(err, bugcrowd.ErrSessionExpired) {
		return fmt.Errorf("%w: %v", ErrToken, err)
	}
	var api *bugcrowd.APIError
	if errors.As(err, &api) {
		switch api.Code {
		case "blocked":
			return err
		case "invalid_token", "token_revoked", "token_expired", "insufficient_scope", "hacker_api_disabled", "identity_not_verified", "user_banned":
			return fmt.Errorf("%w: %s", ErrToken, bugcrowd.APIErrorHint(err))
		}
	}
	switch status := statusOf(err); {
	case status == http.StatusUnauthorized || status == http.StatusForbidden && list:
		return fmt.Errorf("%w: %v", ErrToken, err)
	case status == http.StatusForbidden || status == http.StatusNotFound && !list:
		return fmt.Errorf("%w: %v", ErrNotVisible, err)
	}
	return err
}

// anyProgram reports a failure that has nothing to do with the program asked for: no
// answer at all, a request to slow down, or the page of a firewall.
func anyProgram(err error) bool {
	var none *url.Error
	var api *bugcrowd.APIError
	return errors.As(err, &none) || statusOf(err) == http.StatusTooManyRequests || errors.As(err, &api) && api.Code == "blocked" ||
		errors.Is(err, hackerone.ErrFirewall) || errors.Is(err, intigriti.ErrFirewall) || errors.Is(err, yeswehack.ErrFirewall)
}

func h1Auth(a *accounts.Account) string {
	return base64.StdEncoding.EncodeToString([]byte(a.Username + ":" + a.Token))
}

func listH1(a *accounts.Account) ([]Program, error) {
	list, err := hackerone.Programs(h1Auth(a))
	out := make([]Program, 0, len(list))
	for _, l := range list {
		p := programAt("https://hackerone.com/" + l.Handle)
		p.Status = programStatus(l.State)
		out = append(out, p)
	}
	return out, refused(err, true)
}

func scopeH1(a *accounts.Account, p *Program) error {
	assets, err := hackerone.Scope(h1Auth(a), p.handle())
	if err != nil {
		return refused(err, false)
	}
	p.setH1(assets)
	return nil
}

func listIT(a *accounts.Account) ([]Program, error) {
	list, err := intigriti.List(a.Token)
	out := make([]Program, 0, len(list))
	for _, l := range list {
		p := programAt(l.URL)
		p.id, p.Status = l.ID, l.Status
		out = append(out, p)
	}
	return out, refused(err, true)
}

func scopeIT(a *accounts.Account, p *Program) error {
	pd, err := intigriti.Scope(a.Token, p.id)
	if err != nil {
		return refused(err, false)
	}
	p.InScope, p.OutOfScope = pd.InScope, pd.OutOfScope
	return nil
}

// YWHLogin signs a YesWeHack account in again and saves its new token. Package
// api, which has the login, sets it.
var YWHLogin func(a accounts.Account) (string, error)

// withYWH runs read with the account's token, and once more with a new one when
// the token is missing or has expired.
func withYWH(a *accounts.Account, read func(token string) error) error {
	err := error(&yeswehack.Error{Status: http.StatusUnauthorized})
	if a.Token != "" {
		err = read(a.Token)
	}
	if statusOf(err) != http.StatusUnauthorized || a.Email == "" || a.Password == "" || YWHLogin == nil {
		return err
	}
	token, lerr := YWHLogin(*a)
	if lerr != nil {
		return fmt.Errorf("%w: %v", ErrToken, lerr)
	}
	a.Token = token
	return read(token)
}

func listYWH(a *accounts.Account) ([]Program, error) {
	var out []Program
	err := withYWH(a, func(token string) error {
		list, err := yeswehack.Programs(token)
		out = make([]Program, 0, len(list))
		for _, l := range list {
			p := programAt("https://yeswehack.com/programs/" + l.Slug)
			p.Status = l.State()
			out = append(out, p)
		}
		return err
	})
	return out, refused(err, true)
}

func scopeYWH(a *accounts.Account, p *Program) error {
	err := withYWH(a, func(token string) error {
		in, out, body, err := yeswehack.Scopes(token, p.handle())
		if said := gjson.ParseBytes(body); said.Get("scopes").Exists() {
			p.Status = yeswehack.Program{Status: said.Get("status").Str, Disabled: said.Get("disabled").Bool(), Archived: said.Get("archived").Bool()}.State()
		}
		p.InScope, p.OutOfScope = nil, nil
		for _, s := range in {
			p.InScope = append(p.InScope, bbscope.ScopeElement{Target: s.Scope, Category: s.ScopeType})
		}
		for _, s := range out {
			p.OutOfScope = append(p.OutOfScope, bbscope.ScopeElement{Target: s})
		}
		return err
	})
	return refused(err, false)
}

// bcToken is the account's API token, or a session that works.
func bcToken(a *accounts.Account) (string, error) {
	token, _, detail := accounts.BugcrowdSession(*a, false)
	if token == "" {
		return "", fmt.Errorf("%w: %s", ErrToken, detail)
	}
	a.Token = token
	return token, nil
}

func listBC(a *accounts.Account) ([]Program, error) {
	token, err := bcToken(a)
	if err != nil {
		return nil, err
	}
	var out []Program
	if bugcrowd.IsAPIToken(token) {
		list, err := bugcrowd.ListEngagements(token)
		for _, e := range list {
			if !e.IsDemo {
				p := programAt(e.BriefURL)
				p.id, p.Status = e.ID, programStatus(e.State)
				out = append(out, p)
			}
		}
		return out, refused(err, true)
	}
	for _, category := range []string{"bug_bounty", "vdp"} {
		list, err := bugcrowd.SiteEngagements(token, category)
		for _, e := range list {
			// One outside /engagements/ cannot be read, but it is there.
			if brief := e.Get("briefUrl").Str; strings.HasPrefix(brief, "/") {
				p := programAt("https://bugcrowd.com" + brief)
				p.Status = programStatus(e.Get("accessStatus").Str)
				out = append(out, p)
			}
		}
		if err != nil {
			return out, refused(err, true)
		}
	}
	return out, nil
}

func scopeBC(a *accounts.Account, p *Program) error {
	token, err := bcToken(a)
	if err != nil {
		return err
	}
	if !bugcrowd.IsAPIToken(token) {
		in, out, err := bugcrowd.SiteScope(token, "/engagements/"+p.handle())
		if err != nil {
			return refused(err, false)
		}
		elements := func(targets []gjson.Result) (els []bbscope.ScopeElement) {
			for _, t := range targets {
				uri := t.Get("uri").String()
				if uri == "" {
					uri = t.Get("name").String()
				}
				els = append(els, bbscope.ScopeElement{Target: uri, Category: t.Get("category").String()})
			}
			return els
		}
		p.InScope, p.OutOfScope = elements(in), elements(out)
		return nil
	}
	s, err := bugcrowd.EngagementScope(token, p.id)
	switch {
	case err != nil:
		return refused(err, false)
	case !s.Published:
		return errors.New("the program has no published scope")
	}
	hidden := false
	elements := func(targets []bugcrowd.ScopeTarget) (els []bbscope.ScopeElement) {
		for _, t := range targets {
			hidden = hidden || t.Value == "REDACTED"
			els = append(els, bbscope.ScopeElement{Target: t.Value, Category: t.Type})
		}
		return els
	}
	p.InScope, p.OutOfScope = elements(s.InScope), elements(s.OutOfScope)
	if hidden {
		return ErrPaused
	}
	return nil
}

func findBC(a *accounts.Account, handle string) (Program, error) {
	token, err := bcToken(a)
	if err != nil {
		return Program{}, err
	}
	if !bugcrowd.IsAPIToken(token) {
		return programAt("https://bugcrowd.com/engagements/" + handle), nil
	}
	bcListsMu.Lock()
	kept := bcLists[token]
	bcListsMu.Unlock()
	if p, err := inList(kept.programs, nil, handle); err == nil && (p.Status == "" || p.Status == "active") && time.Since(kept.at) < bcListKeep {
		return p, nil
	}
	list, err := listBC(a)
	if err == nil {
		bcListsMu.Lock()
		bcLists[token] = bcList{list, time.Now()}
		bcListsMu.Unlock()
	}
	return inList(list, err, handle)
}

// Bugcrowd's list is several requests, a second apart, and only its ids are needed:
// it serves the hunts of half an hour. A program that was paused in it may be open again.
const bcListKeep = 30 * time.Minute

type bcList struct {
	programs []Program
	at       time.Time
}

var (
	bcListsMu sync.Mutex
	bcLists   = map[string]bcList{} // token → its last complete list
)

// findIT asks for the list every time: that is one request, and only the list says
// that a program is suspended.
func findIT(a *accounts.Account, handle string) (Program, error) {
	list, err := listIT(a)
	return inList(list, err, handle)
}

// inList finds a program in an account's list, for the platforms that ask for their own
// ids. A program that is not in a complete list is not visible.
func inList(list []Program, err error, handle string) (Program, error) {
	for _, p := range list {
		if strings.EqualFold(p.handle(), handle) {
			return p, nil
		}
	}
	return Program{}, cmp.Or(err, ErrNotVisible)
}
