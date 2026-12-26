// Package fakegoogle is a pretend Google for tests: the sign-in, and mailboxes.
package fakegoogle

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/gmail"
)

// Mail is one in a pretend mailbox: that of the address Box, or every one when it is empty.
// Payload replaces the parts made of Text and HTML, Froms the one header From.
type Mail struct {
	Box                           string
	To, From, Subject, Text, HTML string
	At                            time.Time
	Payload                       map[string]any
	Froms                         []string
	Labels                        []string // Gmail's own, such as SENT
}

// Google keeps what a test sets and asks for. Lock it to change a field while requests run.
type Google struct {
	sync.Mutex
	App     gmail.App
	Address string   // whose account the owner chooses at the next sign-in
	Mails   []Mail   // the newest first, as Gmail lists them
	Scope   string   // given at a consent
	EndsIn  int64    // seconds, refresh_token_expires_in
	NoAPI   bool     // the Gmail API is off in the project
	Down    bool     // answers nothing but 503
	Asked   []string // each request: method, path and query
	Forms   []url.Values

	t       testing.TB
	codes   map[string]url.Values // code -> the consent's parameters
	refresh map[string]grant
	access  map[string]grant
}

// grant is what a token stands for.
type grant struct {
	app     gmail.App
	address string
}

// same reports whether Google ends both together: it does so for an account and a project,
// which is the first part of a client ID.
func (a grant) same(b grant) bool {
	pa, _, _ := strings.Cut(a.app.ID, "-")
	pb, _, _ := strings.Cut(b.app.ID, "-")
	return a.address == b.address && pa == pb
}

// New starts a pretend Google and points package gmail at it until the test ends.
func New(t testing.TB) *Google {
	g := &Google{App: gmail.App{ID: "app-1", Secret: "app-secret-value"}, Address: "tester@example.com", Scope: gmail.Scope,
		t: t, codes: map[string]url.Values{}, refresh: map[string]grant{}, access: map[string]grant{}}
	srv := httptest.NewServer(g)
	was := gmail.At
	gmail.At.Auth, gmail.At.Token, gmail.At.Revoke, gmail.At.API = srv.URL+"/auth", srv.URL+"/token", srv.URL+"/revoke", srv.URL+"/me"
	t.Cleanup(func() {
		srv.Close()
		gmail.At = was
	})
	return g
}

// Consent is the owner at Google's page: it returns the address the browser is sent back
// to, or fails the test when Google would refuse the request.
func (g *Google) Consent(page string) *url.URL {
	g.t.Helper()
	g.Lock()
	defer g.Unlock()
	u, err := url.Parse(page)
	if err != nil {
		g.t.Fatal(err)
	}
	q := u.Query()
	for name, want := range map[string]string{"client_id": g.App.ID, "response_type": "code", "scope": gmail.Scope, "access_type": "offline",
		"prompt": "select_account consent", "code_challenge_method": "S256"} {
		if q.Get(name) != want {
			g.t.Fatalf("the page at Google has %s=%q, want %q", name, q.Get(name), want)
		}
	}
	if len(q.Get("code_challenge")) != 43 || len(q.Get("state")) < 20 {
		g.t.Fatalf("no challenge or no state: %s", page)
	}
	back, err := url.Parse(q.Get("redirect_uri"))
	if err != nil {
		g.t.Fatal(err)
	}
	code := rand.Text()
	g.codes[code] = q
	back.RawQuery = url.Values{"state": {q.Get("state")}, "code": {code}, "scope": {g.Scope}}.Encode()
	return back
}

// End is Google ending the permissions for these addresses, or every one, for example after
// seven days in Testing.
func (g *Google) End(address ...string) {
	g.Lock()
	defer g.Unlock()
	ended := func(_ string, a grant) bool { return len(address) == 0 || slices.Contains(address, a.address) }
	maps.DeleteFunc(g.refresh, ended)
	maps.DeleteFunc(g.access, ended)
}

// Expire is Google no longer taking the access tokens it gave so far.
func (g *Google) Expire() {
	g.Lock()
	defer g.Unlock()
	clear(g.access)
}

// Live is how many refresh tokens still work.
func (g *Google) Live() int {
	g.Lock()
	defer g.Unlock()
	return len(g.refresh)
}

func (g *Google) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.Lock()
	defer g.Unlock()
	_ = r.ParseForm()
	g.Asked, g.Forms = append(g.Asked, r.Method+" "+r.URL.RequestURI()), append(g.Forms, r.PostForm)
	answer := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	refuse := func(reason string) {
		answer(http.StatusBadRequest, map[string]string{"error": reason, "error_description": "Bad Request"})
	}
	form, mine := r.PostForm, g.access[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	switch {
	case g.Down:
		answer(http.StatusServiceUnavailable, map[string]any{})
	case r.Method == http.MethodPost && r.URL.Path == "/token":
		app, to := gmail.App{ID: form.Get("client_id"), Secret: form.Get("client_secret")}, grant{g.App, g.Address}
		if old, ok := g.refresh[form.Get("refresh_token")]; ok {
			to = old // a client from before still works
		}
		if app != to.app {
			answer(http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
			return
		}
		out := map[string]any{"access_token": "access-" + rand.Text(), "expires_in": 3599, "scope": g.Scope, "token_type": "Bearer"}
		switch form.Get("grant_type") {
		case "authorization_code":
			asked, sum := g.codes[form.Get("code")], sha256.Sum256([]byte(form.Get("code_verifier")))
			delete(g.codes, form.Get("code"))
			if asked == nil || asked.Get("redirect_uri") != form.Get("redirect_uri") || asked.Get("code_challenge") != base64.RawURLEncoding.EncodeToString(sum[:]) {
				refuse("invalid_grant")
				return
			}
			token := "refresh-" + rand.Text()
			g.refresh[token], out["refresh_token"] = to, token
			if g.EndsIn > 0 {
				out["refresh_token_expires_in"] = g.EndsIn
			}
		case "refresh_token":
			if _, ok := g.refresh[form.Get("refresh_token")]; !ok {
				refuse("invalid_grant")
				return
			}
		default:
			refuse("unsupported_grant_type")
			return
		}
		g.access[out["access_token"].(string)] = to
		answer(http.StatusOK, out)
	case r.Method == http.MethodPost && r.URL.Path == "/revoke":
		of, ok := g.refresh[form.Get("token")]
		if !ok {
			refuse("invalid_token")
			return
		}
		ended := func(_ string, a grant) bool { return a.same(of) }
		maps.DeleteFunc(g.refresh, ended)
		maps.DeleteFunc(g.access, ended)
		answer(http.StatusOK, map[string]any{})
	case !strings.HasPrefix(r.URL.Path, "/me/") || r.Method != http.MethodGet:
		http.NotFound(w, r)
	case mine.address == "":
		answer(http.StatusUnauthorized, gmailError("UNAUTHENTICATED", "authError"))
	case g.NoAPI:
		answer(http.StatusForbidden, gmailError("PERMISSION_DENIED", "accessNotConfigured"))
	case r.URL.Path == "/me/profile":
		answer(http.StatusOK, map[string]any{"emailAddress": mine.address, "messagesTotal": len(g.Mails)})
	case r.URL.Path == "/me/messages": // all of the mailbox, whatever the search says
		list := []map[string]string{}
		for i, m := range g.Mails {
			if m.Box == "" || m.Box == mine.address {
				list = append(list, map[string]string{"id": "m" + strconv.Itoa(i), "threadId": "t"})
			}
		}
		answer(http.StatusOK, map[string]any{"messages": list})
	default:
		i, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/me/messages/m"))
		if err != nil || i >= len(g.Mails) || g.Mails[i].Box != "" && g.Mails[i].Box != mine.address {
			answer(http.StatusNotFound, gmailError("NOT_FOUND", "notFound"))
			return
		}
		answer(http.StatusOK, g.Mails[i].message())
	}
}

func gmailError(status, reason string) map[string]any {
	return map[string]any{"error": map[string]any{"code": 0, "message": "Refused.", "status": status, "errors": []map[string]string{{"reason": reason}}}}
}

func (m Mail) message() map[string]any {
	payload := m.Payload
	if payload == nil {
		var parts []any
		for kind, text := range map[string]string{"text/plain": m.Text, "text/html": m.HTML} {
			if text != "" {
				parts = append(parts, Part(kind, text))
			}
		}
		payload = map[string]any{"mimeType": "multipart/alternative", "parts": parts}
	}
	headers := []map[string]string{{"name": "Delivered-To", "value": "elsewhere@example.com"}, {"name": "To", "value": m.To}, {"name": "Subject", "value": m.Subject}}
	froms := m.Froms
	if froms == nil {
		froms = []string{m.From}
	}
	for _, from := range froms {
		headers = append(headers, map[string]string{"name": "From", "value": from})
	}
	payload = map[string]any{"mimeType": payload["mimeType"], "body": payload["body"], "parts": payload["parts"], "headers": headers}
	return map[string]any{"id": "m", "labelIds": m.Labels, "internalDate": strconv.FormatInt(m.At.UnixMilli(), 10), "snippet": "", "payload": payload}
}

// Part is a text part of a message as Gmail gives it.
func Part(kind, text string) map[string]any {
	return map[string]any{"mimeType": kind, "filename": "", "body": map[string]any{"size": len(text), "data": base64.URLEncoding.EncodeToString([]byte(text))}}
}

// Reads are the requests that asked for something of the mailbox.
func (g *Google) Reads() []string {
	g.Lock()
	defer g.Unlock()
	return slices.DeleteFunc(slices.Clone(g.Asked), func(a string) bool { return !strings.Contains(a, " /me/") })
}
