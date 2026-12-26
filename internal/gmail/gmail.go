// Package gmail reads mails of a Gmail its owner connected at Google. It knows the sign-in,
// the address of the account, the mails to one address that was made of it (Mails), and, for
// an admin who allows it, a look at all mails (Search). Nothing else of a mailbox can be asked
// for here: no attachments, no sending.
package gmail

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Scope is the smallest one that reads the text of a mail: gmail.metadata has neither
// the text nor a search for the address.
const Scope = "https://www.googleapis.com/auth/gmail.readonly"

const (
	wait      = 20 * time.Second
	answerMax = 10 << 20
	mailsMost = 5  // the newest ones
	mailsSeen = 20 // of what Google finds, to look for them
)

// At is where Google is. Tests put a server of their own here.
var At = struct{ Auth, Token, Revoke, API string }{
	Auth:   "https://accounts.google.com/o/oauth2/v2/auth",
	Token:  "https://oauth2.googleapis.com/token",
	Revoke: "https://oauth2.googleapis.com/revoke",
	API:    "https://gmail.googleapis.com/gmail/v1/users/me",
}

var client = &http.Client{Timeout: wait,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// Error is a refusal of Google. Reason is Google's own word for it.
type Error struct {
	Status int
	Reason string
}

func (e *Error) Error() string {
	return fmt.Sprintf("Google answered HTTP %d (%s)", e.Status, e.Reason)
}

// Is reports whether err is Google's refusal for that reason.
func Is(err error, reason ...string) bool {
	var e *Error
	return errors.As(err, &e) && slices.Contains(reason, e.Reason)
}

var (
	// ErrScope means the owner did not allow the reading of mails at Google.
	ErrScope = errors.New("the permission to read mails was not given")
	// ErrAddress means there is no way to make addresses of the mailbox.
	ErrAddress = errors.New("the address of the mailbox cannot take a plus")
	errAnswer  = errors.New("Google's answer cannot be read")
)

// App is the OAuth client of the owner's own Google Cloud project.
type App struct{ ID, Secret string }

// Token is what Google gives for a consent or a refresh token.
type Token struct {
	Access  string
	Until   time.Time // of Access
	Refresh string    // only for a consent
	Ends    time.Time // when the permission ends by itself, zero when Google names no end
}

// Verifier is a new PKCE code verifier.
func Verifier() string { return rand.Text() + rand.Text() }

// AuthURL is the page at Google where the owner chooses the account and consents. offline
// and consent together make Google give a refresh token every time.
func (a App) AuthURL(redirect, state, verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return At.Auth + "?" + url.Values{
		"client_id": {a.ID}, "redirect_uri": {redirect}, "response_type": {"code"}, "scope": {Scope}, "state": {state},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
		"access_type": {"offline"}, "prompt": {"select_account consent"},
	}.Encode()
}

// Exchange turns the code Google sent the browser back with into tokens.
func (a App) Exchange(ctx context.Context, redirect, code, verifier string) (Token, error) {
	t, scope, err := a.token(ctx, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {redirect}})
	switch {
	case err != nil:
		return Token{}, err
	case !slices.Contains(strings.Fields(scope), Scope):
		return t, ErrScope
	case t.Refresh == "":
		return t, errAnswer
	}
	return t, nil
}

// Renew gets a new access token. The reason invalid_grant means that Google ended the
// connection.
func (a App) Renew(ctx context.Context, refresh string) (Token, error) {
	t, _, err := a.token(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}})
	return t, err
}

func (a App) token(ctx context.Context, form url.Values) (t Token, scope string, err error) {
	form.Set("client_id", a.ID)
	form.Set("client_secret", a.Secret)
	var out struct {
		Access  string `json:"access_token"`
		Expires int64  `json:"expires_in"`
		Refresh string `json:"refresh_token"`
		Ends    int64  `json:"refresh_token_expires_in"`
		Scope   string `json:"scope"`
	}
	now := time.Now()
	if err := call(ctx, http.MethodPost, At.Token, form, "", &out); err != nil {
		return t, "", err
	}
	if out.Access == "" {
		return t, "", errAnswer
	}
	t = Token{Access: out.Access, Until: now.Add(time.Duration(out.Expires) * time.Second), Refresh: out.Refresh}
	if out.Ends > 0 {
		t.Ends = now.Add(time.Duration(out.Ends) * time.Second)
	}
	return t, out.Scope, nil
}

// Revoke ends the permission at Google. A token Google no longer knows is no error.
func Revoke(ctx context.Context, token string) error {
	err := call(ctx, http.MethodPost, At.Revoke, url.Values{"token": {token}}, "", nil)
	if Is(err, "invalid_token") {
		return nil
	}
	return err
}

// A mailbox with other characters could change the meaning of the search in Mails.
var mailbox = regexp.MustCompile(`^[A-Za-z0-9._'-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$`)

// Address is the address of the account.
func Address(ctx context.Context, access string) (string, error) {
	var out struct {
		Address string `json:"emailAddress"`
	}
	if err := call(ctx, http.MethodGet, At.API+"/profile", nil, access, &out); err != nil {
		return "", err
	}
	if !mailbox.MatchString(out.Address) {
		return "", ErrAddress
	}
	return out.Address, nil
}

// NewAlias is a fresh address of the mailbox: name+random@gmail.com.
func NewAlias(address string) string {
	name, host, _ := strings.Cut(address, "@")
	return name + "+" + strings.ToLower(rand.Text()[:10]) + "@" + host
}

// IsAlias reports whether alias is one of NewAlias for the mailbox.
func IsAlias(alias, address string) bool {
	name, host, _ := strings.Cut(address, "@")
	tag, ok := strings.CutPrefix(alias, name+"+")
	tag, at := strings.CutSuffix(tag, "@"+host)
	return ok && at && mailbox.MatchString(address) && tag != "" && strings.Trim(tag, "abcdefghijklmnopqrstuvwxyz234567") == ""
}

// Mails are the newest mails sent to alias since then, the newest first. The search only
// finds candidates: whom a mail was sent to and when it came is checked here.
func Mails(ctx context.Context, access, address, alias string, since time.Time) ([]Mail, error) {
	if !IsAlias(alias, address) { // so alias cannot change the meaning of the search
		return nil, ErrAddress
	}
	to := fmt.Sprintf("to:%[1]s deliveredto:%[1]s", alias)
	if strings.HasSuffix(alias, relayHost) {
		to += " from:" + relay
	}
	ids, err := candidates(ctx, access, fmt.Sprintf("{%s} after:%d", to, since.Unix()-1), mailsSeen)
	if err != nil {
		return nil, err
	}
	out := []Mail{}
	for _, id := range ids {
		m, err := read(ctx, access, id)
		if err != nil {
			return nil, err
		}
		if m == nil || m.at().Before(since) || !m.sentTo(alias) {
			continue
		}
		if out = append(out, m.mail()); len(out) == mailsMost {
			break
		}
	}
	return out, nil
}

// candidates are the numbers of the mails Google finds, spam and bin included, the newest first.
func candidates(ctx context.Context, access, search string, most int) ([]string, error) {
	q := url.Values{"q": {search}, "includeSpamTrash": {"true"}, "maxResults": {strconv.Itoa(most)}}
	var list struct {
		Messages []struct {
			ID string `json:"id"`
		} `json:"messages"`
	}
	if err := call(ctx, http.MethodGet, At.API+"/messages?"+q.Encode(), nil, access, &list); err != nil {
		return nil, err
	}
	var ids []string
	for _, m := range list.Messages {
		ids = append(ids, m.ID)
	}
	return ids, nil
}

// read is one mail, or nil for a huge or deleted one: that does not hide the others.
func read(ctx context.Context, access, id string) (*message, error) {
	var m message
	err := call(ctx, http.MethodGet, At.API+"/messages/"+url.PathEscape(id)+"?format=full", nil, access, &m)
	if errors.Is(err, errAnswer) || Is(err, "notFound") {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}

// call sends a request to Google. Tokens go in the body or the header, never in the
// address, and no error holds what was sent or answered.
func call(ctx context.Context, method, address string, form url.Values, access string, out any) error {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r, err := http.NewRequestWithContext(ctx, method, address, body)
	if err != nil {
		return errAnswer
	}
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if access != "" {
		r.Header.Set("Authorization", "Bearer "+access)
	}
	res, err := client.Do(r)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // without the address
		}
		return fmt.Errorf("Google does not answer: %w", err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, answerMax))
	if res.StatusCode != http.StatusOK {
		return &Error{Status: res.StatusCode, Reason: reason(raw)}
	}
	if err != nil {
		return fmt.Errorf("Google does not answer: %w", err)
	}
	if out != nil && json.Unmarshal(raw, out) != nil {
		return errAnswer
	}
	return nil
}

var reasonWord = regexp.MustCompile(`^[A-Za-z_]{1,60}$`)

// reason reads Google's word for a refusal: {"error":"invalid_grant"} of the sign-in, or
// {"error":{"status":"PERMISSION_DENIED","errors":[{"reason":"accessNotConfigured"}]}} of
// Gmail.
func reason(raw []byte) string {
	var plain struct {
		Error string `json:"error"`
	}
	var full struct {
		Error struct {
			Status string `json:"status"`
			Errors []struct {
				Reason string `json:"reason"`
			} `json:"errors"`
		} `json:"error"`
	}
	word := ""
	if json.Unmarshal(raw, &plain) == nil {
		word = plain.Error
	} else if json.Unmarshal(raw, &full) == nil {
		word = full.Error.Status
		if len(full.Error.Errors) > 0 {
			word = full.Error.Errors[0].Reason
		}
	}
	if !reasonWord.MatchString(word) {
		return "no reason"
	}
	return word
}
