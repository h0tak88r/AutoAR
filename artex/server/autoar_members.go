package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"unicode"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/scopeguard"
	"github.com/Autumn-27/artex/traffic"
)

// What an answer without passwords and keys (roleReader) leaves out, and what a member's
// request does not reach.

var (
	errAdminApproves = errors.New("only an admin can approve this: the MCP server asks before every call")
	errNoApproval    = errors.New("this request does not exist any more")
)

func approveStatus(err error) int {
	switch {
	case errors.Is(err, errAdminApproves):
		return http.StatusForbidden
	case errors.Is(err, errNoApproval):
		return http.StatusNotFound
	}
	return http.StatusInternalServerError
}

// mayApprove reports whether the caller may allow the waiting call id. A member
// may still refuse any.
func (s *Server) mayApprove(r *http.Request, id int64) error {
	if !isMember(r) {
		return nil
	}
	p, err := s.m.PG().GetInterceptPending(id)
	if err != nil {
		return err
	}
	if p == nil {
		return errNoApproval
	}
	return s.mayApproveTool(r, p.ToolName)
}

// mayApproveTool is mayApprove for a call of a tool that is not written down yet.
func (s *Server) mayApproveTool(r *http.Request, tool string) error {
	if !isMember(r) {
		return nil
	}
	rules, err := s.m.PG().ListInterceptRules()
	if err != nil {
		return err
	}
	for _, rule := range rules {
		if !strings.HasPrefix(rule.Name, intercept.ConnectorRulePrefix) {
			continue
		}
		if re, err := regexp.Compile(rule.Pattern); err != nil || re.MatchString(tool) {
			return errAdminApproves
		}
	}
	return nil
}

// unmasked refuses a reader's change that contains the mask: the page showed it in
// the place of a password or key, and saving it would destroy that.
func (s *Server) unmasked(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if isReader(r) && r.Body != nil {
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, decodeMaxBytes))
			if err != nil {
				writeErr(w, 413, "the request is too large")
				return
			}
			if bytes.Contains(body, []byte(secretMask)) {
				writeErr(w, 409, "this text has a hidden password or key in it ("+secretMask+"), so only an admin can change it")
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		h(w, r)
	}
}

// credentialFor is a test account as the caller may read it. masked hides the passwords and
// tokens it knows; a note that speaks of another one is left out whole, and so are a link
// that signs in by itself in the place of the domain and a key in that of the login, as on
// AutoAR's side (internal/api/hunt_accounts_api.go: keep noteNamesSecret, keyAsLogin and
// what they use alike). The login of an account that a program hands out is left out, as there,
// with the names behind it in the note: which accounts, and who claimed them.
func credentialFor(r *http.Request, c db.TaskCredential) db.TaskCredential {
	if !isReader(r) {
		return c
	}
	if before, _, issued := strings.Cut(c.Note, issuedNote); issued {
		c.Username, c.Note = "(handed out by the program)", before+issuedNote
	}
	if noteNamesSecret(c.Note) {
		c.Note = secretMask
	}
	if at := accountDomain.FindStringSubmatch(c.Domain); at[2] != "" || strings.ContainsAny(at[4], "?#%;") || pathNamesSecret(at[4]) {
		c.Domain = at[1] + at[3] + "/" + secretMask
	}
	for _, w := range (db.TaskCredential{Note: c.Username}).SignInSecrets() {
		if hasRun(keyAsLogin, w, 16) {
			c.Username = strings.ReplaceAll(c.Username, w, secretMask)
		}
	}
	return c
}

// issuedNote is what AutoAR writes into the note of such an account (issuedAccount in
// internal/api/hunt_issued_accounts.go).
const issuedNote = "The program hands it out"

// accountDomain parts what an agent saved as the domain: scheme, who signs in, host, the rest.
var accountDomain = regexp.MustCompile(`(?s)^(\w+://)?([^/?#]*@)?([^/?#]*)(.*)$`)

// keyAsLogin is a key that somebody saved as the login. Letters and digits take turns in it
// more often than in a name with a number.
var keyAsLogin = regexp.MustCompile(`[A-Za-z0-9]*[A-Za-z][0-9]+[A-Za-z]+[0-9][A-Za-z0-9]*`)

func hasRun(run *regexp.Regexp, s string, least int) bool {
	return slices.ContainsFunc(run.FindAllString(s, -1), func(s string) bool { return len(s) >= least })
}

// secretWord is a word a password, a token or a code stands next to.
var secretWord = regexp.MustCompile(`(?i)passw|passphrase|passcode|(?:^|[^a-z])(?:pass|pwd?|psw|pin|otp|totp|[2m]fa|jwt|sid|keys?|codes?|cookies?|session|secrets?|tokens?|bearer|credentials?|recovery|seed)(?:[^a-z]|$)` +
	`|باس|كلم[ةه] (?:ال)?(?:سر|مرور)|السري|رمز|توكن|كود`)

// noteNamesSecret reports whether a note speaks of a secret, or has a word that looks like a
// password, or a link that can sign in by itself.
func noteNamesSecret(note string) bool {
	return secretWord.MatchString(note) || slices.ContainsFunc(strings.Fields(note), func(w string) bool {
		_, link, isLink := strings.Cut(w, "://")
		if !isLink {
			link = w
		}
		if _, path, _ := strings.Cut(link, "/"); pathNamesSecret(path) {
			return true
		}
		if isLink {
			return strings.ContainsAny(w, "?#@%")
		}
		return passwordLike(w) && !(strings.Contains(w, "@") && strings.Contains(w, "."))
	})
}

// passwordLike reports capital and small letters with a digit, or a digit with one of !#$%^&*.
func passwordLike(w string) bool {
	return len(w) >= 6 && strings.ContainsFunc(w, unicode.IsDigit) &&
		(strings.ContainsFunc(w, unicode.IsUpper) && strings.ContainsFunc(w, unicode.IsLower) || strings.ContainsAny(w, "!#$%^&*"))
}

// pathCode is where letters and digits take turns, as in 9f8a7b6c and not in order17.
var pathCode = regexp.MustCompile(`[A-Za-z0-9]*(?:[A-Za-z][0-9]+[A-Za-z]|[0-9][A-Za-z]+[0-9])[A-Za-z0-9]*`)

// pathNamesSecret reports whether what follows the host of an address may hold a token.
func pathNamesSecret(path string) bool {
	return strings.Contains(path, "=") || slices.ContainsFunc(strings.Split(path, "/"), func(part string) bool {
		return passwordLike(part) || hasRun(pathCode, part, 8) || len((db.TaskCredential{Note: part}).SignInSecrets()) > 0
	})
}

// privateAddress is the refusal of publicDial.
type privateAddress struct{ addr netip.Addr }

func (e *privateAddress) Error() string {
	return e.addr.String() + " is not a public address: only an admin can send requests to it"
}

// publicDial connects a member's replayed request to public addresses only and
// stores a refusal in private. The engine's own network holds its database,
// AutoAR and, in a cloud, the metadata service.
func (s *Server) publicDial(private *atomic.Pointer[privateAddress]) traffic.PinDial {
	policy, perr := sandbox.NewEgressPolicy("", nil, nil, nil)
	if perr == nil {
		policy.Never = scopeguard.Never(s.ownAddrs()...)
	}
	return func(ctx context.Context, network, target string, open traffic.DialFunc) (net.Conn, error) {
		if perr != nil {
			return nil, perr
		}
		host, port, err := net.SplitHostPort(target)
		if err != nil {
			return nil, err
		}
		addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		for _, a := range addrs {
			if !policy.AddrAllowed(a, sandbox.AnyPort) {
				no := &privateAddress{a.Unmap()}
				private.Store(no)
				return nil, no
			}
		}
		err = fmt.Errorf("%s has no address", host)
		for _, a := range addrs {
			var c net.Conn
			if c, err = open(ctx, network, net.JoinHostPort(a.Unmap().String(), port)); err == nil {
				return c, nil
			}
		}
		return nil, err
	}
}
