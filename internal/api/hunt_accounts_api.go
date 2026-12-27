package api

// REST side of the test accounts (internal/db/hunt_accounts.go), for the page Test
// accounts. Members see the list too: it never holds a password, and what may hold one in
// a note is left out for them. Only an admin adds, deletes and reveals; reveal is by id
// and audited, and the audit log never holds the value.

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// testAccountListed is a row of the page.
type testAccountListed struct {
	testAccountRow
	CreatedAt int64  `json:"created_at"`
	MadeBy    string `json:"made_by,omitempty"` // "Hunt 7", or who added it
	Hunt      int64  `json:"hunt,omitempty"`    // that hunt, while it is there to open
	// What a member does not get to see
	NoteHidden     bool `json:"note_hidden,omitempty"`
	LoginURLHidden bool `json:"login_url_hidden,omitempty"`
}

// GET /api/test-accounts?program=&target=&role=&limit=&offset= — newest first, with the
// password left out (has_password only).
func apiListHuntAccounts(c *gin.Context) {
	limit, _ := strconv.Atoi(c.Query("limit"))
	offset, _ := strconv.Atoi(c.Query("offset"))
	rows, total, err := db.ListTargetTestAccounts(db.TestAccountFilter{
		Program: c.Query("program"), Target: c.Query("target"), Role: c.Query("role"), Newest: true, Limit: limit, Offset: offset,
	})
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	signIns, err := testSignInRows(rows)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "The saved sign-ins could not be read."})
		return
	}
	out := make([]testAccountListed, 0, len(rows))
	byHunt := false
	for _, a := range rows {
		name, hunt := testAccountMaker(a)
		byHunt = byHunt || hunt > 0
		row := testAccountListed{testAccountRow: redactTestAccount(a), CreatedAt: a.Created, MadeBy: name, Hunt: hunt}
		row.SignIns = signIns[a.ID]
		out = append(out, row)
	}
	if byHunt {
		// The engine counts from 1 again with a new database: a hunt that began after the
		// account is another one with the same number.
		began := huntsThere(c.Request.Context())
		for i := range out {
			if at, there := began[out[i].Hunt]; !there || at > out[i].CreatedAt {
				out[i].Hunt = 0
			}
		}
	}
	if !requestIsAdmin(c) {
		mask, err := huntAccountMask()
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "The test accounts could not be read."})
			return
		}
		for i, a := range rows {
			out[i].hideSecrets(a, mask)
		}
	}
	c.JSON(http.StatusOK, gin.H{"rows": out, "total": total})
}

// testAccountMaker is who added an account, and the number of the hunt when it was one.
func testAccountMaker(a *db.TargetTestAccount) (name string, hunt int64) {
	if n, ok := strings.CutPrefix(a.Session, "hunt "); ok && a.Source == huntCoverageSource {
		if hunt, err := strconv.ParseInt(n, 10, 64); err == nil && hunt > 0 {
			return "Hunt " + n, hunt
		}
	}
	if a.Agent == "" && a.Source == "mcp" {
		return "MCP", 0
	}
	return a.Agent, 0
}

// huntsThere is when each hunt that the engine has was created, by number. Without an
// answer it is empty.
func huntsThere(ctx context.Context) map[int64]int64 {
	out := map[int64]int64{}
	for _, t := range huntEngineTasks(ctx) {
		if id, err := strconv.ParseInt(t.ID, 10, 64); err == nil {
			out[id] = t.Created
		}
	}
	return out
}

// hideSecrets takes out of the row of the account a what may hold a password or a token,
// before a member gets it. Rather a harmless note too many than one with a password.
func (r *testAccountListed) hideSecrets(a *db.TargetTestAccount, mask *strings.Replacer) {
	known := func(s string) string {
		s = mask.Replace(s)
		for _, own := range append(a.Former, a.Secret) { // also when it is too short for the mask
			if own != "" {
				s = strings.ReplaceAll(s, own, "(hidden)")
			}
		}
		return redactHuntText(s)
	}
	r.Login = known(r.Login)
	for _, w := range huntNoteTokens(r.Login) {
		if hasRun(keyAsLogin, w, 16) {
			r.Login = strings.ReplaceAll(r.Login, w, "(hidden)")
		}
	}
	if r.Note != "" && (a.Locked || known(r.Note) != r.Note || len(huntNoteTokens(r.Note)) > 0 || noteNamesSecret(r.Note)) {
		r.Note, r.NoteHidden = "", true
	}
	if r.LoginURL == "" {
		return
	}
	u, err := url.Parse(r.LoginURL)
	if err == nil {
		u.Path, _, _ = strings.Cut(u.Path, ";") // as in /login;jsessionid=...
	}
	if err != nil || u.Host == "" || a.Locked || known(u.Path) != u.Path || strings.Contains(u.Path, "?") || pathNamesSecret(u.Path) {
		r.LoginURL, r.LoginURLHidden = "", true
		return
	}
	r.LoginURL = bareURL(u)
}

// bareURL is an address without what can sign in by itself: user, query and fragment.
func bareURL(u *url.URL) string {
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
}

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
// password, or a link that can sign in by itself. The engine has a copy of this, of what it
// uses and of keyAsLogin for the page of a hunt (artex/server/autoar_members.go).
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
		return passwordLike(part) || hasRun(pathCode, part, 8) || len(huntNoteTokens(part)) > 0
	})
}

// POST /api/test-accounts {host, login, secret, role, login_url, note,
// program, platform} — store an account, or update the one with the same login
// on the same host.
func apiSaveHuntAccount(c *gin.Context) {
	var body struct {
		Host     string `json:"host"`
		Login    string `json:"login"`
		Secret   string `json:"secret"`
		Role     string `json:"role"`
		LoginURL string `json:"login_url"`
		Note     string `json:"note"`
		Program  string `json:"program"`
		Platform string `json:"platform"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON body"})
		return
	}
	in := db.TargetTestAccount{
		Host: body.Host, Login: body.Login, Secret: body.Secret, Role: body.Role, LoginURL: body.LoginURL,
		Note: body.Note, Program: body.Program, Platform: body.Platform, Source: "ui",
		Agent: c.GetString("auth_sub"),
	}
	if strings.TrimSpace(in.Program) == "" {
		host := db.HostOf(in.Host)
		if host == "" {
			host = db.HostOf(in.LoginURL)
		}
		if host != "" {
			if hp := resolveHostProgramCached(host); hp.Program != "" {
				in.Program, in.Platform = hp.Program, hp.Platform
			}
		}
	}
	id, created, err := db.SaveTargetTestAccount(in)
	if err != nil {
		why := err.Error()
		if errors.Is(err, db.ErrTestAccountHost) { // the form calls it Site
			why = "This is not a site. Write it like app.example.com."
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": why})
		return
	}
	a, err := db.GetTargetTestAccount(id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	action := "test_account.update"
	if created {
		action = "test_account.add"
	}
	audit(c, action, testAccountAuditTarget(a), "via UI") // never the password
	c.JSON(http.StatusOK, gin.H{"id": id, "created": created, "row": redactTestAccount(a)})
}

func huntAccountID(c *gin.Context) (*db.TargetTestAccount, bool) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return nil, false
	}
	a, err := db.GetTargetTestAccount(id)
	if errors.Is(err, db.ErrTestAccountNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "test account not found"})
		return nil, false
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return nil, false
	}
	return a, true
}

// GET /api/test-accounts/:id/reveal — login and password of one row, and the passwords that
// hunts replaced; audited.
func apiRevealHuntAccount(c *gin.Context) {
	a, ok := huntAccountID(c)
	if !ok {
		return
	}
	if a.Locked {
		c.JSON(http.StatusConflict, gin.H{"error": db.ErrTestAccountLocked.Error()})
		return
	}
	audit(c, "test_account.reveal", testAccountAuditTarget(a), "fields: login,secret")
	c.JSON(http.StatusOK, gin.H{"id": a.ID, "host": a.Host, "role": a.Role, "login": a.Login, "secret": a.Secret, "former_secrets": a.Former, "login_url": a.LoginURL})
}

// DELETE /api/test-accounts/:id — audited.
func apiDeleteHuntAccount(c *gin.Context) {
	a, ok := huntAccountID(c)
	if !ok {
		return
	}
	if err := db.DeleteTargetTestAccount(a.ID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audit(c, "test_account.delete", testAccountAuditTarget(a), "via UI")
	c.JSON(http.StatusOK, gin.H{"deleted": a.ID})
}
