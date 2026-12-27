package api

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// The saved sign-ins of test accounts (internal/db/hunt_signins.go). The engine makes, checks
// and uses them (artex/server/autoar_signin.go); here they are kept, sealed. Nothing here
// writes a value into a log, an error or an answer to a person.

const (
	huntSignInBody = 2 << 20
	// huntSignInNote stands in the note of an account that a hunt gets. The engine knows the
	// words (agent/autoar_creds.go).
	huntSignInNote = "Its sign-in is saved: open it with saved_sign_in, and do not register the account."
)

// signInSealName binds a sealed sign-in to its account and site.
func signInSealName(account int64, site string) string {
	return fmt.Sprintf("target_test_sessions/%d/%s", account, site)
}

// savedSignIn is what AutoAR reads of a sign-in. The rest is the engine's.
type savedSignIn struct {
	Marker  string   `json:"marker"`  // what the page shows when it is signed in
	Secrets []string `json:"secrets"` // the values in it that sign in
}

func openSignIn(keys huntengine.Config, s db.TestSignIn) (text string, in savedSignIn, err error) {
	text, err = keys.Open(signInSealName(s.Account, s.Site), s.Sealed)
	if err == nil {
		err = json.Unmarshal([]byte(text), &in)
	}
	return text, in, err
}

type huntAccountAt struct {
	Host  string `json:"host"`
	Login string `json:"login"`
}

// account is the saved account that a hunt knows by its place and login, nil when there is none.
func (a huntAccountAt) account() (*db.TargetTestAccount, error) {
	row, err := db.TestAccountOf(huntAccountPlace(a.Host), a.Login)
	if errors.Is(err, db.ErrTestAccountNotFound) {
		return nil, nil
	}
	return row, err
}

type huntSignInAsk struct {
	huntAccountAt
	Accounts []huntAccountAt `json:"accounts"` // list
	Task     int64           `json:"task"`
	Site     string          `json:"site"`
	By       string          `json:"by"`       // save: the person, or empty for an agent
	SignIn   json.RawMessage `json:"sign_in"`  // save, and checked when it was renewed
	SavedAt  int64           `json:"saved_at"` // checked: the one that was opened
	Works    bool            `json:"works"`    // checked
}

// huntSignIns answers the engine: list, open, save or checked.
func huntSignIns(c *gin.Context) {
	var in huntSignInAsk
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, huntSignInBody)
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "The request is not valid, or the sign-in is too large."})
		return
	}
	c.Header("Cache-Control", "no-store")
	keys, err := huntengine.Keys()
	var out gin.H
	var herr *huntError
	if err == nil {
		switch c.Param("do") {
		case "list":
			out, err = listSignIns(in)
		case "save":
			out, herr, err = saveSignIn(keys, in)
		case "open", "checked":
			out, herr, err = useSignIn(keys, in, c.Param("do"))
		default:
			herr = huntRefuse(http.StatusNotFound, "There is no such request.")
		}
	}
	if err != nil {
		log.Printf("[sign-ins] %s: %v", c.Param("do"), err)
		herr = huntRefuse(http.StatusInternalServerError, "AutoAR could not read or save the sign-in.")
	}
	if herr != nil {
		c.JSON(herr.Status, gin.H{"error": herr.Message})
		return
	}
	c.PureJSON(http.StatusOK, out)
}

// listSignIns are the sign-ins that the accounts of a hunt have, without what is in them.
func listSignIns(in huntSignInAsk) (gin.H, error) {
	byID, ids := map[int64]huntAccountAt{}, []int64{}
	for _, a := range in.Accounts {
		row, err := a.account()
		if err != nil {
			return nil, err
		}
		if row != nil {
			byID[row.ID] = a
			ids = append(ids, row.ID)
		}
	}
	out := []gin.H{}
	if len(ids) == 0 {
		return gin.H{"sign_ins": out}, nil
	}
	list, err := db.TestSignIns(ids...)
	for _, s := range list {
		a := byID[s.Account]
		out = append(out, gin.H{"host": a.Host, "login": a.Login, "site": s.Site, "state": s.State, "saved_at": s.SavedAt, "checked_at": s.CheckedAt})
	}
	return gin.H{"sign_ins": out}, err
}

// useSignIn opens a sign-in for the engine, or notes how its check went.
func useSignIn(keys huntengine.Config, in huntSignInAsk, do string) (gin.H, *huntError, error) {
	a, err := in.account()
	if err != nil {
		return nil, nil, err
	}
	var s db.TestSignIn
	if a != nil {
		list, err := db.TestSignIns(a.ID)
		if err != nil {
			return nil, nil, err
		}
		for _, one := range list {
			if one.Site == in.Site {
				s = one
			}
		}
	}
	if s.Site == "" {
		return nil, huntRefuse(http.StatusNotFound, "This account has no saved sign-in for %s.", clipRunes(in.Site, 100)), nil
	}
	detail := huntCoverageSession(in.Task) + ", " + s.Site
	if do == "open" {
		text, _, err := openSignIn(keys, s)
		if err != nil {
			s.State, s.Sealed = db.SignInExpired, ""
			return nil, huntRefuse(http.StatusConflict, "The saved sign-in does not open any more, so it has to be saved again."), db.CheckedTestSignIn(s, time.Now())
		}
		auditActor(huntAuditActor, "test_account.sign_in.open", testAccountAuditTarget(a), detail)
		return gin.H{"sign_in": json.RawMessage(text), "state": s.State, "saved_at": s.SavedAt}, nil, nil
	}
	if s.SavedAt != in.SavedAt {
		return gin.H{"ok": true}, nil, nil // saved again in the meantime
	}
	before := s.State
	s.State, s.Sealed = db.SignInExpired, ""
	if in.Works {
		s.State = db.SignInWorks
		if len(in.SignIn) > 0 {
			if s.Sealed, err = keys.Seal(signInSealName(s.Account, s.Site), string(in.SignIn)); err != nil {
				return nil, nil, err
			}
		}
	}
	if s.State != before {
		auditActor(huntAuditActor, "test_account.sign_in."+s.State, testAccountAuditTarget(a), detail)
	}
	return gin.H{"ok": true}, nil, db.CheckedTestSignIn(s, time.Now())
}

// saveSignIn keeps a sign-in. An account that AutoAR does not have yet is made, without a
// password.
func saveSignIn(keys huntengine.Config, in huntSignInAsk) (gin.H, *huntError, error) {
	var now savedSignIn
	site := browserHost(in.Site)
	if json.Unmarshal(in.SignIn, &now) != nil || strings.TrimSpace(now.Marker) == "" || site == "" {
		return nil, huntRefuse(http.StatusBadRequest, "The request is not valid."), nil
	}
	a, err := in.account()
	if err != nil {
		return nil, nil, err
	}
	all, err := db.TestSignIns()
	if err != nil {
		return nil, nil, err
	}
	for _, s := range all {
		if s.Site != site || a != nil && s.Account == a.ID {
			continue
		}
		if _, other, err := openSignIn(keys, s); err == nil && strings.EqualFold(other.Marker, now.Marker) {
			return nil, huntRefuse(http.StatusConflict, "Another account is already known by this text. Name one that only this account shows, such as its e-mail address."), nil
		}
	}
	session := huntCoverageSession(in.Task)
	if a == nil {
		row := db.TargetTestAccount{Host: huntAccountPlace(in.Host), Login: in.Login, Source: huntCoverageSource, Agent: "AutoAR Hunt", Session: session}
		if err := row.Clean(); err != nil {
			return nil, huntRefuse(http.StatusBadRequest, "The account cannot be saved: %v.", err), nil
		}
		t, ok, err := db.GetHuntEngineTask(in.Task)
		if err != nil {
			return nil, nil, err
		}
		if row.Platform, row.Program = t.Platform, t.Handle; !ok {
			m := resolveHostProgramCached(row.Host)
			row.Platform, row.Program = m.Platform, m.Program
		}
		id, _, err := db.SaveTargetTestAccount(row)
		if err != nil {
			return nil, nil, err
		}
		if a, err = db.GetTargetTestAccount(id); err != nil {
			return nil, nil, err
		}
		auditActor(cmp.Or(in.By, huntAuditActor), "test_account.add", testAccountAuditTarget(a), session)
	}
	sealed, err := keys.Seal(signInSealName(a.ID, site), string(in.SignIn))
	if err != nil {
		return nil, nil, err
	}
	by := cmp.Or(clipRunes(in.By, 200), "Hunt "+strings.TrimPrefix(session, "hunt "))
	if err := db.SaveTestSignIn(db.TestSignIn{Account: a.ID, Site: site, Sealed: sealed, SavedBy: by}, time.Now()); err != nil {
		return nil, nil, err
	}
	auditActor(cmp.Or(in.By, huntAuditActor), "test_account.sign_in.save", testAccountAuditTarget(a), session+", "+site)
	return gin.H{"ok": true}, nil, nil
}

// savedSignInSecrets are the values of every saved sign-in, which no member may read.
func savedSignInSecrets(keys huntengine.Config) (out []string, err error) {
	list, err := db.TestSignIns()
	for _, s := range list {
		if _, in, err := openSignIn(keys, s); err == nil {
			out = append(out, in.Secrets...)
		}
	}
	return out, err
}

// ── New hunts ────────────────────────────────────────────────────────────────

// signedInAccounts are the accounts with a saved sign-in that a new hunt on the program gets
// when nobody has chosen any.
func (p *huntProgram) signedInAccounts() (ids []int64, herr *huntError) {
	list, herr := p.savedAccounts()
	for _, a := range list {
		if a.SignIn != "" && !a.Locked && p.fits(a) && len(ids) < huntAccountsMax {
			ids = append(ids, a.ID)
		}
	}
	return ids, herr
}

// signInsSaid tells who starts a hunt as whom it is signed in, and whose sign-in has expired.
func signInsSaid(accounts []*db.TargetTestAccount) string {
	var works, expired []string
	for _, a := range accounts {
		switch a.SignIn {
		case db.SignInWorks:
			works = append(works, clipRunes(a.Login, 100))
		case db.SignInExpired:
			expired = append(expired, clipRunes(a.Login, 100))
		}
	}
	var said []string
	if len(works) > 0 {
		said = append(said, "It starts signed in as "+strings.Join(works, ", ")+".")
	}
	if len(expired) > 0 {
		said = append(said, "The saved sign-in has expired for "+strings.Join(expired, ", ")+": the hunt tries the password once, then asks you.")
	}
	return strings.Join(said, " ")
}

// ── For the page Test accounts and MCP ───────────────────────────────────────

// testSignInRow is a saved sign-in as a person sees it.
type testSignInRow struct {
	Site      string `json:"site"`
	State     string `json:"state"` // ok or expired, at the last check
	SavedBy   string `json:"saved_by"`
	SavedAt   int64  `json:"saved_at"`
	CheckedAt int64  `json:"checked_at"`
}

// testSignInRows are the saved sign-ins of the accounts, by account.
func testSignInRows(accounts []*db.TargetTestAccount) (map[int64][]testSignInRow, error) {
	var ids []int64
	for _, a := range accounts {
		if a.SignIn != "" {
			ids = append(ids, a.ID)
		}
	}
	out := map[int64][]testSignInRow{}
	if len(ids) == 0 {
		return out, nil
	}
	list, err := db.TestSignIns(ids...)
	for _, s := range list {
		out[s.Account] = append(out[s.Account], testSignInRow{Site: s.Site, State: s.State, SavedBy: s.SavedBy, SavedAt: s.SavedAt / 1_000_000, CheckedAt: s.CheckedAt})
	}
	return out, err
}

// forgetSignIn removes the saved sign-in of an account at a site. The account stays, and so
// does the session on the site.
func forgetSignIn(a *db.TargetTestAccount, site string) error {
	rows, err := testSignInRows([]*db.TargetTestAccount{a})
	if err != nil {
		return err
	}
	for _, s := range rows[a.ID] {
		if s.Site == site {
			return db.DropTestSignIn(a.ID, site)
		}
	}
	return errNoSignIn
}

var errNoSignIn = errors.New("this account has no saved sign-in for this site")

// DELETE /api/test-accounts/:id/sign-ins/:site, audited.
func apiForgetSignIn(c *gin.Context) {
	a, ok := huntAccountID(c)
	if !ok {
		return
	}
	switch err := forgetSignIn(a, c.Param("site")); {
	case errors.Is(err, errNoSignIn):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case err != nil:
		log.Printf("[sign-ins] remove: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "The sign-in could not be removed."})
	default:
		audit(c, "test_account.sign_in.delete", testAccountAuditTarget(a), c.Param("site"))
		c.JSON(http.StatusOK, gin.H{"ok": true})
	}
}
