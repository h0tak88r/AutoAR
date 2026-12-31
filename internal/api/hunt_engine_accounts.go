package api

// The saved test accounts on the engine's pages, for the admin: in the New hunt form, and on
// the page of a hunt, where they are added to one that has already started. The pages only
// name an account. Its password goes from AutoAR to the engine. With them come the sign-ins
// that the program hands out (hunt_issued_accounts.go). The agents of a hunt are told which
// ones it was not given.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

const (
	huntAccountsWait     = 15 * time.Second // how long the page of a hunt waits for its accounts
	huntKnownAccountsMax = 10               // named in the text of a hunt
)

// apiHuntEngineTestAccounts lists the saved test accounts of a program, and with its platform
// what the program hands out.
func apiHuntEngineTestAccounts(c *gin.Context) {
	p, err := loadHuntProgram(c.Query("platform"), c.Query("program"))
	if err != nil { // the accounts filed under the name are there without its scope
		p = &huntProgram{id: huntProgramIDOf(c.Query("platform"), c.Query("program"))}
	}
	list, herr := p.savedAccounts()
	huntAnswer(c, http.StatusOK, gin.H{"accounts": huntAccountRows(list)}, herr)
}

// apiHuntTaskAccounts lists the saved test accounts that the hunt :id does not have yet.
func apiHuntTaskAccounts(c *gin.Context) {
	p, list, herr := huntTaskAccountsLeft(c.Request.Context(), c.Param("id"))
	rows := huntAccountRows(list)
	for i, a := range list {
		rows[i]["fits"] = p.fits(a) && !a.Locked // else it is refused
	}
	huntAnswer(c, http.StatusOK, gin.H{"accounts": rows}, herr)
}

// huntTaskAccountsLeft are the accounts for the program of the hunt id that it does not have yet.
func huntTaskAccountsLeft(ctx context.Context, id string) (*huntProgram, []*db.TargetTestAccount, *huntError) {
	ctx, cancel := context.WithTimeout(ctx, huntAccountsWait)
	defer cancel()
	cl, p, herr := huntTaskScope(ctx, id)
	if herr != nil || p == nil {
		return nil, nil, herr
	}
	var has []huntCredential
	if err := cl.JSON(ctx, http.MethodGet, "/api/tasks/"+id+"/credentials", nil, &has); err != nil {
		return nil, nil, huntEngineFailure("The accounts of the hunt could not be read", err, true)
	}
	list, herr := p.accountsLeft(has)
	return p, list, herr
}

// accountsLeft are the accounts for the program that are not among those a hunt has.
func (p *huntProgram) accountsLeft(has []huntCredential) ([]*db.TargetTestAccount, *huntError) {
	key := func(place, login string) string {
		return db.HostOf(huntAccountPlace(place)) + " " + strings.ToLower(login)
	}
	there := map[string]bool{}
	for _, a := range has {
		if a.Password != "" || strings.Contains(a.Note, huntSignInNote) { // else an agent is still to register it
			there[key(a.Domain, a.Username)] = true
		}
	}
	list, herr := p.savedAccounts()
	return slices.DeleteFunc(list, func(a *db.TargetTestAccount) bool { return there[key(a.Host, a.Login)] }), herr
}

// moreAccounts tells a new hunt which accounts for its program it was not given: login and
// host, no password.
func (p *huntProgram) moreAccounts(has []huntCredential) (out []string) {
	list, herr := p.accountsLeft(has)
	hide, err := huntAccountMask()
	if herr != nil || err != nil {
		log.Printf("[hunt-engine] accounts that %s was not given: %v %v", p.label(), herr, err)
		return nil
	}
	for _, a := range list {
		if p.fits(a) && !a.Locked {
			out = append(out, huntKnownText(accountLogin(a, hide), 100)+" on "+huntKnownText(a.Host, 100))
		}
	}
	if n := len(out) - huntKnownAccountsMax; n > 0 {
		out = append(out[:huntKnownAccountsMax], fmt.Sprintf("%d more", n))
	}
	return out
}

// accountLogin is the login of an account as the text of a hunt has it: one that is a key is
// hidden, and so is that of a set the program hands out.
func accountLogin(a *db.TargetTestAccount, hide *strings.Replacer) string {
	if a.ID < 0 {
		return "(handed out by the program)"
	}
	login := hide.Replace(a.Login)
	for _, own := range append(a.Former, a.Secret) { // also when it is too short for the mask
		if own != "" {
			login = strings.ReplaceAll(login, own, "(hidden)")
		}
	}
	login = redactHuntText(login)
	for _, w := range huntNoteTokens(login) {
		if hasRun(keyAsLogin, w, 16) {
			login = strings.ReplaceAll(login, w, "(hidden)")
		}
	}
	return login
}

// apiHuntTaskAddAccount gives the saved test account {id} to the hunt :id.
func apiHuntTaskAddAccount(c *gin.Context) {
	var in struct {
		ID int64 `json:"id"`
	}
	if err := c.ShouldBindJSON(&in); err != nil {
		huntAnswer(c, 0, nil, huntRefuse(http.StatusBadRequest, "The request is not valid."))
		return
	}
	// Not the request's context: a closed browser must not leave the audit log without it.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Request.Context()), huntAccountsWait)
	defer cancel()
	id := c.Param("id")
	cl, p, herr := huntTaskScope(ctx, id)
	if herr == nil && p == nil {
		herr = huntRefuse(http.StatusConflict, "AutoAR does not know the program of this run, so it cannot tell where the account may be used.")
	}
	var accounts []*db.TargetTestAccount
	if herr == nil {
		accounts, herr = p.testAccounts([]int64{in.ID})
	}
	if herr != nil {
		huntAnswer(c, 0, nil, herr)
		return
	}
	user, account := firstNonEmptyStr(currentUsername(c), "admin"), huntCredentials(accounts)[0]
	if err := cl.JSONAs(ctx, user, huntRoleOf(c), http.MethodPost, "/api/tasks/"+id+"/credentials", account, nil); err != nil {
		// The engine's reason helps, unless it repeats the password.
		huntAnswer(c, 0, nil, huntEngineFailure("The account was not added", err, !strings.Contains(err.Error(), account.Password)))
		return
	}
	auditActor(user, "hunt.engine.test_account", testAccountAuditTarget(accounts[0]), "hunt "+id)
	huntAnswer(c, http.StatusCreated, gin.H{"ok": true}, nil)
}

// huntTaskScope returns the program that AutoAR started the hunt id for, nil when it was
// started without one.
func huntTaskScope(ctx context.Context, id string) (*huntengine.Client, *huntProgram, *huntError) {
	number, err := strconv.ParseInt(id, 10, 64)
	if err != nil || number <= 0 {
		return nil, nil, huntRefuse(http.StatusBadRequest, "This is not the number of a hunt.")
	}
	cl, err := huntengine.NewClient()
	if err != nil {
		return nil, nil, huntRefuse(http.StatusServiceUnavailable, "The AutoAi engine is not set up.")
	}
	t, ok, err := db.GetHuntEngineTask(number)
	if err != nil {
		log.Printf("[hunt-engine] read the program of task %d: %v", number, err)
		return nil, nil, huntRefuse(http.StatusInternalServerError, "The program of the hunt could not be read.")
	}
	if !ok {
		return cl, nil, nil
	}
	var task huntEngineTask
	if err := cl.JSON(ctx, http.MethodGet, "/api/tasks/"+id, nil, &task); err != nil {
		return nil, nil, huntEngineFailure("The hunt could not be read", err, true)
	}
	if time.Unix(task.Created, 0).After(time.Unix(t.CreatedAt, 0).Add(huntCreateBudget)) {
		return cl, nil, nil // with a new database the engine counts from 1 again: this is another hunt
	}
	p, err := loadHuntProgram(t.Platform, t.Handle)
	if err != nil && !errors.Is(err, errHuntNoProgram) {
		log.Printf("[hunt-engine] read scope of %s %s: %v", t.Platform, t.Handle, err)
		return nil, nil, huntRefuse(http.StatusInternalServerError, "The program's scope could not be read.")
	}
	return cl, p, nil
}

// savedAccounts are the accounts for the program that have a password or a saved sign-in: the saved ones, what
// platforms hand out, and those saved under another name for a host in its scope.
func (p *huntProgram) savedAccounts() ([]*db.TargetTestAccount, *huntError) {
	list, _, err := db.ListTargetTestAccounts(db.TestAccountFilter{Program: p.id.Handle, Limit: 1000})
	others, _, err1 := db.ListTargetTestAccounts(db.TestAccountFilter{Newest: true, Limit: 1000})
	issued, err2 := p.issued()
	here, err3 := p.id.here()
	if err = errors.Join(err, err1, err2, err3); err != nil {
		log.Printf("[hunt-engine] list test accounts: %v", err)
		return nil, huntRefuse(http.StatusInternalServerError, "The test accounts could not be read.")
	}
	list = append(slices.DeleteFunc(list, func(a *db.TargetTestAccount) bool { return !here(a) }), issued...)
	owns := p.ownHosts(nil)
	for _, a := range others {
		if owns(a.Host) && !slices.ContainsFunc(list, func(o *db.TargetTestAccount) bool { return o.ID == a.ID }) {
			a.Note = strings.TrimSpace("Saved under " + firstNonEmptyStr(a.Program, "no program") + ". " + a.Note)
			list = append(list, a)
		}
	}
	return slices.DeleteFunc(list, func(a *db.TargetTestAccount) bool { return a.ID > 0 && a.Secret == "" && !a.Locked && a.SignIn == "" }), nil
}

// here returns a function that tells an account of the program from one of a program with the
// same handle on another platform. One saved without a platform can be of either.
func (id huntProgramID) here() (func(a *db.TargetTestAccount) bool, error) {
	names, err := id.recordPlatforms()
	return func(a *db.TargetTestAccount) bool {
		return id.Platform == "" || huntHasFold(names, accounts.Canonical(a.Platform))
	}, err
}

// huntAccountRows are accounts as an admin sees them: without the password.
func huntAccountRows(list []*db.TargetTestAccount) []gin.H {
	out := make([]gin.H, 0, len(list))
	for _, a := range list {
		signIn := a.SignIn
		if a.Locked { // sealed with another key, as its password
			signIn = ""
		}
		out = append(out, gin.H{"id": a.ID, "host": a.Host, "login": a.Login, "role": a.Role, "note": a.Note, "sign_in": signIn})
	}
	return out
}

// huntAccountPlace is where an account was made, as an agent wrote it: the first of
// "app.example.com, api.example.com".
func huntAccountPlace(domain string) string {
	at := strings.FieldsFunc(domain, func(r rune) bool { return unicode.IsSpace(r) || r == ',' || r == ';' })
	if len(at) == 0 {
		return ""
	}
	return at[0]
}

func huntAnswer(c *gin.Context, status int, body gin.H, herr *huntError) {
	if herr != nil {
		status, body = herr.Status, gin.H{"error": herr.Message}
	}
	c.JSON(status, body)
}
