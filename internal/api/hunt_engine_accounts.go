package api

// The saved test accounts on the engine's pages, for the admin: in the New hunt form, and on
// the page of a hunt, where they are added to one that has already started. The pages only
// name an account. Its password goes from AutoAR to the engine.

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// huntAccountsWait is how long the page of a hunt waits for its accounts.
const huntAccountsWait = 15 * time.Second

// apiHuntEngineTestAccounts lists the saved test accounts of a program.
func apiHuntEngineTestAccounts(c *gin.Context) {
	rows, herr := huntSavedAccounts(c.Query("program"), nil)
	huntAnswer(c, http.StatusOK, gin.H{"accounts": rows}, herr)
}

// apiHuntTaskAccounts lists the saved test accounts that the hunt :id does not have yet.
func apiHuntTaskAccounts(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), huntAccountsWait)
	defer cancel()
	id := c.Param("id")
	cl, p, herr := huntTaskScope(ctx, id)
	if herr != nil || p == nil {
		huntAnswer(c, http.StatusOK, gin.H{"accounts": []gin.H{}}, herr)
		return
	}
	var has []huntCredential
	if err := cl.JSON(ctx, http.MethodGet, "/api/tasks/"+id+"/credentials", nil, &has); err != nil {
		huntAnswer(c, 0, nil, huntEngineFailure("The accounts of the hunt could not be read", err, true))
		return
	}
	there := map[string]bool{}
	for _, a := range has {
		if a.Password != "" { // without one an agent is still to register it
			there[db.HostOf(huntAccountPlace(a.Domain))+" "+strings.ToLower(a.Username)] = true
		}
	}
	rows, herr := huntSavedAccounts(p.id.Handle, func(a *db.TargetTestAccount) bool {
		return there[a.Host+" "+strings.ToLower(a.Login)]
	})
	huntAnswer(c, http.StatusOK, gin.H{"accounts": rows}, herr)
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
		herr = huntRefuse(http.StatusConflict, "AutoAR does not know the program of this hunt, so it cannot tell where the account may be used.")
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
		return nil, nil, huntRefuse(http.StatusServiceUnavailable, "The hunt engine is not set up.")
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

// huntSavedAccounts are the saved test accounts of a program that have a password, but for
// those that skip names, as an admin sees them: without it.
func huntSavedAccounts(program string, skip func(*db.TargetTestAccount) bool) ([]gin.H, *huntError) {
	list, _, err := db.ListTargetTestAccounts(db.TestAccountFilter{Program: program, Limit: 1000})
	if err != nil {
		log.Printf("[hunt-engine] list test accounts: %v", err)
		return nil, huntRefuse(http.StatusInternalServerError, "The test accounts could not be read.")
	}
	out := make([]gin.H, 0, len(list))
	for _, a := range list {
		if a.Secret == "" && !a.Locked || skip != nil && skip(a) {
			continue
		}
		out = append(out, gin.H{"id": a.ID, "host": a.Host, "login": a.Login, "role": a.Role, "note": a.Note})
	}
	return out, nil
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
