package api

// Hand-entered program test credentials.
//
// The Credentials Manager was built around platforms that hand credentials out
// through an API: YesWeHack serves /user/credentials, HackerOne assigns pools
// over its webapp GraphQL, and a sweep claims from both. bugbounty.sa has no
// such API — no documented credential endpoint, and nothing here guesses one —
// so for it (and for any program that mails credentials, or grants them in a
// comment) the operator types them in.
//
// The row written is the SAME program_credentials row the claim path writes, so
// list, reveal, delete, the Programs-page credentials column and the MCP tools
// all work on it unchanged, and a reveal is audited the same way. Admin-only,
// like the whole /api/credentials prefix.

import (
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// manualCredPoolPrefix marks a pool id as hand-entered rather than claimed
// from a platform, so the two can never collide on the
// (platform, program, account, pool) key.
const manualCredPoolPrefix = "manual:"

// manualCredPool is the name of a set that was entered without one.
const manualCredPool = "entered by hand"

// manualCredentialInput is one hand-entered credential set.
type manualCredentialInput struct {
	Platform     string `json:"platform"`
	ProgramSlug  string `json:"program_slug"`
	ProgramTitle string `json:"program_title"`
	// AccountID ties the row to one of the operator's platform accounts, so
	// "which of my accounts holds creds where" still answers correctly. 0 is
	// allowed: a credential the program gave out of band belongs to no account.
	AccountID int64  `json:"account_id"`
	PoolName  string `json:"pool_name"`
	Login     string `json:"login"`
	Secret    string `json:"secret"`
	Note      string `json:"note"`
}

// upsertManualCredential validates the input and writes the row. Returns the
// row id and the label the row was filed under.
func upsertManualCredential(in manualCredentialInput) (int64, string, error) {
	platform := accounts.Canonical(in.Platform)
	slug := strings.TrimSpace(in.ProgramSlug)
	if platform == "" {
		return 0, "", errBadRequest("platform is required (h1, bc, it, ywh, sa, bizone, …)")
	}
	if !validProgramRef(platform, slug) {
		return 0, "", errBadRequest("program_slug is required and must be a program handle (letters, digits, '.', '-', '_')")
	}
	if strings.TrimSpace(in.Login) == "" && strings.TrimSpace(in.Secret) == "" {
		return 0, "", errBadRequest("enter a login, a secret or both")
	}

	// Filing under an account is optional, but a given id must exist: a typo'd
	// id would otherwise silently create a row attributed to nothing.
	label := ""
	if in.AccountID > 0 {
		found := false
		for _, a := range accounts.For(platform) {
			if a.ID == in.AccountID {
				label, found = credAccountLabel(a), true
				break
			}
		}
		if !found {
			return 0, "", errBadRequest("no enabled " + platform + " account with that id; see Settings ▸ Platforms, or omit account_id")
		}
	}

	poolName := strings.TrimSpace(in.PoolName)
	if poolName == "" {
		poolName = manualCredPool
	}
	// The pool id keys the upsert, so the same named pool is edited rather
	// than duplicated on a re-post.
	poolID := manualCredPoolPrefix + strings.ToLower(strings.Join(strings.Fields(poolName), "-"))

	id, err := db.UpsertProgramCredential(db.ProgramCredential{
		Platform:     platform,
		ProgramSlug:  slug,
		ProgramTitle: strings.TrimSpace(in.ProgramTitle),
		AccountID:    in.AccountID,
		AccountLabel: label,
		PoolID:       poolID,
		PoolName:     poolName,
		Status:       db.CredStatusClaimed,
		Login:        strings.TrimSpace(in.Login),
		Secret:       in.Secret, // a password may legitimately end in a space
		// RawJSON is the reveal-only free-text slot; the note goes there
		// rather than into last_error, which the UI renders as a failure.
		RawJSON:   strings.TrimSpace(in.Note),
		ClaimedAt: time.Now().UTC().Unix(),
	})
	if err != nil {
		return 0, "", err
	}
	return id, label, nil
}

// POST /api/credentials/manual — store or update a hand-entered credential set.
func apiUpsertManualCredential(c *gin.Context) {
	var in manualCredentialInput
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	id, label, err := upsertManualCredential(in)
	if err != nil {
		if br, ok := err.(badRequestError); ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": br.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	// Field NAMES in the audit log, never the values — same rule as reveal.
	audit(c, "credentials.manual.set", accounts.Canonical(in.Platform)+"/"+strings.TrimSpace(in.ProgramSlug)+"/"+label, "fields: login,secret")
	resp := gin.H{"ok": true, "id": id}
	if row, e := db.GetProgramCredential(id); e == nil {
		resp["credential"] = redactCred(*row)
	}
	c.JSON(http.StatusOK, resp)
}

// badRequestError marks a validation failure so both the HTTP handler and the
// MCP tool can report it as the operator's mistake rather than a server fault.
type badRequestError struct{ msg string }

func (e badRequestError) Error() string { return e.msg }

func errBadRequest(msg string) error { return badRequestError{msg} }
