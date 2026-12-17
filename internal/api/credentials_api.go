package api

// HTTP surface for the Credentials manager. Admin-only (secrets); members are
// blocked from the whole /api/credentials prefix by memberAdminOnlyPath. The list
// endpoint never returns login/secret — only has_secret — and the actual values
// come solely from the explicit, audited reveal endpoint.

import (
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// claimOutcome is the truthful result of a claim/re-sync for one program+account,
// derived from the rows the probe just wrote. It exists because a claim can 200
// while obtaining nothing (inquiry needs an email, session expired, rate-limited,
// or the pools are alias/pending) — the UI must say which, not a blanket "Synced".
type claimOutcome struct {
	Claimed      int    `json:"claimed"`
	Available    int    `json:"available"`
	Errors       int    `json:"errors"`
	NeedsEmail   bool   `json:"needs_email"`
	SessionIssue bool   `json:"session_issue"`
	RateLimited  bool   `json:"rate_limited"`
	Level        string `json:"level"` // success | info | warning | error (drives the toast)
	Message      string `json:"message"`
}

// summarizeClaim reads the rows for one (platform, program, account) after a
// probe and turns them into a human outcome + level.
func summarizeClaim(platform, slug string, accountID int64) claimOutcome {
	var o claimOutcome
	rows, _ := db.ListProgramCredentials(platform)
	for i := range rows {
		r := rows[i]
		if r.ProgramSlug != slug || r.AccountID != accountID {
			continue
		}
		switch r.Status {
		case db.CredStatusClaimed:
			o.Claimed++
		case db.CredStatusError:
			o.Errors++
		default:
			o.Available++
		}
		le := strings.ToLower(r.LastError)
		if strings.Contains(le, "cred email") {
			o.NeedsEmail = true
		}
		if strings.Contains(le, "session invalid") || strings.Contains(le, "token expired") {
			o.SessionIssue = true
		}
		if strings.Contains(le, "429") {
			o.RateLimited = true
		}
	}
	switch {
	case o.Claimed > 0:
		o.Level = "success"
		o.Message = fmt.Sprintf("Claimed %d credential set(s) for this program.", o.Claimed)
	case o.SessionIssue:
		o.Level = "error"
		o.Message = "Session expired — re-paste this account's H1 web session in Settings ▸ HackerOne web sessions, then claim again."
	case o.RateLimited:
		o.Level = "warning"
		o.Message = "HackerOne rate-limited the request (429) — wait a minute and claim again."
	case o.NeedsEmail:
		o.Level = "info"
		o.Message = "This program grants credentials via an inquiry. Set a cred email on this account's H1 session (Settings ▸ HackerOne web sessions), then claim again to submit it."
	case o.Available > 0:
		o.Level = "info"
		o.Message = "No login/password to claim yet — the pool(s) are pending, alias-based, or awaiting provisioning. They'll appear here once granted."
	case o.Errors > 0:
		o.Level = "error"
		o.Message = "Claim failed for this program — see the row's error."
	default:
		o.Level = "info"
		o.Message = "No credentials are available to claim for this program right now."
	}
	return o
}

// credRow is the secret-free shape returned by the list endpoint.
type credRow struct {
	ID            int64  `json:"id"`
	Platform      string `json:"platform"`
	ProgramSlug   string `json:"program_slug"`
	ProgramTitle  string `json:"program_title"`
	AccountID     int64  `json:"account_id"`
	AccountLabel  string `json:"account_label"`
	PoolID        string `json:"pool_id"`
	PoolName      string `json:"pool_name"`
	Status        string `json:"status"`
	HasSecret     bool   `json:"has_secret"`
	LastError     string `json:"last_error,omitempty"`
	ClaimedAt     int64  `json:"claimed_at,omitempty"`
	LastAttemptAt int64  `json:"last_attempt_at,omitempty"`
	RevokedAt     int64  `json:"revoked_at,omitempty"`
}

func redactCred(pc db.ProgramCredential) credRow {
	return credRow{
		ID: pc.ID, Platform: pc.Platform, ProgramSlug: pc.ProgramSlug, ProgramTitle: pc.ProgramTitle,
		AccountID: pc.AccountID, AccountLabel: pc.AccountLabel, PoolID: pc.PoolID, PoolName: pc.PoolName,
		Status: pc.Status, HasSecret: pc.Login != "" || pc.Secret != "",
		LastError: pc.LastError, ClaimedAt: pc.ClaimedAt, LastAttemptAt: pc.LastAttemptAt, RevokedAt: pc.RevokedAt,
	}
}

func ywhAccountByID(id int64) (accounts.Account, bool) {
	for _, a := range accounts.For("ywh") {
		if a.ID == id {
			return a, true
		}
	}
	return accounts.Account{}, false
}

func h1AccountByID(id int64) (accounts.Account, bool) {
	for _, a := range accounts.For("h1") {
		if a.ID == id {
			return a, true
		}
	}
	return accounts.Account{}, false
}

// GET /api/credentials?platform= — secret-free rows + the watch (opt-in) toggles.
func apiListCredentials(c *gin.Context) {
	platform := strings.TrimSpace(c.Query("platform"))
	rows, err := db.ListProgramCredentials(platform)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	out := make([]credRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, redactCred(r))
	}
	watches, _ := db.ListCredentialWatches()
	scanMu := func() bool { credScanMu.Lock(); defer credScanMu.Unlock(); return credScanRunning }()
	c.JSON(http.StatusOK, gin.H{"credentials": out, "watches": watches, "scanning": scanMu})
}

// POST /api/credentials/scan — kick off a background full discovery scan.
func apiCredentialsScan(c *gin.Context) {
	if len(accounts.For("ywh")) == 0 && !anyH1Session() {
		c.JSON(http.StatusBadRequest, gin.H{"error": "no YesWeHack accounts or HackerOne web sessions configured — add one first"})
		return
	}
	started := runCredentialScanAsync()
	audit(c, "credentials.scan", "ywh", "")
	c.JSON(http.StatusOK, gin.H{"started": started, "already_running": !started})
}

// POST /api/credentials/watch {platform, program_slug, auto_claim}
func apiSetCredentialWatch(c *gin.Context) {
	var body struct {
		Platform    string `json:"platform"`
		ProgramSlug string `json:"program_slug"`
		AutoClaim   bool   `json:"auto_claim"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	body.Platform = strings.TrimSpace(body.Platform)
	body.ProgramSlug = strings.TrimSpace(body.ProgramSlug)
	if body.Platform == "" {
		body.Platform = "ywh"
	}
	if body.ProgramSlug == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "program_slug required"})
		return
	}
	if err := db.SetCredentialWatch(body.Platform, body.ProgramSlug, body.AutoClaim); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audit(c, "credentials.watch", body.Platform+"/"+body.ProgramSlug, strconv.FormatBool(body.AutoClaim))
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// POST /api/credentials/claim {id} — claim/refresh one row's program now, using
// the row's own account (reuses the sweep's probe+claim for that program).
func apiClaimCredentialNow(c *gin.Context) {
	var body struct {
		ID int64 `json:"id"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.ID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "id required"})
		return
	}
	row, err := db.GetProgramCredential(body.ID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "credential not found"})
		return
	}
	switch row.Platform {
	case "ywh":
		acct, ok := ywhAccountByID(row.AccountID)
		if !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": "the account that owns this row no longer exists"})
			return
		}
		token, ok := ywhAccountToken(acct)
		if !ok {
			c.JSON(http.StatusBadGateway, gin.H{"error": "could not authenticate that account to YesWeHack (check its token/credentials)"})
			return
		}
		// YWH credentials are user-scoped (/user/credentials) — "re-sync" refreshes
		// this account's whole set, which includes this program.
		ywhSyncUserCredentials(acct, token)
		audit(c, "credentials.claim", row.Platform+"/"+row.ProgramSlug, credAccountLabel(acct))
	case "h1":
		acct, ok := h1AccountByID(row.AccountID)
		if !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": "the account that owns this row no longer exists"})
			return
		}
		sess, se := db.GetH1WebSession(acct.ID)
		if se != nil || sess == nil || strings.TrimSpace(sess.SessionCookie) == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "set an H1 web session for this account first (Settings → HackerOne web sessions)"})
			return
		}
		label := credAccountLabel(acct)
		if u, ue := h1CurrentUsername(sess); ue == nil && strings.TrimSpace(u) != "" {
			label = u
		}
		// Reads already-assigned sets (no mutation); submits an inquiry only when a
		// cred email is set on the session. Replaces the program-level marker with
		// per-scope rows.
		credentialProbeH1Program(acct, sess, row.ProgramSlug, row.ProgramTitle, true, label, nil)
		audit(c, "credentials.claim", row.Platform+"/"+row.ProgramSlug, label)
	case "sa":
		// bugbounty.sa publishes no credential API to re-claim from, so there
		// is nothing to refresh: the row was typed in, and editing it is how
		// it changes.
		c.JSON(http.StatusBadRequest, gin.H{"error": "bugbounty.sa has no credential API to claim from — edit this credential by hand (Credentials ▸ this row) instead"})
		return
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported platform: " + row.Platform})
		return
	}
	// Report the truthful outcome (the probe may have claimed nothing — inquiry
	// needs an email, session expired, 429, or alias/pending pools). The marker row
	// (body.ID) is often deleted once real per-scope rows exist, so the summary is
	// derived from the program's rows, not from a single lookup.
	outcome := summarizeClaim(row.Platform, row.ProgramSlug, row.AccountID)
	resp := gin.H{"ok": true, "outcome": outcome}
	if updated, e := db.GetProgramCredential(body.ID); e == nil {
		resp["credential"] = redactCred(*updated)
	}
	c.JSON(http.StatusOK, resp)
}

// GET /api/credentials/reveal?id=N — the one endpoint that returns the secret.
func apiRevealCredential(c *gin.Context) {
	id, err := strconv.ParseInt(strings.TrimSpace(c.Query("id")), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return
	}
	row, err := db.GetProgramCredential(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "credential not found"})
		return
	}
	// Name/field names only in the audit log — never the values.
	audit(c, "credentials.reveal", row.Platform+"/"+row.ProgramSlug+"/"+row.AccountLabel, "fields: login,secret")
	c.JSON(http.StatusOK, gin.H{
		"id": row.ID, "platform": row.Platform, "program_slug": row.ProgramSlug,
		"account_label": row.AccountLabel, "pool_id": row.PoolID,
		"login": row.Login, "secret": row.Secret, "raw_json": row.RawJSON,
	})
}

// GET /api/credentials/h1-sessions — H1 accounts with their web-session status
// (secret-free: has_session bool, never the cookie/csrf values).
func apiListH1Sessions(c *gin.Context) {
	stored := map[int64]db.H1WebSession{}
	if rows, err := db.ListH1WebSessions(); err == nil {
		for _, s := range rows {
			stored[s.AccountID] = s
		}
	}
	type h1SessRow struct {
		AccountID    int64  `json:"account_id"`
		AccountLabel string `json:"account_label"`
		Username     string `json:"username"`
		HasSession   bool   `json:"has_session"`
		CredEmail    string `json:"cred_email"`
		// The address actually used for inquiry claims, and whether it came from
		// the account rather than a per-session override.
		EffectiveCredEmail string `json:"effective_cred_email"`
		CredEmailInherited bool   `json:"cred_email_inherited"`
		Status             string `json:"status"`
		UpdatedAt          int64  `json:"updated_at"`
	}
	var out []h1SessRow
	for _, a := range accounts.For("h1") {
		s := stored[a.ID]
		eff := h1CredEmail(a, &s)
		out = append(out, h1SessRow{
			AccountID: a.ID, AccountLabel: credAccountLabel(a), Username: s.Username,
			HasSession: strings.TrimSpace(s.SessionCookie) != "", CredEmail: s.CredEmail,
			EffectiveCredEmail: eff,
			CredEmailInherited: eff != "" && strings.TrimSpace(s.CredEmail) == "",
			Status:             s.Status, UpdatedAt: s.UpdatedAt,
		})
	}
	c.JSON(http.StatusOK, gin.H{"sessions": out})
}

// h1CSRFHeaderRe pulls the CSRF token out of a pasted `-H 'x-csrf-token: …'`
// (quoting varies between Chrome/Firefox "Copy as cURL" and bash/cmd flavours).
var h1CSRFHeaderRe = regexp.MustCompile(`(?i)x-csrf-token['"]?\s*:\s*['"]?([^'"\s\\;]+)`)

// parseH1SessionPaste pulls the session cookie and CSRF token out of whatever was
// pasted: a bare cookie value, a `__Host-session=…` / `Cookie: …` string, or a
// whole DevTools "Copy as cURL" blob for a graphql request (which carries both).
// The cookie is HttpOnly, so a page bookmarklet can never read it — accepting one
// copy-as-cURL paste is the least-friction capture that actually works.
func parseH1SessionPaste(raw string) (cookie, csrf string) {
	s := strings.TrimSpace(raw)
	if m := h1CSRFHeaderRe.FindStringSubmatch(s); len(m) > 1 {
		csrf = strings.TrimSpace(m[1])
	}
	if _, after, found := strings.Cut(s, "__Host-session="); found {
		v := after
		// A cookie value ends at the next cookie, quote, or shell-arg boundary.
		if j := strings.IndexAny(v, ";'\"\n\r\\ \t"); j >= 0 {
			v = v[:j]
		}
		return strings.TrimSpace(v), csrf
	}
	// No marker: treat the paste as the bare cookie value (legacy behaviour). The
	// caller rejects it if it still looks like a blob rather than a token.
	return s, csrf
}

// POST /api/credentials/h1-session {account_id, session_cookie, csrf_token, cred_email}
func apiSetH1Session(c *gin.Context) {
	var body struct {
		AccountID     int64  `json:"account_id"`
		SessionCookie string `json:"session_cookie"`
		CSRFToken     string `json:"csrf_token"`
		CredEmail     string `json:"cred_email"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.AccountID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "account_id required"})
		return
	}
	cookie, pastedCSRF := parseH1SessionPaste(body.SessionCookie)
	csrf := strings.TrimSpace(body.CSRFToken)
	if csrf == "" {
		csrf = pastedCSRF // a full "Copy as cURL" paste carries the header too
	}
	if cookie == "" || strings.ContainsAny(cookie, " \t\r\n") {
		c.JSON(http.StatusBadRequest, gin.H{"error": `couldn't read a session from that paste — paste the __Host-session cookie value, or the whole "Copy as cURL" of any hackerone.com/graphql request`})
		return
	}
	if csrf == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": `csrf_token required — or paste the full "Copy as cURL", which includes the x-csrf-token header`})
		return
	}
	if err := db.SetH1WebSession(body.AccountID, cookie, csrf, strings.TrimSpace(body.CredEmail)); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audit(c, "credentials.h1_session.set", strconv.FormatInt(body.AccountID, 10), "cookie+csrf"+func() string {
		if strings.TrimSpace(body.CredEmail) != "" {
			return "+email"
		}
		return ""
	}())
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// POST /api/credentials/h1-session/delete {account_id}
func apiDeleteH1Session(c *gin.Context) {
	var body struct {
		AccountID int64 `json:"account_id"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.AccountID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "account_id required"})
		return
	}
	if err := db.DeleteH1WebSession(body.AccountID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audit(c, "credentials.h1_session.delete", strconv.FormatInt(body.AccountID, 10), "")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// POST /api/credentials/delete {id}
func apiDeleteCredential(c *gin.Context) {
	var body struct {
		ID int64 `json:"id"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.ID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "id required"})
		return
	}
	if err := db.DeleteProgramCredential(body.ID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audit(c, "credentials.delete", strconv.FormatInt(body.ID, 10), "")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
