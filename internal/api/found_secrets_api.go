package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// REST side of Found Secrets (internal/db/hunt_loot.go): the page "Leaked keys"
// lists, reveals, edits and deletes what hunts and MCP clients recorded.
// Admin-only, like every stored secret. A value leaves only through reveal, by
// id and audited.

// foundSecretShort is the length under which a value can be an ordinary word.
const foundSecretShort = 6

// hideFoundSecret replaces a value wherever text repeats it, also in its URL
// form; a short one only as a whole word.
func hideFoundSecret(value, text string) string {
	const hidden = "<the value>"
	if value == "" || text == "" {
		return text
	}
	if len(value) < foundSecretShort {
		word := regexp.MustCompile(`\w`)
		expr := regexp.QuoteMeta(value)
		if word.MatchString(value[:1]) {
			expr = `\b` + expr
		}
		if word.MatchString(value[len(value)-1:]) {
			expr += `\b`
		}
		return regexp.MustCompile(expr).ReplaceAllLiteralString(text, hidden)
	}
	inJSON, _ := json.Marshal(value)
	return strings.NewReplacer(value, hidden, url.QueryEscape(value), hidden, url.PathEscape(value), hidden,
		strings.Trim(string(inJSON), `"`), hidden).Replace(text)
}

// leakedKeyRow is a row of the page: what an MCP list shows, and who recorded it.
type leakedKeyRow struct {
	foundSecretRow
	Source  string `json:"source,omitempty"`
	Agent   string `json:"agent,omitempty"`
	Session string `json:"session,omitempty"`
}

func leakedKey(s *db.FoundSecret) leakedKeyRow {
	row := leakedKeyRow{redactFoundSecret(s), s.Source, s.Agent, s.Session}
	// The page says itself that nobody tried a key. What the sync wrote about a
	// refused one is not true any more when the status says otherwise.
	if s.Access == huntReachUnknown || (s.Status != db.SecretInvalid && huntReachOwn(s.Access)) {
		row.Access = ""
	}
	return row
}

// GET /api/found-secrets?q=&status=&program=&id=&limit=&offset= — what opens
// something first, values masked; with the counts per status and the programs
// for the page's filters.
func apiListFoundSecrets(c *gin.Context) {
	limit, _ := strconv.Atoi(c.Query("limit"))
	offset, _ := strconv.Atoi(c.Query("offset"))
	id, _ := strconv.ParseInt(c.Query("id"), 10, 64)
	f := db.FoundSecretFilter{ID: id, Search: c.Query("q"), Status: c.Query("status"), Program: c.Query("program"),
		Useful: true, Limit: limit, Offset: offset}
	if f.Status != "" && !slices.Contains(db.FoundSecretStatuses, f.Status) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "unknown status"})
		return
	}
	rows, total, err := db.ListFoundSecrets(f)
	var statuses map[string]int
	if err == nil {
		statuses, err = db.CountFoundSecrets(f)
	}
	var programs []string
	if err == nil {
		programs, err = db.FoundSecretPrograms()
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	out := make([]leakedKeyRow, 0, len(rows))
	for _, s := range rows {
		out = append(out, leakedKey(s))
	}
	c.JSON(http.StatusOK, gin.H{"rows": out, "total": total, "statuses": statuses, "programs": programs})
}

func foundSecretByID(c *gin.Context) (*db.FoundSecret, bool) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return nil, false
	}
	s, err := db.GetFoundSecret(id)
	if errors.Is(err, db.ErrFoundSecretNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "this key is not stored any more"})
		return nil, false
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return nil, false
	}
	return s, true
}

// GET /api/found-secrets/:id/reveal — login and value of one row; audited.
func apiRevealFoundSecret(c *gin.Context) {
	s, ok := foundSecretByID(c)
	if !ok {
		return
	}
	audit(c, "found_secret.reveal", foundSecretTarget(s), "fields: login,secret")
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"id": s.ID, "login": s.Login, "secret": s.Secret})
}

// PATCH /api/found-secrets/:id {status?, note?} — audited.
func apiUpdateFoundSecret(c *gin.Context) {
	s, ok := foundSecretByID(c)
	if !ok {
		return
	}
	var body struct {
		Status *string `json:"status"`
		Note   *string `json:"note"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON body"})
		return
	}
	if err := db.UpdateFoundSecret(s.ID, db.FoundSecretEdit{Status: body.Status, Note: body.Note}); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	now, ok := foundSecretByID(c)
	if !ok {
		return
	}
	var changed []string
	if now.Status != s.Status {
		changed = append(changed, "status: "+s.Status+" to "+now.Status)
	}
	if now.Note != s.Note {
		changed = append(changed, "note")
	}
	if len(changed) > 0 {
		audit(c, "found_secret.update", foundSecretTarget(now), strings.Join(changed, ", "))
	}
	c.JSON(http.StatusOK, gin.H{"row": leakedKey(now)})
}

// DELETE /api/found-secrets/:id — audited.
func apiDeleteFoundSecret(c *gin.Context) {
	s, ok := foundSecretByID(c)
	if !ok {
		return
	}
	if err := db.DeleteFoundSecret(s.ID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audit(c, "found_secret.delete", foundSecretTarget(s), "via UI")
	c.JSON(http.StatusOK, gin.H{"deleted": s.ID})
}
