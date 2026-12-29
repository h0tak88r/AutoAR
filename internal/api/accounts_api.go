package api

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/bbcatalog"
	"github.com/h0tak88r/AutoAR/internal/bugcrowd"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// maskSecret returns a safe preview of a secret — never the full value.
func maskSecret(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if len(s) <= 4 {
		return "••••"
	}
	return "••••" + s[len(s)-4:]
}

// GET /api/accounts — list stored accounts (secrets masked). ?platform= filters.
func apiListBBPAccounts(c *gin.Context) {
	platform := accounts.Canonical(c.Query("platform"))
	rows, err := db.ListBBPAccounts(platform) // "" = all platforms
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	type acctOut struct {
		ID          int64  `json:"id"`
		Platform    string `json:"platform"`
		Label       string `json:"label"`
		Username    string `json:"username"`
		TokenMask   string `json:"token_mask"`
		TokenSet    bool   `json:"token_set"`
		TokenKind   string `json:"token_kind,omitempty"` // Bugcrowd: "api" (Hacker API token) or "session" (cookie)
		Email       string `json:"email"`
		PasswordSet bool   `json:"password_set"`
		TOTPSet     bool   `json:"totp_set"`
		Enabled     bool   `json:"enabled"`
		MoneyShare  *int   `json:"money_share,omitempty"` // of the Money page: for admins only
	}
	out := make([]acctOut, 0, len(rows))
	for _, r := range rows {
		kind := ""
		if accounts.Canonical(r.Platform) == "bc" && r.Token != "" {
			kind = "session"
			if bugcrowd.IsAPIToken(r.Token) {
				kind = "api"
			}
		}
		out = append(out, acctOut{
			ID: r.ID, Platform: r.Platform, Label: r.Label, Username: r.Username,
			TokenMask: maskSecret(r.Token), TokenSet: r.Token != "", TokenKind: kind,
			Email: r.Email, PasswordSet: r.Password != "", TOTPSet: r.TOTPSecret != "",
			Enabled: r.Enabled,
		})
		if requestIsAdmin(c) {
			out[len(out)-1].MoneyShare = &r.MoneyShare
		}
	}
	c.JSON(http.StatusOK, gin.H{"accounts": out})
}

type bbpAccountBody struct {
	Platform   string `json:"platform"`
	Label      string `json:"label"`
	Username   string `json:"username"`
	Token      string `json:"token"`
	Email      string `json:"email"`
	Password   string `json:"password"`
	TOTPSecret string `json:"totp_secret"`
	Enabled    *bool  `json:"enabled"`
}

// POST /api/accounts — create or update an account (keyed by platform+label).
// An empty token/password in the body preserves the stored one (so editing a
// label/username after the UI masked the secret doesn't wipe it).
func apiUpsertBBPAccount(c *gin.Context) {
	var b bbpAccountBody
	if err := c.ShouldBindJSON(&b); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request: " + err.Error()})
		return
	}
	p := accounts.Canonical(b.Platform)
	switch p {
	case "h1", "bc", "it", "ywh", "bizone", "sa", "cantina", "jb":
		// ok
	case "immunefi":
		c.JSON(http.StatusBadRequest, gin.H{"error": "immunefi needs no account"})
		return
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported platform: " + b.Platform})
		return
	}

	label := strings.TrimSpace(b.Label)
	if label == "" {
		label = "main"
	}
	token := strings.TrimSpace(b.Token)
	password := b.Password
	totpSecret := strings.TrimSpace(b.TOTPSecret)
	// Preserve stored secrets when the body omits them (masked-edit case).
	prevToken, prevPassword, prevTOTP := "", "", ""
	existed := false
	if token == "" || password == "" || totpSecret == "" {
		if existing, err := db.ListBBPAccounts(p); err == nil {
			for _, e := range existing {
				if e.Label == label {
					existed = true
					prevToken, prevPassword, prevTOTP = e.Token, e.Password, e.TOTPSecret
					if token == "" {
						token = e.Token
					}
					if password == "" {
						password = e.Password
					}
					if totpSecret == "" {
						totpSecret = e.TOTPSecret
					}
					break
				}
			}
		}
	}
	enabled := true
	if b.Enabled != nil {
		enabled = *b.Enabled
	}

	a := db.BBPAccount{
		Platform: p, Label: label, Username: strings.TrimSpace(b.Username),
		Token: token, Email: strings.TrimSpace(b.Email), Password: password,
		TOTPSecret: totpSecret, Enabled: enabled,
	}
	id, err := db.UpsertBBPAccount(a)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	invalidateConfigPayloadCache()
	// Audit names of the changed secret fields only — never their values.
	detail := "created"
	if existed {
		var changed []string
		if token != prevToken {
			changed = append(changed, "token")
		}
		if password != prevPassword {
			changed = append(changed, "password")
		}
		if totpSecret != prevTOTP {
			changed = append(changed, "totp_secret")
		}
		detail = "updated"
		if len(changed) > 0 {
			detail += "; changed: " + strings.Join(changed, ",")
		}
	}
	audit(c, "account.upsert", p+"/"+label, detail)
	// A new or rotated credential can unblock platform fetching — refresh the
	// program catalog right away instead of waiting for the 2h background warm
	// cycle. SyncAsync is single-flight, so concurrent saves kick one sync.
	if !existed || token != prevToken || password != prevPassword {
		go bbcatalog.SyncAsync()
	}
	c.JSON(http.StatusOK, gin.H{"id": id, "platform": p, "label": label, "enabled": enabled})
}

// POST /api/accounts/:id/toggle — enable/disable an account.
func apiToggleBBPAccount(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return
	}
	var b struct {
		Enabled bool `json:"enabled"`
	}
	_ = c.ShouldBindJSON(&b)
	if err := db.SetBBPAccountEnabled(id, b.Enabled); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	invalidateConfigPayloadCache()
	audit(c, "account.toggle", bbpAccountName(id), "enabled="+strconv.FormatBool(b.Enabled))
	c.JSON(http.StatusOK, gin.H{"id": id, "enabled": b.Enabled})
}

// POST /api/accounts/:id/money-share — set the percentage (0-100) of this
// account's bounties counted in Money: 100 = own account, 50 = shared/collab,
// 0 = someone else's account (never synced into Money).
func apiSetBBPAccountMoneyShare(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return
	}
	var b struct {
		MoneyShare *int `json:"money_share"`
	}
	if err := c.ShouldBindJSON(&b); err != nil || b.MoneyShare == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "money_share is required"})
		return
	}
	share := *b.MoneyShare
	if share < 0 || share > 100 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "money_share must be between 0 and 100"})
		return
	}
	if err := db.SetBBPAccountMoneyShare(id, share); err != nil {
		status := http.StatusInternalServerError
		if strings.Contains(err.Error(), "not found") {
			status = http.StatusNotFound
		}
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}
	invalidateConfigPayloadCache()
	audit(c, "account.money_share", bbpAccountName(id), "money_share="+strconv.Itoa(share))
	c.JSON(http.StatusOK, gin.H{"id": id, "money_share": share})
}

// DELETE /api/accounts/:id — remove an account.
func apiDeleteBBPAccount(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return
	}
	name := bbpAccountName(id) // resolve before the row is gone
	if err := db.DeleteBBPAccount(id); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	invalidateConfigPayloadCache()
	audit(c, "account.delete", name, "")
	c.JSON(http.StatusOK, gin.H{"deleted": id})
}

// bbpAccountName returns "platform/label" for an account id (for audit
// targets), or "#id" when it can't be resolved.
func bbpAccountName(id int64) string {
	if rows, err := db.ListBBPAccounts(""); err == nil {
		for _, r := range rows {
			if r.ID == id {
				return r.Platform + "/" + r.Label
			}
		}
	}
	return "#" + strconv.FormatInt(id, 10)
}

// GET /api/accounts/:id/totp — the current 2FA code for an account that stores a
// TOTP seed. HackerOne sessions cannot be minted from stored credentials (its
// login sits behind a Cloudflare challenge), so capturing a session stays manual;
// this at least removes the phone from that loop. The seed itself is never
// returned — only the 6-digit code and how long it stays valid.
func apiAccountTOTP(c *gin.Context) {
	id, err := strconv.ParseInt(strings.TrimSpace(c.Param("id")), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return
	}
	rows, err := db.ListBBPAccounts("")
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	for _, r := range rows {
		if r.ID != id {
			continue
		}
		if strings.TrimSpace(r.TOTPSecret) == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "no 2FA secret stored for this account"})
			return
		}
		code, cerr := generateTOTP(r.TOTPSecret)
		if cerr != nil {
			c.JSON(http.StatusBadGateway, gin.H{"error": "could not generate a code from the stored 2FA secret: " + cerr.Error()})
			return
		}
		// Codes roll on a 30s window; tell the UI how long this one lasts.
		expiresIn := 30 - (time.Now().UTC().Unix() % 30)
		audit(c, "accounts.totp", r.Platform+"/"+r.Label, "2fa code generated")
		c.JSON(http.StatusOK, gin.H{"code": code, "expires_in": expiresIn, "platform": r.Platform, "label": r.Label})
		return
	}
	c.JSON(http.StatusNotFound, gin.H{"error": "account not found"})
}
