package api

import (
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/apikeys"
	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntllm"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// revealDenyKeys are persisted env keys that are NOT secrets (models, flags,
// identity handles, bucket coordinates) — never revealable via the API.
var revealDenyKeys = map[string]bool{
	"OPENROUTER_MODEL": true, "OPENCODE_MODEL": true,
	"AI_PROVIDER": true, "DEEPSEEK_MODEL": true, "ZAI_MODEL": true, "GEMINI_MODEL": true, "ANTHROPIC_MODEL": true,
	"OPENCODE_GO_MODEL": true, "COMMANDCODE_MODEL": true, "OPENSCALE_MODEL": true, "VERCEL_MODEL": true, "MILLIONSEEK_MODEL": true, "AI_FALLBACK": true, "AI_FREE_TRAINING": true,
	huntllm.PlannerModelEnv: true, huntllm.BrainstormModelEnv: true, huntllm.WorkerModelEnv: true,
	huntllm.PlanMaxCallsEnv:      true,
	huntllm.OpenCodeGoEnv:        true,
	huntllm.CommandCodeEnv:       true,
	huntllm.VercelEnv:            true,
	huntllm.MillionSeekEnv:       true,
	huntllm.AgentModelsEnv:       true,
	brain.MOATEnv:                true,
	huntMailAllEnv:               true,
	"BB_HUNTER_ID":               true,
	"HACKADVISOR_INCLUDE_NATIVE": true, "USE_R2_STORAGE": true,
	"R2_ACCOUNT_ID": true, "R2_BUCKET_NAME": true,
	"H1_USERNAME": true, "DOCKERHUB_USERNAME": true,
	utils.DiscordBotEnv: true, // goes in and never comes out again
}

// revealableEnvKey is the allowlist the reveal endpoints serve: every persisted
// env key except the deny set and those that stand over the server's own
// (settingOver), none of which is a secret. Anything outside it 404s, so the
// endpoint can never be used to probe arbitrary env vars.
func revealableEnvKey(key string) bool {
	s, _ := settingNamed(key)
	return persistedEnvSet[key] && s.kind == settingSaved && !revealDenyKeys[key]
}

// GET /api/config/reveal?key=NAME — returns the current value of one
// allowlisted secret so the Settings page can offer copy-to-clipboard.
// Authenticated like every other /api route (unlike public /api/config,
// which only exposes set/unset booleans).
func apiRevealEnvSecret(c *gin.Context) {
	key := strings.TrimSpace(c.Query("key"))
	if key == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "missing key"})
		return
	}
	if !requestIsAdmin(c) && memberClosedSetting(key) {
		c.JSON(http.StatusForbidden, gin.H{"error": "not available to the member role"})
		return
	}
	if !revealableEnvKey(key) {
		c.JSON(http.StatusNotFound, gin.H{"error": "unknown or non-revealable key"})
		return
	}
	value := strings.TrimSpace(os.Getenv(key))
	if subfinderProviderKeySet[key] {
		// Provider keys are DB-first (apikeys) — env can lag a direct DB write.
		if list := apikeys.All(key); len(list) > 0 {
			value = strings.Join(list, ",")
		}
	} else if value == "" {
		// env may be empty when the value was written straight to the DB
		if v, err := db.GetSetting(key); err == nil {
			value = strings.TrimSpace(v)
		}
	}
	audit(c, "secret.reveal", key, "") // key NAME only — never the value
	c.JSON(http.StatusOK, gin.H{"key": key, "value": value, "set": value != ""})
}

// GET /api/accounts/:id/reveal — full (unmasked) credentials for one stored
// platform account, backing the Settings copy button. Same authority as the
// account Test/Edit endpoints; the data only ever goes to the logged-in UI.
func apiRevealBBPAccount(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return
	}
	rows, err := db.ListBBPAccounts("")
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	for _, a := range rows {
		if a.ID == id {
			// Account name and field names only — never the values.
			audit(c, "account.reveal", a.Platform+"/"+a.Label, "fields: username,email,token,password,totp_secret")
			c.JSON(http.StatusOK, gin.H{
				"id": a.ID, "platform": a.Platform, "label": a.Label,
				"username": a.Username, "email": a.Email, "token": a.Token,
				"password": a.Password, "totp_secret": a.TOTPSecret,
			})
			return
		}
	}
	c.JSON(http.StatusNotFound, gin.H{"error": "account not found"})
}
