package api

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// apiProgramPolicy returns a program's policy/rules text for the detail card (and
// for hunting agents via MCP). It is fetched live from the platform with the
// operator's stored session/token — best-effort: on any failure it returns just a
// link to the platform's policy page.
//
// GET /api/scope/program-policy?platform=&handle=
func apiProgramPolicy(c *gin.Context) {
	platform := strings.ToLower(strings.TrimSpace(c.Query("platform")))
	handle := strings.TrimSpace(c.Query("handle"))
	if platform == "" || !validProgramHandle(handle) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "platform and a valid handle are required"})
		return
	}
	out := gin.H{"platform": platform, "handle": handle}
	// A policy stored from the platform listing answers without a live call.
	if stored, ok, err := db.GetProgramPolicy(platform, handle); err == nil && ok && strings.TrimSpace(stored.Policy) != "" {
		out["text"] = stored.Policy
		out["source"] = "stored"
		out["updated_at"] = stored.UpdatedAt
		if platform == "h1" {
			out["url"] = "https://hackerone.com/" + handle + "/policy"
		}
		c.JSON(http.StatusOK, out)
		return
	}
	switch platform {
	case "h1":
		out["url"] = "https://hackerone.com/" + handle + "/policy"
		if sess := firstH1PolicySession(); sess != nil {
			if txt, err := h1GetPolicy(sess, handle); err == nil && strings.TrimSpace(txt) != "" {
				out["text"] = txt
			}
		}
	case "ywh":
		out["url"] = "https://yeswehack.com/programs/" + handle
		if txt := ywhFirstProgramRules(handle); txt != "" {
			out["text"] = txt
		}
	default:
		// Bugcrowd / Intigriti / external (HackAdvisor): no policy API wired yet —
		// the card just links out (url left empty; frontend falls back gracefully).
	}
	c.JSON(http.StatusOK, out)
}

// firstH1PolicySession returns any stored H1 web session (policy is program-public,
// so any authenticated session can read it).
func firstH1PolicySession() *db.H1WebSession {
	for _, hs := range h1AccountsWithSessions() {
		return hs.sess
	}
	return nil
}

// ywhFirstProgramRules returns the program's rules text using the first YWH account
// that authenticates (reauthing via ywhAccountToken as needed).
func ywhFirstProgramRules(slug string) string {
	for _, a := range accounts.For("ywh") {
		t, ok := ywhAccountToken(a)
		if !ok {
			continue
		}
		if txt, err := ywhGetProgramRules(t, slug); err == nil && strings.TrimSpace(txt) != "" {
			return txt
		}
	}
	return ""
}
