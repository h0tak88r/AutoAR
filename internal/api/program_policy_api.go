package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/bbsa"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// programPolicy is a program's policy as the page, the agents and the reports read it.
type programPolicy struct {
	Text      string
	Source    string // "stored" or "live"
	UpdatedAt int64  // when the stored text last changed
	URL       string // the program's page on the platform
	Note      string // why there is no text
}

// programPolicyOf reads the stored policy, else asks the platform and keeps the answer.
func programPolicyOf(platform, handle string) programPolicy {
	if platform == externalPlatform {
		return externalPolicy(handle)
	}
	out := programPolicy{URL: programPolicyURL(platform, handle)}
	if p, ok, err := db.GetProgramPolicy(platform, handle); err == nil && ok && strings.TrimSpace(p.Policy) != "" {
		out.Text, out.Source, out.UpdatedAt = p.Policy, "stored", p.UpdatedAt
		return out
	}
	if txt := strings.TrimSpace(liveProgramPolicy(platform, handle)); txt != "" {
		out.Text, out.Source, out.UpdatedAt = txt, "live", time.Now().Unix()
		if _, err := db.SaveProgramPolicies([]db.ProgramPolicy{{Platform: platform, Handle: handle, Policy: txt}}); err != nil {
			utils.GetLogger().Infof("[WARN] storing the policy of %s/%s: %v", platform, handle, err)
		}
		return out
	}
	switch platform {
	case "h1", "ywh", "bc", "it":
		out.Note = platformName(platform) + " gave no policy text for this program: the account may not see it, or its login or token in Settings has expired. Read it on the program page."
	default:
		out.Note = "This platform has no API for policy texts. Read it on the program page."
	}
	return out
}

// programPolicyURL is where a person reads the policy; a link the catalog has is
// never made up, since some platforms' links hold more than the handle.
func programPolicyURL(platform, handle string) string {
	switch platform {
	case "h1":
		return "https://hackerone.com/" + handle + "/policy"
	case "ywh":
		return "https://yeswehack.com/programs/" + handle
	case bbsa.Platform:
		for _, r := range saCatalogRows(handle) {
			if r.URL != "" {
				return r.URL
			}
		}
	}
	if p, ok := listedProgram(platform, handle); ok {
		return p.URL
	}
	return ""
}

// listedProgram is the program's row in the program list.
func listedProgram(platform, handle string) (ProgramSummary, bool) {
	for _, p := range huntProgramList() {
		if strings.EqualFold(p.Platform, platform) && strings.EqualFold(p.Handle, handle) {
			return p, true
		}
	}
	return ProgramSummary{}, false
}

// apiProgramPolicy is GET /api/scope/program-policy?platform=&handle=: the policy
// text for the program's panel, or a link to it.
func apiProgramPolicy(c *gin.Context) {
	platform := strings.ToLower(strings.TrimSpace(c.Query("platform")))
	handle := strings.TrimSpace(c.Query("handle"))
	if !validProgramRef(platform, handle) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "platform and a valid handle are required"})
		return
	}
	pol := programPolicyOf(platform, handle)
	out := gin.H{"platform": platform, "handle": handle, "url": pol.URL}
	if pol.Text != "" {
		out["text"], out["source"], out["updated_at"] = pol.Text, pol.Source, pol.UpdatedAt
	} else {
		out["note"] = pol.Note
	}
	c.JSON(http.StatusOK, out)
}

// liveProgramPolicy asks the platform with the operator's accounts.
func liveProgramPolicy(platform, handle string) string {
	switch platform {
	case "h1":
		if !validProgramHandle(handle) {
			return ""
		}
		if sess := firstH1PolicySession(); sess != nil {
			if txt, err := h1GetPolicy(sess, handle); err == nil {
				return txt
			}
		}
	case "ywh":
		return ywhFirstProgramRules(handle)
	case "bc":
		for _, a := range accounts.For("bc") {
			token := bcAccountToken(a)
			if txt := bcProgramPolicy(token, handle); txt != "" {
				return txt
			}
		}
	case "it":
		p, ok := listedProgram(platform, handle)
		if !ok {
			return ""
		}
		client := &http.Client{Timeout: 20 * time.Second}
		for _, a := range accounts.For("it") {
			if s := fetchITScopeSummary(client, a.Token, p.ID); s.Policy != "" {
				return s.Policy
			}
		}
	}
	return ""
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
