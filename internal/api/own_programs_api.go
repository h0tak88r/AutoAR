package api

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"golang.org/x/net/publicsuffix"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// Programs that no platform gives AutoAR: a private invitation, a company's own program.
// Whoever is signed in writes them down in the form of the Programs tab or of New hunt.
// They are stored as imported programs (program_import.go), so scope_check, the findings
// and a hunt treat them like any other.

const ownProgramMaxBody = 2 << 20

type ownProgram struct {
	Handle     string `json:"handle"`
	Name       string `json:"name"`
	Platform   string `json:"platform"` // where it runs, "" for the company's own
	URL        string `json:"url"`
	InScope    string `json:"in_scope"` // one asset per line, as the two below
	OutOfScope string `json:"out_of_scope"`
	Rules      string `json:"rules"`
}

func registerOwnProgramRoutes(api *gin.RouterGroup) {
	api.POST("/programs/own", apiAddOwnProgram)
	api.GET("/programs/own/:handle", apiGetOwnProgram)
	api.PUT("/programs/own/:handle", apiEditOwnProgram)
	api.DELETE("/programs/own/:handle", apiDeleteOwnProgram)
}

// scopeBullet is what stands before a line that was copied from a list. "*.acme.com" has none.
var scopeBullet = regexp.MustCompile(`^(?:[-*•–]\s+|\d+[.)]\s+)`)

// ownScopeLines are the assets of a text field: one per line, or with commas between them.
func ownScopeLines(text string, inScope bool) []importScopeInput {
	var out []importScopeInput
	for line := range strings.FieldsFuncSeq(text, func(r rune) bool { return r == '\n' || r == '\r' }) {
		parts := strings.Split(line, ",")
		if slices.ContainsFunc(parts, func(s string) bool { return strings.ContainsAny(strings.TrimSpace(s), " \t") }) {
			parts = []string{line} // a sentence, or a name with a remark
		}
		for _, s := range parts {
			s = strings.Trim(scopeBullet.ReplaceAllString(strings.TrimSpace(s), ""), "`\"' \t;")
			if first, _, more := strings.Cut(s, " "); more && ownHost(first) {
				s = first // "app.acme.com (web app)"
			}
			if s != "" {
				out = append(out, importScopeInput{Asset: s, Type: ownAssetType(s), InScope: &inScope})
			}
		}
	}
	return out
}

// ownHost tells a name or an address of the internet from a word with a dot, "Node.js".
func ownHost(s string) bool {
	h := strings.TrimPrefix(normalizeScopeEntry(s), "*.")
	if h == "" {
		return false
	}
	_, icann := publicsuffix.PublicSuffix(h)
	return icann && strings.Contains(h, ".")
}

func ownAssetType(s string) string {
	if _, err := netip.ParsePrefix(s); err == nil {
		return "CIDR"
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "IP_ADDRESS"
	}
	switch host := strings.TrimPrefix(normalizeScopeEntry(s), "www."); {
	case strings.ContainsAny(s, " \t") || host == "":
		return "OTHER"
	case strings.HasPrefix(host, "*."):
		return "WILDCARD"
	case host == "apps.apple.com":
		return "APPLE_STORE_APP_ID"
	case host == "play.google.com":
		return "GOOGLE_PLAY_APP_ID"
	case host == "github.com" || host == "gitlab.com":
		return "SOURCE_CODE"
	}
	return "URL"
}

// programLinks have a platform's own handle for a program in them.
var programLinks = map[string]*regexp.Regexp{
	"h1":  regexp.MustCompile(`(?i)^https?://(?:www\.)?hackerone\.com/([\w-]+)`),
	"bc":  regexp.MustCompile(`(?i)^https?://(?:www\.)?bugcrowd\.com/(?:engagements/)?([\w-]+)`),
	"it":  regexp.MustCompile(`(?i)^https?://app\.intigriti\.com/(?:researcher/)?programs/[^/]+/([\w-]+)`),
	"ywh": regexp.MustCompile(`(?i)^https?://(?:www\.)?yeswehack\.com/programs/([\w-]+)`),
}

// notPrograms are pages of a platform that stand where a program's handle does.
var notPrograms = []string{"blog", "directory", "engagements", "hacktivity", "opportunities", "reports", "resources", "users"}

// linkedPlatform is the platform a program's link is on, "" for none of them. A company that
// runs its own program may link to a report or an article there.
func linkedPlatform(link string) string {
	for code, re := range programLinks {
		if m := re.FindStringSubmatch(link); m != nil && !slices.Contains(notPrograms, strings.ToLower(m[1])) {
			return code
		}
	}
	return ""
}

// ownProgramHandle is the platform's own handle where the link has it: an invitation that
// a sync brings later is then the same program. Without one it is made from the name, or
// from the first asset for a name without a Latin letter or a digit.
func ownProgramHandle(in ownProgram) string {
	if re := programLinks[importedCatalogPlatform(in.Platform)]; re != nil {
		if m := re.FindStringSubmatch(strings.TrimSpace(in.URL)); m != nil {
			return importedSlug(m[1])
		}
	}
	if h := importedSlug(in.Name); h != "" || strings.TrimSpace(in.Name) == "" {
		return h
	}
	for _, a := range ownScopeLines(in.InScope, true) {
		if h := importedSlug(strings.TrimPrefix(normalizeScopeEntry(a.Asset), "*.")); h != "" {
			return h
		}
	}
	return ""
}

// ownProgramTaken is the program that AutoAR knows already under this handle.
func ownProgramTaken(platform, handle string) (ProgramSummary, bool) {
	id := huntProgramIDOf(importedPlatform, handle)
	code := importedCatalogPlatform(platform)
	for _, p := range huntProgramList() {
		if id.is(p.Platform, p.Handle) || code != "" && p.Platform == code && strings.EqualFold(p.Handle, handle) {
			return p, true
		}
	}
	return ProgramSummary{}, false
}

// saveOwnProgram stores what the form holds: a field that is empty now is empty after it.
func saveOwnProgram(in ownProgram, handle, actor string) (importResult, *huntError) {
	inScope := ownScopeLines(in.InScope, true)
	if strings.TrimSpace(in.Name) == "" {
		return importResult{}, huntRefuse(http.StatusBadRequest, "Give the program a name.")
	}
	if len(inScope) == 0 {
		return importResult{}, huntRefuse(http.StatusBadRequest, "Write at least one asset that is in scope.")
	}
	if in.URL = strings.TrimSpace(in.URL); in.URL != "" && !strings.Contains(in.URL, ":") {
		in.URL = "https://" + in.URL
	}
	scope := append(ownScopeLines(in.OutOfScope, false), inScope...) // the first counts: what is in both is out
	res, err := importPrograms([]importProgramInput{{Name: in.Name, Handle: handle, Platform: firstNonEmptyStr(strings.TrimSpace(in.Platform), "Self-hosted"),
		URL: in.URL, Policy: in.Rules, Scope: scope, whole: true}}, actor)
	if len(res) == 1 && res[0].Error != "" {
		return importResult{}, huntRefuse(http.StatusBadRequest, "%s", "Not saved: "+res[0].Error)
	}
	if err == nil && len(res) != 1 {
		err = errors.New("nothing was stored")
	}
	if err != nil {
		log.Printf("[programs] save %s: %v", handle, err)
		return importResult{}, huntRefuse(http.StatusInternalServerError, "The program could not be saved.")
	}
	return res[0], nil
}

func readOwnProgram(c *gin.Context) (in ownProgram, ok bool) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, ownProgramMaxBody)
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "The request is not valid, or too long."})
		return in, false
	}
	return in, true
}

func ownProgramSaved(c *gin.Context, status int, res importResult) {
	c.JSON(status, gin.H{"platform": importedPlatform, "handle": res.Handle, "name": res.Name,
		"in_scope": res.InScope, "out_of_scope": res.OutOfScope, "findings_linked": res.FindingsLinked})
}

func apiAddOwnProgram(c *gin.Context) {
	in, ok := readOwnProgram(c)
	if !ok {
		return
	}
	handle := ownProgramHandle(in)
	if p, taken := ownProgramTaken(in.Platform, handle); handle != "" && taken {
		c.JSON(http.StatusConflict, gin.H{"error": fmt.Sprintf("AutoAR has this program already: %s. Choose it from the list.", firstNonEmptyStr(p.Name, p.Handle)),
			"platform": p.Platform, "handle": p.Handle, "name": p.Name})
		return
	}
	res, herr := saveOwnProgram(in, handle, firstNonEmptyStr(currentUsername(c), "admin"))
	if herr != nil {
		c.JSON(herr.Status, gin.H{"error": herr.Message})
		return
	}
	ownProgramSaved(c, http.StatusCreated, res)
}

// ownProgramOf is the stored program of the address; it answers itself when there is none.
func ownProgramOf(c *gin.Context) (importedProgram, bool) {
	handle := importedSlug(c.Param("handle"))
	list := loadImportedPrograms()
	if i := slices.IndexFunc(list, func(p importedProgram) bool { return p.Handle == handle }); i >= 0 {
		return list[i], true
	}
	c.JSON(http.StatusNotFound, gin.H{"error": "There is no such program among those you added by hand."})
	return importedProgram{}, false
}

func apiGetOwnProgram(c *gin.Context) {
	p, ok := ownProgramOf(c)
	if !ok {
		return
	}
	in, err := db.AllProgramInScopeAssets(importedPlatform, p.Handle)
	var out []db.ProgramScopeAsset
	var pol db.ProgramPolicy
	if err == nil {
		out, err = db.ListProgramOutOfScopeAssets(importedPlatform, p.Handle)
	}
	if err == nil {
		pol, _, err = db.GetProgramPolicy(importedPlatform, p.Handle)
	}
	if err != nil {
		log.Printf("[programs] read %s: %v", p.Handle, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "The program could not be read."})
		return
	}
	c.JSON(http.StatusOK, ownProgram{Handle: p.Handle, Name: p.Name, Platform: p.Platform, URL: p.URL,
		InScope: strings.Join(huntAssetNames(in), "\n"), OutOfScope: strings.Join(huntAssetNames(out), "\n"), Rules: pol.Policy})
}

func apiEditOwnProgram(c *gin.Context) {
	p, ok := ownProgramOf(c)
	if !ok {
		return
	}
	in, ok := readOwnProgram(c)
	if !ok {
		return
	}
	res, herr := saveOwnProgram(in, p.Handle, firstNonEmptyStr(currentUsername(c), "admin"))
	if herr != nil {
		c.JSON(herr.Status, gin.H{"error": herr.Message})
		return
	}
	ownProgramSaved(c, http.StatusOK, res)
}

func apiDeleteOwnProgram(c *gin.Context) {
	p, ok := ownProgramOf(c)
	if !ok {
		return
	}
	if _, err := deleteImportedProgram(p.Handle, firstNonEmptyStr(currentUsername(c), "admin")); err != nil {
		log.Printf("[programs] delete %s: %v", p.Handle, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "The program could not be deleted."})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
