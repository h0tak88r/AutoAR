package api

import (
	"fmt"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/gmail"
)

// The hunter's own addresses at the platforms. HackerOne, Bugcrowd and Intigriti give every
// researcher one, take anything after a plus in it, and forward the mails to the researcher's
// mailbox. Many programs want it on test accounts, so a hunt on such a platform signs up with
// it, and not with the address of the connected Gmail. A team has several at one platform: a
// hunt uses one of them, the first unless another one is chosen for it.

// huntAliasesKey is the setting with them, separated by commas.
const huntAliasesKey = "HUNT_SIGNUP_ALIASES"

const huntAliasesMax = 30

// huntAliasHosts are the platforms by the host of their addresses.
var huntAliasHosts = map[string]string{"wearehackerone.com": "h1", "bugcrowdninja.com": "bc", "intigriti.me": "it"}

// huntAliasName takes no plus: what follows it is made for each sign-up.
var huntAliasName = regexp.MustCompile(`^[a-z0-9._-]{1,64}$`)

func parseHuntAliases(text string) ([]string, error) {
	out := []string{}
	for _, a := range strings.FieldsFunc(strings.ToLower(text), func(r rune) bool { return r == ',' || r == ';' || unicode.IsSpace(r) }) {
		name, host, _ := strings.Cut(a, "@")
		if huntAliasHosts[host] == "" || !huntAliasName.MatchString(name) {
			return nil, fmt.Errorf("%q is not such an address: they end in @wearehackerone.com, @bugcrowdninja.com or @intigriti.me and have no plus", clipRunes(a, 100))
		}
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	if len(out) > huntAliasesMax {
		return nil, fmt.Errorf("at most %d addresses can be saved", huntAliasesMax)
	}
	return out, nil
}

// huntAliases are the saved ones.
func huntAliases() []string {
	text, err := db.GetSetting(huntAliasesKey)
	if err == nil {
		var out []string
		if out, err = parseHuntAliases(text); err == nil {
			return out
		}
	}
	log.Printf("[hunt-signups] researcher addresses: %v", err)
	return []string{}
}

// huntAliasesFor are the hunter's addresses on a platform, a program's home.
func huntAliasesFor(platform string) []string {
	return slices.DeleteFunc(huntAliases(), func(a string) bool {
		_, host, _ := strings.Cut(a, "@")
		return huntAliasHosts[host] != platform
	})
}

// huntAliasFor is the one a hunt signs up with: the one chosen for it, else the first, "" when
// there is none. One that is no longer saved is not used any more.
func huntAliasFor(platform, chosen string) string {
	all := huntAliasesFor(platform)
	switch {
	case slices.Contains(all, chosen):
		return chosen
	case len(all) > 0:
		return all[0]
	}
	return ""
}

// huntAliasOf is the researcher address that an address of a sign-up was made of, "" when it
// was made of a mailbox. It does not ask what is saved now: that can have changed since.
func huntAliasOf(address string) string {
	name, host, _ := strings.Cut(address, "@")
	name, _, _ = strings.Cut(name, "+")
	if of := name + "@" + host; huntAliasHosts[host] != "" && gmail.IsAlias(address, of) {
		return of
	}
	return ""
}

// apiGmailAliases saves them.
func apiGmailAliases(c *gin.Context) {
	var in struct {
		Aliases string `json:"aliases"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1<<16)
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "The request is not valid."})
		return
	}
	aliases, err := parseHuntAliases(in.Aliases)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	text := strings.Join(aliases, ", ")
	if err := db.SetSetting(huntAliasesKey, text); err != nil {
		log.Printf("[hunt-signups] save the researcher addresses: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "AutoAR could not save the addresses."})
		return
	}
	audit(c, "gmail.aliases", firstNonEmptyStr(text, "none"), "for the sign-ups of hunts")
	c.JSON(http.StatusOK, gmailStatusNow())
}
