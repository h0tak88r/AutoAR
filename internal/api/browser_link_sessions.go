package api

import (
	"encoding/json"
	"log"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/gin-gonic/gin"
	"golang.org/x/net/publicsuffix"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// The sign-ins of linked browsers: what is kept of one, and what a browser would send of it
// to a host. Nothing here writes a value into a log or an error.

// browserCookie is a cookie as Chrome has it.
type browserCookie struct {
	Name     string  `json:"name"`
	Value    string  `json:"value"`
	Domain   string  `json:"domain"`
	HostOnly bool    `json:"host_only"`
	Path     string  `json:"path"`
	Secure   bool    `json:"secure"`
	HTTPOnly bool    `json:"http_only"`
	SameSite string  `json:"same_site"`
	Expires  float64 `json:"expires"` // unix seconds, Chrome has parts of them; 0 ends with the browser
}

// expired follows RFC 6265 as the next two do.
func (k browserCookie) expired(now time.Time) bool {
	return k.Expires > 0 && int64(k.Expires) <= now.Unix()
}

// belongsTo reports whether the cookie goes to host: to its own alone, or below its domain.
func (k browserCookie) belongsTo(host string) bool {
	if k.Domain == host {
		return true
	}
	_, err := netip.ParseAddr(host)
	return !k.HostOnly && err != nil && strings.HasSuffix(host, "."+k.Domain)
}

// sentWith reports whether the cookie goes with a request for path.
func (k browserCookie) sentWith(path string, https bool) bool {
	if k.Secure && !https {
		return false
	}
	at := k.Path
	if !strings.HasPrefix(at, "/") {
		at = "/"
	}
	rest, below := strings.CutPrefix(path, at)
	return below && (rest == "" || strings.HasSuffix(at, "/") || rest[0] == '/')
}

// browserSession is the sign-in of one site, as it is sealed.
type browserSession struct {
	Cookies        []browserCookie   `json:"cookies"`
	Authorizations map[string]string `json:"authorizations"` // by host
	UserAgent      string            `json:"user_agent"`
}

// browserSealName binds a sealed sign-in to its link and site.
func browserSealName(link, site string) string { return "browser-link/" + link + "/" + site }

// hosts are the hosts a request of the extension speaks of, the site first.
func (in browserSessionAsk) hosts(site string) []string {
	out, seen := []string{site}, map[string]bool{site: true, "": true}
	add := func(host string) {
		if !seen[host] {
			seen[host] = true
			out = append(out, host)
		}
	}
	for _, k := range in.Cookies {
		add(browserHost(strings.TrimPrefix(k.Domain, ".")))
	}
	for host := range in.Authorizations {
		add(browserHost(host))
	}
	return out
}

// session keeps what goes to hosts in scope. A cookie of a domain above the site counts when
// the browser sends it to the site: many sign-ins are cookies of example.com, for
// app.example.com. One for all of "com" or "co.uk" is none that a browser would have.
func (in browserSessionAsk) session(site string, inScope map[string]bool, now time.Time) browserSession {
	out := browserSession{Cookies: []browserCookie{}, Authorizations: map[string]string{}, UserAgent: clipRunes(hitText(in.UserAgent), 500)}
	for _, k := range in.Cookies {
		k.Domain = browserHost(strings.TrimPrefix(k.Domain, "."))
		if suffix, _ := publicsuffix.PublicSuffix(k.Domain); suffix == k.Domain && k.Domain != site {
			continue
		}
		if (inScope[k.Domain] || k.belongsTo(site)) && !k.expired(now) && headerText(k.Name+k.Value) && !strings.Contains(k.Name+k.Value, ";") {
			k.Path, k.SameSite = clipRunes(hitText(k.Path), 1000), clipRunes(hitText(k.SameSite), 20)
			out.Cookies = append(out.Cookies, k)
		}
	}
	for host, value := range in.Authorizations {
		if host = browserHost(host); inScope[host] && value != "" && headerText(value) {
			out.Authorizations[host] = value
		}
	}
	return out
}

// headerText reports whether s can stand in a header: an agent puts it into one.
func headerText(s string) bool { return !strings.ContainsFunc(s, unicode.IsControl) }

// browserSentTo is what a linked browser sends to a host, for an agent.
type browserSentTo struct {
	Account       string            `json:"account"`
	UpdatedAt     string            `json:"updated_at"`
	Cookie        string            `json:"cookie,omitempty"` // the header for https://<host>/
	Cookies       []browserSentWith `json:"cookies"`          // also those of other paths
	Authorization string            `json:"authorization,omitempty"`
	UserAgent     string            `json:"user_agent,omitempty"`
}

type browserSentWith struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Domain   string `json:"domain"`
	HostOnly bool   `json:"host_only"`
	Path     string `json:"path"`
	Secure   bool   `json:"secure"`
	HTTPOnly bool   `json:"http_only"`
	SameSite string `json:"same_site,omitempty"`
	Expires  int64  `json:"expires"`
}

// openBrowserSites returns the sign-ins of a link by site, the last one sent first.
func openBrowserSites(keys huntengine.Config, l db.BrowserLink, use func(db.BrowserLinkSite, browserSession)) {
	for _, site := range l.Sites {
		var s browserSession
		text, err := keys.Open(browserSealName(l.ID, site.Host), site.Sealed)
		if err == nil {
			err = json.Unmarshal([]byte(text), &s)
		}
		if err != nil {
			log.Printf("[browser-link] the sign-in of a site of hunt %d does not open", l.Hunt.Task)
			continue
		}
		use(site, s)
	}
}

// sentTo is what the browser of l sends to host now. ok is false when it has nothing for it.
func sentTo(keys huntengine.Config, l db.BrowserLink, host string, now time.Time) (out browserSentTo, ok bool) {
	out = browserSentTo{Account: l.Name, Cookies: []browserSentWith{}}
	type which struct{ name, domain, path string }
	seen := map[which]bool{} // two sites can have sent the same cookie: the later one counts
	var header []browserCookie
	openBrowserSites(keys, l, func(site db.BrowserLinkSite, s browserSession) {
		used := false
		for _, k := range s.Cookies {
			id := which{k.Name, k.Domain, k.Path}
			if seen[id] || k.expired(now) || !k.belongsTo(host) {
				continue
			}
			seen[id], used = true, true
			out.Cookies = append(out.Cookies, browserSentWith{Name: k.Name, Value: k.Value, Domain: k.Domain, HostOnly: k.HostOnly, Path: k.Path,
				Secure: k.Secure, HTTPOnly: k.HTTPOnly, SameSite: k.SameSite, Expires: int64(k.Expires)})
			if k.sentWith("/", true) {
				header = append(header, k)
			}
		}
		if a := s.Authorizations[host]; a != "" && out.Authorization == "" {
			out.Authorization, used = a, true
		}
		if used && !ok {
			ok, out.UpdatedAt, out.UserAgent = true, site.UpdatedAt.UTC().Format(time.RFC3339), s.UserAgent
		}
	})
	var pairs []string
	for _, k := range header {
		if k.Name == "" { // a browser sends such a one without "="
			pairs = append(pairs, k.Value)
		} else {
			pairs = append(pairs, k.Name+"="+k.Value)
		}
	}
	out.Cookie = strings.Join(pairs, "; ")
	return out, ok
}

// huntBrowserSessions gives a worker of a hunt the sign-ins for a host. The engine has
// checked that the host is in scope. Without a host it says whether there are any.
func huntBrowserSessions(c *gin.Context) {
	var in struct {
		Task    int64  `json:"task"`
		Created int64  `json:"created"`
		Host    string `json:"host"`
		Account string `json:"account"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1<<16)
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "The request is not valid."})
		return
	}
	now := time.Now()
	links, err := db.BrowserLinksOf(db.BrowserHunt{Task: in.Task, Created: in.Created}, now)
	if err != nil {
		browserLinkDBError(c, err)
		return
	}
	links = slices.DeleteFunc(links, func(l db.BrowserLink) bool { return len(l.Sites) == 0 })
	if in.Host == "" {
		c.JSON(http.StatusOK, gin.H{"linked": len(links) > 0})
		return
	}
	host := browserHost(in.Host)
	keys, err := huntengine.Keys()
	if host == "" || err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Name the one host the request goes to."})
		return
	}
	sessions, linked := []browserSentTo{}, []gin.H{}
	for _, l := range links {
		sites := []string{}
		for _, site := range l.Sites {
			sites = append(sites, site.Host)
		}
		linked = append(linked, gin.H{"account": l.Name, "sites": sites})
		if in.Account != "" && !strings.EqualFold(strings.TrimSpace(in.Account), l.Name) {
			continue
		}
		if s, ok := sentTo(keys, l, host, now); ok {
			sessions = append(sessions, s)
			auditBrowserLink(huntAuditActor, in.Task, "read", l.Name+": "+host)
		}
	}
	c.Header("Cache-Control", "no-store")
	out := gin.H{"sessions": sessions}
	if len(sessions) == 0 {
		out["linked"] = linked // what there is instead
	}
	c.PureJSON(http.StatusOK, out) // an agent copies the values: & stays &
}

var sitePlain = regexp.MustCompile(`(?i)^(https?://)?([a-z0-9-]+\.)+[a-z]{2,24}/?$`)

// browserLinkSecrets are the values of the linked browsers and of the saved sign-ins that
// members must not read in a finding. Short and plain ones, such as a language, would blank out ordinary words, and the
// name of a site the site itself.
func browserLinkSecrets() ([]string, error) {
	keys, err := huntengine.Keys()
	if err != nil {
		return nil, nil // then nothing can be stored either
	}
	links, err := db.BrowserLinks()
	if err != nil {
		return nil, err
	}
	out, err := savedSignInSecrets(keys)
	if err != nil {
		return nil, err
	}
	add := func(value string) {
		if sitePlain.MatchString(value) {
			return
		}
		if len(value) >= 16 || len(value) >= 8 && strings.ContainsFunc(value, unicode.IsDigit) && strings.ContainsFunc(value, unicode.IsLetter) {
			out = append(out, value)
		}
	}
	for _, l := range links {
		openBrowserSites(keys, l, func(_ db.BrowserLinkSite, s browserSession) {
			for _, k := range s.Cookies {
				add(k.Value)
			}
			for _, a := range s.Authorizations {
				_, token, _ := strings.Cut(a, " ")
				add(firstNonEmptyStr(token, a))
			}
		})
	}
	return out, nil
}
