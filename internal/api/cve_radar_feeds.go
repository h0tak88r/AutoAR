package api

// More exploit sources for the CVE radar, on top of the ones in
// cve_radar_social.go and poc_firehose.go. All free and key-less:
//
//   - Sploitus       — RSS of the newest indexed exploits (an aggregator over
//                      Exploit-DB, Packet Storm, GitHub and others).
//   - CXSecurity     — RSS of its exploit database.
//   - Full Disclosure — the seclists.org mailing-list RSS, keyword-gated like
//                      Hacker News: most posts are not exploits.
//   - Metasploit     — commits under modules/ of rapid7/metasploit-framework
//                      whose message names a CVE (a module landed).
//
// Each follows the existing feed contract: a watermark that only advances over
// items actually read, a silent one-hour baseline on first run, and a
// CVE-id -> link map merged into the persisted feed hits by the caller.
//
// The CISA KEV catalog is read here too, but it is not a PoC source: see
// cveRadarKEVSet.

import (
	"encoding/json"
	"encoding/xml"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

const (
	cveRadarSploitusWMKey = "cve_radar_sploitus_wm"
	cveRadarCXSecWMKey    = "cve_radar_cxsecurity_wm"
	cveRadarFullDiscWMKey = "cve_radar_fulldisclosure_wm"
	cveRadarMSFWMKey      = "cve_radar_metasploit_wm"

	// The KEV catalog is ~2 MB and changes a few times a week: fetch it at most
	// once per cveRadarKEVInterval instead of every radar cycle.
	cveRadarKEVInterval = time.Hour
	cveRadarKEVRetry    = 10 * time.Minute
)

// Feed endpoints are vars so tests can point them at a stub server.
var (
	cveRadarSploitusFeedURL = "https://sploitus.com/rss"
	cveRadarCXSecFeedURL    = "https://cxsecurity.com/wlb/rss/exploit/"
	cveRadarFullDiscFeedURL = "https://seclists.org/rss/fulldisclosure.rss"
	cveRadarMSFCommitsURL   = "https://api.github.com/repos/rapid7/metasploit-framework/commits"
	cveRadarKEVFeedURL      = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)

// rssFeedSpec describes one exploit RSS feed.
type rssFeedSpec struct {
	url   string
	wmKey string
	// host is the only host an item link may point at. A feed is third-party
	// text: a link elsewhere is replaced by home instead of being posted.
	host string
	home string
	// gate, when set, must accept an item's text for it to count.
	gate func(text string) bool
}

func cveRadarSploitusSpec() rssFeedSpec {
	return rssFeedSpec{url: cveRadarSploitusFeedURL, wmKey: cveRadarSploitusWMKey, host: "sploitus.com", home: "https://sploitus.com/"}
}

func cveRadarCXSecSpec() rssFeedSpec {
	return rssFeedSpec{url: cveRadarCXSecFeedURL, wmKey: cveRadarCXSecWMKey, host: "cxsecurity.com", home: "https://cxsecurity.com/exploit/"}
}

func cveRadarFullDiscSpec() rssFeedSpec {
	return rssFeedSpec{url: cveRadarFullDiscFeedURL, wmKey: cveRadarFullDiscWMKey, host: "seclists.org",
		home: "https://seclists.org/fulldisclosure/", gate: socialPoCGate}
}

// feedItemLink returns link when it is an https URL on host, without its
// tracking parameters; otherwise home.
func feedItemLink(link, host, home string) string {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil || u.Scheme != "https" || !strings.EqualFold(strings.TrimPrefix(u.Hostname(), "www."), host) {
		return home
	}
	q := u.Query()
	for k := range q {
		if strings.HasPrefix(strings.ToLower(k), "utm_") {
			q.Del(k)
		}
	}
	u.RawQuery = q.Encode()
	u.Fragment = ""
	return u.String()
}

// parseExploitRSS extracts CVE-id -> item-link from an RSS body for items
// published after wm; returns the map and the newest pubDate it read. The CVE
// id is looked for in the title and the description, not in the link.
func parseExploitRSS(body []byte, wm time.Time, spec rssFeedSpec) (map[string]string, time.Time) {
	out := map[string]string{}
	maxTs := wm
	var rss struct {
		Channel struct {
			Items []struct {
				Title       string `xml:"title"`
				Link        string `xml:"link"`
				PubDate     string `xml:"pubDate"`
				Description string `xml:"description"`
			} `xml:"item"`
		} `xml:"channel"`
	}
	if err := xml.Unmarshal(body, &rss); err != nil {
		return out, wm
	}
	for _, it := range rss.Channel.Items {
		ts, err := parseRSSTime(it.PubDate)
		if err != nil || !ts.After(wm) {
			continue
		}
		if ts.After(maxTs) {
			maxTs = ts
		}
		text := it.Title + " " + rssHTMLTagRE.ReplaceAllString(it.Description, " ")
		if spec.gate != nil && !spec.gate(text) {
			continue
		}
		link := feedItemLink(it.Link, spec.host, spec.home)
		for _, cve := range cveRE.FindAllString(text, -1) {
			if out[cve] == "" {
				out[cve] = link
			}
		}
	}
	return out, maxTs
}

// cveRadarRSSFeed polls one exploit RSS feed. A failed fetch keeps the
// watermark, so the items are read on the next cycle.
func cveRadarRSSFeed(spec rssFeedSpec) map[string]string {
	body, err := cveRadarHTTPWithHeaders(spec.url, nil)
	if err != nil {
		return map[string]string{}
	}
	out, maxTs := parseExploitRSS(body, feedWatermark(spec.wmKey), spec)
	_ = db.SetSetting(spec.wmKey, strconv.FormatInt(maxTs.Unix(), 10))
	return out
}

func cveRadarSploitusFeed() map[string]string { return cveRadarRSSFeed(cveRadarSploitusSpec()) }
func cveRadarCXSecFeed() map[string]string    { return cveRadarRSSFeed(cveRadarCXSecSpec()) }
func cveRadarFullDiscFeed() map[string]string { return cveRadarRSSFeed(cveRadarFullDiscSpec()) }

// parseMetasploitCommits maps every CVE id named in a commit message to that
// commit's page. Links that are not on the framework repository are dropped.
func parseMetasploitCommits(body []byte) map[string]string {
	out := map[string]string{}
	var commits []struct {
		HTMLURL string `json:"html_url"`
		Commit  struct {
			Message string `json:"message"`
		} `json:"commit"`
	}
	if err := json.Unmarshal(body, &commits); err != nil {
		return out
	}
	for _, c := range commits {
		if !strings.HasPrefix(c.HTMLURL, "https://github.com/rapid7/metasploit-framework/commit/") {
			continue
		}
		for _, cve := range cveRE.FindAllString(c.Commit.Message, -1) {
			if out[cve] == "" {
				out[cve] = c.HTMLURL
			}
		}
	}
	return out
}

// cveRadarMetasploitFeed polls the framework's module commits since the last
// watermark. One GitHub API call per cycle; a failure keeps the watermark.
func cveRadarMetasploitFeed() map[string]string {
	since := feedWatermark(cveRadarMSFWMKey)
	q := url.Values{"per_page": {"50"}, "path": {"modules"}, "since": {since.UTC().Format("2006-01-02T15:04:05Z")}}
	body, err := cveRadarGitHubGet(cveRadarMSFCommitsURL + "?" + q.Encode())
	if err != nil {
		return map[string]string{}
	}
	_ = db.SetSetting(cveRadarMSFWMKey, strconv.FormatInt(time.Now().UTC().Unix(), 10))
	return parseMetasploitCommits(body)
}

// The KEV catalog as last fetched. It is not a PoC source: a listed CVE is
// being exploited in the wild, which says nothing about a public weapon. So it
// never confirms a CVE on its own; the review step adds a [kev] tag to a CVE
// that a PoC source confirmed and the catalog also lists.
var (
	cveRadarKEVMu      sync.Mutex
	cveRadarKEVIDs     map[string]bool
	cveRadarKEVFetched time.Time
)

// parseKEVIDs returns the CVE ids listed in a KEV catalog body.
func parseKEVIDs(body []byte) map[string]bool {
	var cat struct {
		Vulnerabilities []struct {
			CVEID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &cat); err != nil {
		return nil
	}
	out := make(map[string]bool, len(cat.Vulnerabilities))
	for _, v := range cat.Vulnerabilities {
		if id := strings.TrimSpace(v.CVEID); id != "" && cveRE.FindString(id) == id {
			out[id] = true
		}
	}
	return out
}

// cveRadarKEVSet returns the catalog's ids, fetching it at most once per
// cveRadarKEVInterval. A failed or empty fetch keeps the previous set and is
// retried after cveRadarKEVRetry; before the first good fetch the set is nil.
func cveRadarKEVSet() map[string]bool {
	cveRadarKEVMu.Lock()
	defer cveRadarKEVMu.Unlock()
	now := time.Now()
	if !cveRadarKEVFetched.IsZero() && now.Sub(cveRadarKEVFetched) < cveRadarKEVInterval {
		return cveRadarKEVIDs
	}
	body, err := cveRadarHTTPWithHeaders(cveRadarKEVFeedURL, nil)
	ids := map[string]bool(nil)
	if err == nil {
		ids = parseKEVIDs(body)
	}
	if len(ids) == 0 {
		cveRadarKEVFetched = now.Add(cveRadarKEVRetry - cveRadarKEVInterval)
		return cveRadarKEVIDs
	}
	cveRadarKEVIDs, cveRadarKEVFetched = ids, now
	return cveRadarKEVIDs
}
