package api

import (
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

type globalSearchResult struct {
	Kind  string `json:"kind"`
	Title string `json:"title"`
	Sub   string `json:"sub,omitempty"`
	Link  string `json:"link"`
	Score int    `json:"-"`
}

func apiGlobalSearch(c *gin.Context) {
	q := strings.TrimSpace(c.Query("q"))
	if q == "" {
		c.JSON(http.StatusOK, gin.H{"results": []globalSearchResult{}})
		return
	}
	limit := 20

	var mu sync.Mutex
	var results []globalSearchResult
	add := func(items []globalSearchResult) {
		mu.Lock()
		results = append(results, items...)
		mu.Unlock()
	}

	var wg sync.WaitGroup
	ql := strings.ToLower(q)
	// Findings of an admin's private scans stay the admins', as in the Findings list.
	excludePrivate := !requestIsAdmin(c)

	wg.Add(1)
	go func() {
		defer wg.Done()
		findings, _, _ := db.ListFindings(db.FindingFilter{Q: q, Limit: 10, ExcludePrivate: excludePrivate})
		var out []globalSearchResult
		for _, f := range findings {
			out = append(out, globalSearchResult{
				Kind:  "finding",
				Title: coalesce(f.Title, f.Host, "Finding"),
				Sub:   coalesce(f.Severity, "") + " · " + coalesce(f.Program, "no program"),
				Link:  "/findings/" + strconv.FormatInt(f.ID, 10),
				Score: matchScore(ql, f.Title, f.Host, f.Program),
			})
		}
		add(out)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		programs, _ := db.SearchCatalogByKeyword(q, 10)
		var out []globalSearchResult
		for _, p := range programs {
			out = append(out, globalSearchResult{
				Kind:  "program",
				Title: coalesce(p.Company, p.Handle),
				Sub:   p.Source + " · " + p.URL,
				Link:  programLink(p),
				Score: matchScore(ql, p.Company, p.Handle, p.Source),
			})
		}
		add(out)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		domains, _ := db.ListDomains()
		var out []globalSearchResult
		for _, d := range domains {
			if strings.Contains(strings.ToLower(d), ql) {
				out = append(out, globalSearchResult{
					Kind:  "domain",
					Title: d,
					Sub:   "domain",
					Link:  "/assets?tab=subdomains&live=0&q=" + url.QueryEscape("root_domain=="+d),
					Score: matchScore(ql, d),
				})
			}
			if len(out) >= 5 {
				break
			}
		}
		add(out)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		cves, _, _ := db.ListCVEs(db.CVEFilter{Q: q, Limit: 10})
		var out []globalSearchResult
		for _, cv := range cves {
			desc := cv.Description
			if len(desc) > 80 {
				desc = desc[:80] + "…"
			}
			out = append(out, globalSearchResult{
				Kind:  "cve",
				Title: cv.CVEID,
				Sub:   desc,
				Link:  "/ui/cve-radar?cve=" + cv.CVEID,
				Score: matchScore(ql, cv.CVEID, cv.Description),
			})
		}
		add(out)
	}()

	wg.Wait()

	sort.Slice(results, func(i, j int) bool { return results[i].Score > results[j].Score })
	if len(results) > limit {
		results = results[:limit]
	}
	c.JSON(http.StatusOK, gin.H{"results": results})
}

func matchScore(query string, fields ...string) int {
	score := 0
	for _, f := range fields {
		fl := strings.ToLower(f)
		if fl == query {
			score += 100
		} else if strings.HasPrefix(fl, query) {
			score += 50
		} else if strings.Contains(fl, query) {
			score += 10
		}
	}
	return score
}

func coalesce(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// programLink opens a program of the catalog on the Assets page, or on its own page when
// it is on no platform that AutoAR reads.
func programLink(p db.CatalogProgram) string {
	switch platform, handle := catalogPlatform(p.Source, p.Handle, p.URL); {
	case platform != "other" && platform != "immunefi" && handle != "":
		return "/assets?" + url.Values{"tab": {"programs"}, "platform": {platform}, "handle": {handle}}.Encode()
	case strings.HasPrefix(p.URL, "https://"):
		return p.URL
	default:
		return "/assets?tab=programs"
	}
}
