package bugcrowd

// Program announcements, from the two places Bugcrowd shows them: the Hacker
// API (one engagement at a time, for accounts with an API token) and the
// researcher dashboard's own feed (for accounts that only have a session).

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/tidwall/gjson"
	"golang.org/x/net/html"
)

// feedPageSize is how many announcements a full page of the dashboard feed has.
const feedPageSize = 25

// ErrSessionExpired is the dashboard sending the session to the sign-in page.
var ErrSessionExpired = errors.New("the Bugcrowd session has expired")

// Announcement is one program announcement. Title and Body are plain text.
type Announcement struct {
	ID          string
	Title       string
	Body        string
	Author      string
	PublishedAt time.Time // zero when Bugcrowd's date could not be read
	ProgramCode string
	ProgramName string
	URL         string // the program's page on bugcrowd.com
}

// EngagementAnnouncements reads every announcement of engagement e. On an
// error it returns the pages read before it.
func EngagementAnnouncements(token string, e Engagement) ([]Announcement, error) {
	var out []Announcement
	for offset := 0; offset < 2000; {
		body, err := apiGet(token, "/v1/engagements/"+url.PathEscape(e.ID)+"/announcements",
			url.Values{"limit": {"100"}, "offset": {strconv.Itoa(offset)}})
		if err != nil {
			return out, err
		}
		var page struct {
			Data []struct {
				ID         string `json:"id"`
				Attributes struct {
					Title       string `json:"title"`
					Body        string `json:"body"`
					BodyHTML    string `json:"body_html"`
					PublishedBy string `json:"published_by"`
					PublishedAt string `json:"published_at"`
				} `json:"attributes"`
			} `json:"data"`
			Pagination apiPagination `json:"pagination"`
			Meta       struct {
				Pagination apiPagination `json:"pagination"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return out, fmt.Errorf("decode announcements: %w", err)
		}
		for _, d := range page.Data {
			at := d.Attributes
			text := HTMLText(at.BodyHTML)
			if text == "" {
				text = strings.TrimSpace(at.Body)
			}
			out = append(out, Announcement{
				ID: d.ID, Title: strings.TrimSpace(at.Title), Body: text, Author: strings.TrimSpace(at.PublishedBy),
				PublishedAt: parseAnnouncementTime(at.PublishedAt),
				ProgramCode: e.Code, ProgramName: e.Name, URL: e.BriefURL,
			})
		}
		p := page.Pagination
		if p == (apiPagination{}) {
			p = page.Meta.Pagination
		}
		if !p.HasMore || len(page.Data) == 0 {
			return out, nil
		}
		offset += len(page.Data)
	}
	return out, nil
}

// DashboardAnnouncements reads up to pages pages of the feed a signed-in
// researcher sees at bugcrowd.com/dashboard/announcements. The feed's totals
// are always 0, so it stops at a short page.
func DashboardAnnouncements(session string, pages int) ([]Announcement, error) {
	hc := &http.Client{Timeout: 30 * time.Second, Transport: Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var out []Announcement
	for page := 1; page <= pages; page++ {
		if page > 1 {
			time.Sleep(Pace)
		}
		rows, err := dashboardPage(hc, session, page)
		out = append(out, rows...)
		if err != nil || len(rows) < feedPageSize {
			return out, err
		}
	}
	return out, nil
}

func dashboardPage(hc *http.Client, session string, page int) ([]Announcement, error) {
	req, err := http.NewRequest(http.MethodGet, siteURL+"/researcher_dashboard/announcements?page="+strconv.Itoa(page), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Cookie", CookieHeader(session))
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("Referer", siteURL+"/dashboard/announcements")
	req.Header.Set("User-Agent", checkUA)
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotAcceptable:
		return nil, ErrWAF
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode/100 == 3:
		return nil, ErrSessionExpired
	case resp.StatusCode == http.StatusTooManyRequests:
		return nil, errors.New("Bugcrowd's rate limit (429), try again later")
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("Bugcrowd's announcements page answered %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	feed := gjson.GetBytes(body, "announcements")
	if !gjson.ValidBytes(body) || !feed.Exists() {
		return nil, errors.New("Bugcrowd's announcements page did not return its usual data")
	}
	var out []Announcement
	add := func(items gjson.Result) {
		for _, it := range items.Array() {
			if it.IsObject() {
				out = append(out, feedAnnouncement(it))
			}
		}
	}
	if feed.IsArray() { // an empty feed
		add(feed)
		return out, nil
	}
	feed.ForEach(func(_, items gjson.Result) bool { // one list per period ("This week", ...)
		if items.IsArray() {
			add(items)
		}
		return true
	})
	return out, nil
}

func feedAnnouncement(it gjson.Result) Announcement {
	a := Announcement{
		ID:          it.Get("id").String(),
		Title:       strings.TrimSpace(it.Get("title").String()),
		Body:        HTMLText(it.Get("body").String()),
		Author:      strings.TrimSpace(it.Get("publishedBy").String()),
		PublishedAt: parseAnnouncementTime(it.Get("publishedAt").String()),
	}
	if by := it.Get("announcers.0"); by.Exists() {
		a.ProgramName = strings.TrimSpace(by.Get("label").String())
		a.ProgramCode = programCode(by.Get("url").String())
		if a.ProgramCode != "" {
			a.URL = siteURL + "/engagements/" + url.PathEscape(a.ProgramCode)
		}
	}
	return a
}

// programCode is the slug in a program link: /engagements/<code> or /<code>.
func programCode(link string) string {
	base, _ := url.Parse(siteURL + "/")
	u, err := base.Parse(strings.TrimSpace(link))
	if err != nil || !onBugcrowd(u.String()) {
		return ""
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	switch {
	case len(parts) >= 2 && (parts[0] == "engagements" || parts[0] == "programs"):
		return parts[1]
	case len(parts) == 1:
		return parts[0]
	}
	return ""
}

func parseAnnouncementTime(s string) time.Time {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05 MST", "2006-01-02 15:04:05 -0700",
		"2006-01-02 15:04:05", "2006-01-02", "January 2, 2006", "Jan 2, 2006", "2 January 2006", "2 Jan 2006"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
		if n > 1e11 { // milliseconds
			n /= 1000
		}
		return time.Unix(n, 0).UTC()
	}
	return time.Time{}
}

// HTMLText is the readable text of an HTML fragment: paragraphs and list items
// on their own lines, a link's address after its text, no markup.
func HTMLText(src string) string {
	var lines []string
	var line strings.Builder
	space := false
	flush := func() {
		if line.String() == "- " { // <li><p>…: the bullet waits for its text
			return
		}
		lines = append(lines, strings.TrimSpace(line.String()))
		line.Reset()
		space = false
	}
	endLine := func() {
		if line.Len() > 0 {
			flush()
		}
	}
	write := func(s string) {
		for i, w := range strings.Fields(s) {
			if line.Len() > 0 && !strings.HasSuffix(line.String(), " ") && (i > 0 || space || strings.TrimLeft(s, " \t\r\n\u00a0") != s) {
				line.WriteByte(' ')
			}
			line.WriteString(w)
			space = false
		}
		space = space || strings.TrimRight(s, " \t\r\n\u00a0") != s
	}
	z := html.NewTokenizer(strings.NewReader(src))
	href, linkText, drop, pre := "", "", false, 0
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt == html.TextToken {
			text := string(z.Text()) // already unescaped
			if drop {
				drop = false
				continue
			}
			if href != "" && len(linkText) < 4096 {
				linkText += text
			}
			if pre > 0 {
				for i, l := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
					if i > 0 {
						flush()
					}
					line.WriteString(l)
				}
				continue
			}
			write(text)
			continue
		}
		if tt != html.StartTagToken && tt != html.EndTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		tok := z.Token()
		start := tt != html.EndTagToken
		drop = false
		switch tok.Data {
		case "script", "style", "iframe", "noembed", "noframes", "noscript":
			drop = tt == html.StartTagToken // their content is one text token
		case "br":
			flush()
		case "li":
			endLine()
			if line.Reset(); start {
				line.WriteString("- ")
			}
		case "pre":
			flush()
			if tt == html.StartTagToken {
				pre++
			} else if tt == html.EndTagToken && pre > 0 {
				pre--
			}
		case "td", "th":
			space = true
		case "a":
			if start {
				href, linkText = "", ""
				for _, at := range tok.Attr {
					if at.Key == "href" {
						href = strings.TrimSpace(at.Val)
					}
				}
				continue
			}
			low := strings.ToLower(href)
			if (strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "http://")) && !strings.Contains(linkText, href) {
				write(" (" + href + ")")
			}
			href = ""
		case "p", "div", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "table", "section", "article", "hr":
			if flush(); line.Len() == 0 { // not inside a bullet that waits for its text
				lines = append(lines, "")
			}
		case "ul", "ol", "tr", "dt", "dd":
			endLine()
		}
	}
	flush()
	// At most one blank line in a row, none at the ends.
	var out []string
	for _, l := range lines {
		if l == "" && (len(out) == 0 || out[len(out)-1] == "") {
			continue
		}
		out = append(out, l)
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}
