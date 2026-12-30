package api

// CVE radar re-review: runs the AI review again over CVEs the radar already
// alerted (PoC-confirmed rows of the cves table) and posts the ones reached
// over HTTP to the monitoring webhook as one bulk message. Built for the
// alerts that went out "[unreviewed]" while the AI provider was down.
//
//   POST /api/cve-radar/rereview  {"days":14,"limit":200,"send":true}  (admin)
//   GET  /api/cve-radar/rereview                                     (admin)

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const (
	cveRereviewDefaultDays  = 14
	cveRereviewMaxDays      = 90
	cveRereviewDefaultLimit = 200
	cveRereviewMaxLimit     = 400
	cveRereviewWorkers      = 3
	// cveRereviewProbe: when the first this-many AI calls all fail, the
	// provider is down — stop rather than tag everything by heuristic.
	cveRereviewProbe = 6
)

// cveRereviewResult is one reviewed CVE as the status endpoint shows it.
type cveRereviewResult struct {
	ID      string  `json:"id"`
	CVSS    float64 `json:"cvss"`
	Surface string  `json:"surface"`
	PoC     string  `json:"poc"`
	KEV     bool    `json:"kev,omitempty"`
	AI      bool    `json:"ai"`
	Note    string  `json:"note,omitempty"`
	Error   string  `json:"error,omitempty"`
}

type cveRereviewState struct {
	Running    bool                `json:"running"`
	Days       int                 `json:"days"`
	Send       bool                `json:"send"`
	Total      int                 `json:"total"`
	Done       int                 `json:"done"`
	AIReviewed int                 `json:"ai_reviewed"`
	AIFailed   int                 `json:"ai_failed"`
	Web        int                 `json:"web"`
	Sent       bool                `json:"sent"`
	Error      string              `json:"error,omitempty"`
	StartedAt  string              `json:"started_at,omitempty"`
	FinishedAt string              `json:"finished_at,omitempty"`
	Results    []cveRereviewResult `json:"results,omitempty"`
}

var (
	cveRereviewMu sync.Mutex
	cveRereview   cveRereviewState

	// Seams for tests.
	cveRereviewList = func() ([]*db.CVERecord, error) {
		rows, _, err := db.ListCVEs(db.CVEFilter{PoCOnly: true, Limit: 500})
		return rows, err
	}
	cveRereviewSend = func(msg string) error { return utils.DiscordText("cves_poc", msg) }
)

// apiCVERereviewStart serves POST /api/cve-radar/rereview.
func apiCVERereviewStart(c *gin.Context) {
	var body struct {
		Days  int   `json:"days"`
		Limit int   `json:"limit"`
		Send  *bool `json:"send"`
	}
	_ = c.ShouldBindJSON(&body)
	days, limit, send := body.Days, body.Limit, true
	if days <= 0 {
		days = cveRereviewDefaultDays
	}
	if days > cveRereviewMaxDays {
		days = cveRereviewMaxDays
	}
	if limit <= 0 {
		limit = cveRereviewDefaultLimit
	}
	if limit > cveRereviewMaxLimit {
		limit = cveRereviewMaxLimit
	}
	if body.Send != nil {
		send = *body.Send
	}
	if !cveRadarAIAvailable() {
		c.JSON(http.StatusBadRequest, gin.H{"error": "no AI provider has a key: set one in Settings ▸ AI Providers"})
		return
	}
	if send && !utils.DiscordConfigured("cves_poc") {
		c.JSON(http.StatusBadRequest, gin.H{"error": "no Discord channel for CVEs with a PoC (Settings ▸ Notifications), or it is muted; send:false goes without one"})
		return
	}
	items, err := cveRereviewCandidates(days, limit, time.Now())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	cveRereviewMu.Lock()
	if cveRereview.Running {
		st := cveRereview
		cveRereviewMu.Unlock()
		c.JSON(http.StatusConflict, gin.H{"error": "a re-review is already running", "status": st})
		return
	}
	cveRereview = cveRereviewState{Running: true, Days: days, Send: send, Total: len(items),
		StartedAt: time.Now().UTC().Format(time.RFC3339)}
	cveRereviewMu.Unlock()
	go cveRereviewRun(items, days, send)
	c.JSON(http.StatusAccepted, gin.H{"started": true, "candidates": len(items), "days": days, "send": send})
}

// apiCVERereviewStatus serves GET /api/cve-radar/rereview.
func apiCVERereviewStatus(c *gin.Context) {
	cveRereviewMu.Lock()
	st := cveRereview
	st.Results = append([]cveRereviewResult(nil), cveRereview.Results...)
	cveRereviewMu.Unlock()
	c.JSON(http.StatusOK, st)
}

// cveRereviewItem is one candidate: the radar item plus its stored PoC links.
type cveRereviewItem struct {
	it    cveRadarItem
	links []db.CVEPoCLink
}

// cveRereviewCandidates lists the PoC-confirmed CVEs whose first PoC landed in
// the last `days` days, newest PoC first, at most `limit`.
func cveRereviewCandidates(days, limit int, now time.Time) ([]cveRereviewItem, error) {
	rows, err := cveRereviewList()
	if err != nil {
		return nil, err
	}
	floor := now.Add(-time.Duration(days) * 24 * time.Hour).Unix()
	var keep []*db.CVERecord
	for _, r := range rows {
		if r == nil || !r.PoCPublished || r.FirstPoCAt < floor {
			continue
		}
		keep = append(keep, r)
	}
	sort.SliceStable(keep, func(i, j int) bool { return keep[i].FirstPoCAt > keep[j].FirstPoCAt })
	if len(keep) > limit {
		keep = keep[:limit]
	}
	out := make([]cveRereviewItem, 0, len(keep))
	for _, r := range keep {
		var links []db.CVEPoCLink
		_ = json.Unmarshal([]byte(r.PoCLinks), &links)
		if len(links) > 2 {
			links = links[:2] // the review reads two sources, like the live alert
		}
		out = append(out, cveRereviewItem{
			it: cveRadarItem{ID: r.CVEID, Desc: r.Description, CVSS: r.CVSSScore,
				Link: "https://nvd.nist.gov/vuln/detail/" + r.CVEID, Proof: cveRereviewProof(links),
				Vector: r.CVSSVector, CWE: r.CWE, Published: r.PublishedAt},
			links: links,
		})
	}
	return out, nil
}

// cveRereviewProof renders the stored PoC links the way an alert shows them.
// Source labels are internal names; links go through cveRadarSafeLink.
func cveRereviewProof(links []db.CVEPoCLink) string {
	var parts []string
	for _, l := range links {
		if strings.TrimSpace(l.Link) == "" {
			continue
		}
		src := utils.DiscordEscapeTrunc(nonEmpty(l.Source, "PoC"), 40)
		parts = append(parts, src+": "+cveRadarSafeLink(l.Link))
	}
	return strings.Join(parts, " · ")
}

// cveRereviewRun reviews every item, then posts the web ones.
func cveRereviewRun(items []cveRereviewItem, days int, send bool) {
	finish := func(errMsg string) {
		cveRereviewMu.Lock()
		cveRereview.Running = false
		cveRereview.Error = errMsg
		cveRereview.FinishedAt = time.Now().UTC().Format(time.RFC3339)
		cveRereviewMu.Unlock()
	}
	cveRereviewMu.Lock()
	cveRereview.Running, cveRereview.Total, cveRereview.Days, cveRereview.Send = true, len(items), days, send
	cveRereviewMu.Unlock()
	kev := cveRadarKEVLookup()
	if kev == nil {
		kev = map[string]bool{}
	}

	var (
		mu       sync.Mutex
		attempts int
		okCalls  int
		stopped  bool
	)
	reviewed := make([]cveRadarItem, len(items))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < cveRereviewWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				it := items[i].it
				tags := cveRadarHeuristicTags(it)
				res := cveRereviewResult{ID: it.ID, CVSS: it.CVSS}
				mu.Lock()
				skip := stopped
				mu.Unlock()
				if !skip {
					ctx, cancel := context.WithTimeout(context.Background(), cveRadarReviewTimeout+30*time.Second)
					ai, err := cveRereviewCheck(ctx, it, items[i].links)
					cancel()
					mu.Lock()
					attempts++
					if err == nil {
						okCalls++
						tags = ai
					} else {
						res.Error = utils.DiscordEscapeTrunc(err.Error(), 200)
						if okCalls == 0 && attempts >= cveRereviewProbe {
							stopped = true
						}
					}
					mu.Unlock()
				}
				tags.KEV = kev[it.ID]
				it.Tags = tags
				reviewed[i] = it
				res.Surface, res.PoC, res.KEV, res.AI, res.Note = tags.Surface, tags.PoC, tags.KEV, tags.AI, tags.Note
				cveRereviewMu.Lock()
				cveRereview.Done++
				if tags.AI {
					cveRereview.AIReviewed++
				} else if !skip {
					cveRereview.AIFailed++
				}
				cveRereview.Results = append(cveRereview.Results, res)
				cveRereviewMu.Unlock()
			}
		}()
	}
	for i := range items {
		mu.Lock()
		s := stopped
		mu.Unlock()
		if s {
			break
		}
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	if stopped {
		finish(fmt.Sprintf("AI provider failing: the first %d reviews all failed; nothing was sent (see results[].error)", cveRereviewProbe))
		return
	}
	web := cveRereviewWebItems(reviewed)
	cveRereviewMu.Lock()
	cveRereview.Web = len(web)
	cveRereviewMu.Unlock()
	if !send || len(web) == 0 {
		finish("")
		return
	}
	if err := cveRereviewSend(cveRereviewText(web, len(reviewed), days)); err != nil {
		finish("send failed: " + err.Error())
		return
	}
	cveRereviewMu.Lock()
	cveRereview.Sent = true
	cveRereviewMu.Unlock()
	finish("")
}

// cveRereviewCheck checks a CVE's links again and keeps the verdicts; the best
// one speaks for the CVE.
func cveRereviewCheck(ctx context.Context, it cveRadarItem, links []db.CVEPoCLink) (cveRadarTags, error) {
	best := cveRadarHeuristicTags(it)
	for i, l := range links {
		_, link := splitFeedProof(l.Link)
		tags, err := pocCheckOne(ctx, it, link, true)
		if err != nil {
			return cveRadarTags{}, err
		}
		if err := pocSaveVerdict(it.ID, l.Source, l.Link, tags, time.Now()); err != nil {
			return cveRadarTags{}, err
		}
		if i == 0 || pocKindRank[tags.PoC] > pocKindRank[best.PoC] {
			best = tags
		}
	}
	return best, nil
}

// cveRereviewWebItems keeps the AI-reviewed web CVEs whose PoC is not fake,
// highest CVSS first. Heuristic-only items are left out: the point of the
// re-review is the AI's verdict.
func cveRereviewWebItems(items []cveRadarItem) []cveRadarItem {
	var web []cveRadarItem
	for _, it := range items {
		if it.ID == "" || !it.Tags.AI || it.Tags.Surface != "web" || pocRejectedWhy[it.Tags.PoC] != "" {
			continue
		}
		web = append(web, it)
	}
	sort.SliceStable(web, func(i, j int) bool { return web[i].CVSS > web[j].CVSS })
	return web
}

// cveRereviewText renders the bulk message. The webhook sender splits it
// into Discord-sized chunks on line boundaries.
func cveRereviewText(web []cveRadarItem, reviewed, days int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[CVE RADAR] **AI re-review: %d web CVE(s)** out of %d alerted in the last %d day(s) (fake PoCs dropped):\n",
		len(web), reviewed, days)
	for _, it := range web {
		b.WriteString(cveRadarAlertLine(it))
	}
	return b.String()
}
