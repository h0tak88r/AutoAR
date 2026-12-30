package api

// POST /scan/swagger (MCP run_scan type=swagger): test what the Swagger and
// OpenAPI documents of an API list, without a login (internal/scanner/apidocs).
// urls are the documents (JSON or YAML) or the pages that show them. Only
// requests that read are sent unless changes=true. A host that is out of scope,
// or whose program is paused or closed, is never asked.
//
// Two files come of it: swagger-hits.json has the operations that answered,
// graded by what was seen (those from low up become findings), and
// swagger-endpoints.json has every operation that was tested.

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/scanner/apidocs"
	"github.com/h0tak88r/AutoAR/internal/triage"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const (
	swaggerScan          = "swagger"
	swaggerHitsFile      = "swagger-hits.json"
	swaggerEndpointsFile = "swagger-endpoints.json"
	swaggerEndpointsKind = "swagger-endpoints"

	swaggerMaxURLs  = 50
	swaggerCardRows = 10 // operations in one message
)

var swaggerAudit = apidocs.Audit // a seam for tests

func scanSwagger(c *gin.Context) {
	var req ScanRequest
	if !bindOrBad(c, &req) {
		return
	}
	var given []string
	if req.URL != nil {
		given = append(given, *req.URL)
	}
	if req.URLs != nil {
		given = append(given, *req.URLs...)
	}
	urls, err := swaggerURLs(given)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	restart := replayScanID(c) != "" // which keeps the webhook it was started with
	hook := ""
	if req.Webhook != nil && !restart {
		if hook, err = readScanWebhook(*req.Webhook); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}
	// It is kept with the scan, masked wherever it is shown, not in its settings.
	if v, ok := c.Get(scanLaunchCtxKey); ok {
		if l, ok := v.(pendingLaunch); ok {
			l.body = string(withScheduleWebhook([]byte(l.body), ""))
			c.Set(scanLaunchCtxKey, l)
		}
	}
	scanID := generateScanID(c)
	if err := setScanWebhook(scanID, hook); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	what := urls[0]
	if len(urls) > 1 {
		what = fmt.Sprintf("%d addresses", len(urls))
		if name := "Swagger: " + what; !restart {
			stashScanMeta(scanID, &name, nil)
		}
	}
	startSwagger(scanID, urls, req.Changes != nil && *req.Changes)
	okStarted(c, scanID, "Swagger scan started for "+what)
}

// startSwagger runs the scan. Its command has all it takes to run it again.
func startSwagger(scanID string, urls []string, changes bool) {
	opts := []string{boolOpt("changes", changes)}
	for _, u := range urls[1:] {
		opts = append(opts, "url="+u)
	}
	go RunScanInProcessWithCommand(scanID, swaggerScan, urls[0], inprocessCommand(swaggerScan, urls[0], opts...), func() error {
		return runSwagger(scanID, urls, changes)
	})
}

// swaggerCommand reads what startSwagger wrote.
func swaggerCommand(target, command string) (urls []string, changes bool) {
	urls = []string{target}
	for _, f := range strings.Fields(command) {
		if u, ok := strings.CutPrefix(f, "url="); ok {
			urls = append(urls, u)
		}
	}
	return urls, commandFlag(command, "changes")
}

var schemeSlashesRe = regexp.MustCompile(`(?i)^(https?):/+`)

// swaggerURLs reads the addresses, each one a line, an item or a word.
func swaggerURLs(given []string) ([]string, error) {
	var out []string
	for _, s := range strings.Fields(strings.Join(given, "\n")) {
		if s = strings.Trim(s, ",;"); s == "" {
			continue
		}
		s = schemeSlashesRe.ReplaceAllString(s, "$1://")
		if !strings.Contains(s, "://") {
			s = "https://" + s
		}
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" || !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
			return nil, fmt.Errorf("%q is not a web address", clipStr(s, 200))
		}
		if err := validateScanTarget(s); err != nil {
			return nil, fmt.Errorf("invalid target: %w", err)
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("a swagger scan needs the address of a Swagger or OpenAPI document, or of the page that shows it")
	}
	if len(out) > swaggerMaxURLs {
		return nil, fmt.Errorf("at most %d addresses in one scan", swaggerMaxURLs)
	}
	return out, nil
}

// swaggerRow is one operation in the result files.
type swaggerRow struct {
	Module   string `json:"module"`
	Target   string `json:"target"`
	Finding  string `json:"finding"`
	Severity string `json:"severity"`
	Reason   string `json:"reason,omitempty"`
	Document string `json:"document"`
	apidocs.Endpoint
}

func swaggerHit(d apidocs.Document, e apidocs.Endpoint) swaggerRow {
	why := e.Finding()
	return swaggerRow{Module: swaggerScan, Target: e.URL, Finding: e.Method + " " + e.Path + ": " + why,
		Severity: e.Severity(), Reason: why, Document: d.Spec, Endpoint: e}
}

func runSwagger(scanID string, urls []string, changes bool) error {
	noteScanWebhook(scanID)
	known := map[string]string{}
	var hits, all []swaggerRow
	_, err := swaggerAudit(utils.CurrentScanContext(), apidocs.Options{
		URLs:    urls,
		Changes: changes,
		Scope: func(host string) string {
			s, ok := known[host]
			if !ok {
				s = triageScopeFor(host).Status
				known[host] = s
			}
			return s
		},
		Log: func(format string, args ...any) { stdLog(scanID, format, args...) },
		Done: func(d apidocs.Document) {
			for _, e := range d.Open() {
				hits = append(hits, swaggerHit(d, e))
			}
			for _, e := range d.Rows {
				e.Sample = clipStr(e.Sample, 300)
				all = append(all, swaggerRow{Module: swaggerScan, Target: e.URL, Severity: "info", Document: d.Spec, Endpoint: e,
					Finding: fmt.Sprintf("%s %s: HTTP %d", e.Method, e.Path, e.Status)})
			}
			tellSwaggerHits(scanID, d)
		},
	})
	// What was found stays, also when the scan is stopped.
	write := func(file string, rows []swaggerRow) {
		if werr := utils.WriteJSONToScanDir(scanID, file, rows); werr != nil {
			err = errors.Join(err, werr)
		}
	}
	if len(all) > 0 {
		write(swaggerEndpointsFile, all)
	}
	if len(hits) > 0 {
		write(swaggerHitsFile, hits)
	} else if err == nil {
		err = utils.WriteNoFindingsJSON(scanID, urls[0], swaggerScan, swaggerHitsFile)
	}
	return err
}

// tellSwaggerHits sends the open operations of one document to Discord, or to
// the scan's own webhook.
func tellSwaggerHits(scanID string, d apidocs.Document) {
	if open := d.Open(); len(open) > 0 {
		utils.QueueScanDiscord(scanID, "api_audits", swaggerCard(scanID, d, open))
	}
}

func swaggerCard(scanID string, d apidocs.Document, open []apidocs.Endpoint) utils.DiscordCard {
	lines := []string{"**Document:** " + discordCode(d.Spec, 300)}
	if u, err := url.Parse(d.Base); err == nil && u.Hostname() != "" {
		lines = append(lines, "**Scope:** "+raceScopeTag(raceProgramsForHost(u.Hostname())))
	}
	for i, e := range open {
		if i == swaggerCardRows {
			lines = append(lines, fmt.Sprintf("\n… and %d more on the page of the scan", len(open)-i))
			break
		}
		lines = append(lines, fmt.Sprintf("\n%s HTTP %d, %d bytes\n%s", discordCode(e.Method+" "+e.URL, 160), e.Status, e.Len, utils.DiscordEscape(e.Finding())))
		if e.Sample != "" {
			lines = append(lines, discordCode(apidocs.Redact(e.Sample), 100))
		}
	}
	noun := "endpoints"
	if len(open) == 1 {
		noun = "endpoint"
	}
	return utils.DiscordCard{
		Title: fmt.Sprintf("Swagger: %d %s open without a login", len(open), noun),
		URL:   "/scans/" + scanID,
		Level: open[0].Severity(),
		Text:  strings.Join(lines, "\n"),
		Fields: []utils.DiscordField{
			{Name: "Tested", Value: fmt.Sprintf("%d of %d", len(d.Rows), d.Listed)},
		},
	}
}

// parsedSwaggerRow is a row of either file for the page of the scan and for Findings.
func parsedSwaggerRow(v map[string]interface{}) parsedFinding {
	str := func(k string) string { s, _ := v[k].(string); return s }
	return parsedFinding{Severity: str("severity"), Target: str("target"), Finding: str("finding"), Path: str("path"),
		Module: swaggerScan, Kind: swaggerScan, Raw: v}
}

// swaggerEvidence gives a finding what was sent and what came back.
func swaggerEvidence(f *triage.Finding, raw map[string]interface{}) {
	str := func(k string) string { s, _ := raw[k].(string); return s }
	num := func(k string) int { n, _ := raw[k].(float64); return int(n) }
	f.TemplateID = swaggerScan + ":" + slugify(str("reason"), 80)
	f.Matcher = clipStr(str("method")+" "+str("path"), 300)
	f.Description = "Listed in " + str("document")
	f.Curl = str("curl")
	f.Response = fmt.Sprintf("HTTP %d, %s, %d bytes\n\n%s", num("status"), firstNonEmptyStr(str("content_type"), "no content type"), num("len"), str("sample"))
}
