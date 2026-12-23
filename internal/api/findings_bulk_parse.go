package api

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// parseFindingBatch turns the markdown document a batch of write-ups already
// lives in into findings — one per top-level heading, with the whole block kept
// as that finding's report.
//
// The shape it reads is the one the reports are written in:
//
//	# Finding 01 — Stored XSS in the guest portal
//	Host: app.example.com
//	Program: ywh acme
//	Severity: high
//	Report: https://yeswehack.com/reports/12345
//
//	## Steps to reproduce
//	...
//
// The splitting heading level is the SHALLOWEST one in the document, so a set
// of write-ups filed under `## Finding N` with `### Steps` inside still splits
// on the write-ups. A document with no headings splits on `---` rules instead,
// and its first non-empty line is the title.

// bulkMetaKeys maps the labels a write-up uses to the field they fill. Only
// these keys are read, so a prose line like "Impact: an attacker can ..." is
// left in the report body where it belongs.
var bulkMetaKeys = map[string]string{
	"host": "host", "target": "host", "domain": "host", "asset": "host", "affected host": "host",
	"program": "program", "platform": "platform",
	"severity": "severity", "cvss": "cvss", "cve": "cve", "status": "status",
	"url": "matched_at", "endpoint": "matched_at", "location": "matched_at",
	"matched at": "matched_at", "affected url": "matched_at", "affected endpoint": "matched_at",
	"report": "report_ref", "report link": "report_ref", "report ref": "report_ref",
	"report url": "report_ref", "submitted": "report_ref", "ticket": "report_ref",
	"poc": "poc_ref", "poc link": "poc_ref", "proof": "poc_ref", "poc url": "poc_ref",
	"notes": "notes", "evidence": "notes",
}

// bulkMetaScanLines is how far into a block the metadata lines are looked for.
// They sit directly under the heading in every write-up; scanning the whole
// block would start reading the report's prose.
const bulkMetaScanLines = 25

// parseReportLinks reads a text that is nothing but links of reports: each is a finding that
// the submissions sync fills in. nil for any other text.
func parseReportLinks(text string) []bulkFindingIn {
	var out []bulkFindingIn
	seen := map[string]bool{}
	for _, link := range strings.Fields(text) {
		site, ids := db.ReportNames(link, "")
		if site == "" || !strings.HasPrefix(strings.ToLower(link), "https://") || !strings.ContainsAny(ids[0], "0123456789") {
			return nil
		}
		if !seen[site+ids[0]] {
			seen[site+ids[0]] = true
			out = append(out, bulkFindingIn{Title: db.ReportTitle(ids[0]), Platform: site, Status: "submitted", ReportRef: link, Source: "platform-import", report: ids[0]})
		}
	}
	return out
}

func parseFindingBatch(text string) ([]bulkFindingIn, error) {
	if links := parseReportLinks(text); links != nil {
		return links, nil
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	blocks := splitFindingBlocks(lines)
	if len(blocks) == 0 {
		return nil, fmt.Errorf("no findings found — give each one a '# Title' heading, or separate them with a line of ---")
	}
	out := make([]bulkFindingIn, 0, len(blocks))
	for _, b := range blocks {
		if f, ok := parseFindingBlock(b); ok {
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no findings found — every block was empty or had no title")
	}
	return out, nil
}

// splitFindingBlocks cuts the document into one block per finding.
func splitFindingBlocks(lines []string) [][]string {
	level := shallowestHeadingLevel(lines)
	var blocks [][]string
	var cur []string
	flush := func() {
		for len(cur) > 0 && strings.TrimSpace(cur[len(cur)-1]) == "" {
			cur = cur[:len(cur)-1]
		}
		if len(cur) > 0 {
			blocks = append(blocks, cur)
		}
		cur = nil
	}
	inFence := false
	for _, ln := range lines {
		if isFenceLine(ln) {
			inFence = !inFence
		}
		switch {
		case inFence:
			// A '# comment' or a '---' inside a code block is content.
		case level > 0 && headingLevel(ln) == level:
			flush()
		case level == 0 && isHorizontalRule(ln):
			flush()
			continue // the rule itself belongs to neither block
		}
		cur = append(cur, ln)
	}
	flush()
	return blocks
}

func headingLevel(ln string) int {
	n := 0
	for n < len(ln) && ln[n] == '#' {
		n++
	}
	if n == 0 || n > 6 || n >= len(ln) || ln[n] != ' ' {
		return 0
	}
	return n
}

func shallowestHeadingLevel(lines []string) int {
	best, inFence := 0, false
	for _, ln := range lines {
		if isFenceLine(ln) {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		if l := headingLevel(ln); l > 0 && (best == 0 || l < best) {
			best = l
		}
	}
	return best
}

func isFenceLine(ln string) bool {
	t := strings.TrimSpace(ln)
	return strings.HasPrefix(t, "```") || strings.HasPrefix(t, "~~~")
}

// isHorizontalRule matches a markdown rule (--- / *** / ___), the separator
// used when the write-ups carry no headings.
func isHorizontalRule(ln string) bool {
	t := strings.TrimSpace(ln)
	if len(t) < 3 {
		return false
	}
	c := t[0]
	if c != '-' && c != '*' && c != '_' {
		return false
	}
	return strings.Trim(t, string(c)) == ""
}

func parseFindingBlock(block []string) (bulkFindingIn, bool) {
	var f bulkFindingIn
	body := strings.TrimSpace(strings.Join(block, "\n"))
	if body == "" {
		return f, false
	}
	f.ReportMD = body

	start := 0
	if l := headingLevel(block[0]); l > 0 {
		f.Title = cleanFindingTitle(strings.TrimSpace(block[0][l:]))
		start = 1
	}

	limit := start + bulkMetaScanLines
	if limit > len(block) {
		limit = len(block)
	}
	for i := start; i < limit; i++ {
		ln := block[i]
		if isFenceLine(ln) || headingLevel(ln) > 0 {
			break // the report's body starts here
		}
		key, val, ok := parseMetaLine(ln)
		if !ok {
			continue
		}
		applyBulkMeta(&f, key, val)
	}

	// No heading: the first non-empty line is the title (a ----separated block).
	if f.Title == "" {
		for _, ln := range block {
			if t := strings.TrimSpace(ln); t != "" {
				if _, _, isMeta := parseMetaLine(ln); isMeta {
					continue
				}
				f.Title = cleanFindingTitle(t)
				break
			}
		}
	}
	if f.Title == "" {
		return f, false
	}
	return f, true
}

// parseMetaLine reads "Host: app.example.com", "- **Host:** app.example.com"
// and "* host — app.example.com" alike, returning a known field key.
func parseMetaLine(ln string) (key, val string, ok bool) {
	t := strings.TrimSpace(ln)
	t = strings.TrimLeft(t, "-*+ \t")
	t = strings.ReplaceAll(t, "**", "")
	t = strings.ReplaceAll(t, "__", "")
	i := strings.Index(t, ":")
	if i <= 0 {
		return "", "", false
	}
	k := strings.ToLower(strings.TrimSpace(t[:i]))
	field, known := bulkMetaKeys[k]
	if !known {
		return "", "", false
	}
	v := strings.TrimSpace(t[i+1:])
	v = strings.Trim(v, "`")
	v = strings.TrimSpace(strings.Trim(v, "<>"))
	if v == "" || v == "—" || v == "-" || strings.EqualFold(v, "n/a") {
		return "", "", false
	}
	return field, v, true
}

func applyBulkMeta(f *bulkFindingIn, key, val string) {
	set := func(dst *string) {
		if strings.TrimSpace(*dst) == "" {
			*dst = val
		}
	}
	switch key {
	case "host":
		set(&f.Host)
	case "program":
		set(&f.Program)
	case "platform":
		set(&f.Platform)
	case "severity":
		if f.Severity == "" {
			f.Severity = normalizeBatchSeverity(val)
		}
	case "cvss":
		if f.CVSS == 0 {
			// "7.5 (High)" and "CVSS:3.1/AV:N/..." both appear in write-ups;
			// take the leading number and ignore anything else.
			if n, err := strconv.ParseFloat(strings.Fields(val)[0], 64); err == nil && n >= 0 && n <= 10 {
				f.CVSS = n
			}
		}
	case "cve":
		set(&f.CVE)
	case "status":
		if f.Status == "" {
			f.Status = strings.ToLower(val)
		}
	case "matched_at":
		set(&f.MatchedAt)
	case "report_ref":
		set(&f.ReportRef)
	case "poc_ref":
		set(&f.PocRef)
	case "notes":
		set(&f.Notes)
	}
}

// normalizeBatchSeverity accepts the words a write-up uses ("High", "P1",
// "Critical (9.8)") and returns the pipeline's own value, or "" when it is not
// one of them — an unrecognised severity is dropped rather than guessed at.
func normalizeBatchSeverity(v string) string {
	s := strings.ToLower(strings.TrimSpace(v))
	if i := strings.IndexAny(s, "(["); i > 0 {
		s = strings.TrimSpace(s[:i])
	}
	switch s {
	case "critical", "crit", "p1":
		return "critical"
	case "high", "p2":
		return "high"
	case "medium", "med", "moderate", "p3":
		return "medium"
	case "low", "p4":
		return "low"
	case "info", "informational", "none", "p5":
		return "info"
	}
	return ""
}

// cleanFindingTitle strips the numbering a batch heading carries ("Finding 01 —
// ", "3) ") so the stored title is the finding itself. A title that is ONLY a
// number keeps it rather than becoming empty.
func cleanFindingTitle(t string) string {
	t = strings.TrimSpace(strings.Trim(strings.TrimSpace(t), "#"))
	low := strings.ToLower(t)
	for _, p := range []string{"finding ", "bug ", "issue ", "vuln ", "vulnerability "} {
		if strings.HasPrefix(low, p) {
			t = strings.TrimSpace(t[len(p):])
			break
		}
	}
	i := 0
	for i < len(t) && t[i] >= '0' && t[i] <= '9' {
		i++
	}
	if i > 0 {
		rest := strings.TrimSpace(t[i:])
		for _, sep := range []string{"—", "–", "-", ":", ".", ")"} {
			if strings.HasPrefix(rest, sep) {
				if after := strings.TrimSpace(strings.TrimPrefix(rest, sep)); after != "" {
					return after
				}
			}
		}
	}
	return t
}
