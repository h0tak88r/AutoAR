package report

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/cvss"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/knowledge"
	"golang.org/x/text/unicode/norm"
)

// Rendering for the findings page "Export": renders a batch of findings table rows
// into a summary Markdown, a single-finding Markdown, or CSV. JSON is serialized
// directly from DTOs at the server layer, not here.

// sortFindingsForExport sorts by severity descending, then by time descending, consistent with the summary report's grouping.
func sortFindingsForExport(fs []*db.DBFinding) {
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := severityRank(db.NormalizeSeverity(fs[i].Severity)), severityRank(db.NormalizeSeverity(fs[j].Severity))
		if ri != rj {
			return ri < rj // smaller rank means more severe
		}
		return fs[i].CreatedAt.After(fs[j].CreatedAt)
	})
}

// findingTitle returns the vulnerability's readable title: name → class → "Uncategorized".
func findingTitle(f *db.DBFinding) string {
	return nz(f.Name, nz(f.VulnClass, "Uncategorized"))
}

// FindingsMarkdown includes the entire selection, including its triage decisions.
func FindingsMarkdown(fs []*db.DBFinding, generatedAt time.Time) string {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var b strings.Builder
	b.WriteString("# Vulnerability Findings Summary Report\n\n")
	fmt.Fprintf(&b, "- **Generated at**: %s\n\n", reportTime(generatedAt))
	b.WriteString("## Summary\n\n")
	fmt.Fprintf(&b, "- **Total findings**: %d\n\n", len(items))
	var counts findingCounts
	for _, f := range items {
		counts.add(db.NormalizeSeverity(f.Severity), qualityFromDBFinding(f))
	}
	counts.writeSummary(&b)

	if len(items) == 0 {
		b.WriteString("_No matching vulnerabilities._\n")
		return b.String()
	}

	b.WriteString("## Findings\n\n")
	for i, f := range items {
		if i > 0 {
			b.WriteString("---\n\n")
		}
		fmt.Fprintf(&b, "### %d. %s\n\n", i+1, findingHeading(db.NormalizeSeverity(f.Severity), findingTitle(f)))
		writeExportDetails(&b, f, nil)
	}
	return b.String()
}

// SingleFindingMarkdown renders one Markdown document for a ZIP archive.
func SingleFindingMarkdown(f *db.DBFinding, generatedAt time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", findingHeading(db.NormalizeSeverity(f.Severity), findingTitle(f)))
	writeExportDetails(&b, f, &generatedAt)
	return b.String()
}

// The standalone document has its own timestamp, section headings and
// attachment links. A combined export shares its timestamp across findings.
func writeExportDetails(b *strings.Builder, f *db.DBFinding, generatedAt *time.Time) {
	single := generatedAt != nil
	level, detailHeading := "####", "**Detailed report:**"
	if single {
		level, detailHeading = "##", "## Detailed Report"
	}
	name := findingTitle(f)
	writeFindingSummary(b, name, f.Summary, single)
	if f.VulnClass != "" && f.VulnClass != name {
		fmt.Fprintf(b, "- **Class**: %s\n", f.VulnClass)
	}
	fmt.Fprintf(b, "- **Status**: %s\n", nz(f.Status, "pending"))
	if cwe := knowledge.CanonicalCWE(f.VulnClass); cwe != "" {
		fmt.Fprintf(b, "- **CWE**: %s\n", cwe)
	}
	writeCVSSLine(b, f.CVSSVector, f.Severity)
	fmt.Fprintf(b, "- **Report stage**: %s\n", nz(f.ReportState, "none"))
	if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
		fmt.Fprintf(b, "- **Hunt**: %s\n", desc)
	}
	fmt.Fprintf(b, "- **Found at**: %s\n", reportTime(f.CreatedAt))
	if single {
		fmt.Fprintf(b, "- **Generated at**: %s\n", reportTime(*generatedAt))
	}
	b.WriteString("\n")

	q := qualityFromDBFinding(f)
	writeAssessment(b, q, f.Evidence, level, len(f.TrafficBindings) == 0)
	b.WriteString(findingTrafficMarkdown(f, single))
	b.WriteString(staleReportNotice(q.ReportStale()))
	rawBody := reportBody(f.Report, name, db.NormalizeSeverity(f.Severity), f.Severity)
	if single {
		b.WriteString(detailedReportFull(reindentMarkdownHeadings(rawBody, 2), detailHeading))
	} else {
		b.WriteString(detailedReportShaped(rawBody, detailHeading, 0, func(s string) string {
			return reindentMarkdownHeadings(s, 4)
		}))
	}
}

var unsafeFilenameChars = regexp.MustCompile(`[^\p{Han}\p{L}\p{N}._-]+`)

const maxFindingFilenameBaseBytes = 120

// stripCombiningAndFormat drops uncombined non-spacing marks (e.g. Arabic
// diacritics after NFC composition) and format controls (e.g. BiDi RLO/LRO)
// so they are omitted rather than turned into underscores between letters.
func stripCombiningAndFormat(s string) string {
	s = norm.NFC.String(s)
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	n := 0
	for i := range s {
		if i > maxBytes {
			break
		}
		n = i
	}
	if n == 0 && len(s) > 0 {
		_, size := utf8.DecodeRuneInString(s)
		if size <= maxBytes {
			return s[:size]
		}
		return ""
	}
	return s[:n]
}

// FindingFilename generates a safe .md filename for "one file per vulnerability", e.g.
// `critical_SQL_injection_123.md`. Strips path separators, combining diacritics, and
// control characters to avoid illegal paths inside the zip while preserving the ID suffix.
func FindingFilename(f *db.DBFinding) string {
	sev := unsafeFilenameChars.ReplaceAllString(stripCombiningAndFormat(db.NormalizeSeverity(f.Severity)), "_")
	sev = strings.Trim(sev, "._")
	if sev == "" {
		sev = "info"
	}
	title := unsafeFilenameChars.ReplaceAllString(stripCombiningAndFormat(findingTitle(f)), "_")
	title = strings.Trim(title, "._")
	suffix := fmt.Sprintf("_%d", f.ID)
	prefix := sev
	if title != "" {
		prefix = sev + "_" + title
	}
	budget := maxFindingFilenameBaseBytes - len(suffix)
	if len(prefix) > budget {
		prefix = strings.TrimRight(truncateUTF8Bytes(prefix, budget), "._")
	}
	var name string
	if prefix == "" {
		name = fmt.Sprintf("finding_%d", f.ID)
	} else {
		name = prefix + suffix
	}
	// Defensive: strip one more path layer to rule out zip slip.
	name = path.Base(name)
	if name == "" || name == "." || name == ".." {
		name = fmt.Sprintf("finding_%d", f.ID)
	}
	return name + ".md"
}

// writeCVSSLine renders the derived CVSS score/rating next to the stored
// vector. Nothing is written for a finding without a (valid) vector, so
// unscored findings export exactly as before. Severity is authoritative:
// when the rating disagrees with it, the line says so instead of hiding it.
func writeCVSSLine(b *strings.Builder, vector, severity string) {
	v, err := cvss.Parse(vector)
	if vector == "" || err != nil {
		return
	}
	fmt.Fprintf(b, "- **CVSS**: %.1f (%s) — %s", v.Score(), v.Rating(), v.String())
	if normalized := db.NormalizeSeverity(severity); normalized != v.Rating() {
		fmt.Fprintf(b, " (rating differs from severity: %s)", nz(normalized, "unrated"))
	}
	b.WriteString("\n")
}

// FindingsCSV renders a batch of findings as CSV (with a UTF-8 BOM so Excel detects the encoding correctly).
// It omits the long report/evidence full text and keeps only summary-level fields; use Markdown/JSON export for full text.
func FindingsCSV(fs []*db.DBFinding) []byte {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF") // UTF-8 BOM
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"ID", "Name", "Class", "Severity", "Status", "Report Stage", "Hunt", "Found At", "Summary", "Traffic Evidence Count", "Traffic Evidence IDs", "CWE", "CVSS Vector", "CVSS Score", "CVSS Rating"})
	for _, f := range items {
		cvssVector, cvssScore, cvssRating := "", "", ""
		if v, err := cvss.Parse(f.CVSSVector); f.CVSSVector != "" && err == nil {
			cvssVector = v.String()
			cvssScore = fmt.Sprintf("%.1f", v.Score())
			cvssRating = v.Rating()
		}
		_ = w.Write([]string{
			fmt.Sprintf("%d", f.ID),
			csvCell(findingTitle(f)),
			csvCell(f.VulnClass),
			csvCell(db.NormalizeSeverity(f.Severity)),
			csvCell(nz(f.Status, "pending")),
			csvCell(nz(f.ReportState, "none")),
			csvCell(f.TaskDescription),
			csvCell(f.CreatedAt.Format("2006-01-02 15:04:05")),
			csvCell(strings.TrimSpace(f.Summary)),
			fmt.Sprint(len(f.TrafficBindings)),
			csvCell(findingTrafficIDs(f)),
			csvCell(knowledge.CanonicalCWE(f.VulnClass)),
			csvCell(cvssVector),
			csvCell(cvssScore),
			csvCell(cvssRating),
		})
	}
	w.Flush()
	return buf.Bytes()
}

// csvCell prefixes cells that spreadsheet apps treat as formulas. encoding/csv
// only quotes delimiters; Excel/LibreOffice still evaluate a leading
// '=', '+', '-', '@', tab, or CR when the file is opened.
func csvCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

func findingTrafficIDs(f *db.DBFinding) string {
	ids := make([]string, 0, len(f.TrafficBindings))
	for _, b := range f.TrafficBindings {
		ids = append(ids, fmt.Sprint(b.ID))
	}
	return strings.Join(ids, ",")
}

func findingTrafficMarkdown(f *db.DBFinding, attachments bool) string {
	if len(f.TrafficBindings) == 0 {
		return ""
	}
	var out strings.Builder
	if attachments {
		out.WriteString("## Related Traffic Evidence\n\n")
	} else {
		out.WriteString("#### Related Traffic Evidence\n\n")
	}
	fmt.Fprintf(&out, "Evidence version: %d · bindings: %d\n\n", f.EvidenceVersion, len(f.TrafficBindings))
	for i, b := range f.TrafficBindings {
		fmt.Fprintf(&out, "%d. **Evidence #%d · %s** — `%s %s`, status %d\n", i+1, b.ID, b.Role, b.Snapshot.Method, strings.ReplaceAll(b.Snapshot.URL, "`", "%60"), b.Snapshot.Status)
		if b.Note != "" {
			fmt.Fprintf(&out, "   %s\n", strings.ReplaceAll(b.Note, "\n", "\n   "))
		}
		if attachments {
			fmt.Fprintf(&out, "   [Request message](evidence/%d/%d/request.http) · [Response message](evidence/%d/%d/response.http)\n", f.ID, b.ID, f.ID, b.ID)
		}
	}
	out.WriteString("\n")
	return out.String()
}

// fencedBlock wraps s in a Markdown code fence that is longer than any run of
// backticks inside s, so evidence that itself contains a ``` line (a captured
// response body, a README, a prompt) cannot close the block early and turn the
// rest of the text into live Markdown. The result ends with a newline.
func fencedBlock(s string) string {
	longest, run := 0, 0
	for _, r := range s {
		if r == '`' {
			run++
			if run > longest {
				longest = run
			}
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("`", max(3, longest+1))
	return fence + "\n" + s + "\n" + fence + "\n"
}
