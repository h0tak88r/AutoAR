package report

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/text"
)

// Quality is the proof-strength descriptor of one finding: how far exploitation
// actually reached (PoE), whether the claim was machine-verified, what was tried
// and did not work, why the conclusion still holds, and how many traffic
// exchanges are bound to it as evidence.
//
// The task report and the findings exports render it through the same helpers so
// one finding never says two different things in two deliverables. Deliberate
// design rule: an honest gap (unverified, zero bound traffic, unreported) is
// printed, never silently dropped — a report that hides its own weakness is
// worth less than one that states it.
type Quality struct {
	PoE                   int
	Verification          string
	VerificationNote      string
	ConfidenceRationale   string
	Counterevidence       string
	TrafficCount          int
	RecordID              int64  // standalone findings-table id; 0 = no row
	Report                string // reporter-written detailed report body (Markdown)
	EvidenceVersion       int64  // version of the evidence bound to the row
	ReportEvidenceVersion int64  // evidence version the stored report was written against

	// Missing marks a finding node with no standalone findings row at all: no
	// PoE level, no verification state and no traffic binding was ever recorded.
	// It is distinct from a row that exists and says unverified.
	Missing bool

	// Unavailable marks a lookup that could not be read at all (the row map is
	// nil, i.e. the query failed). It is deliberately a third state: a failed
	// lookup is not evidence about the finding, so it must never be rendered as
	// "no finding record" and never as "unverified".
	Unavailable bool
}

// ReportStale reports whether the stored report predates the evidence it
// describes. Both surfaces ask this one function, so the task report and the
// findings export cannot disagree about the same report.
func (q Quality) ReportStale() bool {
	return reportStale(q.Report, q.EvidenceVersion, q.ReportEvidenceVersion)
}

// reportStale is the predicate behind ReportStale, taking the raw row fields so
// callers holding a db.DBFinding (the export path) ask the same question.
func reportStale(report string, evidenceVersion, reportEvidenceVersion int64) bool {
	return report != "" && evidenceVersion != reportEvidenceVersion
}

// qualityFromRows builds a Quality from the report's single quality lookup,
// keyed by finding node id. A nil map means the lookup itself failed
// (unavailable); an empty map means the task genuinely has no standalone rows.
func qualityFromRows(nodeID int64, rows map[int64]db.FindingQuality) Quality {
	if rows == nil {
		return Quality{Unavailable: true}
	}
	q, ok := rows[nodeID]
	if !ok {
		return Quality{Missing: true}
	}
	return Quality{
		PoE:                   q.PoeLevel,
		Verification:          q.VerificationStatus,
		VerificationNote:      q.VerificationNote,
		ConfidenceRationale:   q.ConfidenceRationale,
		Counterevidence:       q.Counterevidence,
		TrafficCount:          q.TrafficCount,
		RecordID:              q.ID,
		Report:                q.Report,
		EvidenceVersion:       q.EvidenceVersion,
		ReportEvidenceVersion: q.ReportEvidenceVersion,
	}
}

// qualityFromDBFinding builds a Quality from a standalone findings row.
func qualityFromDBFinding(f *db.DBFinding) Quality {
	return Quality{
		PoE:                   f.PoELevel,
		Verification:          f.VerificationStatus,
		VerificationNote:      f.VerificationNote,
		ConfidenceRationale:   f.ConfidenceRationale,
		Counterevidence:       f.Counterevidence,
		TrafficCount:          f.TrafficCount,
		RecordID:              f.ID,
		Report:                f.Report,
		EvidenceVersion:       f.EvidenceVersion,
		ReportEvidenceVersion: f.ReportEvidenceVersion,
	}
}

// Keep the explanation alongside the verification result, ahead of any long
// evidence block. The traffic section, when present, supplies its own count.
func writeAssessment(b *strings.Builder, q Quality, evidence, level string, showCount bool) {
	fmt.Fprintf(b, "%s Verification and confidence\n\n", level)
	b.WriteString(qualityBullets(q, showCount))
	b.WriteString(qualityNarrative(q))
	if strings.TrimSpace(evidence) != "" {
		fmt.Fprintf(b, "%s Evidence\n\n%s\n", level, fencedBlock(evidence))
	}
}

// qualityBullets renders the proof-strength bullets (record id, PoE level,
// verification state, bound evidence count, verification note). A separate
// traffic section can supply the count. Missing and unreadable records have
// no known proof level or traffic count.
func qualityBullets(q Quality, showCount bool) string {
	var b strings.Builder
	// A failed lookup is not an absence: say the fields could not be read, and say
	// nothing else. A DB error must never turn into a claim about the finding.
	if q.Unavailable {
		b.WriteString("- **Verification**: unknown (quality lookup failed — proof strength unavailable)\n\n")
		return b.String()
	}
	if q.Missing {
		b.WriteString("- **Verification**: not assessed (no finding record — quality fields unavailable)\n\n")
		return b.String()
	}
	if q.RecordID > 0 {
		fmt.Fprintf(&b, "- **Finding record**: #%d\n", q.RecordID)
	}
	fmt.Fprintf(&b, "- **Verification**: %s\n", verificationLabel(q.Verification))
	fmt.Fprintf(&b, "- **PoE level**: %d\n", q.PoE)
	if showCount {
		if q.TrafficCount > 0 {
			fmt.Fprintf(&b, "- **Proof**: %d bound traffic exchange(s)\n", q.TrafficCount)
		} else {
			b.WriteString("- **Proof**: no bound traffic evidence\n")
		}
	}
	if note := oneLine(q.VerificationNote); note != "" {
		fmt.Fprintf(&b, "- **Verification note**: %s\n", note)
	}
	b.WriteString("\n")
	return b.String()
}

// qualityNarrative renders the two prose attestations, each only when it was
// actually written — an absent one produces no heading at all, so a reader can
// never mistake an empty field for an empty claim.
func qualityNarrative(q Quality) string {
	if q.Missing || q.Unavailable {
		return ""
	}
	var b strings.Builder
	if strings.TrimSpace(q.ConfidenceRationale) != "" {
		fmt.Fprintf(&b, "**Confidence rationale**:\n\n%s\n\n", q.ConfidenceRationale)
	}
	if strings.TrimSpace(q.Counterevidence) != "" {
		fmt.Fprintf(&b, "**Counterevidence**:\n\n%s\n\n", q.Counterevidence)
	}
	return b.String()
}

// staleReportNotice is the one warning both surfaces print when the evidence moved
// after the report was written. The task report and the findings export both call
// it, so the two deliverables can never drift on the same claim. It sits next to
// Quality.ReportStale so the predicate and its wording stay together.
func staleReportNotice(stale bool) string {
	if !stale {
		return ""
	}
	return "> **Outdated report** — The evidence has changed; the detailed report needs updating.\n\n"
}

// Only fold a redundant opening title. A different heading, internal headings,
// code samples, and the rest of the author's Markdown pass through unchanged.
func reportBody(body, name, severity string, legacySeverity ...string) string {
	first, rest, _ := strings.Cut(strings.TrimLeft(body, "\r\n"), "\n")
	title := strings.TrimSuffix(first, "\r")
	if title == "# "+name || title == "# "+findingHeading(severity, name) {
		return strings.TrimLeft(rest, "\r\n")
	}
	for _, legacy := range legacySeverity {
		if legacy != "" && (title == "# "+findingHeading(legacy, name) || title == "# "+findingHeading(db.NormalizeSeverity(legacy), name)) {
			return strings.TrimLeft(rest, "\r\n")
		}
	}
	if db.NormalizeSeverity(severity) == db.SeverityMedium && title == "# "+findingHeading("moderate", name) {
		return strings.TrimLeft(rest, "\r\n")
	}
	return body
}

// reportMaxReportBytes caps the detailed report inlined into the task report, so
// one finding cannot dominate a document that also has to list every other one.
const reportMaxReportBytes = 8 << 10

// detailedReport renders the reporter-written body (overview / impact /
// reproduction / evidence / fix), capped, for the task report. heading lets the
// caller keep the document's own structure: the task report uses a bold label
// (it is one block among many findings), the single-finding export uses an H2 so
// the body stays a section like its siblings. Nothing is rendered when the body
// was never written.
func detailedReport(body, heading string) string {
	return detailedReportLimit(body, heading, reportMaxReportBytes)
}

// detailedReportFull renders the same body uncapped. The findings export is the
// canonical per-finding document, so it must never silently shorten the report.
func detailedReportFull(body, heading string) string {
	return detailedReportLimit(body, heading, 0)
}

// detailedReportLimit caps body at limit bytes (0 = uncapped).
func detailedReportLimit(body, heading string, limit int) string {
	return detailedReportShaped(body, heading, limit, nil)
}

// detailedReportShaped caps body at limit bytes (0 = uncapped) and then applies
// shape, when given, to the text that will actually be rendered. Shaping after
// the cut keeps any parsing it does bounded by limit rather than by the size a
// finding's owner chose to store.
func detailedReportShaped(body, heading string, limit int, shape func(string) string) string {
	if strings.TrimSpace(body) == "" {
		return ""
	}
	// The body is written by the agent and can carry invalid bytes of its own (a
	// pasted tool output, a decoded attachment). The document is UTF-8 either
	// way, so they become the replacement character here, once, instead of
	// shortening the report.
	s := strings.ToValidUTF8(strings.Trim(body, "\r\n"), "\uFFFD")
	if limit > 0 && len(s) > limit {
		cut := s[:limit]
		// Back off an incomplete rune at the cut, and only that: the loop is
		// bounded by the longest rune, so a body full of replacement characters
		// cannot make it walk back through the whole document.
		for i := 0; i < utf8.UTFMax && len(cut) > 0 && !utf8.ValidString(cut); i++ {
			cut = cut[:len(cut)-1]
		}
		cut = strings.TrimRight(cut, " \t\r\n")
		// Rune safety is not enough: a cut inside an open ``` fence would swallow the
		// truncation note — and every section after it, other findings included — into
		// the stale code block. Close the fence before the note so the rest of the
		// document still parses as the document.
		if fence := unclosedFence(cut); fence != "" {
			cut += "\n" + fence
		}
		if shape != nil {
			cut = shape(cut)
		}
		return heading + "\n\n" + cut +
			fmt.Sprintf("\n\n_Detailed report truncated at %d KiB; read the full text from the finding record._\n\n", limit>>10)
	}
	if shape != nil {
		s = shape(s)
	}
	return heading + "\n\n" + s + "\n\n"
}

// unclosedFence returns the delimiter of a code fence still open at the cut.
// Shorter runs, the other fence character, and closing runs followed by text
// are code content, not closing fences (CommonMark §4.5).
func unclosedFence(s string) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
	fence := ""
	for line := range strings.SplitSeq(s, "\n") {
		indent := 0
		for indent < len(line) && indent < 4 && line[indent] == ' ' {
			indent++
		}
		if indent > 3 {
			continue
		}
		line = line[indent:]
		if len(line) < 3 || (line[0] != '`' && line[0] != '~') {
			continue
		}
		n := 1
		for n < len(line) && line[n] == line[0] {
			n++
		}
		if n < 3 {
			continue
		}
		tail := line[n:]
		if fence == "" {
			// A backtick in the info string makes this an ordinary text line.
			if line[0] == '`' && strings.ContainsRune(tail, '`') {
				continue
			}
			fence = line[:n]
		} else if line[0] == fence[0] && n >= len(fence) && strings.Trim(tail, " \t") == "" {
			fence = ""
		}
	}
	return fence
}

// verificationLabel renders a verification state for a human-readable document.
// The five labels match the ones the web UI already shows for the same values; an
// unrecognised value is printed verbatim instead of hidden, so a new state can
// never silently disappear from a report.
func verificationLabel(s string) string {
	switch s {
	case "", db.VerificationUnverified:
		return "Unverified"
	case db.VerificationVerified:
		return "Verified"
	case db.VerificationBlocked:
		return "Blocked"
	case db.VerificationNotAssessed:
		return "Not assessed"
	case db.VerificationFalsePositive:
		return "False positive"
	}
	return s
}

// oneLine collapses a note onto a single line so it can sit inside a bullet.
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// headingEdit is one heading rewrite: src[start:end] is replaced by a run of
// depth+shift '#' characters followed by tail. For an ATX heading the range is
// the opening marker and tail is empty; for a setext heading the range spans
// the content and underline and tail carries the content back as ATX.
type headingEdit struct {
	start, end, depth int
	tail              string
}

// atxMarker locates the opening '#' run of an ATX heading whose first content
// byte is at contentStart. ok is false when no run precedes it (setext).
func atxMarker(src []byte, contentStart int) (edit headingEdit, ok bool) {
	end := contentStart
	for end > 0 && (src[end-1] == ' ' || src[end-1] == '\t') {
		end--
	}
	start := end
	for start > 0 && src[start-1] == '#' {
		start--
	}
	return headingEdit{start: start, end: end, depth: end - start}, end > start
}

// lineEnd returns the index of the LF that ends the line containing pos, or
// len(parsed) when it is the last line.
func lineEnd(parsed []byte, pos int) int {
	for pos < len(parsed) && parsed[pos] != '\n' {
		pos++
	}
	return pos
}

// setextEdit turns a setext heading into an ATX one: the content lines are
// joined with single spaces and the underline is dropped. parsed is the
// LF-normalised copy used to find line ends; src supplies the text.
func setextEdit(src, parsed []byte, h *ast.Heading) headingEdit {
	lines := h.Lines()
	first, last := lines.At(0), lines.At(lines.Len()-1)
	parts := make([]string, 0, lines.Len())
	for i := 0; i < lines.Len(); i++ {
		seg := lines.At(i)
		part := strings.TrimRight(string(src[seg.Start:seg.Stop]), " \t\r\n")
		// A backslash ending a non-final line is a hard break, which the space
		// that joins the lines already stands in for; keep a final one literal.
		if i < lines.Len()-1 {
			part = strings.TrimSuffix(part, `\`)
		}
		parts = append(parts, part)
	}
	// Paragraph segments run past their LF, so step back onto the content line
	// before looking for the underline on the line after it.
	contentEnd := last.Stop
	if contentEnd > 0 && parsed[contentEnd-1] == '\n' {
		contentEnd--
	}
	contentEnd = lineEnd(parsed, contentEnd)
	underline := contentEnd
	if underline < len(parsed) {
		underline = lineEnd(parsed, underline+1)
	}
	title := strings.Join(parts, " ")
	// A trailing '#' run that was literal text in the setext title would be read
	// as an ATX closing sequence; escaping its first '#' keeps it in the title.
	if i := strings.LastIndexFunc(title, func(r rune) bool { return r != '#' }); i < len(title)-1 && (i < 0 || title[i] == ' ' || title[i] == '\t') {
		title = title[:i+1] + `\` + title[i+1:]
	}
	return headingEdit{start: first.Start, end: underline, depth: h.Level, tail: " " + title}
}

// emptyATXMarkers finds the opening '#' runs of up to count empty ATX
// headings (`##`, `## `, `## ##`), which goldmark gives no line segments. They
// are the lines in parsed[lo:hi], the gap between the neighbouring leaf
// blocks, whose text after any container prefix is '#' characters, spaces
// and tabs.
func emptyATXMarkers(parsed []byte, lo, hi, count int) []headingEdit {
	var found []headingEdit
	for pos := lo; pos < hi && len(found) < count; {
		end := lineEnd(parsed, pos)
		if end > hi {
			end = hi
		}
		// Containers nest in any order (`- > ##`, `> - ##`), so strip quote and
		// list prefixes until a pass consumes nothing.
		i := pos
		for {
			j := i
			for j < end && (parsed[j] == ' ' || parsed[j] == '\t' || parsed[j] == '>') {
				j++
			}
			j += listMarkerEnd(parsed[j:end])
			if j == i {
				break
			}
			i = j
		}
		start := i
		for i < end && parsed[i] == '#' {
			i++
		}
		depth := i - start
		if depth >= 1 && depth <= 6 && strings.Trim(string(parsed[i:end]), " \t#\r") == "" {
			found = append(found, headingEdit{start: start, end: start + depth, depth: depth})
		}
		pos = end + 1
	}
	return found
}

// listMarkerEnd returns the length of a leading bullet or ordered list marker
// plus its following whitespace, or 0 when line does not start with one.
func listMarkerEnd(line []byte) int {
	i := 0
	switch {
	case len(line) >= 2 && (line[0] == '-' || line[0] == '*' || line[0] == '+'):
		i = 1
	default:
		for i < len(line) && i < 9 && line[i] >= '0' && line[i] <= '9' {
			i++
		}
		if i == 0 || i >= len(line) || (line[i] != '.' && line[i] != ')') {
			return 0
		}
		i++
	}
	if i >= len(line) || (line[i] != ' ' && line[i] != '\t') {
		return 0
	}
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	return i
}

// reindentMarkdownHeadings shifts every heading in body so the shallowest one
// reaches minDepth, keeping the relative structure and capping at h6. Headings
// are located with a CommonMark parser, so '#' lines inside fenced or indented
// code, list items and block quotes are never mistaken for headings. Setext
// headings are rewritten in ATX form so they shift with the rest. The body is
// returned unchanged when it has no heading shallower than minDepth.
func reindentMarkdownHeadings(body string, minDepth int) string {
	if minDepth <= 1 || minDepth > 6 {
		return body
	}
	src := []byte(body)
	// goldmark ends lines only at LF, so a lone CR would fold the next line into
	// the heading. Parse a same-length copy with lone CRs turned into LFs; the
	// offsets it reports still index src, which is what gets rewritten.
	parsed := src
	if strings.Contains(body, "\r") {
		parsed = []byte(body)
		for i := 0; i < len(parsed); i++ {
			if parsed[i] == '\r' && (i+1 == len(parsed) || parsed[i+1] != '\n') {
				parsed[i] = '\n'
			}
		}
	}
	doc := goldmark.DefaultParser().Parse(text.NewReader(parsed))

	var edits []headingEdit
	minFound := 7
	// Empty headings have no segments, so their markers are searched for in the
	// gap between the last leaf block seen before them and the first one after.
	lastStop, pendingEmpty := 0, 0
	_ = ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		if n.Type() == ast.TypeInline {
			return ast.WalkSkipChildren, nil
		}
		lines := n.Lines()
		hasLines := lines != nil && lines.Len() > 0
		if hasLines && pendingEmpty > 0 {
			edits = append(edits, emptyATXMarkers(parsed, lastStop, lines.At(0).Start, pendingEmpty)...)
			pendingEmpty = 0
		}
		if h, isHeading := n.(*ast.Heading); isHeading {
			if h.Level < minFound {
				minFound = h.Level
			}
			switch {
			case !hasLines:
				pendingEmpty++
			default:
				if e, ok := atxMarker(src, lines.At(0).Start); ok {
					edits = append(edits, e)
				} else {
					edits = append(edits, setextEdit(src, parsed, h))
				}
			}
		}
		if hasLines {
			// Code block segments keep their LF, so Stop can already sit on the next
			// line; measure from the segment's last byte instead.
			last := lines.At(lines.Len() - 1)
			lastStop = lineEnd(parsed, max(last.Stop-1, last.Start))
		}
		return ast.WalkContinue, nil
	})
	if pendingEmpty > 0 {
		edits = append(edits, emptyATXMarkers(parsed, lastStop, len(parsed), pendingEmpty)...)
	}
	if minFound >= minDepth || len(edits) == 0 {
		return body
	}
	shift := minDepth - minFound

	var out strings.Builder
	out.Grow(len(src) + len(edits)*shift)
	prev := 0
	for _, e := range edits {
		if e.start < prev {
			continue // overlapping edit: never let a rewrite slice backwards
		}
		out.Write(src[prev:e.start])
		out.WriteString(strings.Repeat("#", min(e.depth+shift, 6)))
		out.WriteString(e.tail)
		prev = e.end
	}
	out.Write(src[prev:])
	return out.String()
}
