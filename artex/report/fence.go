package report

import (
	"bytes"
	"strings"

	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/text"
	"github.com/yuin/goldmark/util"
)

// Only block structure matters here. Replace Goldmark's built-in HTML block
// parser with one aligned to micromark (the frontend's react-markdown /
// remark-parse parser) so HTML blocks cannot skew fence detection across
// findings.
var reportBlocks = newReportBlockParser()

func newReportBlockParser() parser.Parser {
	defaults := parser.DefaultBlockParsers()
	parsers := make([]util.PrioritizedValue, 0, len(defaults))
	for _, pv := range defaults {
		if pv.Priority == 900 {
			parsers = append(parsers, util.Prioritized(frontendHTMLBlockParser{}, 900))
			continue
		}
		parsers = append(parsers, pv)
	}
	return parser.NewParser(parser.WithBlockParsers(parsers...))
}

// unclosedFence returns the delimiter of a top-level code block that would
// absorb the next section. A fence inside a list or quote ends with its parent.
func unclosedFence(s string) string {
	if !strings.Contains(s, "```") && !strings.Contains(s, "~~~") {
		return ""
	}
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")

	// A closed block excludes the following blank line. An open block
	// consumes it, even if the opening fence was the last line of the body.
	source := []byte(s + "\n\n")
	doc := reportBlocks.Parse(text.NewReader(source))
	block, ok := doc.LastChild().(*ast.FencedCodeBlock)
	if !ok {
		return ""
	}
	lines := block.Lines()
	if lines.Len() == 0 || lines.At(lines.Len()-1).Stop != len(source) {
		return ""
	}

	// Goldmark stores the content lines, excluding the opener. Recover the
	// original delimiter from the line immediately before the first one.
	end := bytes.LastIndexByte(source[:lines.At(0).Start], '\n')
	if end < 0 {
		return ""
	}
	start := bytes.LastIndexByte(source[:end], '\n') + 1
	opener := bytes.TrimLeft(source[start:end], " ")
	n := 0
	for n < len(opener) && opener[n] == opener[0] {
		n++
	}
	return string(opener[:n])
}

// frontendHTMLBlockParser mirrors micromark-core-commonmark's html-flow rules
// (CommonMark 0.31.2 §4.6). Goldmark's built-in HTML block parser diverges in
// several places that flip fence state relative to react-markdown:
//   - Type 1 matches `<pre/>` (and `<script/>`, `<style/>`, `<textarea/>`) and
//     accepts `\f`/`\v` via `\s`, whereas micromark treats `<pre/>` as Type 7
//     and `<pre/> text` as paragraph text.
//   - Type 2 misses same-line short closers `<!-->` and `<!--->`.
//   - Type 4 only accepts uppercase `<!A...`, missing lowercase `<!doctype>`.
//   - Type 6/7 allow spaces after `</`, miss tabs (`\t`), allow `/>` on closing
//     tags, and allow `/` in unquoted Type 7 attribute values.
type frontendHTMLBlockParser struct{}

var (
	htmlRawTags = map[string]bool{
		"pre":      true,
		"script":   true,
		"style":    true,
		"textarea": true,
	}
	htmlBlockTags = map[string]bool{
		"address": true, "article": true, "aside": true, "base": true,
		"basefont": true, "blockquote": true, "body": true, "caption": true,
		"center": true, "col": true, "colgroup": true, "dd": true,
		"details": true, "dialog": true, "dir": true, "div": true,
		"dl": true, "dt": true, "fieldset": true, "figcaption": true,
		"figure": true, "footer": true, "form": true, "frame": true,
		"frameset": true, "h1": true, "h2": true, "h3": true, "h4": true,
		"h5": true, "h6": true, "head": true, "header": true, "hr": true,
		"html": true, "iframe": true, "legend": true, "li": true,
		"link": true, "main": true, "menu": true, "menuitem": true,
		"meta": true, "nav": true, "noframes": true, "ol": true,
		"optgroup": true, "option": true, "p": true, "param": true,
		"search": true, "section": true, "summary": true, "table": true,
		"tbody": true, "td": true, "tfoot": true, "th": true, "thead": true,
		"title": true, "tr": true, "track": true, "ul": true,
	}
	htmlCommentClose = []byte("-->")
	htmlPIClose      = []byte("?>")
	htmlCDATAClose   = []byte("]]>")
)

func (frontendHTMLBlockParser) Trigger() []byte {
	return []byte{'<'}
}

func (frontendHTMLBlockParser) Open(_ ast.Node, reader text.Reader, pc parser.Context) (ast.Node, parser.State) {
	line, segment := reader.PeekLine()
	pos := pc.BlockOffset()
	if pos < 0 || pc.BlockIndent() > 3 || pos >= len(line) || line[pos] != '<' {
		return nil, parser.NoChildren
	}
	content := trimLineEnding(line[pos:])
	canInterrupt := !ast.IsParagraph(pc.LastOpenedBlock().Node)

	kind, ok := classifyHTMLBlockOpen(content, canInterrupt)
	if !ok {
		return nil, parser.NoChildren
	}
	node := ast.NewHTMLBlock(kind)
	reader.AdvanceToEOL()
	node.Lines().Append(segment)
	return node, parser.NoChildren
}

func (frontendHTMLBlockParser) Continue(node ast.Node, reader text.Reader, _ parser.Context) parser.State {
	htmlBlock := node.(*ast.HTMLBlock)
	lines := htmlBlock.Lines()
	line, segment := reader.PeekLine()

	switch htmlBlock.HTMLBlockType {
	case ast.HTMLBlockType1:
		if lines.Len() == 1 {
			firstLine := lines.At(0)
			if htmlBlockType1Closed(firstLine.Value(reader.Source()), true) {
				return parser.Close
			}
		}
		if htmlBlockType1Closed(line, false) {
			htmlBlock.ClosureLine = segment
			reader.AdvanceToEOL()
			return parser.Close
		}
	case ast.HTMLBlockType2:
		if lines.Len() == 1 {
			firstLine := lines.At(0)
			if htmlBlockType2ClosedOnOpen(firstLine.Value(reader.Source())) {
				return parser.Close
			}
		}
		if bytes.Contains(line, htmlCommentClose) {
			htmlBlock.ClosureLine = segment
			reader.AdvanceToEOL()
			return parser.Close
		}
	case ast.HTMLBlockType3:
		if lines.Len() == 1 {
			firstLine := lines.At(0)
			if htmlBlockType3ClosedOnOpen(firstLine.Value(reader.Source())) {
				return parser.Close
			}
		}
		if bytes.Contains(line, htmlPIClose) {
			htmlBlock.ClosureLine = segment
			reader.AdvanceToEOL()
			return parser.Close
		}
	case ast.HTMLBlockType4:
		if lines.Len() == 1 {
			firstLine := lines.At(0)
			if htmlBlockType4ClosedOnOpen(firstLine.Value(reader.Source())) {
				return parser.Close
			}
		}
		if bytes.IndexByte(line, '>') >= 0 {
			htmlBlock.ClosureLine = segment
			reader.AdvanceToEOL()
			return parser.Close
		}
	case ast.HTMLBlockType5:
		if lines.Len() == 1 {
			firstLine := lines.At(0)
			if htmlBlockType5ClosedOnOpen(firstLine.Value(reader.Source())) {
				return parser.Close
			}
		}
		if bytes.Contains(line, htmlCDATAClose) {
			htmlBlock.ClosureLine = segment
			reader.AdvanceToEOL()
			return parser.Close
		}
	case ast.HTMLBlockType6, ast.HTMLBlockType7:
		if util.IsBlank(line) {
			return parser.Close
		}
	}

	node.Lines().Append(segment)
	reader.AdvanceToEOL()
	return parser.Continue | parser.NoChildren
}

func (frontendHTMLBlockParser) Close(_ ast.Node, _ text.Reader, _ parser.Context) {}

func (frontendHTMLBlockParser) CanInterruptParagraph() bool { return true }

func (frontendHTMLBlockParser) CanAcceptIndentedLine() bool { return false }

func classifyHTMLBlockOpen(content []byte, canInterrupt bool) (ast.HTMLBlockType, bool) {
	if len(content) < 2 || content[0] != '<' {
		return 0, false
	}
	switch content[1] {
	case '!':
		if len(content) >= 4 && content[2] == '-' && content[3] == '-' {
			return ast.HTMLBlockType2, true
		}
		if bytes.HasPrefix(content, []byte("<![CDATA[")) {
			return ast.HTMLBlockType5, true
		}
		if len(content) >= 3 && isASCIIAlpha(content[2]) {
			return ast.HTMLBlockType4, true
		}
		return 0, false
	case '?':
		return ast.HTMLBlockType3, true
	case '/':
		if len(content) < 3 || !isASCIIAlpha(content[2]) {
			return 0, false
		}
		end := scanTagName(content, 2)
		name := asciiLower(content[2:end])
		rest := content[end:]
		if htmlBlockTags[name] {
			if isType6Boundary(rest) {
				return ast.HTMLBlockType6, true
			}
			return 0, false
		}
		if !canInterrupt {
			return 0, false
		}
		if isCompleteCloseTagTail(rest) {
			return ast.HTMLBlockType7, true
		}
		return 0, false
	default:
		if !isASCIIAlpha(content[1]) {
			return 0, false
		}
		end := scanTagName(content, 1)
		name := asciiLower(content[1:end])
		rest := content[end:]
		if len(rest) > 0 && rest[0] != '/' && rest[0] != '>' && rest[0] != ' ' && rest[0] != '\t' {
			return 0, false
		}
		if htmlRawTags[name] && (len(rest) == 0 || rest[0] == '>' || rest[0] == ' ' || rest[0] == '\t') {
			return ast.HTMLBlockType1, true
		}
		if htmlBlockTags[name] {
			if isType6Boundary(rest) {
				return ast.HTMLBlockType6, true
			}
			return 0, false
		}
		if !canInterrupt {
			return 0, false
		}
		if isCompleteOpenTagTail(rest) {
			return ast.HTMLBlockType7, true
		}
		return 0, false
	}
}

func isType6Boundary(rest []byte) bool {
	if len(rest) == 0 {
		return true
	}
	switch rest[0] {
	case ' ', '\t', '>':
		return true
	case '/':
		return len(rest) >= 2 && rest[1] == '>'
	default:
		return false
	}
}

func isCompleteCloseTagTail(rest []byte) bool {
	i := skipSpacesAndTabs(rest, 0)
	if i >= len(rest) || rest[i] != '>' {
		return false
	}
	return skipSpacesAndTabs(rest, i+1) == len(rest)
}

// isCompleteOpenTagTail mirrors micromark's completeAttributeNameBefore ->
// completeEnd -> completeAfter state machine for Type 7 HTML blocks.
func isCompleteOpenTagTail(rest []byte) bool {
	const (
		stateAttrNameBefore = iota
		stateAttrName
		stateAttrNameAfter
		stateAttrValueBefore
		stateAttrValueQuoted
		stateAttrValueQuotedAfter
		stateAttrValueUnquoted
		stateCompleteEnd
		stateCompleteAfter
	)
	state := stateAttrNameBefore
	var quote byte
	i := 0
	for {
		var hasChar bool
		var c byte
		if i < len(rest) {
			hasChar = true
			c = rest[i]
		}
		switch state {
		case stateAttrNameBefore:
			if !hasChar {
				return false
			}
			switch {
			case c == '/':
				i++
				state = stateCompleteEnd
			case isAttrNameStart(c):
				i++
				state = stateAttrName
			case c == ' ' || c == '\t':
				i++
			default:
				state = stateCompleteEnd
			}
		case stateAttrName:
			if hasChar && isAttrNameChar(c) {
				i++
				continue
			}
			state = stateAttrNameAfter
		case stateAttrNameAfter:
			if hasChar && c == '=' {
				i++
				state = stateAttrValueBefore
			} else if hasChar && (c == ' ' || c == '\t') {
				i++
			} else {
				state = stateAttrNameBefore
			}
		case stateAttrValueBefore:
			if !hasChar || c == '<' || c == '=' || c == '>' || c == '`' {
				return false
			}
			if c == '"' || c == '\'' {
				quote = c
				i++
				state = stateAttrValueQuoted
			} else if c == ' ' || c == '\t' {
				i++
			} else {
				state = stateAttrValueUnquoted
			}
		case stateAttrValueQuoted:
			if !hasChar {
				return false
			}
			if c == quote {
				i++
				state = stateAttrValueQuotedAfter
			} else {
				i++
			}
		case stateAttrValueQuotedAfter:
			if hasChar && (c == '/' || c == '>' || c == ' ' || c == '\t') {
				state = stateAttrNameBefore
				continue
			}
			return false
		case stateAttrValueUnquoted:
			if !hasChar || isUnquotedAttrStop(c) {
				state = stateAttrNameAfter
				continue
			}
			i++
		case stateCompleteEnd:
			if hasChar && c == '>' {
				i++
				state = stateCompleteAfter
				continue
			}
			return false
		case stateCompleteAfter:
			if !hasChar {
				return true
			}
			if c == ' ' || c == '\t' {
				i++
				continue
			}
			return false
		}
	}
}

func htmlBlockType1Closed(line []byte, openLine bool) bool {
	s := trimLineEnding(line)
	start := 0
	if openLine {
		// Skip the opening '<tag' prefix so we only inspect what follows it.
		if idx := bytes.IndexByte(s, '<'); idx >= 0 {
			start = idx + 1
		}
	}
	for i := start; i < len(s); i++ {
		if s[i] != '<' || i+2 >= len(s) || s[i+1] != '/' {
			continue
		}
		j := i + 2
		for j < len(s) && isASCIIAlpha(s[j]) && j-(i+2) <= 8 {
			j++
		}
		if j < len(s) && s[j] == '>' && htmlRawTags[asciiLower(s[i+2:j])] {
			return true
		}
	}
	return false
}

func htmlBlockType2ClosedOnOpen(line []byte) bool {
	s := trimLineEnding(line)
	idx := bytes.Index(s, []byte("<!--"))
	if idx < 0 {
		return false
	}
	after := s[idx+4:]
	i := 0
	for i < len(after) && after[i] == '-' {
		i++
	}
	if i < len(after) && after[i] == '>' {
		return true
	}
	return bytes.Contains(after, htmlCommentClose)
}

func htmlBlockType3ClosedOnOpen(line []byte) bool {
	s := trimLineEnding(line)
	idx := bytes.Index(s, []byte("<?"))
	if idx < 0 {
		return false
	}
	return bytes.Contains(s[idx+1:], htmlPIClose)
}

func htmlBlockType4ClosedOnOpen(line []byte) bool {
	s := trimLineEnding(line)
	idx := bytes.Index(s, []byte("<!"))
	if idx < 0 || idx+3 > len(s) {
		return false
	}
	return bytes.IndexByte(s[idx+3:], '>') >= 0
}

func htmlBlockType5ClosedOnOpen(line []byte) bool {
	s := trimLineEnding(line)
	idx := bytes.Index(s, []byte("<![CDATA["))
	if idx < 0 {
		return false
	}
	return bytes.Contains(s[idx+9:], htmlCDATAClose)
}

func trimLineEnding(line []byte) []byte {
	if len(line) > 0 && line[len(line)-1] == '\n' {
		line = line[:len(line)-1]
	}
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}
	return line
}

func scanTagName(s []byte, start int) int {
	i := start + 1
	for i < len(s) && (isASCIIAlnum(s[i]) || s[i] == '-') {
		i++
	}
	return i
}

func skipSpacesAndTabs(s []byte, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return i
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isASCIIAlnum(b byte) bool {
	return isASCIIAlpha(b) || (b >= '0' && b <= '9')
}

func isAttrNameStart(b byte) bool {
	return isASCIIAlpha(b) || b == '_' || b == ':'
}

func isAttrNameChar(b byte) bool {
	return isASCIIAlnum(b) || b == '_' || b == ':' || b == '.' || b == '-'
}

func isUnquotedAttrStop(b byte) bool {
	switch b {
	case ' ', '\t', '"', '\'', '/', '<', '=', '>', '`':
		return true
	default:
		return false
	}
}

func asciiLower(b []byte) string {
	var buf [16]byte
	if len(b) <= len(buf) {
		for i, c := range b {
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			buf[i] = c
		}
		return string(buf[:len(b)])
	}
	return strings.ToLower(string(b))
}
