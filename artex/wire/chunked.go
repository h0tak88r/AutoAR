package wire

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"strings"
)

// Chunked body framing, parsed the way a strict peer parses it.
//
// RFC 9112 §7.1 defines a chunk as
//
//	chunk        = chunk-size [ chunk-ext ] CRLF chunk-data CRLF
//	chunk-size   = 1*HEXDIG
//	last-chunk   = 1*("0") [ chunk-ext ] CRLF
//	trailer-section = *( field-line CRLF )
//	chunk-ext    = *( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] )
//
// There is no whitespace before or inside chunk-size and no sign: a parser that
// trims the line reads a body the target rejects, and then takes the bytes after
// it as body bytes the target never sent as a body. In a tool that measures how
// two parsers disagree, that difference is the finding, so it cannot be smoothed
// over here. The whitespace the grammar does allow - BWS around the chunk-extension
// separators, which RFC 9110 5.6.3 has recipients remove - is accepted. The shape
// view (wireBodyForShape) keeps its deliberate tolerance and says so where it
// parses.

type chunkParseState int

const (
	// chunkIncomplete: the bytes so far are a valid prefix; read more.
	chunkIncomplete chunkParseState = iota
	// chunkComplete: the terminating chunk and its trailer section ended.
	chunkComplete
	// chunkMalformed: a strict peer would reject this body. No amount of
	// further reading makes it valid, so a reader must stop here.
	chunkMalformed
)

var (
	errChunkSizeEmpty    = errors.New("chunk size: empty")
	errChunkSizeNotHex   = errors.New("chunk size: not a hex digit")
	errChunkSizeOverflow = errors.New("chunk size: overflows int64")
	errChunkExt          = errors.New("chunk extension: malformed")
	errChunkLineCRLF     = errors.New("chunk line: missing CRLF")
	errChunkDataCRLF     = errors.New("chunk data: missing CRLF")
	errTrailerCRLF       = errors.New("trailer line: missing CRLF")
	errTrailerField      = errors.New("trailer field: malformed")
)

// parseChunkSize parses a chunk-size line strictly: 1*HEXDIG, then an optional
// chunk-ext. Whitespace before the size, a sign and a 0x prefix are all
// rejected, because a strict peer rejects them too. Whitespace immediately
// before the ";" is not part of the size: RFC 9112 7.1.1 writes the extension
// as *( BWS ";" BWS chunk-ext-name ... ), and RFC 9110 5.6.3 has recipients
// parse and remove BWS.
func parseChunkSize(line string) (int64, error) {
	size := line
	if i := strings.IndexByte(line, ';'); i >= 0 {
		size = trimTrailingBWS(line[:i])
		if err := validChunkExt(line[i+1:]); err != nil {
			return 0, err
		}
	}
	if size == "" {
		return 0, errChunkSizeEmpty
	}
	var n uint64
	for i := 0; i < len(size); i++ {
		c := size[i]
		var d uint64
		switch {
		case c >= '0' && c <= '9':
			d = uint64(c - '0')
		case c >= 'a' && c <= 'f':
			d = uint64(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = uint64(c-'A') + 10
		default:
			return 0, fmt.Errorf("%w: %q", errChunkSizeNotHex, line)
		}
		if n > (math.MaxInt64-d)/16 {
			return 0, fmt.Errorf("%w: %q", errChunkSizeOverflow, line)
		}
		n = n*16 + d
	}
	return int64(n), nil
}

// validChunkExt accepts what RFC 9112 7.1.1 allows after the size:
//
//	chunk-ext = *( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] )
//
// The content of an extension is ignored by every peer, but its shape is not:
// an extension with no name makes the line malformed, and so does a value that
// is neither a token nor a quoted-string.
func validChunkExt(ext string) error {
	parts := splitChunkExt(ext)
	for idx, part := range parts {
		last := idx == len(parts)-1
		part = trimLeadingBWS(part)
		if last {
			// BWS sits before a separator, so whitespace after the final
			// extension is not part of the grammar.
			if part != trimTrailingBWS(part) {
				return fmt.Errorf("%w: trailing whitespace in %q", errChunkExt, part)
			}
		} else {
			part = trimTrailingBWS(part)
		}
		if part == "" {
			return fmt.Errorf("%w: empty extension name", errChunkExt)
		}
		name, rest := splitToken(part)
		if name == "" {
			return fmt.Errorf("%w: name %q", errChunkExt, part)
		}
		rest = trimLeadingBWS(rest)
		if rest == "" {
			continue
		}
		if rest[0] != '=' {
			return fmt.Errorf("%w: name %q followed by %q", errChunkExt, name, rest)
		}
		value := trimLeadingBWS(rest[1:])
		if value == "" {
			return fmt.Errorf("%w: empty value for %q", errChunkExt, name)
		}
		if !isChunkExtToken(value) && !isQuotedString(value) {
			return fmt.Errorf("%w: value %q", errChunkExt, value)
		}
	}
	return nil
}

// splitChunkExt splits on the ";" separators that sit outside quoted strings: a
// quoted extension value may carry one, and splitting inside it would read the
// value as unterminated.
func splitChunkExt(ext string) []string {
	parts := make([]string, 0, 2)
	start := 0
	inQuotes := false
	for i := 0; i < len(ext); i++ {
		switch {
		case inQuotes && ext[i] == '\\':
			i++
		case ext[i] == '"':
			inQuotes = !inQuotes
		case ext[i] == ';' && !inQuotes:
			parts = append(parts, ext[start:i])
			start = i + 1
		}
	}
	return append(parts, ext[start:])
}

// trimLeadingBWS and trimTrailingBWS remove the optional bad whitespace RFC 9110
// 5.6.3 has recipients parse and remove at a grammar boundary. They are kept
// apart because BWS is directional: it may sit before a separator, never after
// the last extension and never before the size.
func trimLeadingBWS(s string) string {
	return strings.TrimLeft(s, " \t")
}

func trimTrailingBWS(s string) string {
	return strings.TrimRight(s, " \t")
}

// isChunkExtToken reports whether s is an RFC 9110 token (tchar+).
func isChunkExtToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isTChar(s[i]) {
			return false
		}
	}
	return true
}

// isTChar reports whether c is an RFC 9110 tchar.
func isTChar(c byte) bool {
	if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

// splitToken splits the leading token of s from the rest.
func splitToken(s string) (token, rest string) {
	i := 0
	for i < len(s) && isTChar(s[i]) {
		i++
	}
	return s[:i], s[i:]
}

// isQuotedString reports whether s is a well-formed quoted-string: a DQUOTE,
// then qdtext or quoted-pair up to the closing DQUOTE.
func isQuotedString(s string) bool {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return false
	}
	for i := 1; i < len(s)-1; i++ {
		c := s[i]
		switch {
		case c == '\\':
			i++
			if i >= len(s)-1 {
				return false
			}
			// quoted-pair = "\" ( HTAB / SP / VCHAR / obs-text ): an escaped
			// control byte is not a quoted-pair, so a strict peer rejects it.
			if e := s[i]; e != '\t' && (e < 0x20 || e == 0x7f) {
				return false
			}
		case c == '"':
			return false
		case c == '\t':
		case c < 0x20 || c == 0x7f:
			return false
		}
	}
	return true
}

// scanChunked walks a chunked body from start. When the body is complete it
// returns the offset just past the trailer section. When it is incomplete it
// returns the offset of the chunk (or the last-chunk line) that needs more
// bytes, so a caller can resume instead of reparsing what it already read.
func scanChunked(body []byte, start int) (end int, state chunkParseState, err error) {
	if start < 0 || start > len(body) {
		start = 0
	}
	i := start
	for {
		chunkStart := i
		nl := bytes.IndexByte(body[i:], '\n')
		if nl < 0 {
			// A prefix that no appended byte can repair is malformed now: waiting
			// for the LF would spend the read deadline and lose the diagnostic.
			if err := chunkLinePrefixError(body[i:]); err != nil {
				return 0, chunkMalformed, err
			}
			return 0, chunkIncomplete, nil
		}
		line := body[i : i+nl]
		i += nl + 1
		if len(line) == 0 || line[len(line)-1] != '\r' {
			return 0, chunkMalformed, errChunkLineCRLF
		}
		size, perr := parseChunkSize(string(line[:len(line)-1]))
		if perr != nil {
			return 0, chunkMalformed, perr
		}
		if size == 0 {
			// last-chunk: the trailer section ends with an empty line. The
			// resume point is the last-chunk line itself, so a split trailer
			// header is not re-entered from inside a header line.
			for {
				tnl := bytes.IndexByte(body[i:], '\n')
				if tnl < 0 {
					// A trailer prefix that no appended byte can repair - an empty
					// field name, a name byte that is not a tchar, a control byte in
					// the value - is malformed now.
					if err := trailerPrefixError(body[i:]); err != nil {
						return 0, chunkMalformed, err
					}
					return 0, chunkIncomplete, nil
				}
				tline := body[i : i+tnl]
				i += tnl + 1
				if len(tline) == 0 || tline[len(tline)-1] != '\r' {
					return 0, chunkMalformed, errTrailerCRLF
				}
				if len(tline) == 1 {
					return i, chunkComplete, nil
				}
				if err := validTrailerFieldLine(string(tline[:len(tline)-1])); err != nil {
					return 0, chunkMalformed, err
				}
			}
		}
		if size > int64(len(body)-i) {
			return 0, chunkIncomplete, nil
		}
		i += int(size)
		if len(body)-i >= 1 && body[i] != '\r' {
			// The byte that arrived already disproves the CRLF, so the body is
			// malformed without waiting for a second byte.
			return 0, chunkMalformed, errChunkDataCRLF
		}
		if len(body)-i < 2 {
			return 0, chunkIncomplete, nil
		}
		if body[i+1] != '\n' {
			return 0, chunkMalformed, errChunkDataCRLF
		}
		i += 2
		_ = chunkStart
	}
}

// chunkLinePrefixError reports whether the bytes of a chunk line received so far
// can still become a valid chunk-size line. BWS is only legal immediately before
// a ";", so a space or tab followed by anything else already ends the line's
// chances, and so does a byte that is not a hex digit.
func chunkLinePrefixError(partial []byte) error {
	if len(partial) == 0 {
		return nil
	}
	i := 0
	var n uint64
	for i < len(partial) && isHexDigit(partial[i]) {
		d := hexValue(partial[i])
		if n > (math.MaxInt64-d)/16 {
			// No appended byte can bring a size that already overflows int64
			// back into range.
			return fmt.Errorf("%w: %q", errChunkSizeOverflow, string(partial))
		}
		n = n*16 + d
		i++
	}
	if i == 0 {
		// No size digit yet. A leading CR, SP, HTAB or ";" can never become a
		// chunk-size line.
		return fmt.Errorf("%w: %q", errChunkSizeNotHex, string(partial))
	}
	if i == len(partial) {
		return nil // more hex digits may still arrive
	}
	switch c := partial[i]; c {
	case '\r':
		if i+1 == len(partial) {
			return nil // the CR of the line ending; wait for the LF
		}
		return fmt.Errorf("%w: %q", errChunkLineCRLF, string(partial))
	case ';':
		return chunkExtPrefixError(partial[i+1:])
	case ' ', '\t':
		j := i
		for j < len(partial) && (partial[j] == ' ' || partial[j] == '\t') {
			j++
		}
		if j == len(partial) {
			return nil // the ";" may still arrive
		}
		if partial[j] != ';' {
			// BWS is only valid immediately before ";".
			return fmt.Errorf("%w: %q", errChunkSizeNotHex, string(partial))
		}
		return chunkExtPrefixError(partial[j+1:])
	default:
		return fmt.Errorf("%w: %q", errChunkSizeNotHex, string(partial))
	}
}

// chunkExtPrefixError checks the bytes after a ";" that has arrived, against
// the extension grammar rather than a set of permitted bytes: BWS, then a
// token name, then optionally BWS "=" BWS and a token or quoted-string value,
// then BWS and either a ";" that starts the next extension or the CR of the
// line ending. A prefix that has already left that grammar can never be
// repaired, so the line is malformed now instead of at the deadline.
func chunkExtPrefixError(rest []byte) error {
	const (
		wantName = iota
		inName
		afterName
		afterEquals
		inTokenValue
		afterTokenValue
		inQuoted
		afterQuoted
	)
	state := wantName
	// Whether the whitespace just consumed sits at the end of the extension:
	// BWS belongs before a separator, so whitespace immediately before the CR
	// of the line ending cannot be completed into anything valid.
	trailingBWS := false
	for i := 0; i < len(rest); {
		c := rest[i]
		switch state {
		case wantName:
			if c == ' ' || c == '\t' {
				i++
				continue
			}
			if !isTChar(c) {
				return fmt.Errorf("%w: %q", errChunkExt, string(rest))
			}
			state = inName
			i++
		case inName:
			if isTChar(c) {
				i++
				continue
			}
			state = afterName
		case afterName:
			switch {
			case c == ' ' || c == '\t':
				trailingBWS = true
				i++
			case c == '=':
				trailingBWS = false
				state = afterEquals
				i++
			case c == ';':
				trailingBWS = false
				state = wantName
				i++
			case c == '\r':
				if trailingBWS {
					return fmt.Errorf("%w: %q", errChunkExt, string(rest))
				}
				return prefixLineEnd(rest, i)
			default:
				return fmt.Errorf("%w: %q", errChunkExt, string(rest))
			}
		case afterEquals:
			if c == ' ' || c == '\t' {
				i++
				continue
			}
			if c == '"' {
				state = inQuoted
				i++
				continue
			}
			if !isTChar(c) {
				return fmt.Errorf("%w: %q", errChunkExt, string(rest))
			}
			state = inTokenValue
			i++
		case inTokenValue:
			if isTChar(c) {
				i++
				continue
			}
			state = afterTokenValue
		case afterTokenValue:
			switch {
			case c == ' ' || c == '\t':
				trailingBWS = true
				i++
			case c == ';':
				trailingBWS = false
				state = wantName
				i++
			case c == '\r':
				if trailingBWS {
					return fmt.Errorf("%w: %q", errChunkExt, string(rest))
				}
				return prefixLineEnd(rest, i)
			default:
				return fmt.Errorf("%w: %q", errChunkExt, string(rest))
			}
		case inQuoted:
			switch {
			case c == '\\':
				i++
				if i < len(rest) {
					if e := rest[i]; e != '\t' && (e < 0x20 || e == 0x7f) {
						return fmt.Errorf("%w: %q", errChunkExt, string(rest))
					}
					i++
				}
			case c == '"':
				state = afterQuoted
				i++
			case c != '\t' && (c < 0x20 || c == 0x7f):
				return fmt.Errorf("%w: %q", errChunkExt, string(rest))
			default:
				i++
			}
		case afterQuoted:
			switch {
			case c == ' ' || c == '\t':
				trailingBWS = true
				i++
			case c == ';':
				trailingBWS = false
				state = wantName
				i++
			case c == '\r':
				if trailingBWS {
					return fmt.Errorf("%w: %q", errChunkExt, string(rest))
				}
				return prefixLineEnd(rest, i)
			default:
				return fmt.Errorf("%w: %q", errChunkExt, string(rest))
			}
		}
	}
	return nil
}

// prefixLineEnd checks the CR that has arrived: it is the line ending, so the LF
// is all that may follow, and an extension that ended before it is complete.
func prefixLineEnd(rest []byte, at int) error {
	if at+1 != len(rest) {
		return fmt.Errorf("%w: %q", errChunkExt, string(rest))
	}
	return nil
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func hexValue(c byte) uint64 {
	switch {
	case c >= '0' && c <= '9':
		return uint64(c - '0')
	case c >= 'a' && c <= 'f':
		return uint64(c-'a') + 10
	default:
		return uint64(c-'A') + 10
	}
}

// trailerPrefixError checks the bytes of a trailer line received so far: a
// tchar field name, then a colon, then a field value that may still arrive. A
// trailing CR is the line ending whose LF is pending, so it is allowed.
func trailerPrefixError(partial []byte) error {
	if trimmed := bytes.TrimSuffix(partial, []byte("\r")); len(trimmed) != len(partial) {
		// The CR has arrived, so only the LF is left: the line is settled, and
		// a colonless name or a bad value can no longer be repaired.
		if len(trimmed) == 0 {
			return nil // the empty line that ends the trailer section
		}
		return validTrailerFieldLine(string(trimmed))
	}
	name, value, hasColon := bytes.Cut(partial, []byte(":"))
	for _, c := range name {
		if !isTChar(c) {
			return fmt.Errorf("%w: %q", errTrailerField, string(partial))
		}
	}
	if !hasColon {
		return nil // the colon may still arrive
	}
	if len(name) == 0 {
		return fmt.Errorf("%w: %q", errTrailerField, string(partial))
	}
	if !validFieldValueBytes(value) {
		return fmt.Errorf("%w: %q", errTrailerField, string(partial))
	}
	return nil
}

// validFieldValueBytes reports whether b is a field value a strict peer accepts:
// HTAB, SP, VCHAR and obs-text, with no NUL or other control byte (RFC 9110 5.5).
func validFieldValueBytes(b []byte) bool {
	for _, c := range b {
		if c == '\t' {
			continue
		}
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// validTrailerFieldLine checks the trailer-section shape RFC 9112 7.1 gives it:
// *( field-line CRLF ), and a field-line is field-name ":" OWS field-value OWS.
// A line with no colon, or with a name that is not a token, is malformed; so is
// obs-fold, which starts with SP or HTAB and is obsolete.
func validTrailerFieldLine(line string) error {
	name, value, ok := strings.Cut(line, ":")
	if !ok || !isChunkExtToken(name) {
		return fmt.Errorf("%w: %q", errTrailerField, line)
	}
	if !validFieldValueBytes([]byte(value)) {
		return fmt.Errorf("%w: %q", errTrailerField, line)
	}
	return nil
}

// chunkedComplete reports whether body is a complete, strictly framed chunked
// body.
func chunkedComplete(body []byte) bool {
	_, state, _ := scanChunked(body, 0)
	return state == chunkComplete
}

// chunkedCompleteEnd returns the exact byte length of a complete chunked body
// (chunks plus terminating chunk and trailers), or ok=false when the body is
// incomplete or malformed.
func chunkedCompleteEnd(body []byte) (int, bool) {
	end, state, _ := scanChunked(body, 0)
	if state != chunkComplete {
		return 0, false
	}
	return end, true
}

// chunkedProgressAt resumes chunk parsing at start and returns whether the body
// is complete, plus the next resume offset when it is not.
func chunkedProgressAt(body []byte, start int) (complete bool, next int) {
	end, state, _ := scanChunked(body, start)
	if state == chunkComplete {
		return true, end
	}
	// Report the start of the chunk that is still open. Recomputing it from the
	// scan keeps a split trailer header from being re-entered mid-line.
	if resume := chunkResumeOffset(body, start); resume >= 0 {
		return false, resume
	}
	return false, start
}

// chunkResumeOffset returns the offset of the last chunk that did not finish.
func chunkResumeOffset(body []byte, start int) int {
	if start < 0 || start > len(body) {
		start = 0
	}
	i := start
	resume := start
	for {
		nl := bytes.IndexByte(body[i:], '\n')
		if nl < 0 {
			return resume
		}
		line := body[i : i+nl]
		i += nl + 1
		if len(line) == 0 || line[len(line)-1] != '\r' {
			return resume
		}
		size, perr := parseChunkSize(string(line[:len(line)-1]))
		if perr != nil {
			return resume
		}
		resume = i - nl - 1
		if size == 0 {
			return resume
		}
		if size > int64(len(body)-i) {
			return resume
		}
		i += int(size)
		if len(body)-i < 2 {
			return resume
		}
		i += 2
	}
}

// chunkedLenientEnd returns the end of a chunked body as a lenient peer frames
// it: the size line is trimmed, a bare LF ends a line, the extension is ignored
// and the trailer section ends at the first empty line. This is the boundary
// parser the reader has always used, and it alone decides where a body ends;
// scanChunked supplies the strict verdict, which is reported as an anomaly.
//
// A body that runs straight into the next response on a pipelined connection
// ends before that response: a target that leaves out the final blank line must
// not have its follower swallowed into this body.
func chunkedLenientEnd(body []byte) (int, bool) {
	i := 0
	for {
		nl := bytes.IndexByte(body[i:], '\n')
		if nl < 0 {
			return 0, false
		}
		line := bytes.TrimSuffix(body[i:i+nl], []byte("\r"))
		i += nl + 1
		size, err := parseChunkSizeLenient(string(line))
		if err != nil {
			return 0, false
		}
		if size == 0 {
			switch {
			case bytes.HasPrefix(body[i:], []byte("\r\n")):
				return i + 2, true
			case bytes.HasPrefix(body[i:], []byte("\n")):
				return i + 1, true
			case bytes.HasPrefix(body[i:], []byte("HTTP/")):
				return i, true
			}
			if he, sep := findHeadEnd(body[i:]); he >= 0 {
				return i + he + sep, true
			}
			return 0, false
		}
		if size > int64(len(body)-i) {
			return 0, false
		}
		i += int(size)
		switch {
		case bytes.HasPrefix(body[i:], []byte("\r\n")):
			i += 2
		case bytes.HasPrefix(body[i:], []byte("\n")):
			i++
		default:
			return 0, false
		}
	}
}

// parseChunkSizeLenient is the shape view's parser: it trims surrounding
// whitespace before reading the size. It exists only for wireBodyForShape,
// which dechunks a body to fingerprint it and must not lose a skeleton over a
// framing difference it is not reporting.
func parseChunkSizeLenient(line string) (int64, error) {
	if i := strings.IndexByte(line, ';'); i >= 0 {
		line = line[:i]
	}
	return parseChunkSize(strings.TrimSpace(line))
}
