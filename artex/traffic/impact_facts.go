package traffic

import (
	"bytes"
	"errors"
	"fmt"
	"html"
	"io"
	"maps"
	"mime"
	"mime/multipart"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	nethtml "golang.org/x/net/html"
)

// This file reads recorded requests and answers for the check of a report
// against the exchanges it cites (agent/impact_judges.go). Nothing here sends a
// request.

const (
	maxRequestValues        = 256
	maxRequestValueBytes    = 64 << 10
	maxRequestJSONDepth     = 64
	maxRequestJSONPathBytes = 4 << 10
	maxRequestJSONNodes     = 4096

	// RequestInBody is the place of a body that is neither a form nor JSON.
	RequestInBody = "body"
)

// RequestValue is one value that a request carries, decoded as its place needs.
type RequestValue struct {
	Place, Name, Value string
}

// InHead reports a value of a header or a cookie.
func (v RequestValue) InHead() bool { return v.Place == ProbeInHeader || v.Place == ProbeInCookie }

// RequestValues lists the path segments, the query, the body and then the
// headers of a request. complete is false when a limit cut the list or a part
// could not be read. The values can hold credentials: they are for comparing.
func RequestValues(x AccessExchange) (values []RequestValue, complete bool) {
	u, err := url.Parse(x.URL)
	if err != nil {
		return nil, false
	}
	complete = true
	seen := map[string]int{}
	add := func(place, name, value string) {
		if len(values) == maxRequestValues {
			complete = false
			return
		}
		if len(value) > maxRequestValueBytes {
			value, complete = value[:maxRequestValueBytes], false
		}
		seen[place+"\x00"+name]++
		if n := seen[place+"\x00"+name]; n > 1 {
			name += "#" + strconv.Itoa(n)
		}
		values = append(values, RequestValue{place, name, value})
	}
	pairs := func(place, raw string) {
		for pair := range strings.SplitSeq(raw, "&") {
			if pair != "" {
				k, v, _ := strings.Cut(pair, "=")
				add(place, unescapedValue(k, url.QueryUnescape), unescapedValue(v, url.QueryUnescape))
			}
		}
	}
	for i, s := range strings.Split(strings.TrimPrefix(u.EscapedPath(), "/"), "/") {
		add(ProbeInPath, strconv.Itoa(i), unescapedValue(s, url.PathUnescape))
	}
	pairs(ProbeInQuery, u.RawQuery)

	contentType := findHeaderValue(x.Headers, "Content-Type")
	mediaType := strings.ToLower(contentType)
	root, isJSON := identityJSON(x.Body)
	switch {
	case len(x.Body) == 0:
	case strings.HasPrefix(strings.TrimSpace(mediaType), "multipart/"):
		if !addMultipart(x.Body, contentType, add) {
			complete = false
		}
	case isJSON:
		nodes := 0
		if !addJSONValues(root, "", 0, &nodes, add) {
			complete = false
		}
	case strings.Contains(mediaType, "form-urlencoded"), mediaType == "" && !bytes.ContainsAny(x.Body, "<\r\n "):
		pairs(ProbeInForm, string(x.Body))
	default:
		add(RequestInBody, "", string(x.Body))
	}

	for _, h := range x.Headers {
		name := strings.ToLower(strings.TrimSpace(h.Name))
		switch {
		case probeFixedHeaders[name] || strings.HasPrefix(name, ":") || strings.HasPrefix(name, "sec-"):
		case name == "cookie":
			for part := range strings.SplitSeq(h.Value, ";") {
				if k, v, _ := strings.Cut(strings.TrimSpace(part), "="); k != "" {
					add(ProbeInCookie, k, unescapedValue(v, url.PathUnescape))
				}
			}
		default:
			add(ProbeInHeader, name, h.Value)
		}
	}
	return values, complete
}

func unescapedValue(s string, unescape func(string) (string, error)) string {
	if plain, err := unescape(s); err == nil {
		return plain
	}
	return s
}

func addJSONValues(v any, key string, depth int, nodes *int, add func(place, name, value string)) bool {
	*nodes++
	if *nodes > maxRequestJSONNodes {
		return false
	}
	switch x := v.(type) {
	case map[string]any:
		if len(x) == 0 {
			return true
		}
		if depth >= maxRequestJSONDepth {
			return false
		}
		complete := true
		for _, k := range slices.Sorted(maps.Keys(x)) {
			if len(key)+1+len(k) > maxRequestJSONPathBytes {
				complete = false
				continue
			}
			if !addJSONValues(x[k], key+"."+k, depth+1, nodes, add) {
				complete = false
				if *nodes > maxRequestJSONNodes {
					return false
				}
			}
		}
		return complete
	case []any:
		if len(x) == 0 {
			return true
		}
		if depth >= maxRequestJSONDepth {
			return false
		}
		complete := true
		for i, e := range x {
			idx := strconv.Itoa(i)
			if len(key)+1+len(idx) > maxRequestJSONPathBytes {
				complete = false
				continue
			}
			if !addJSONValues(e, key+"."+idx, depth+1, nodes, add) {
				complete = false
				if *nodes > maxRequestJSONNodes {
					return false
				}
			}
		}
		return complete
	default:
		add(ProbeInJSON, key, fmt.Sprint(x))
		return true
	}
}

func addMultipart(body []byte, contentType string, add func(place, name, value string)) bool {
	_, params, err := mime.ParseMediaType(contentType)
	// The reader takes a body without its end, or with another boundary, for one
	// without parts.
	if err != nil || params["boundary"] == "" || !bytes.Contains(body, []byte("--"+params["boundary"]+"--")) {
		add(RequestInBody, "", string(body))
		return false
	}
	r := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	for {
		part, err := r.NextRawPart()
		if errors.Is(err, io.EOF) {
			return true
		}
		if err != nil {
			add(RequestInBody, "", string(body))
			return false
		}
		value, err := io.ReadAll(part)
		if err != nil {
			return false
		}
		// Part.FileName drops the directories, which can be the payload.
		if _, p, err := mime.ParseMediaType(part.Header.Get("Content-Disposition")); err == nil && p["filename"] != "" {
			add(ProbeInForm, part.FormName()+" filename", p["filename"])
		}
		add(ProbeInForm, part.FormName(), string(value))
	}
}

// RequestJWTs returns the JSON Web Tokens that a request sends.
func RequestJWTs(x AccessExchange) []string {
	split := strings.NewReplacer("/", " ", "?", " ", "{", " ", "}", " ", "[", " ", "]", " ", "\r", " ", "\n", " ")
	tokens := accessJWTs(split.Replace(x.URL))
	for _, h := range x.Headers {
		tokens = append(tokens, accessJWTs(h.Value)...)
	}
	tokens = append(tokens, accessJWTs(split.Replace(string(x.Body)))...)
	slices.Sort(tokens)
	return slices.Compact(tokens)
}

// Headers whose value is a size, a time or a checksum.
var answerNoiseHeaders = accessSet("content-length", "date", "expires", "last-modified", "age", "etag", "x-request-id")

// PlainAnswer returns the headers and the body of an answer as one text, the
// body as it is and with its HTML entities and JSON strings decoded.
func PlainAnswer(a AccessAnswer) string {
	var b strings.Builder
	for _, h := range a.Headers {
		if !answerNoiseHeaders[strings.ToLower(strings.TrimSpace(h.Name))] {
			b.WriteString(h.Name + ": " + h.Value + "\n")
		}
	}
	body := string(a.Body)
	b.WriteString("\n" + body)
	if v, ok := identityJSON(a.Body); ok {
		walkAccessJSON(v, "", func(_, value string) { b.WriteString("\n" + value) })
	} else if plain := html.UnescapeString(body); plain != body {
		b.WriteString("\n\n" + plain)
	}
	return b.String()
}

// SameAnswer reports whether two answers say the same, byte for byte, once each
// is read as the answer to the value of the other request.
func SameAnswer(a AccessAnswer, sentA string, b AccessAnswer, sentB string) bool {
	return a.Status == b.Status &&
		restoreProbeValue(findHeaderValue(a.Headers, "Location"), sentA, sentB) == findHeaderValue(b.Headers, "Location") &&
		restoreProbeValue(string(a.Body), sentA, sentB) == string(b.Body)
}

// Times, identifiers and tokens, which change without a reason in the request.
var volatileWordRe = regexp.MustCompile(`\d{1,2}:\d{2}|\d{8,}|[0-9a-fA-F]{12,}|[A-Za-z0-9+_-]{24,}`)

// A time, an id or a token with what is written together with it.
var volatileRunRe = regexp.MustCompile(`[\w:.+/-]*(?:` + volatileWordRe.String() + `)[\w:.+/-]*`)

// RenderedAnswer reports whether a is the answer b with rendered in the place of
// the value original, apart from times and tokens. It can repeat the value that was
// sent as well.
func RenderedAnswer(a AccessAnswer, sent, rendered string, b AccessAnswer, original string) bool {
	body := string(a.Body)
	if a.Status != b.Status || findHeaderValue(a.Headers, "Location") != findHeaderValue(b.Headers, "Location") || !strings.Contains(body, rendered) {
		return false
	}
	steady := func(s string) string { return volatileRunRe.ReplaceAllString(s, "#") }
	return steady(restoreProbeValue(strings.ReplaceAll(body, rendered, original), sent, original)) == steady(string(b.Body))
}

// AlikePages reports whether two pages show the same, with two words in a
// hundred of tolerance and without the words that look like a time or a token.
// known is false when a page was too large to compare.
func AlikePages(a, b ProbePage) (alike, known bool) {
	if a.Unusable || b.Unusable {
		return false, false
	}
	if a.Status != b.Status || a.Location != b.Location {
		return false, true
	}
	left := max(len(a.words), len(b.words)) / 50
	within := func(x, y ProbePage) bool {
		for w := range x.words {
			if !y.words[w] && !volatileWordRe.MatchString(w) {
				if left--; left < 0 {
					return false
				}
			}
		}
		return true
	}
	return within(a, b) && within(b, a), true
}

// DelaySplit reports whether every slow exchange took clearly longer than every
// fast one, by the rule of traffic_blind_diff.
func DelaySplit(fast, slow []int64) bool {
	if len(fast) == 0 || len(slow) == 0 {
		return false
	}
	samples := func(durations []int64) []blindSample {
		out := make([]blindSample, len(durations))
		for i, d := range durations {
			out[i].stats.DurationMs = d
		}
		return out
	}
	return evalTimingOracle(samples(fast), samples(slow)).ConsistentDelay
}

// Every error that is looked for holds one of these. Looking for them first keeps
// the expressions off most pages.
var sqlErrorNeedles = []string{"sql", "syntax", "unterminated", "unrecognized token:", "quotation mark", "ora-", "not properly", "number of columns", "number of result columns", "pg_query", "psycopg", "conversion failed", "out of range in"}

// What a database says about a quote that nothing closes, with the text at that
// place. Other errors come with bound parameters too: a conversion, a lock, a lost
// connection, and the syntax of a search or a path that a function reads.
var openQuoteErrorRe = regexp.MustCompile(`(?i)you have an error in your sql syntax[^\n]{0,200}near '(?:"|'[^ ]|' [^a]|' a[^t])` +
	`|unterminated quoted (?:string|identifier) at or near|unrecognized token: "['"]` +
	`|unclosed quotation mark after the character string|quoted string not properly terminated`)

// OpenQuoteErrorIn reports whether a text shows the error of a database about a quote
// that nothing closes. See BoundQuoteErrorIn.
func OpenQuoteErrorIn(text string) bool {
	return hasAnyNeedle(text, sqlErrorNeedles, true) && openQuoteErrorRe.MatchString(text)
}

var boundQuoteErrorRe = regexp.MustCompile(`(?i)near '['"][^'"\n]*\\['"]|jsonpath|invalid type name`)

// BoundQuoteErrorIn reports whether an error about an open quote can be one about a
// bound value: a function reads it as a path or as the name of a type, or MySQL takes
// no text in its place, after LIMIT for example, and shows it as the driver wrote it,
// with its quotes escaped or doubled.
func BoundQuoteErrorIn(text, sent string) bool {
	if len(sent) > 64 || sent != strings.TrimSpace(sent) || boundQuoteErrorRe.MatchString(text) {
		return true // MySQL shows 80 characters, without the end of a long value, and the application can trim one
	}
	text, sent = strings.ToLower(text), strings.ToLower(sent) // as the expressions read it
	return slices.ContainsFunc([]string{"'", `"`}, func(q string) bool {
		_, after, found := strings.Cut(text, "near '"+q+strings.ReplaceAll(sent, q, q+q)+q)
		return found && !strings.HasPrefix(after, " at line ") // there the last quote ends the message
	})
}

// Errors about a statement that SQLErrorIn does not look for, and the three that a
// query uses to put a value into the text of an error.
var sqlStatementErrorRe = regexp.MustCompile(`(?i)syntax error at (?:or near|end of input)|unterminated quoted (?:string|identifier)|SQLSTATE(?: |: ?)42601` +
	`|SQL command not properly ended|syntax error \([^)]{1,40}\) in query expression|DB2 SQL Error: SQLCODE=-` +
	`|conversion failed when converting the |XPATH syntax error: |value is out of range in '` +
	`|used SELECT statements have a different number of columns|UNION query must have the same number of columns|UNION do not have the same number of result columns`)

// AnySQLErrorIn reports whether a text shows an error of a database.
func AnySQLErrorIn(text string) bool {
	return hasAnyNeedle(text, sqlErrorNeedles, true) && (sqlStatementErrorRe.MatchString(text) || SQLErrorIn([]byte(text)) != "")
}

// TemplateErrorIn reports whether a text shows the error of a template engine.
func TemplateErrorIn(text string) bool {
	return slices.ContainsFunc(passiveErrorPatterns, func(p errorPattern) bool {
		return p.ctx == "template_error" && p.re.MatchString(text)
	})
}

// DeniesAccess reports whether a body asks for a login or refuses access.
func DeniesAccess(body []byte) bool {
	return accessDeniedRe.Match(body) || accessPasswordInputRe.Match(body)
}

// How a page repeats the markup of a request.
const (
	EchoRaw    = "raw"    // the tag is still a tag
	EchoActive = "active" // encoded, inside a tag, a script or a comment
	EchoText   = "text"   // encoded, only as text between the tags
)

// Elements whose content is not read as ordinary text.
var rawTextElements = accessSet("script", "style", "xmp", "iframe", "noembed", "noframes", "noscript", "plaintext")

// MarkupEcho says how an HTML answer repeats a value that holds a tag, "" when
// it does not repeat it as a whole.
func MarkupEcho(a AccessAnswer, sent string) string {
	at := strings.IndexByte(sent, '<')
	if at < 0 || len(sent)-at < 4 {
		return ""
	}
	body := string(a.Body)
	if strings.Contains(strings.ToLower(body), strings.ToLower(sent[at:min(len(sent), at+12)])) {
		return EchoRaw
	}
	var forms []string
	for _, form := range probeForms(sent) {
		if !strings.Contains(form, "<") {
			forms = append(forms, form)
		} else if strings.Contains(body, form) {
			return EchoRaw
		}
	}
	echo, open := "", ""
	z := nethtml.NewTokenizer(strings.NewReader(body))
	for {
		kind := z.Next()
		if kind == nethtml.ErrorToken {
			return echo
		}
		raw := string(z.Raw())
		if slices.ContainsFunc(forms, func(form string) bool { return strings.Contains(raw, form) }) {
			if kind != nethtml.TextToken || rawTextElements[open] {
				return EchoActive
			}
			echo = EchoText
		}
		switch kind {
		case nethtml.StartTagToken:
			name, _ := z.TagName()
			open = string(name)
		case nethtml.EndTagToken:
			open = ""
		}
	}
}
