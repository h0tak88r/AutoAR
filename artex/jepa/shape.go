package jepa

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"hash/fnv"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// SketchDim is the length of the structural sketch of an observation.
const SketchDim = 64

const (
	maxShapeBody   = 64 << 10 // bytes of a body the canonicalizer reads
	maxShapeTokens = 2048     // structural tokens kept for one response
	maxShapeDepth  = 12       // nesting depth kept in a structural path
	maxShapeStack  = 64       // open HTML elements followed at once
	maxVisibleText = 8 << 10  // bytes of visible text read for error markers
	maxLabelWords  = 8        // masked words kept of a title or a heading
	maxTextWords   = 64       // masked words kept of a text body
)

// Body kinds of a response.
const (
	BodyEmpty  = "empty"
	BodyJSON   = "json"
	BodyHTML   = "html"
	BodyText   = "text"
	BodyBinary = "binary"
)

// Header is one HTTP header line.
type Header struct {
	Name, Value string
}

// Shape is the structural reading of one response. It holds no value of the
// response: a JSON document gives its key paths and value types, an HTML
// page its tag paths and the masked words of its title and headings, any
// other text its masked first words, and the headers give their names only.
// Two answers that differ only by a nonce, a CSRF token, a timestamp or a
// string the request sent read as the same Shape.
type Shape struct {
	Kind        string
	Skeleton    string    // hash of the body tokens, "" for an empty or binary body
	HeaderFP    string    // hash of the header names and of the cookie names set
	Sketch      []float32 // SketchDim values of unit length, all zero without any token
	Size        int       // size bucket, 0 to 4
	Entropy     int       // byte entropy bucket, 0 to 3
	StateSignal bool      // a Set-Cookie, Location or WWW-Authenticate header is present
}

// errorMarkers are the words that tell one error page from another once the
// values are masked. They are matched in the visible text only.
var errorMarkers = []string{
	"sql syntax", "sqlstate", "ora-0", "odbc", "sqlite", "pg_query", "mysql_",
	"traceback (most recent call last)", "stack trace", "exception", "fatal error",
	"syntax error", "internal server error", "access denied", "forbidden",
	"unauthorized", "not found", "bad request", "too many requests", "csrf",
}

var htmlVoid = map[string]bool{
	"area": true, "base": true, "br": true, "col": true, "embed": true, "hr": true, "img": true,
	"input": true, "link": true, "meta": true, "source": true, "track": true, "wbr": true,
}

var htmlLabel = map[string]bool{"title": true, "h1": true, "h2": true, "h3": true}

// tokenSet is a bounded set of structural tokens.
type tokenSet map[string]struct{}

func (t tokenSet) add(s string) {
	if len(t) < maxShapeTokens {
		t[s] = struct{}{}
	}
}

func (t tokenSet) sorted() []string {
	return slices.Sorted(maps.Keys(t))
}

// ShapeOf reads the structure of a response. echo lists the strings the
// request sent: an answer that repeats one of them reads the same as an
// answer that repeats another.
func ShapeOf(status int, mime string, headers []Header, body []byte, echo []string) Shape {
	if len(body) > maxShapeBody {
		body = body[:maxShapeBody]
	}
	sh := Shape{Kind: bodyKind(mime, body), Size: sizeBucket(len(body)), Entropy: entropyBucket(body)}
	echo = lowerEcho(echo)
	tokens := tokenSet{}
	switch sh.Kind {
	case BodyJSON:
		walkJSON(newJSONDecoder(body), "$", 0, tokens)
		if len(tokens) == 0 {
			sh.Kind = BodyText
			textTokens(body, echo, tokens)
		}
	case BodyHTML:
		htmlTokens(body, echo, tokens)
	case BodyText:
		textTokens(body, echo, tokens)
	}
	all := tokens.sorted()
	sh.Skeleton = hashTokens(all)

	head := tokenSet{}
	for _, h := range headers {
		name := strings.ToLower(strings.TrimSpace(h.Name))
		if name == "" || len(name) > 64 {
			continue
		}
		head.add("h:" + name)
		switch name {
		case "set-cookie":
			cookie, _, _ := strings.Cut(h.Value, "=")
			head.add("c:" + structuralName(strings.TrimSpace(cookie)))
			sh.StateSignal = true
		case "location", "www-authenticate":
			sh.StateSignal = true
		}
	}
	headTokens := head.sorted()
	sh.HeaderFP = hashTokens(headTokens)

	all = append(all, headTokens...)
	all = append(all, "s:"+strconv.Itoa(status), "k:"+sh.Kind)
	sh.Sketch = sketchOf(all)
	return sh
}

// Distance is how far apart two sketches are: 0 for the same structure, 1
// for structures with nothing in common.
func Distance(a, b []float32) float32 {
	if len(a) != len(b) {
		return 1
	}
	var dot, na, nb float64
	for i := range a {
		dot += float64(a[i]) * float64(b[i])
		na += float64(a[i]) * float64(a[i])
		nb += float64(b[i]) * float64(b[i])
	}
	if na == 0 && nb == 0 {
		return 0
	}
	if na == 0 || nb == 0 {
		return 1
	}
	d := 1 - dot/math.Sqrt(na*nb)
	if d < 1e-6 {
		return 0 // the same direction, rounding apart
	}
	return float32(min(d, 1))
}

func bodyKind(mime string, body []byte) string {
	trimmed := bytes.TrimLeft(body, " \t\r\n")
	if len(trimmed) == 0 {
		return BodyEmpty
	}
	m := strings.ToLower(mime)
	switch {
	case strings.Contains(m, "json"):
		return BodyJSON
	case strings.Contains(m, "html"), strings.Contains(m, "xml"):
		return BodyHTML
	case strings.HasPrefix(m, "text/"), strings.Contains(m, "javascript"), strings.Contains(m, "x-www-form-urlencoded"):
		return BodyText
	case strings.HasPrefix(m, "image/"), strings.HasPrefix(m, "audio/"), strings.HasPrefix(m, "video/"),
		strings.HasPrefix(m, "font/"), strings.Contains(m, "octet-stream"), strings.Contains(m, "zip"),
		strings.Contains(m, "pdf"):
		return BodyBinary
	}
	switch trimmed[0] {
	case '{', '[':
		return BodyJSON
	case '<':
		return BodyHTML
	}
	sample := trimmed
	if len(sample) > 1024 {
		sample = sample[:1024]
	}
	control := 0
	for _, c := range sample {
		if c < 0x09 || (c > 0x0d && c < 0x20) {
			control++
		}
	}
	if control*20 > len(sample) {
		return BodyBinary
	}
	return BodyText
}

func sizeBucket(n int) int {
	switch {
	case n == 0:
		return 0
	case n < 256:
		return 1
	case n < 4<<10:
		return 2
	case n < 64<<10:
		return 3
	}
	return 4
}

// byteEntropy is the Shannon entropy of b, in bits per byte.
func byteEntropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var count [256]int
	for _, c := range b {
		count[c]++
	}
	var h float64
	for _, n := range count {
		if n > 0 {
			p := float64(n) / float64(len(b))
			h -= p * math.Log2(p)
		}
	}
	return h
}

// entropyBucket sorts a body by the entropy of its first bytes: text and
// markup sit in the low buckets, encoded, compressed or random bytes in the
// top one.
func entropyBucket(body []byte) int {
	if len(body) > 4096 {
		body = body[:4096]
	}
	switch h := byteEntropy(body); {
	case h < 3:
		return 0
	case h < 4.5:
		return 1
	case h < 5.7:
		return 2
	}
	return 3
}

func hashTokens(tokens []string) string {
	if len(tokens) == 0 {
		return ""
	}
	return hashKey(strings.Join(tokens, "\n"))
}

// hashKey is the opaque 16 character name of a string.
func hashKey(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

// sketchOf folds a token list into SketchDim signed counters and scales the
// result to unit length, so that the distance between two sketches follows
// the share of tokens the two lists do not have in common.
func sketchOf(tokens []string) []float32 {
	v := make([]float32, SketchDim)
	for _, t := range tokens {
		h := fnv.New64a()
		h.Write([]byte(t))
		x := h.Sum64()
		if x&1 == 1 {
			v[(x>>1)%SketchDim]++
		} else {
			v[(x>>1)%SketchDim]--
		}
	}
	var norm float64
	for _, x := range v {
		norm += float64(x) * float64(x)
	}
	if norm == 0 {
		return v
	}
	norm = math.Sqrt(norm)
	for i := range v {
		v[i] = float32(float64(v[i]) / norm)
	}
	return v
}

// structuralName keeps a key or a cookie name when it reads as a name, and
// folds it to "#" when it reads as a value: a number, an identifier, a token.
func structuralName(name string) string {
	if dynamicToken(name) {
		return "#"
	}
	name = strings.ToLower(name)
	if len(name) > 48 {
		name = name[:48]
	}
	return name
}

func dynamicToken(s string) bool {
	n, digits, hexes, letters := 0, 0, 0, 0
	for _, r := range s {
		n++
		switch {
		case r >= '0' && r <= '9':
			digits++
			hexes++
		case (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F'):
			hexes++
			letters++
		case unicode.IsLetter(r):
			letters++
		case r == '-':
			hexes++
		case unicode.IsSpace(r):
			return false
		}
	}
	switch {
	case n == 0:
		return false
	case digits == n:
		return true
	case n >= 16 && hexes == n:
		return true
	case n >= 20 && digits > 0 && letters > 0:
		return true
	}
	return false
}

func newJSONDecoder(body []byte) *json.Decoder {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	return dec
}

// walkJSON adds the key paths and value types of the next JSON value. An
// array gives one path whatever its length, and a value cut short by the
// read limit keeps the paths found before the cut. It reports whether the
// value was read to its end.
func walkJSON(dec *json.Decoder, path string, depth int, set tokenSet) bool {
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	switch v := tok.(type) {
	case json.Delim:
		if depth >= maxShapeDepth {
			set.add(path + ":deep")
			return skipJSON(dec)
		}
		if v == '[' {
			empty := true
			for dec.More() {
				empty = false
				if !walkJSON(dec, path+"[]", depth+1, set) {
					return false
				}
			}
			if empty {
				set.add(path + "[]:none")
			}
		} else {
			set.add(path + ":o")
			for dec.More() {
				key, err := dec.Token()
				if err != nil {
					return false
				}
				name, _ := key.(string)
				if !walkJSON(dec, path+"."+structuralName(name), depth+1, set) {
					return false
				}
			}
		}
		_, err := dec.Token()
		return err == nil
	case string:
		set.add(path + ":s")
	case json.Number:
		set.add(path + ":n")
	case bool:
		set.add(path + ":b")
	case nil:
		set.add(path + ":z")
	}
	return true
}

// skipJSON reads to the end of the array or object whose opening token was
// just read.
func skipJSON(dec *json.Decoder) bool {
	for open := 1; open > 0; {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		if d, ok := tok.(json.Delim); ok {
			if d == '[' || d == '{' {
				open++
			} else {
				open--
			}
		}
	}
	return true
}

// htmlTokens adds the tag paths of a page, the masked words of its title and
// headings, and the error markers of its visible text. A list gives the same
// paths whatever its length, and scripts and styles are not read.
func htmlTokens(body []byte, echo []string, set tokenSet) {
	var (
		stack      []string
		visible    strings.Builder
		label      strings.Builder
		labelName  string
		labelDepth = -1
	)
	flush := func() {
		if labelDepth < 0 {
			return
		}
		if words := maskWords(label.String(), echo, maxLabelWords); len(words) > 0 {
			set.add("l:" + labelName + ":" + strings.Join(words, " "))
		}
		labelDepth = -1
		label.Reset()
	}
	for i := 0; i < len(body); {
		if body[i] != '<' {
			if labelDepth >= 0 && label.Len() < 512 {
				label.WriteByte(body[i])
			}
			if visible.Len() < maxVisibleText {
				visible.WriteByte(body[i])
			}
			i++
			continue
		}
		rest := body[i:]
		if bytes.HasPrefix(rest, []byte("<!--")) {
			end := bytes.Index(rest, []byte("-->"))
			if end < 0 {
				break
			}
			i += end + 3
			continue
		}
		if len(rest) > 1 && (rest[1] == '!' || rest[1] == '?') {
			i += tagEnd(rest)
			continue
		}
		closing := len(rest) > 1 && rest[1] == '/'
		from := 1
		if closing {
			from = 2
		}
		name := tagName(rest[from:])
		if name == "" {
			i++
			continue
		}
		end := tagEnd(rest)
		tag := rest[:end]
		i += end
		if visible.Len() < maxVisibleText {
			visible.WriteByte(' ')
		}
		if closing {
			for k := len(stack) - 1; k >= 0; k-- {
				if stack[k] == name {
					if labelDepth >= k {
						flush()
					}
					stack = stack[:k]
					break
				}
			}
			continue
		}
		path := name
		if n := len(stack); n > 0 {
			path = strings.Join(stack[max(0, n-maxShapeDepth):], ">") + ">" + name
		}
		if name == "input" {
			path += "[" + attrWord(tag, "type") + "]"
		}
		set.add("t:" + path)
		if htmlVoid[name] || bytes.HasSuffix(tag, []byte("/>")) {
			continue
		}
		if name == "script" || name == "style" {
			end := indexFold(body[i:], "</"+name)
			if end < 0 {
				break
			}
			i += end
			continue
		}
		if len(stack) >= maxShapeStack {
			continue
		}
		stack = append(stack, name)
		if htmlLabel[name] && labelDepth < 0 {
			labelName, labelDepth = name, len(stack)-1
		}
	}
	flush()
	errorTokens(visible.String(), set)
}

// tagEnd returns the length of the tag that starts b, up to and including
// its closing bracket, quoted attribute values included.
func tagEnd(b []byte) int {
	var quote byte
	for i := 1; i < len(b); i++ {
		switch c := b[i]; {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '>':
			return i + 1
		}
	}
	return len(b)
}

// tagName reads the lower-cased tag name that starts b, "" when b does not
// start with a letter.
func tagName(b []byte) string {
	n := 0
	for n < len(b) && n < 32 {
		c := b[n]
		letter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if !letter && (n == 0 || !((c >= '0' && c <= '9') || c == '-' || c == ':')) {
			break
		}
		n++
	}
	return strings.ToLower(string(b[:n]))
}

// attrWord returns the lower-cased value of an attribute of a tag when that
// value is a plain word, "" otherwise.
func attrWord(tag []byte, attr string) string {
	at := indexFold(tag, " "+attr+"=")
	if at < 0 {
		return ""
	}
	v := tag[at+len(attr)+2:]
	if len(v) > 0 && (v[0] == '"' || v[0] == '\'') {
		v = v[1:]
	}
	n := 0
	for n < len(v) && n < 16 {
		c := v[n]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-') {
			break
		}
		n++
	}
	return strings.ToLower(string(v[:n]))
}

// indexFold is bytes.Index for an ASCII needle given in lower case, whatever
// the case of the haystack.
func indexFold(b []byte, needle string) int {
	for i := 0; i+len(needle) <= len(b); i++ {
		match := true
		for j := 0; j < len(needle); j++ {
			c := b[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

// textTokens adds the masked first words of a text body, three at a time,
// and its error markers.
func textTokens(body []byte, echo []string, set tokenSet) {
	if len(body) > maxVisibleText {
		body = body[:maxVisibleText]
	}
	text := string(body)
	words := maskWords(text, echo, maxTextWords)
	for i := range words {
		set.add("w:" + strings.Join(words[i:min(i+3, len(words))], " "))
		if i+3 >= len(words) {
			break
		}
	}
	errorTokens(text, set)
}

func errorTokens(text string, set tokenSet) {
	text = strings.ToLower(text)
	for _, m := range errorMarkers {
		if strings.Contains(text, m) {
			set.add("e:" + m)
		}
	}
}

func lowerEcho(echo []string) []string {
	var out []string
	for _, e := range echo {
		e = strings.ToLower(strings.TrimSpace(e))
		if len(e) >= 4 && len(e) <= 256 && len(out) < 32 {
			out = append(out, e)
		}
	}
	// Longest first, so that a probe that contains another is removed whole.
	slices.SortStableFunc(out, func(a, b string) int { return len(b) - len(a) })
	return out
}

// maskWords returns the first words of a text with what changes from one
// answer to the next taken out: the strings the request sent are dropped, a
// word with a digit reads "0" and a long token reads "#".
func maskWords(text string, echo []string, limit int) []string {
	text = strings.ToLower(text)
	for _, e := range echo {
		text = strings.ReplaceAll(text, e, " ")
	}
	var words []string
	for word := range strings.FieldsFuncSeq(text, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		switch {
		case strings.ContainsFunc(word, unicode.IsDigit):
			word = "0"
		case len(word) > 24:
			word = "#"
		}
		if n := len(words); n > 0 && words[n-1] == word && (word == "0" || word == "#") {
			continue
		}
		if words = append(words, word); len(words) == limit {
			break
		}
	}
	return words
}
