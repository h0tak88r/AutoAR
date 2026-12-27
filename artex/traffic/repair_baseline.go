package traffic

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	nethtml "golang.org/x/net/html"
)

// This file reads recorded exchanges for the repair context of a report whose
// proof does not carry the claim (agent/poc_repair.go): the normal answer of a
// route, the values a request sends, and a text of the request without its
// credentials. Nothing here sends a request.

const (
	// A run of payloads can lie between the failed request and the last normal
	// one. Rows are looked through by their URL, and only a few are read.
	repairBaselineRows  = 50
	repairBaselineReads = 3

	repairTextMax    = 64 << 10 // a longer body or value is not shown
	repairTextParts  = 1000     // nor are more names and values than these
	repairDecodeRuns = 4        // a value encoded more often is not shown
	repairFormParts  = 200      // parts of a multipart body that are read
	repairPageTokens = 100      // an answer with more tokens is not compared
	repairTokenPart  = 16       // a shorter part of a token is no credential of its own
)

// RepairBaseline returns the newest exchange of the task that shows how the route
// of a recorded exchange answered before it: the same method and URL template, a
// complete 2xx answer and no attack payload in the request. A redirect is also
// compared with an earlier redirect. An exchange of the same account is preferred.
func (t *Traffic) RepairBaseline(ctx context.Context, taskID int64, failed AccessExchange) (base AccessExchange, found bool, err error) {
	if t == nil || t.db == nil {
		return base, false, errors.New("traffic recording store unavailable")
	}
	rows, err := t.db.QueryContext(ctx, `SELECT b.id, b.url FROM exchanges f JOIN exchanges b
ON b.host=f.host AND b.url_template=f.url_template AND b.method=f.method AND b.task_id=f.task_id
WHERE f.id=? AND f.task_id=? AND b.incomplete=0
AND (b.status BETWEEN 200 AND 299 OR f.status BETWEEN 300 AND 399 AND b.status BETWEEN 300 AND 399)
AND (b.ts<f.ts OR b.ts=f.ts AND b.rowid<f.rowid)
ORDER BY b.ts DESC, b.rowid DESC LIMIT ?`, failed.ID, strconv.FormatInt(taskID, 10), repairBaselineRows)
	if err != nil {
		return base, false, err
	}
	var ids []string
	for rows.Next() {
		var id, rawURL string
		if err := rows.Scan(&id, &rawURL); err != nil {
			rows.Close()
			return base, false, err
		}
		// The host column holds no port.
		u, err := url.Parse(rawURL)
		if err == nil && AccessOrigin(rawURL) == AccessOrigin(failed.URL) && !hintPayload(requestView{url: u}) {
			ids = append(ids, id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return base, false, err
	}
	account, _ := SplitAccessHeaders(failed.Headers)
	for _, id := range ids[:min(len(ids), repairBaselineReads)] {
		x, err := t.AccessExchange(ctx, taskID, id)
		if err != nil || !x.Answer.Whole || LoginRedirect(x.URL, x.Answer) || !LoginRoute(x.URL) && AsksForLogin(x.Answer) || repairPayloadBody(x) {
			continue
		}
		if failed.Answer.Status < 400 && x.URL == failed.URL && bytes.Equal(x.Body, failed.Body) {
			continue // the same attempt: it answers nothing about the normal page
		}
		if credentials, _ := SplitAccessHeaders(x.Headers); SameAccessAccount(credentials, account) {
			return x, true, nil
		}
		if !found {
			base, found = x, true
		}
	}
	return base, found, ctx.Err()
}

func repairPayloadBody(x AccessExchange) bool {
	header := http.Header{"Content-Encoding": {findHeaderValue(x.Headers, "Content-Encoding")}}
	return hintPayload(requestView{url: &url.URL{}, header: header, body: x.Body})
}

// LooksLikePayload reports whether a value holds what an attack payload holds and
// an ordinary value or an object id does not.
func LooksLikePayload(value string) bool { return hintPayloadRe.MatchString(value) }

// A token of a page is one long word.
var pageTokenRe = regexp.MustCompile(`^[\w+/=.:%~-]{16,}$`)

// NormalAnswer reports whether an answer is the normal one of its route: the same
// status, redirect and lines. Where it repeats the value sent, the value of the normal
// request counts, and the anti-forgery tokens that the two hand out may differ.
func NormalAnswer(a, normal AccessAnswer, sent, original string) bool {
	if a.Status != normal.Status || findHeaderValue(a.Headers, "Location") != findHeaderValue(normal.Headers, "Location") {
		return false
	}
	lines := func(a AccessAnswer, sent string) map[string]bool {
		secrets := AnswerSecrets(a)
		if len(secrets) > repairPageTokens {
			return nil
		}
		text := restoreProbeValue(string(a.Body), sent, original)
		for _, s := range secrets {
			if s.AntiForgery() && pageTokenRe.MatchString(s.Value) {
				text = strings.ReplaceAll(text, s.Value, "")
			}
		}
		out := map[string]bool{}
		for line := range strings.Lines(text) {
			out[strings.TrimSpace(line)] = true
		}
		return out
	}
	now, was := lines(a, sent), lines(normal, "")
	return now != nil && was != nil && maps.Equal(now, was)
}

// Routes that send the client to the login page when they work.
var loginNextWords = append([]string{"regist", "signup", "sign-up", "sign_up", "reset", "forgot", "recover", "activat", "verif", "confirm", "invit"}, accessLogoutWords...)

// LoginRedirect reports whether an answer sends the client from another route to
// a login page instead of the page it asked for.
func LoginRedirect(requestURL string, a AccessAnswer) bool {
	u, err := url.Parse(requestURL)
	return err == nil && a.Status >= 300 && a.Status < 400 && hasAccessWord(accessLocationPath(a), accessLoginWords) &&
		!LoginRoute(requestURL) && !hasAccessWord(strings.ToLower(u.Path), loginNextWords)
}

// LoginRoute reports whether a URL is a login page itself.
func LoginRoute(rawURL string) bool {
	u, err := url.Parse(rawURL)
	return err == nil && hasAccessWord(strings.ToLower(u.Path), accessLoginWords)
}

// AsksForLogin reports whether a page has a password field.
func AsksForLogin(a AccessAnswer) bool { return accessPasswordInputRe.Match(a.Body) }

// RefusesRequest reports whether an answer asks for a login or says that something is
// wrong, whatever its status.
func RefusesRequest(a AccessAnswer) bool {
	return AsksForLogin(a) || accessDeniedRe.Match(a.Body) || ProbeRefuses(ProbeBaseline{}.NewText(NewProbePage(a, "", ""), 8<<10))
}

var (
	// Names of anti-forgery fields. The lists of credential names in this package do
	// not tell them from other tokens.
	antiForgeryNameRe = regexp.MustCompile(`(?i)csrf|xsrf|authenticity_?token|requestverification|^_token$`)
	antiForgeryTextRe = regexp.MustCompile(`(?i)csrf|xsrf|anti-?forgery|authenticity token|request verification token|page expired|change you wanted was rejected`)
	// One-time credentials of a login. Those lists leave them out, because a code or a
	// ticket is often something else; in a request it is not shown.
	loginArtifactRe = regexp.MustCompile(`(?i)^(?:saml.*|.*assertion|wresult|ticket|(?:(?:device|user|mfa|2fa|sms|otp|login|recovery|backup)[_-]?)?code|code[_-]?verifier)$`)
	// A name and what stands between it and its value in the usual notations, also inside
	// a URL or a script that encodes them.
	textNameRe = regexp.MustCompile(`(?i)(?:%[0-9a-f]{2}|\\u00[0-9a-f]{2})*([\w.-]+)` + textQuotes + `[ \t]*(?::|=>?|%3[ad]|\\u003[ad])[ \t]*` + textQuotes + `(?:(?:bearer|basic|digest|token) +)?`)
	// A name and its value as the arguments of a call: define('DB_PASS', '...').
	textCallRe = regexp.MustCompile(`(\(\s*["']([\w.-]+)["']\s*,\s*)("[^"\n]{4,}|'[^'\n]{4,})`)
	textWordRe = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	textPathRe = regexp.MustCompile(`(?:/[\w.~%+=-]+)+`)
)

const (
	textQuotes   = `(?:\\u002[27]|["'\\\]]|%2[27]|&(?:quot|#34|#39|#x22|#x27);)*`
	textValueEnd = " \t\r\n\"'\\&<>;,)}"
	textValueMin = 4 // shorter ones are words and flags
)

// SentInFile is the place of a value that is not compared with an answer: the content of
// an uploaded file, or a body that is no text.
const SentInFile = "file"

// SentValue is one value of a request, or one secret of an answer. A Secret one
// must not be shown.
type SentValue struct {
	In, Name, Value string
	Secret          bool
}

// AntiForgery reports whether the name is one of an anti-forgery token.
func (v SentValue) AntiForgery() bool { return antiForgeryNameRe.MatchString(v.Name) }

// Password reports whether the value is a password in a field of the request.
func (v SentValue) Password() bool {
	return v.Secret && v.In != ProbeInHeader && v.In != ProbeInCookie && loginSecretFieldRe.MatchString(v.Name)
}

// RefusesToken reports whether an answer says that the anti-forgery token is wrong. A
// JSON field with the name of a token does not: many answers hand out the next one.
func RefusesToken(a AccessAnswer) bool {
	if root, ok := identityJSON(a.Body); ok {
		return slices.ContainsFunc(jsonValues(root), func(v SentValue) bool {
			return antiForgeryTextRe.MatchString(v.Value) || v.AntiForgery() && ProbeRefuses(v.Value)
		})
	}
	return antiForgeryTextRe.MatchString(ProbeBaseline{}.NewText(NewProbePage(a, "", ""), 8<<10))
}

// SentValues returns the values of a request: path segments, query, body, the
// headers any client can send, and the credentials as secrets. A body that is no
// form and no JSON is one value.
func SentValues(x AccessExchange) []SentValue {
	var out []SentValue
	if u, err := url.Parse(x.URL); err == nil {
		segments, secret := pathSegments(u)
		for i, s := range segments {
			if plain, err := url.PathUnescape(s); err == nil {
				s = plain
			}
			if s != "" {
				out = append(out, SentValue{In: ProbeInPath, Name: strconv.Itoa(i), Value: s, Secret: secret[i]})
			}
		}
		if password, ok := u.User.Password(); ok {
			out = append(out, SentValue{In: "url", Name: "userinfo", Value: password, Secret: true})
		}
		out = append(out, pairValues(ProbeInQuery, u.RawQuery)...)
	}
	switch kind, root := repairBodyKind(x); kind {
	case ProbeInForm:
		out = append(out, pairValues(ProbeInForm, string(x.Body))...)
	case ProbeInJSON:
		for _, v := range jsonValues(root) {
			v.Secret = v.Secret || loginArtifactRe.MatchString(v.Name)
			out = append(out, v)
		}
	case "multipart":
		out = append(out, partValues(x)...)
	case "body", SentInFile:
		out = append(out, SentValue{In: kind, Name: "body", Value: string(x.Body)})
	}
	for _, v := range slices.Clone(out) {
		if strings.Contains(v.Value, "<") { // XML, also as the value of a field
			out = append(out, markupSecrets(v.Value)...)
		}
	}
	credentials, carried := SplitAccessHeaders(x.Headers)
	for _, h := range carried {
		out = append(out, SentValue{In: ProbeInHeader, Name: h.Name, Value: h.Value})
	}
	for _, h := range credentials {
		out = append(out, credentialValues(h)...)
	}
	return out
}

// credentialValues returns a credential header and the parts of it that can stand
// alone in a page: what stands in a cookie or behind the scheme, as sent and decoded, and
// the long parts of a token, a session id without its signature for example.
func credentialValues(h HARHeader) []SentValue {
	var out []SentValue
	add := func(in, name, value string) {
		out = append(out, SentValue{In: in, Name: name, Value: value, Secret: true})
	}
	token := func(in, name, value string) {
		add(in, name, value)
		plain := unescapeQuery(value)
		if plain != value {
			add(in, name, plain)
		}
		for _, part := range strings.FieldsFunc(plain, func(r rune) bool { return strings.ContainsRune(".:|", r) }) {
			if len(part) >= repairTokenPart && part != plain {
				add(in, name, part)
			}
		}
	}
	add(ProbeInHeader, h.Name, strings.TrimSpace(h.Value))
	if strings.EqualFold(h.Name, "Cookie") || strings.EqualFold(h.Name, "Set-Cookie") {
		for i, part := range strings.Split(h.Value, ";") {
			if i > 0 && strings.EqualFold(h.Name, "Set-Cookie") {
				break // attributes
			}
			if name, value, ok := strings.Cut(strings.TrimSpace(part), "="); ok {
				token(ProbeInCookie, name, value)
			}
		}
	} else if scheme, value, ok := strings.Cut(strings.TrimSpace(h.Value), " "); ok { // Bearer, Basic
		value = strings.TrimSpace(value)
		token(ProbeInHeader, h.Name, value)
		if pair, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(value, "=")); err == nil && strings.EqualFold(scheme, "Basic") {
			_, password, _ := strings.Cut(string(pair), ":")
			add(ProbeInHeader, h.Name, string(pair))
			add(ProbeInHeader, h.Name, password)
		}
	}
	return out
}

// pathSegments returns the segments of a path as they are written, and which of them
// can be a credential, such as a reset token. A number or a UUID names an object.
func pathSegments(u *url.URL) (segments []string, secret []bool) {
	path := strings.TrimPrefix(u.EscapedPath(), "/")
	segments = strings.Split(path, "/")
	for i, s := range strings.Split(sanitizeSignalPathSegments(path), "/") {
		secret = append(secret, s != segments[i] && s != "{id}" && s != "{uuid}")
	}
	return segments, secret
}

// repairBodyKind says how the body of a request is read, "" when it has none.
func repairBodyKind(x AccessExchange) (kind string, root any) {
	if len(bytes.TrimSpace(x.Body)) == 0 {
		return "", nil
	}
	if root, ok := identityJSON(x.Body); ok {
		return ProbeInJSON, root
	}
	contentType := strings.ToLower(findHeaderValue(x.Headers, "Content-Type"))
	switch {
	case strings.Contains(contentType, "multipart/"):
		return "multipart", nil
	case !utf8.Valid(x.Body):
		return SentInFile, nil
	case strings.Contains(contentType, "form-urlencoded") || contentType == "" && bytes.IndexByte(x.Body, '=') > 0:
		return ProbeInForm, nil
	}
	return "body", nil
}

// partValues returns the values of a multipart body, with the name and the type of a file.
func partValues(x AccessExchange) []SentValue {
	var out []SentValue
	_, params, _ := mime.ParseMediaType(findHeaderValue(x.Headers, "Content-Type"))
	r := multipart.NewReader(bytes.NewReader(x.Body), params["boundary"])
	for range repairFormParts {
		part, err := r.NextRawPart()
		if err == io.EOF {
			return out
		}
		if err != nil {
			break
		}
		content, _ := io.ReadAll(part)
		in, name, value := ProbeInForm, part.FormName(), string(content)
		// part.FileName drops the directories.
		_, names, _ := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
		for _, v := range []string{names["filename"], part.Header.Get("Content-Type")} {
			if v != "" {
				in = SentInFile
				out = append(out, SentValue{In: ProbeInForm, Name: name, Value: v})
			}
		}
		out = append(out, SentValue{In: in, Name: name, Value: value, Secret: secretField(name, value)})
	}
	return append(out, SentValue{In: SentInFile, Name: "body", Value: string(x.Body)}) // the rest was not read
}

// secretField reports whether a field of a request holds a credential.
func secretField(name, value string) bool {
	return credentialName(name) || loginArtifactRe.MatchString(name) || len(accessJWTs(value)) > 0
}

func pairValues(in, raw string) []SentValue {
	var out []SentValue
	for pair := range strings.SplitSeq(raw, "&") {
		name, value, _ := strings.Cut(pair, "=")
		name, value = unescapeQuery(name), unescapeQuery(value)
		if name != "" || value != "" {
			out = append(out, SentValue{In: in, Name: name, Value: value, Secret: secretField(name, value)})
		}
		// A URL as a value brings its own credentials.
		if _, query, ok := strings.Cut(value, "?"); ok {
			inner, _ := url.ParseQuery(query)
			for k, vs := range inner {
				if secretField(k, vs[0]) {
					out = append(out, SentValue{In: in, Name: k, Value: vs[0], Secret: true})
				}
			}
		}
	}
	return out
}

func unescapeQuery(s string) string {
	if plain, err := url.QueryUnescape(s); err == nil {
		return plain
	}
	return s
}

// jsonValues returns the texts and numbers of a JSON value in a fixed order.
// Everything below a credential name is a secret.
func jsonValues(root any) []SentValue {
	var out []SentValue
	var walk func(v any, key string, secret bool)
	walk = func(v any, key string, secret bool) {
		switch x := v.(type) {
		case map[string]any:
			// {"name": "DB_PASSWORD", "value": "..."}
			named := slices.ContainsFunc([]string{"name", "key"}, func(k string) bool {
				name, _ := x[k].(string)
				return credentialName(name)
			})
			for _, k := range slices.Sorted(maps.Keys(x)) {
				walk(x[k], k, secret || credentialName(k) || named && k == "value")
			}
		case []any:
			for _, e := range x {
				walk(e, key, secret)
			}
		case string:
			out = append(out, SentValue{In: ProbeInJSON, Name: key, Value: x, Secret: secret || len(accessJWTs(x)) > 0})
		case json.Number:
			out = append(out, SentValue{In: ProbeInJSON, Name: key, Value: x.String(), Secret: secret})
		}
	}
	walk(root, "", false)
	return out
}

// AnswerSecrets returns the credentials and tokens that an answer hands out: its
// cookies, and what stands under the name of one in a page, an XML or a JSON answer.
func AnswerSecrets(a AccessAnswer) []SentValue {
	var out []SentValue
	for _, h := range a.Headers {
		if strings.EqualFold(h.Name, "Set-Cookie") {
			out = append(out, credentialValues(h)...)
		}
	}
	if root, ok := identityJSON(a.Body); ok {
		return append(out, slices.DeleteFunc(jsonValues(root), func(v SentValue) bool { return !v.Secret })...)
	}
	return append(out, markupSecrets(string(a.Body))...)
}

// markupSecrets returns what an HTML or XML text holds under the name of a credential:
// the texts and attributes of such an element and of all below it, such an attribute, and
// the value of every tag that has such a name, as <input name="token" value="..."> or
// <add key="DbPassword" value="...">, and of every password field.
func markupSecrets(text string) []SentValue {
	var out []SentValue
	add := func(name, value string) {
		if value = strings.TrimSpace(value); value != "" {
			out = append(out, SentValue{In: ProbeInForm, Name: name, Value: value, Secret: true})
		}
	}
	secret := func(name, value string) bool { // the name without its XML namespace
		return credentialName(name[strings.LastIndexByte(name, ':')+1:]) || len(accessJWTs(value)) > 0
	}
	open, depth := "", 0 // the outermost such element, and how many of its name are open
	area := ""           // the name of such a textarea, whose text comes next
	z := nethtml.NewTokenizer(strings.NewReader(text))
	z.AllowCDATA(true)
	for {
		kind := z.Next()
		if kind == nethtml.ErrorToken {
			return out
		}
		tok := z.Token()
		switch kind {
		case nethtml.TextToken:
			if name := cmp.Or(open, area); name != "" {
				add(name, tok.Data)
			}
		case nethtml.EndTagToken:
			area = ""
			if tok.Data == open {
				if depth--; depth == 0 {
					open = ""
				}
			}
		case nethtml.StartTagToken, nethtml.SelfClosingTagToken:
			if kind == nethtml.StartTagToken {
				if tok.Data == open {
					depth++
				} else if open == "" && secret(tok.Data, "") {
					open, depth = tok.Data, 1
				}
			}
			attr := map[string]string{}
			for _, a := range tok.Attr {
				attr[a.Key] = a.Val
				if open != "" || secret(a.Key, a.Val) {
					add(a.Key, a.Val)
				}
			}
			name, value := cmp.Or(attr["name"], attr["id"], attr["key"]), cmp.Or(attr["value"], attr["content"])
			switch {
			case tok.Data == "textarea" && secret(name, ""):
				area = name
			case tok.Data != "button" && (secret(name, value) || strings.EqualFold(attr["type"], "password")):
				add(name, value)
			}
		}
	}
}

// credentialName reports whether a name in a text is one of a credential, also as the last
// part of a property such as document.sid. dbPass is read like db_pass.
func credentialName(name string) bool {
	name = textWordRe.ReplaceAllString(name, "${1}_$2")
	return accessCredentialParamRe.MatchString(name) || accessCredentialParamRe.MatchString(name[strings.LastIndexByte(name, '.')+1:])
}

// MaskNamed masks what stands behind the name of a credential in a text of any format, and
// the tokens in its paths.
func MaskNamed(text, mask string) string {
	text = textCallRe.ReplaceAllStringFunc(text, func(call string) string {
		m := textCallRe.FindStringSubmatch(call)
		if !credentialName(m[2]) {
			return call
		}
		return m[1] + m[3][:1] + mask
	})
	var b strings.Builder
	for m := textNameRe.FindStringSubmatchIndex(text); m != nil; m = textNameRe.FindStringSubmatchIndex(text) {
		b.WriteString(text[:m[1]])
		name, rest, ends := text[m[2]:m[3]], text[m[1]:], textValueEnd
		// A quoted value ends at its quote. Two of them are an empty value.
		if q := text[m[1]-1]; (q == '"' || q == '\'') && text[m[1]-2] != q {
			ends = string(q) + "\\\n"
		}
		end := strings.IndexAny(rest, ends)
		if end < 0 {
			end = len(rest)
		}
		if end >= textValueMin && credentialName(name) {
			b.WriteString(mask)
			rest = rest[end:]
		}
		text = rest
	}
	b.WriteString(text)
	return textPathRe.ReplaceAllStringFunc(b.String(), func(path string) string {
		u := url.URL{Path: path}
		if plain, err := url.PathUnescape(path); err == nil {
			u.Path, u.RawPath = plain, path
		}
		segments, secret := pathSegments(&u)
		if !slices.Contains(secret, true) {
			return path
		}
		for i := range segments {
			if secret[i] {
				segments[i] = mask
			}
		}
		return "/" + strings.Join(segments, "/")
	})
}

// RequestText writes the head and the body of a request without its credentials.
// show is called with the name and the value of every other part and returns what
// may be shown of it.
func RequestText(x AccessExchange, mask string, show func(name, value string) string) (head, body string) {
	parts := 0
	clean := func(name, value string) string {
		if parts++; parts > repairTextParts {
			return mask
		}
		return show(name, value)
	}
	target := mask
	if u, err := url.Parse(x.URL); err == nil {
		segments, secret := pathSegments(u)
		for i, s := range segments {
			if secret[i] {
				segments[i] = mask
			} else {
				segments[i] = cleanEncoded("", s, mask, clean)
			}
		}
		target = u.Scheme + "://" + u.Host + "/" + strings.Join(segments, "/")
		if u.RawQuery != "" {
			target += "?" + pairText(u.RawQuery, mask, clean)
		}
	}
	var b strings.Builder
	b.WriteString(x.Method + " " + target)
	for _, h := range x.Headers {
		credentials, carried := SplitAccessHeaders([]HARHeader{h})
		switch {
		case len(credentials) > 0:
			b.WriteString("\n" + h.Name + ": " + mask)
		case len(carried) > 0:
			b.WriteString("\n" + h.Name + ": " + cleanEncoded(h.Name, h.Value, mask, clean))
		}
	}
	kind, root := "", any(nil)
	if len(x.Body) <= repairTextMax {
		kind, root = repairBodyKind(x)
	}
	switch kind {
	case ProbeInForm:
		body = pairText(string(x.Body), mask, clean)
	case ProbeInJSON:
		var out bytes.Buffer
		enc := json.NewEncoder(&out)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(jsonText(root, "", mask, clean)) // it was decoded from JSON
		body = strings.TrimSpace(out.String())
	case "body":
		body = string(x.Body)
		for _, v := range markupSecrets(body) {
			body = RedactProbeSecret(body, v.Value, mask)
		}
		body = clean("", body)
	default:
		if len(x.Body) > 0 {
			body = fmt.Sprintf("(a body of %d bytes, not shown)", len(x.Body))
		}
	}
	return b.String(), body
}

func pairText(raw, mask string, clean func(name, value string) string) string {
	pairs := strings.Split(raw, "&")
	for i, pair := range pairs {
		name, value, ok := strings.Cut(pair, "=")
		plain := unescapeQuery(name)
		if secretField(plain, unescapeQuery(value)) {
			pairs[i] = cleanEncoded("", name, mask, clean) + "=" + mask
		} else if ok {
			pairs[i] = cleanEncoded("", name, mask, clean) + "=" + cleanEncoded(plain, value, mask, clean)
		} else {
			pairs[i] = cleanEncoded("", name, mask, clean)
		}
	}
	return strings.Join(pairs, "&")
}

// cleanEncoded cleans a value that may be encoded, more than once too. It returns
// the value as it was sent when there is nothing to hide in it.
func cleanEncoded(name, raw, mask string, clean func(name, value string) string) string {
	if len(raw) > repairTextMax {
		return mask
	}
	plain := raw
	for range repairDecodeRuns {
		if shown := clean(name, plain); shown != plain {
			return shown
		}
		// A URL as a value brings its own query.
		if _, query, ok := strings.Cut(plain, "?"); ok {
			inner, _ := url.ParseQuery(query)
			for k, vs := range inner {
				if secretField(k, vs[0]) {
					return mask
				}
			}
		}
		next := unescapeQuery(plain)
		if next == plain {
			return raw
		}
		plain = next
	}
	return mask
}

func jsonText(v any, key, mask string, clean func(name, value string) string) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if secretField(k, "") {
				x[k] = mask
			} else {
				x[k] = jsonText(e, k, mask, clean)
			}
		}
	case []any:
		for i, e := range x {
			x[i] = jsonText(e, key, mask, clean)
		}
	case string:
		if len(accessJWTs(x)) > 0 {
			return mask
		}
		return cleanEncoded(key, x, mask, clean)
	case json.Number:
		if clean(key, x.String()) != x.String() {
			return mask
		}
	}
	return v
}
