package api

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/writeup"
)

// A report needs the exact passwords, tokens and cookies, or nobody can repeat it. They are
// in it as {{secret-1}}: an admin reads, copies and gets the values, a member and an AI see
// that there is one. Nothing is cut out or changed.

type writeupSecrets struct {
	vault *writeup.Vault
	known []string // of the test accounts and of the report before, the longest first
}

func newWriteupSecrets(before []string, accounts []*db.TargetTestAccount) *writeupSecrets {
	s := &writeupSecrets{vault: &writeup.Vault{Values: slices.Clone(before)}}
	add := func(v string) {
		if len(v) < 6 { // a shorter one would stand in ordinary words
			return
		}
		inJSON, _ := json.Marshal(v)
		for _, form := range []string{v, url.QueryEscape(v), url.PathEscape(v), strings.Trim(string(inJSON), `"`)} {
			if !slices.Contains(s.known, form) {
				s.known = append(s.known, form)
			}
		}
	}
	for _, v := range before {
		add(v)
	}
	for _, a := range accounts {
		for _, v := range append(append([]string{a.Secret}, a.Former...), huntNoteTokens(a.Note)...) {
			add(v)
		}
	}
	slices.SortStableFunc(s.known, func(a, b string) int { return len(b) - len(a) })
	return s
}

// reserve leaves out the numbers that a text uses already: with another key than theirs the
// values are gone, and a new one in their place would be the wrong one.
func (s *writeupSecrets) reserve(text string) {
	for _, ref := range writeupRef.FindAllString(text, -1) {
		n, _ := strconv.Atoi(strings.Trim(ref, "{}secrt-"))
		for len(s.vault.Values) < min(n, 500) {
			s.vault.Values = append(s.vault.Values, "")
		}
	}
}

// learn has every value found so far hidden wherever else it stands.
func (s *writeupSecrets) learn() {
	for _, v := range s.vault.Values {
		if len(v) >= 12 && !slices.Contains(s.known, v) {
			s.known = append(s.known, v)
		}
	}
	slices.SortStableFunc(s.known, func(a, b string) int { return len(b) - len(a) })
}

var writeupScheme = regexp.MustCompile(`(?i)^(?:bearer|basic|token|apikey|digest|jwt)[ \t]+`)

// writeupTokenField is what an API answers when somebody made a token or a key.
var writeupTokenField = regexp.MustCompile(`(?i)("(?:[a-z_-]{0,20}token|[a-z_-]{0,20}secret|api_?key|private_?key|pat|jwt|sid|session(?:_?id)?)"\s*:\s*)("(?:[^"\\]|\\.){12,}")`)

var writeupRef = regexp.MustCompile(`\{\{secret-\d+\}\}`)

// outsideRefs changes a text but not the {{secret-1}} in it: a password can be "secret".
func outsideRefs(text string, fn func(string) string) string {
	var b strings.Builder
	from := 0
	for _, at := range writeupRef.FindAllStringIndex(text, -1) {
		b.WriteString(fn(text[from:at[0]]) + text[at[0]:at[1]])
		from = at[1]
	}
	return b.String() + fn(text[from:])
}

// put keeps one value. A part of it can stand for another secret already.
func (s *writeupSecrets) put(value string) string {
	scheme := writeupScheme.FindString(value)
	value = value[len(scheme):]
	rest := writeupRef.ReplaceAllString(value, "")
	if strings.TrimSpace(rest) == "" || strings.Contains(rest, "{{") || huntStandIn.MatchString(value) { // kept already, or half of a {{secret-1}}
		return scheme + value
	}
	return scheme + s.vault.Put(s.vault.Fill(value))
}

// hide puts {{secret-1}} in place of every password and token of a text.
func (s *writeupSecrets) hide(text string) string {
	for _, v := range s.known {
		if strings.Contains(text, v) {
			text = outsideRefs(text, func(part string) string { return strings.ReplaceAll(part, v, s.vault.Put(s.vault.Fill(v))) })
		}
	}
	text = huntSecretHeader.ReplaceAllStringFunc(text, func(line string) string {
		m := huntSecretHeader.FindStringSubmatchIndex(line)
		if !sensitiveHeaders[strings.ToLower(strings.Trim(line[m[2]:m[3]], " \t>"))] {
			return line
		}
		value := line[m[4]:m[5]]
		if name := strings.ToLower(strings.Trim(line[m[2]:m[3]], " \t>")); name == "set-cookie" {
			pair, attributes, _ := strings.Cut(value, ";") // the path and the expiry say something
			if cookie, v, ok := strings.Cut(pair, "="); ok && v != "" {
				value = cookie + "=" + s.put(v)
				if attributes != "" {
					value += ";" + attributes
				}
			}
			return line[:m[4]] + value + line[m[5]:]
		}
		return line[:m[4]] + s.put(value) + line[m[5]:]
	})
	for _, re := range []*regexp.Regexp{huntInlineHeader, huntCookieOption, huntBearer, huntSecretField, writeupTokenField} {
		text = re.ReplaceAllStringFunc(text, func(all string) string {
			start := re.FindStringSubmatch(all)[1]
			value := all[len(start):]
			quote := ""
			for _, q := range []string{`\"`, `"`, `'`} {
				if strings.HasPrefix(value, q) && strings.HasSuffix(value, q) && len(value) >= 2*len(q) {
					quote = q
					break
				}
			}
			value = value[len(quote) : len(value)-len(quote)]
			if len(value) < 4 || slices.Contains([]string{"true", "false", "null", "none", "undefined"}, strings.ToLower(value)) {
				return all
			}
			return start + quote + s.put(value) + quote
		})
	}
	return huntJWT.ReplaceAllStringFunc(text, s.put)
}

// claims are what a session says about itself: whose it is and how long it is valid.
func writeupClaims(value string) (text string, expires int64) {
	for _, token := range huntJWT.FindAllString(value, -1) {
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.Split(token, ".")[1], "="))
		if err != nil {
			continue
		}
		var c struct {
			Exp json.Number `json:"exp"`
		}
		_ = json.Unmarshal(raw, &c)
		if at, err := c.Exp.Int64(); err == nil && at > expires {
			expires = at
		}
		text += string(raw) + "\n"
	}
	return text, expires
}

var writeupNoteID = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9_-]{7,}`)

// writeupMarks are the words that show whose request it is: the login and the ids of the
// note.
func writeupMarks(a *db.TargetTestAccount) []string {
	var out []string
	if len(a.Login) > 3 {
		out = append(out, a.Login)
	}
	for _, at := range writeupNoteID.FindAllStringIndex(a.Note, -1) {
		w := a.Note[at[0]:at[1]]
		if strings.ContainsAny(w, "0123456789") && strings.ContainsAny(strings.ToLower(w), "abcdefghijklmnopqrstuvwxyz") || huntNoteID.MatchString(a.Note[max(0, at[0]-40):at[0]]) {
			out = append(out, w)
		}
	}
	return out
}

// pickAccounts are the test accounts a report needs: those its requests show, else all of
// this host when the requests are signed in.
func pickAccounts(all []*db.TargetTestAccount, seen string, signedIn bool) []*db.TargetTestAccount {
	var used []*db.TargetTestAccount
	for _, a := range all {
		marks := append(writeupMarks(a), huntNoteTokens(a.Note)...)
		if len(a.Secret) >= 6 {
			marks = append(marks, a.Secret)
		}
		if slices.ContainsFunc(marks, func(m string) bool { return strings.Contains(seen, m) }) {
			used = append(used, a)
		}
	}
	if len(used) == 0 && signedIn {
		used = all[:min(len(all), 4)]
	}
	order := func(a *db.TargetTestAccount) int {
		if at := slices.Index(db.TestAccountRoles, a.Role); at >= 0 {
			return at
		}
		return len(db.TestAccountRoles)
	}
	slices.SortStableFunc(used, func(a, b *db.TargetTestAccount) int { return order(a) - order(b) })
	return used[:min(len(used), 6)]
}

// sessionsOf says whose session each secret is, and until when it is valid.
func sessionsOf(vault *writeup.Vault, accounts []*db.TargetTestAccount) (owners, expires map[string]int64) {
	owners, expires = map[string]int64{}, map[string]int64{}
	for i, value := range vault.Values {
		ref := (&writeup.Vault{Values: vault.Values[:i+1]}).Put(value)
		claims, until := writeupClaims(value)
		if until > 0 {
			expires[ref] = until
		}
		var of int64
		for _, a := range accounts {
			mine := value == a.Secret && a.Secret != "" || slices.ContainsFunc(huntNoteTokens(a.Note), func(t string) bool { return strings.Contains(value, t) }) ||
				slices.ContainsFunc(writeupMarks(a), func(m string) bool { return strings.Contains(value, m) || strings.Contains(claims, m) })
			if !mine {
				continue
			}
			if of != 0 { // of two: nobody can tell
				of = 0
				break
			}
			of = a.ID
		}
		if of != 0 {
			owners[ref] = of
		}
	}
	return owners, expires
}
