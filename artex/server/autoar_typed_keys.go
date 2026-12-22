package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Members read the skills and prompts, and the recordings of what agents did with
// them and with custom tools. A key an admin typed into one of these is hidden from
// them like the password of a test account: secretMasker does both.

// typedKey is such a key. A weak one can be an ordinary word, as in "password:
// sunshine": it is hidden only where a key is expected (weakKey).
type typedKey struct {
	Value string
	Weak  bool
}

const settingTypedKeys = "autoar_typed_keys"

// typedRoutes are the routes that store or try what an admin types.
var typedRoutes = regexp.MustCompile(`^(?:POST|PUT|PATCH) /api/(?:agents|triggers|tools|skills|intercept/judge)\b`)

// typing wraps a route of typedRoutes.
func (s *Server) typing(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h(w, r)
		s.noteTypedKeys()
	}
}

// noteTypedKeys learns the keys of a text an admin just changed, and others: keys
// that were only tried. Without AutoAR there are no members.
func (s *Server) noteTypedKeys(others ...typedKey) {
	if s.autoar == nil || s.m.PG() == nil {
		return
	}
	if _, err := s.typedKeys(true, others...); err != nil {
		log.Printf("[autoar] the keys in tools, skills and prompts could not be read: %v", err)
	}
}

// typedKeys returns the keys admins typed. It reads the texts once, and again when
// one changed. The settings keep what it found: a recording outlives the tool or the
// prompt it was made with.
func (s *Server) typedKeys(changed bool, others ...typedKey) ([]typedKey, error) {
	s.typed.Lock()
	defer s.typed.Unlock()
	if s.typed.known && !changed {
		return s.typed.keys, nil
	}
	s.typed.known = false
	found, err := s.findTypedKeys()
	if err != nil {
		return nil, err
	}
	var keys []typedKey
	raw, _, err := s.m.PG().GetSetting(settingTypedKeys)
	if err == nil && raw != "" {
		err = json.Unmarshal([]byte(raw), &keys)
	}
	if err != nil {
		return nil, err
	}
	kept := len(keys)
	for _, k := range append(found, others...) {
		if !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	if len(keys) > kept {
		b, err := json.Marshal(keys)
		if err == nil {
			err = s.m.PG().SetSetting(settingTypedKeys, string(b))
		}
		if err != nil {
			return nil, err
		}
	}
	s.typed.keys, s.typed.known = keys, true
	return keys, nil
}

// findTypedKeys looks through ARTEX's own texts too: a test makes sure that nothing
// in them looks like a key.
func (s *Server) findTypedKeys() ([]typedKey, error) {
	texts, err := s.m.PG().TypedTexts()
	if err != nil {
		return nil, err
	}
	if s.m.interceptor != nil {
		texts = append(texts, s.m.interceptor.GetJudgeConfig().Prompt)
	}
	_ = filepath.WalkDir(s.skillDir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if b, err := os.ReadFile(path); err == nil && !bytes.Contains(b[:min(len(b), 512)], []byte{0}) {
				texts = append(texts, string(b))
			}
		}
		return nil
	})
	var found []typedKey
	if s.typed.texts == nil {
		s.typed.texts = map[[sha256.Size]byte][]typedKey{}
	}
	for _, text := range texts {
		id := sha256.Sum256([]byte(text))
		if _, read := s.typed.texts[id]; !read {
			s.typed.texts[id] = keysIn(text)
		}
		found = append(found, s.typed.texts[id]...)
	}
	tools, err := s.m.PG().ListTools()
	if err != nil {
		return nil, err
	}
	for _, t := range tools {
		found = append(found, keysInTool(t.Exec)...)
	}
	return found, nil
}

const (
	// quotes stand around a name and a value: also escaped ones, and Markdown's stars.
	quotes = "[\\\\*\"'`]*"
	// gives stands between a name and its value.
	gives = quotes + `\]?[ \t]*(?:=>|:=|[=:])`
	// bareValue is a value without quotes.
	bareValue = "[^\\s\"'`\\\\<>(){}\\[\\],;|&]"
	passName  = `[\w.-]*(?i:passw(?:or)?d|passphrase|pwd|[_-]pass)\d*`
	keyName   = `[\w.-]*(?:(?i:secret|token|passw(?:or)?d|passphrase|pwd|credential|authorization|cookie|session(?:[_-]?id)?|signature|(?:api|access|private|secret|auth)[ _-]?key)` +
		`|\b(?i:key|pass|auth)|[_-](?i:key|pass|auth)|[a-z](?:Key|Pass|Auth))(?i:s)?\d*`
	// signIn is the start of a user and password: in an address, or curl's -u. That
	// can also be another program's option for an address.
	signIn = `://[^\s/:@"'<>]*:|(?:^|\s)(?:-u|--user|--proxy-user)[ =]*["']?[^\s/:"']*:|sshpass -p *["']?|` + signInCode
	// signInCode is the same in code: auth=("bob", "x"), login("bob", "x").
	signInCode = `(?i:auth(?:enticate|orize)?|log_?in\w*|sign_?in\w*|cred(?:ential)?s?)[ \t]*=?[ \t]*\([ \t]*\\*["']([^"'\\\n]*)\\*["'][ \t]*,[ \t]*\\*["']`
)

var (
	keyNameOnly = regexp.MustCompile(`^` + keyName + `$`)
	// namedKey is a name that says it holds a key, and its value: api_key = "x",
	// X-Token: x, --password x, "the token is x".
	namedKey = regexp.MustCompile(`(` + keyName + `)(` + gives + `|` + quotes + `[ \t]+(?:is\b|\|)|` + quotes + `[ \t])[ \t]*` + quotes + `[ \t]*` + quotes +
		`(?i:(?:bearer|basic|token|key)[ \t]+)?(` + bareValue + `{6,})`)
	// anyValue is a password, whatever it is, and what stands in quotes behind the
	// name of another key. In quotes there can be spaces.
	anyValue = regexp.MustCompile(`(?:` + passName + `(?:` + gives + `|` + quotes + `[ \t]+is\b)|\b(?i:pass)` + gives + `|(?:--?pass(?:w(?:or)?d)?|sshpass -p)[ \t])[ \t*]*` +
		`(?:\\*"([^"\\\n]{4,})|\\*'([^'\\\n]{4,})|(` + bareValue + `{4,}))` +
		`|[\w.-]*(?i:secret|token|(?:api|access|private|auth)[_-]?key)\d*` + gives + `[ \t]*\\*(?:"([^"\\\n]{6,})|'([^'\\\n]{6,}))`)
	// argument is a key behind its name in code: getenv("TOKEN", "x"),
	// getByLabel('Password').fill('x'), {"name": "password", "value": "x"}.
	argument = regexp.MustCompile(`(?i:passw(?:or)?d|passphrase|pwd|secret|token|authorization|cookie|(?:api|access|private|auth)[ _-]?key)[^"'\\\n]*\\*["'][ \t]*` +
		`(?:,(?:[ \t]*\\*["']value\\*["'][ \t]*:)?|\)\.\w+\()[ \t]*\\*["'](?i:(?:bearer|basic|token)[ \t]+)?([^"'\\\n]{4,})\\*["'][ \t]*[)}]`)
	codePassword    = regexp.MustCompile(signInCode + `([^"'\\\n]{4,})`)
	addressPassword = regexp.MustCompile(`://([^\s/:@"'<>]*:([^\s/@"'<>]+))@`)
	optionPassword  = regexp.MustCompile(`(?:^|\s)(?:-u|--user|--proxy-user)[ =]*["']?([^\s/:"']*:([^\s/"'][^\s"']*))`)
	privateKey      = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----([^-]+)-----END`)
	randomWord      = regexp.MustCompile(`[A-Za-z0-9_-]{20,}`)

	authScheme = regexp.MustCompile(`(?i)^(?:bearer|basic|token|digest|key)[ \t]+`)
	// noKey is what stands in the place of a key: a variable, a placeholder, a flag,
	// an address, a word about keys, a password everybody tries.
	noKey = regexp.MustCompile(`^(?:\$(?:[{(].*|[A-Za-z_]+)|%\w+%|\{.*\}|<.*>|--.*|[A-Z]+(?:_[A-Z]+)+|(?i:(?:abc|mock|fake|dummy|sample|example|your|xxx)[\w-]*|[\w-]*abc123` +
		`|(?:[\w.]+[._])?(?:password|passwd|passphrase|pwd|pass)|none|null|nil|true|false|str(?:ing)?|undefined|required|optional|empty|missing|wrong|invalid|incorrect|reset|hashed|encrypted|stored` +
		`|(?:admin|administrator|root|toor|guest|test|user|demo|default|changeme)\d*|12345\d*))$|\.\.\.|://`)
	port = regexp.MustCompile(`^\d{2,5}(?:/|$)`)
	// algorithm is what a text about keys names beside them.
	algorithm  = regexp.MustCompile(`(?i)^(?:base(?:32|58|64)\w*|o?auth2[\w.-]*|(?:hmac-?)?sha-?\d+(?:-\d+)?|[hrep]s\d{3}k?|aes-?\d+(?:-\w+)*|rsa-?\d+|secp\d+[kr]\d|argon2\w*|pbkdf2\S*|\d{4}-\d\d-\d\d\S*)$`)
	checksum   = regexp.MustCompile(`\bsha(?:1|256|384|512)[-:=][A-Za-z0-9+/=]+`)
	uuidFormat = regexp.MustCompile(`(?i)^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
)

// weakKey finds one of values where a key is expected: behind the name of one or in
// a sign-in.
func weakKey(values []string) *regexp.Regexp {
	if len(values) == 0 {
		return nil
	}
	for i, v := range values {
		values[i] = regexp.QuoteMeta(v)
	}
	return regexp.MustCompile(`(?i)((?:secret|token|pass|pwd|credential|key|auth|cookie|session|signature)[\w-]*[^\w\n]{1,8}` +
		`(?:(?:is|value)[^\w\n]{1,5}|\w+\([^\w\n]{0,3})?(?:(?:bearer|basic|token)[ \t]+)?|` + signIn + `)(?:` + strings.Join(values, "|") + `)`)
}

// keysIn returns the keys in text: what a name calls one, and long random words.
func keysIn(text string) []typedKey {
	var out []typedKey
	for _, m := range namedKey.FindAllStringSubmatchIndex(text, -1) {
		name, between, to := text[m[2]:m[3]], text[m[4]:m[5]], m[7]
		v := strings.TrimRight(text[m[6]:to], ".:")
		if i := strings.Index(strings.TrimRight(v, "="), "="); i >= 0 { // Cookie: name=value
			v = v[i+1:]
		}
		prose := strings.Trim(between, " \t\\*\"'`") == "" && !strings.HasPrefix(name, "-")
		if len(v) < 6 || called(text, to) || noKey.MatchString(v) || !keyLike(v, prose) || strings.ContainsAny(v[:1], "/~.") && !random(v) {
			continue
		}
		out = append(out, typedKey{v, len(v) < 8})
	}
	for _, m := range anyValue.FindAllStringSubmatchIndex(text, -1) {
		for g := 2; g < len(m); g += 2 {
			if from, to := m[g], m[g+1]; from >= 0 && !noKey.MatchString(text[from:to]) && !called(text, to) {
				out = append(out, typedKey{text[from:to], true})
			}
		}
	}
	for _, m := range argument.FindAllStringSubmatch(text, -1) {
		if v := m[1]; !noKey.MatchString(v) && !keyNameOnly.MatchString(v) {
			out = append(out, typedKey{v, len(v) < 8 || !keyLike(v, false)})
		}
	}
	logins := append(addressPassword.FindAllStringSubmatch(text, -1), optionPassword.FindAllStringSubmatch(text, -1)...)
	for _, m := range codePassword.FindAllStringSubmatch(text, -1) {
		logins = append(logins, []string{"", m[1] + ":" + m[2], m[2]})
	}
	for _, m := range logins {
		if login, password := m[1], m[2]; !noKey.MatchString(password) && !port.MatchString(password) {
			out = append(out, typedKey{password, len(password) < 8 || !keyLike(password, false)}, typedKey{base64.StdEncoding.EncodeToString([]byte(login)), false})
		}
	}
	for _, m := range privateKey.FindAllStringSubmatch(text, -1) {
		for _, line := range strings.Fields(strings.ReplaceAll(m[1], `\n`, "\n")) {
			if len(line) >= 16 {
				out = append(out, typedKey{line, false})
			}
		}
	}
	var words []typedKey
	for _, w := range randomWord.FindAllString(checksum.ReplaceAllString(text, " "), -1) {
		if random(w) && !uuidFormat.MatchString(w) {
			words = append(words, typedKey{w, false})
		}
	}
	if len(words) <= 50 { // more is data, such as a list of checksums: nobody types that many keys
		out = append(out, words...)
	}
	return out
}

// keysInTool returns the keys in how a custom tool runs.
func keysInTool(exec json.RawMessage) []typedKey {
	var spec struct {
		Command, Code, URL, Body, Proxy string
		Headers                         map[string]string
	}
	_ = json.Unmarshal(exec, &spec)
	found := keysIn(strings.Join([]string{spec.Command, spec.Code, spec.URL, spec.Body, spec.Proxy}, "\n"))
	for name, v := range spec.Headers {
		found = append(found, keysIn(name+": "+v)...)
		if v = authScheme.ReplaceAllString(v, ""); len(v) >= 6 && keyNameOnly.MatchString(name) && !noKey.MatchString(v) {
			found = append(found, typedKey{v, false})
		}
	}
	return found
}

// called reports whether the word that ends at i is a function or a list, not a value.
func called(text string, i int) bool {
	return i < len(text) && (text[i] == '(' || text[i] == '[')
}

// turns counts where the kind of character changes in w: with digits, and from a
// small to a capital letter.
func turns(w string) (digits, capitals int) {
	kind := func(c byte) byte {
		switch {
		case c >= '0' && c <= '9':
			return '0'
		case c >= 'a' && c <= 'z':
			return 'a'
		case c >= 'A' && c <= 'Z':
			return 'A'
		}
		return 0
	}
	for i := 1; i < len(w); i++ {
		switch a, b := kind(w[i-1]), kind(w[i]); {
		case a == b || a == 0 || b == 0:
		case a == '0' || b == '0':
			digits++
		case a == 'a':
			capitals++
		}
	}
	return digits, capitals
}

// random reports whether w looks drawn by lot: letters and digits take turns as in
// no name, path or date.
func random(w string) bool {
	digits, capitals := turns(w)
	return digits >= 4 || digits >= 2 && (digits+2*capitals)*2 >= len(w)
}

// keyLike reports whether v can be a key where a name calls it one. In prose
// ("the password reset2024 page") more is asked of it.
func keyLike(v string, prose bool) bool {
	digits, capitals := turns(v)
	number := strings.ContainsAny(v, "0123456789")
	switch {
	case algorithm.MatchString(v) || strings.ToLower(v) == strings.ToUpper(v): // no letters
		return false
	case prose:
		return number && (digits >= 2 || strings.ContainsAny(v, "!@#$%^*+=~?") || strings.ToLower(v) != v && strings.ToUpper(v) != v)
	}
	return number || capitals*5 >= len(v) && len(v) >= 12
}
