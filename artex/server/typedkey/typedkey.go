// Package typedkey finds the keys somebody typed into the texts of a hunt engine: prompts,
// skills, custom tools.
package typedkey

import (
	"encoding/base64"
	"encoding/json"
	"iter"
	"regexp"
	"strings"
)

// Key is such a key. With a Line, its line up to and with the key, it can be an ordinary
// word: it is one in that line and where a key is expected, not everywhere.
type Key struct{ Value, Line string }

// Own are the texts ARTEX ships. No key is looked for in a line of them, and a word of them
// is no key where a sentence only speaks of one.
type Own struct{ lines, words map[string]bool }

func NewOwn(texts []string) Own {
	o := Own{map[string]bool{}, map[string]bool{}}
	for _, text := range texts {
		for line := range strings.SplitSeq(text, "\n") {
			o.lines[strings.TrimSpace(line)] = true
		}
		for _, w := range word.FindAllString(text, -1) {
			o.words[strings.ToLower(w)] = true
		}
	}
	return o
}

func (o Own) HasLine(line string) bool { return o.lines[strings.TrimSpace(line)] }

// Ordinary reports whether v is one word that ARTEX uses, such as access or csrf_token.
func (o Own) Ordinary(v string) bool {
	return oneWord.MatchString(v) && o.ordinary(strings.NewReplacer("_", " ", "-", " ").Replace(v))
}

// ordinary reports whether all words of v are ARTEX's.
func (o Own) ordinary(v string) bool {
	if mixed(v) {
		return false
	}
	for _, w := range word.FindAllString(strings.ToLower(v), -1) {
		if !o.words[w] && !o.words[strings.TrimSuffix(strings.TrimSuffix(w, "s"), "'")] {
			return false
		}
	}
	return true
}

const (
	// secretName is a name of a key. keyName is also one that prose uses: "log in as bob".
	secretName = `[\w.-]*(?:(?i:secret|token|passw(?:or)?[dt]|passphrase|passcode|pwd|pswd|credential|creds|bearer|sshpass|(?:api|access|private|secret|auth|signing|encryption|licen[cs]e|account|app|client|master|ssh)[ _-]?key)|(?:\b|[_-])(?i:pass|pw|pin|psk|otp|totp|2fa|seed)|[a-z]Pass)(?i:s)?\d*`
	keyName    = secretName + `|[\w.-]*(?:(?i:authorization|cookie|session(?:[_-]?id)?|signature|connect\(|ftp\()|(?:\b|[_-])(?i:key|auth|sid|sig|login|(?:log|sign)[ -]?in|hmac|jwt)|[a-z](?:Key|Auth))(?i:s)?\d*`
	// closes can stand behind a name, gives between it and its value.
	closes = "[\\\\*_\"'`)\\]]*"
	gives  = `(=>|:=|->|→|–|—|[=:|>：]|-[ \t]|(?:is|are|was|to)[ \t])[ \t]*(\S.*)$`
)

var (
	word       = regexp.MustCompile(`[A-Za-z][A-Za-z0-9'_-]*|\d{4,}`)
	oneWord    = regexp.MustCompile(`^[A-Za-z]+(?:[_-][A-Za-z]+)*$`)
	names      = regexp.MustCompile(`(?:` + keyName + `)(?:\b|_)|connect\(|FTP\(|(?i:mot de passe|contraseña)|كلمة (?:السر|المرور)|密码|密钥|口令|令牌`)
	secretOnly = regexp.MustCompile(`^(?:` + secretName + `)_?$|[^\x00-\x7f]`)
	// direct is "password: x", apart "the key for Acme is x", next "the password x", before "x is the password".
	direct = regexp.MustCompile("^" + closes + `[ \t]*` + gives)
	apart  = regexp.MustCompile("^" + closes + `(?:[ \t]*\([^()]*\)|(?:[ \t]+[\w@.'/-]*[\w'/-]){1,6}?)` + closes + `[ \t]*` + gives)
	next   = regexp.MustCompile("^" + closes + `(?:[ \t]+([^\s"'` + "`" + `]+)(?:$|[.,;)]|[ \t]+(?:and|for|on|at)\b)|(?:[ \t]+[\w'-]+)?[ \t]+["'` + "`" + `]([^\s"'` + "`" + `]+))`)
	before = regexp.MustCompile("([^\\s\"'`]+)[\"'`]?[ \t]+(?:as|is)[ \t]+(?:(?:the|a|his|her|its|their)[ \t]+)?$")
	option = regexp.MustCompile(`^[ \t]+["']?([^\s"']+)`)
	quoted = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'`)
	// logins give a password without a name, the first four behind its user.
	logins = []*regexp.Regexp{
		regexp.MustCompile(`(?:^|[\s"'/])([^\s/:@"'<>]*):([^\s/@"'<>]+)@`),                                                                                             // bob:x@host
		regexp.MustCompile(`(?:([\w.+-]+@[\w-]+(?:\.[\w-]+)+)[ \t]*[/:|,]?|^\W*(?:[\w -]+:)?[ \t]*([\w.+-]+)[ \t]+/)[ \t]*([^\s/]+)`),                                  // bob@example.com / x
		regexp.MustCompile(`(?:^|\s)(?:-s?k?u|--[\w-]*user|-U|-E|--auth-cred|-a)[ =]*["']?([^\s/:%"']*)[:%]([^\s"'/][^\s"']*)`),                                        // -u bob:x
		regexp.MustCompile(`(?i:auth(?:enticate|orize)?|log_?in\w*|sign_?in\w*|cred(?:ential)?s?)[ \t]*=?[ \t]*\([ \t]*["']([^"']*)["'][ \t]*,[ \t]*["']([^"']+)["']`), // login("bob", "x")
		regexp.MustCompile(`(?:^|\s)-[pPawk][ \t]+["']?([^\s"'-][^\s"']*)`),                                                                                            // -p x
		regexp.MustCompile(`\b(?:mysql\w*|mariadb\w*|7za?|sshpass)\b.*?\s-p["']?([^\s"']+)`),                                                                           // mysql -px
	}
	scheme     = regexp.MustCompile(`(?i)^(?:bearer|basic|token|key)[ \t]+`)
	port       = regexp.MustCompile(`^\d{2,5}(?:/|$)`)
	privateKey = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----(.*?)(?:-----END|$)`)
	listed     = regexp.MustCompile("^(?:[-*+>]|\\d+[.)])?[ \t]*(?:value:)?[ \t]*[\"'`]*(.*?)[\"'`,]*$")
	split      = regexp.MustCompile("[^\\s\"'`<>(){}\\[\\],;|\\\\]+")
	piece      = regexp.MustCompile(`[A-Za-z0-9_-]+`)

	// noKey stands in the place of a key: a variable, a placeholder, an option, a call, a
	// version, a dash, the password of every default account. Or it is the start all JWTs share.
	noKey = regexp.MustCompile(`^(?:eyJ(?:\w{0,8}|(?:hbGci|0eXAi|raWQi)[\w-]*)|\$(?:[{(].*|[A-Za-z_]+)|%\w+%|%?[{(<\[].*|--.*|\d{1,3}(?:\.\d+)*|[-–—.*|=_]+|[A-Z]+(?:_[A-Z]+)+|[\w.]+(?:\([^)]*|\(.*\)|\[["'].*)|(?i:none|null|nil|true|false|str|string|(?:your|xxx|example|dummy|sample)[\w-]*` +
		`|admin|administrator|root|toor|guest|test|user|demo|default|changeme|password|passwd|pass|secret))$|\.\.\.|…`)
	address    = regexp.MustCompile(`(?i)^(?:(?:[\w-]+\.)+[a-z]{2,}(?::\d+)?|[a-z]{2,5}-\d+(?:-\d+)*)$|/(?:.*[^=])?$`)
	numbered   = regexp.MustCompile(`(?i)^(?:[a-z]+(?:-[a-z]+)*-?\d+(?:[-.:]\d+)*|v?\d[\d._:/-]*(?:t[\d:.]+)?[a-z]{0,3})$`)
	wordYear   = regexp.MustCompile(`^[A-Za-z]{4,}\d{2,}$`)
	publicID   = regexp.MustCompile(`(?i)^(?:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|ghsa(?:-\w{4}){3})$`)
	base64Like = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+/_=-]{31,}$`)
	plainText  = regexp.MustCompile(`^[\w.~!@#$%^&*+-]{8,}$`)
)

// In returns what looks like a key in text: what a name calls one, the password of a
// sign-in, and odd words. It finds too much rather than too little.
func (o Own) In(text string) []Key {
	var found, odd []Key
	below, column := false, -1 // the lines under "API key:", the column of a table
	for line := range linesOf(text) {
		if line = strings.TrimSpace(line); o.lines[line] {
			continue
		}
		add := func(to *[]Key, v string, everywhere bool) {
			if v = strings.TrimSpace(v); len(v) < 3 || noKey.MatchString(v) {
				return
			}
			k := Key{Value: v}
			if i := strings.LastIndex(line, v); !everywhere && i >= 0 {
				k.Line = line[:i+len(v)]
			}
			*to = append(*to, k)
		}
		named := func(v string) {
			add(&found, v, letterAndDigit(v) && plainText.MatchString(v) && !o.ordinary(strings.TrimRight(v, "0123456789")))
		}
		alone := func(v string) {
			if v = strings.TrimRight(v, "."); !o.ordinary(v) {
				named(v)
			}
		}
		unusual := func(v string) {
			if v = strings.TrimRight(v, ".,;:?)\"'`"); !o.ordinary(v) && !place(v) {
				named(v)
			}
		}

		if !strings.HasPrefix(line, "|") {
			column = -1
		} else if cells := strings.Split(strings.Trim(line, "|"), "|"); column < 0 {
			for i, c := range cells {
				if n := names.FindString(c); n != "" && secretOnly.MatchString(n) && len(strings.Fields(c)) <= 3 {
					column = i
				}
			}
		} else if column < len(cells) {
			alone(strings.Trim(cells[column], " \t`*:-"))
		}
		if below && line != "" && !strings.HasPrefix(line, "```") {
			v := listed.FindStringSubmatch(line)[1]
			if below = len(strings.Fields(v)) == 1 && !strings.HasSuffix(v, ":"); below {
				alone(v)
			}
		}

		first := len(line)
		for from := 0; ; {
			at := names.FindStringIndex(line[from:])
			if at == nil {
				break
			}
			head, name, rest := line[:from+at[0]], line[from+at[0]:from+at[1]], line[from+at[1]:]
			first = min(first, len(head))
			from += at[1]
			secret := secretOnly.MatchString(name)
			if left := strings.Trim(rest, "*_`#\"' "); secret && (left == ":" || left == "" && strings.ContainsAny(line[:1], "#*`-")) {
				below = true
				break
			}
			if m := direct.FindStringSubmatch(rest); m != nil {
				o.valueOf(m[2], m[1] == "=", secret, named)
			} else if m := option.FindStringSubmatch(rest); m != nil && strings.HasPrefix(name, "-") {
				named(m[1])
			} else if secret {
				if m := next.FindStringSubmatch(rest); m != nil {
					unusual(m[1] + m[2])
				}
				if m := apart.FindStringSubmatch(rest); m != nil {
					o.valueOf(m[2], m[1] == "=", false, named)
				}
			}
			if m := before.FindStringSubmatch(head); m != nil && secret {
				unusual(m[1])
			}
		}
		for _, m := range quoted.FindAllStringSubmatchIndex(line, -1) {
			if v := scheme.ReplaceAllString(line[max(m[2], m[4]):max(m[3], m[5])], ""); m[0] > first && len(v) >= 4 && !strings.ContainsAny(v, " <>") && !names.MatchString(v) {
				unusual(v)
			}
		}
		for _, re := range logins {
			for _, m := range re.FindAllStringSubmatch(line, -1) {
				n, user, password := len(found), strings.Join(m[1:len(m)-1], ""), m[len(m)-1]
				switch {
				case port.MatchString(password) && (len(m) == 2 || strings.HasSuffix(m[0], ":"+password)): // -p 8443, -u example.com:8443/x
				case len(m) > 2 && (!o.ordinary(password) || strings.ContainsAny(password, " /")):
					named(strings.TrimRight(password, ".,;:?)"))
				case len(m) == 2:
					unusual(password)
				}
				if len(found) > n && len(m) > 2 {
					found = append(found, Key{Value: base64.StdEncoding.EncodeToString([]byte(user + ":" + password))})
				}
			}
		}
		for _, w := range split.FindAllString(line, -1) {
			if w = strings.TrimSuffix(strings.Trim(w, ".:,?*_"), "!"); o.ordinary(w) || numbered.MatchString(w) && !wordYear.MatchString(w) {
				continue
			}
			digits, capitals := turns(w)
			if letterAndDigit(w) && strings.ToLower(w) != w && strings.ToUpper(w) != w &&
				(len(w) >= 8 && strings.ContainsAny(w, "!@#$%^*+~") && !strings.ContainsAny(w, "/={&") || base64Like.MatchString(w) && digits+capitals >= 7) {
				add(&odd, w, false)
				continue
			}
			for _, p := range piece.FindAllString(w, -1) {
				digits, capitals := turns(p)
				if len(p) >= 8 && !o.ordinary(p) && (wordYear.MatchString(p) || !numbered.MatchString(p) && (len(p) >= 10 && digits >= 2 || len(p) >= 12 && digits+capitals >= 4)) {
					add(&odd, p, len(p) >= 16 && random(p) && !publicID.MatchString(p))
				}
			}
		}
	}
	if len(odd) <= 100 { // more is data, such as a list of checksums: nobody types that many keys
		found = append(found, odd...)
	}
	for _, m := range privateKey.FindAllStringSubmatch(text, -1) {
		for _, line := range strings.Fields(strings.ReplaceAll(m[1], `\n`, "\n")) {
			if len(line) >= 16 {
				found = append(found, Key{Value: line})
			}
		}
	}
	return found
}

// valueOf passes on what stands at the start of rest, behind a name and its sign. sure: whatever it is.
func (o Own) valueOf(rest string, assigned, sure bool, add func(string)) {
	rest = strings.TrimLeft(strings.ReplaceAll(rest, `\"`, `"`), " \t*_")
	if rest == "" {
		return
	}
	if end := strings.IndexByte(rest[1:], rest[0]); end >= 0 && strings.ContainsAny(rest[:1], "\"'`") {
		if v := rest[1 : 1+end]; sure || !o.ordinary(v) {
			add(v)
			if w := strings.Fields(v); len(w) == 2 { // Bearer x
				add(w[1])
			}
		}
		return
	}
	words := strings.Fields(strings.TrimLeft(rest, "\"'`"))
	if len(words) == 0 {
		return
	}
	v, _, _ := strings.Cut(strings.TrimRight(words[0], ".,;\"'`*)]}"), "<")
	if assigned || len(words) == 1 {
		if sure || !o.ordinary(v) && !place(v) {
			add(v)
			if i := strings.IndexAny(v, "&;,"); i > 0 {
				add(v[:i])
			}
			if _, password, ok := strings.Cut(v, ":"); ok {
				add(password)
			}
		}
		return
	}
	if !o.ordinary(v) && !place(v) {
		add(v)
	}
	if len(words) <= 6 && !o.ordinary(rest) {
		add(strings.TrimRight(rest, ".,;\"'`*)] "))
	}
}

// InTool returns the keys in the strings of a document: how a custom tool runs, its
// parameters, or what it is tried with.
func (o Own) InTool(doc json.RawMessage) []Key {
	var v any
	_ = json.Unmarshal(doc, &v)
	var found []Key
	EachString(v, "", func(name, text string) {
		found = append(found, o.In(text)...)
		if names.MatchString(name) {
			found = append(found, o.In(name+": "+text)...)
		}
	})
	var spec struct{ Headers map[string]string }
	_ = json.Unmarshal(doc, &spec)
	for name, v := range spec.Headers { // X-Acme: sunshine
		if !plainHeader.MatchString(name) && !noKey.MatchString(v) && v != "" {
			found = append(found, Key{Value: v, Line: name + ": " + v})
		}
	}
	return found
}

var plainHeader = regexp.MustCompile(`(?i)^(?:accept|content|cache|connection|host|origin|referer|user-agent|x-requested-with)`)

// EachString calls f with every string in the JSON value v and with its name.
func EachString(v any, name string, f func(name, text string)) {
	switch x := v.(type) {
	case string:
		f(name, x)
	case []any:
		for _, e := range x {
			EachString(e, name, f)
		}
	case map[string]any:
		for field, e := range x {
			EachString(e, NameOf(x, field, name), f)
		}
	}
}

// NameOf returns what a field of object is called: the default of a parameter like the
// parameter, and the value of {"name": "password", "value": "x"} like its name.
func NameOf(object map[string]any, field, name string) string {
	switch field {
	case "default", "const", "enum", "example", "examples":
		return name
	case "value":
		if n, ok := object["name"].(string); ok {
			return n
		}
	}
	return field
}

// linesOf returns the lines of text. It cuts long ones, as code for a browser has them,
// into pieces that overlap.
func linesOf(text string) iter.Seq[string] {
	const long, overlap = 2000, 400
	return func(yield func(string) bool) {
		for line := range strings.SplitSeq(text, "\n") {
			for len(line) > long {
				if !yield(line[:long]) {
					return
				}
				line = line[long-overlap:]
			}
			if !yield(line) {
				return
			}
		}
	}
}

// place reports whether v looks like a host, a path or a ticket.
func place(v string) bool { return address.MatchString(v) && !mixed(v) && !random(v) }

// mixed reports whether v mixes letters, digits and signs as a random password does.
func mixed(v string) bool {
	const signs = "!#$^&*+~?"
	i := strings.IndexAny(v, signs)
	return i >= 0 && strings.ContainsAny(v[i+1:], signs) && !strings.ContainsAny(v, " =") && letterAndDigit(v)
}

func letterAndDigit(v string) bool {
	return strings.ContainsAny(v, "0123456789") && strings.ToLower(v) != strings.ToUpper(v) && !strings.Contains(v, "0-9")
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
