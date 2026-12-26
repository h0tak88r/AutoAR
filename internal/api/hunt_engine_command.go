package api

import (
	"regexp"
	"strings"
)

// A command that waits for an approval is read in the app and on Discord, by people without an
// account too, and the agent can have typed the password of an account into it that it has only
// just made. So more is hidden in it than in a finding, whose steps have to stay repeatable:
// what follows the option for a sign-in or a password, a sign-in inside an address, fields with
// such a name, and what looks like a key. It cannot know every way to write one. The approval
// page has all of it.

// huntCommandSkip is what stands before an option in the same command.
const huntCommandSkip = `(?:(?:\\.|"(?:[^"\\]|\\.)*"|'[^']*'|[^|;&\n])*?[ \t])?`

const huntCommandValue = `(\\"(?:[^"\\]|\\[^"])*\\"|"(?:[^"\\]|\\.)*"|'[^']*'|`

var (
	huntUserOption = regexp.MustCompile(`((?:^|[\s"'(=])(?:-[A-Za-z]*?[uU]|--(?:proxy-)?user|--auth)(?:["']?[ \t=,]+|))` +
		huntCommandValue + `[^\s"'\\:-][^\s"'\\:]*:(?:"[^"]*"|'[^']*')|[^\s"'\\-](?:\\.|[^\s"'\\])*)`)
	huntHTTPieOption = regexp.MustCompile(`((?:^|[\s;|&(])https?[ \t]` + huntCommandSkip + `-a[ \t]*)` +
		huntCommandValue + `[^\s"'\\:-][^\s"'\\:]*:(?:\\.|[^\s"'\\])*)`)
	huntSecretOption = regexp.MustCompile(`(?i)((?:^|[\s"'(=/])(?:--?[a-z0-9_-]*(?:passw(?:or)?d|passphrase|pass|token|secret|api-?key)["']?[ \t=,]+|sshpass[ \t]+-p[ \t]*))` +
		huntCommandValue + `[^\s"'\\-][^\s"'\\]*)`)
	huntMySQLOption = regexp.MustCompile(`((?:^|[\s;|&("'\x60]|bin/|\./)(?:mysql|mariadb)[a-z-]*[ \t]` + huntCommandSkip + `-p)` +
		huntCommandValue + `[^\s"'\\-][^\s"'\\]*)`)
	huntPortOption   = regexp.MustCompile(`mysql[ \t].*-p[\d.]+:[\d:]+$`) // of a container with that name
	huntCommandField = regexp.MustCompile(`(?i)((?:[\w.\-\[\]%]*(?:passw(?:or)?d|passwort|passphrase|passcode|pwd|secret|token|api[_-]?key|session|sessid|signature|jwt)[\w.\-\[\]%]*|` +
		`(?:\b|[\w.\-\[\]%]*(?:[_.\-\[]|%5B))(?:pass|pw|otp|pin|sig)(?:\]|%5D)?)(?:\\?["'])?\s*(?:=|:|%3D)\s*)` + huntCommandValue + `[^\s&"'\\]+)`)
	huntNamedHeader  = regexp.MustCompile(`(?i)("name"\s*:\s*"[^"]*(?:auth|cookie|token|key|secret|session|passw)[^"]*"\s*,\s*"value"\s*:\s*)"(?:[^"\\]|\\.)*"`) // of RawHTTP
	huntAddressLogin = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^\s/?#"'<>]+@`)
	// Of a Python script: auth=(user, password), what else signs in, and what a session keeps in its headers and cookies.
	huntLoginPair  = regexp.MustCompile(`(?i)((?:\bauth\s*=|\bHTTP(?:Basic|Digest|Proxy)Auth|\bcookies\.set|\.login)\s*\()[^()]+`)
	huntCookieDict = regexp.MustCompile(`(?i)(\bcookies(?:\s*=\s*|\.update\s*\(\s*)\{)[^{}]+`)
	huntScriptItem = regexp.MustCompile(`(?i)(\[\s*["'][^"'\]]*(?:auth|cookie|token|key|secret|session|passw)[^"'\]]*["']\s*\]\s*=\s*[bf]?)(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')`)
	huntScriptLine = regexp.MustCompile(`\s*\n`)
	huntNamedValue = regexp.MustCompile(`[^\s?&="']{1,80}=[^\s&"']+`)
)

// huntCommandLine hides what gives access in a command.
func huntCommandLine(s string) string {
	for _, option := range []*regexp.Regexp{huntUserOption, huntHTTPieOption} {
		s = option.ReplaceAllStringFunc(s, func(all string) string {
			start := option.FindStringSubmatch(all)[1]
			user, pass, ok := strings.Cut(all[len(start):], ":")
			if !ok || strings.HasPrefix(pass, "//") || strings.HasPrefix(pass, "$(") { // a name alone, the address of a scanner, a command
				return all
			}
			if end := user[:1]; end == `"` || end == "'" {
				return start + user + ":(hidden)" + end
			}
			return start + user + ":(hidden)"
		})
	}
	s = huntAddressLogin.ReplaceAllString(s, "${1}(hidden)@")
	s = hideHuntValue(huntNamedHeader, s)
	for _, script := range []*regexp.Regexp{huntLoginPair, huntCookieDict, huntScriptItem} {
		s = hideHuntValue(script, s)
	}
	s = hideHuntValue(huntSecretOption, s)
	s = huntMySQLOption.ReplaceAllStringFunc(s, func(all string) string {
		if huntPortOption.MatchString(all) {
			return all
		}
		return hideHuntValue(huntMySQLOption, all)
	})
	s = hideHuntValue(huntCommandField, s)
	return huntNamedValue.ReplaceAllStringFunc(s, func(all string) string {
		name, value, _ := strings.Cut(all, "=")
		for _, key := range huntNoteTokens(all) {
			value = strings.ReplaceAll(value, key, "(hidden)")
		}
		return name + "=" + value
	})
}
