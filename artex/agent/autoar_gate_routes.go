package agent

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Which route a text is about. ARTEX looks for the path anywhere in the text: "/api" was
// found in "/api/users", and the "/" of a start page in every address of any host, so most
// checks were told that a constant answer stood in their way. All texts are in small letters.

// namesRoute reports whether the text names this path, and not one that goes on behind it
// or began before it. A start page is named by the address of its own host alone.
func namesRoute(text, host, path string) bool {
	if path == "/" {
		return host != "" && startPageRe(host).MatchString(text)
	}
	for from := 0; ; {
		i := strings.Index(text[from:], path)
		if i < 0 {
			return false
		}
		i += from
		from = i + 1
		if pathBegins(text[:i]) && !pathGoesOn(text[i+len(path):], strings.HasSuffix(path, "/")) {
			return true
		}
	}
}

// pathBegins looks at what stands before a path: nothing, or the host of an address.
func pathBegins(text string) bool {
	word := text[strings.LastIndexAny(text, " \t\r\n\"'`(<,;|=")+1:]
	_, host, address := strings.Cut(word, "://")
	if !address {
		host = word
	}
	return !strings.Contains(host, "/") && (address || host == "" || strings.ContainsAny(host, ".:]}"))
}

// pathGoesOn looks at what stands behind a path. A slash at its end and the end of a
// sentence make no other path of it.
func pathGoesOn(rest string, slash bool) bool {
	if !slash {
		rest = strings.TrimPrefix(rest, "/")
	}
	rest = strings.TrimLeft(rest, ".")
	return rest != "" && (rest[0] >= 'a' && rest[0] <= 'z' || rest[0] >= '0' && rest[0] <= '9' || strings.IndexByte("_-~%{*/", rest[0]) >= 0)
}

func startPageRe(host string) *regexp.Regexp {
	const end = `[.:]?(?:[^a-z0-9_~%{*./:-]|$)`
	name := `\[?` + regexp.QuoteMeta(host) + `\]?(?::\d+)?`
	return regexp.MustCompile(`://` + name + `/?` + end + `|(?:^|[^a-z0-9./-])` + name + `/` + end)
}

var bareHostRe = regexp.MustCompile(`@?[a-z0-9-]+(?:\.[a-z0-9-]+)+`)

// namesOtherHost reports whether a text without an address is about a neighbour of the host:
// checks say "on app.example.com" at their start. Only names below the same domain count, so
// that a file name is not taken for a host.
func namesOtherHost(text, host string) bool {
	labels := strings.Split(host, ".")
	last := labels[len(labels)-1]
	if _, err := strconv.Atoi(last); err == nil || len(labels) < 2 {
		return false
	}
	domain := "." + labels[len(labels)-2] + "." + last
	named := bareHostRe.FindAllString(text, -1) // with an @ it is a mail address
	return !slices.Contains(named, host) && slices.ContainsFunc(named, func(n string) bool { return strings.HasSuffix(n, domain) && n[0] != '@' })
}
