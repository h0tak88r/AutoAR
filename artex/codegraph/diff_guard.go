package codegraph

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Words of names like requireAuth, is_admin, rateLimit or PreAuthorize. This decides what
// a reader looks at first, so a wrong hit costs little.
var (
	diffGuardWords = words(`authenticate authenticated authentication authorize authorized authorise authorised authorization unauthorized unauthenticated
		forbidden permission permissions secured csrf xsrf antiforgery sanctum throttle guards sanitize sanitized sanitizer validate validator`)
	diffGuardCalls = words(`auth protect protected guard acl rbac allowed allow deny denied verify escape can cannot`)
	diffGuardVerbs = words(`require required requires ensure check checks verify validate assert is has can must need needs enforce only restrict current roles rate`)
	diffGuardNouns = words(`auth admin login logged signed signin session token jwt role roles owner owns member org organization tenant team workspace account access
		scope scopes signature principal superuser staff origin user allowed limit limiter limited`)
	diffDeclares = words(`class interface struct enum trait module type package namespace import from use using`)
	reDiffType   = regexp.MustCompile(`^(?:class|interface|struct|enum|trait|module|type)\s+[A-Za-z_$][\w$]*`)
	// Lines that say nothing of their own: what they name is used, or listed, elsewhere.
	reDiffDeclares = regexp.MustCompile(`^(?:(?:package|namespace|import|from|use|using)\b|` + reDiffType.String()[1:] + `)`)
	// The rule that Laravel and Rails name in a string or a symbol.
	reDiffNamed      = regexp.MustCompile(`(?i)\b(?:middleware|before_action|before_filter|withoutmiddleware)\b`)
	reDiffGuardClass = regexp.MustCompile(`(?i)(?:guard|permissions?|policy|middleware|authori[sz]er|authenticator|authfilter)$`)
	reDiffOpens      = regexp.MustCompile(`(?i)\b(?:allow_?anonymous|permit_?all|allow_?any|csrf_?exempt|login_?exempt|auth_?exempt|skip_?(?:before_action|before_filter|auth\w*|verify_\w+|csrf\w*|permission\w*)|no_?auth\w*|without_?middleware|without_?auth\w*|allow_unauthenticated_access|public_?route|insecure_?skip_?verify|disable_?(?:auth|csrf)\w*)\b`)
)

const maxDiffWord = 100

// diffNameParts splits a name where its case changes and at underscores.
func diffNameParts(name string) []string {
	var parts []string
	start := 0
	add := func(end int) {
		if end > start {
			parts = append(parts, strings.ToLower(name[start:end]))
		}
	}
	for i := 1; i < len(name); i++ {
		switch lower := i+1 < len(name) && unicode.IsLower(rune(name[i+1])); {
		case name[i] == '_' || name[i] == '$':
			add(i)
			start = i + 1
		case unicode.IsUpper(rune(name[i])) && (!unicode.IsUpper(rune(name[i-1])) || lower) && i > start:
			add(i)
			start = i
		}
	}
	add(len(name))
	return parts
}

// diffIsGuardName reports whether a name is one of a check of who asks, or of what is sent.
// used says that it is called or stands as an attribute.
func diffIsGuardName(name string, used bool) bool {
	if len(name) > maxDiffWord {
		return false
	}
	parts := diffNameParts(strings.TrimLeft(name, "_$"))
	verb, noun := -1, -1
	for i, p := range parts {
		if diffGuardWords[p] || used && diffGuardCalls[p] && (len(p) > 3 || len(parts) == 1 || p == "auth" || p == "acl") {
			return true
		}
		if diffGuardVerbs[p] && verb < 0 {
			verb = i
		} else if diffGuardNouns[p] {
			noun = i
		}
	}
	return verb >= 0 && noun >= 0
}

// diffIsCheck reports whether a function is a check by its name or that of its class.
func diffIsCheck(s *Symbol) bool {
	return diffIsGuardName(s.Name, true) || reDiffGuardClass.MatchString(s.Owner)
}

var (
	// An argument that is a name, or a list of names.
	reDiffHanded = regexp.MustCompile(`^[\[\s]*[\w$.]+(?:\s*,\s*[\w$.]+)*[\s,\]]*$`)
	reDiffWord   = regexp.MustCompile(`[\w$]+`)
)

// handed returns where the functions are named that a file puts in front of its routes: in
// the declaration of a route, without its handler, and in calls such as router.use.
func (g *diffGraph) handed(f *FileInfo) map[int]bool {
	at := map[int]bool{}
	take := func(c *Call, handler string) {
		for _, arg := range c.Args {
			text := f.Masked[arg.Start:arg.End]
			if text == handler || !reDiffHanded.MatchString(text) {
				continue
			}
			for _, word := range reDiffWord.FindAllStringIndex(text, -1) {
				at[arg.Start+word[0]] = true
			}
		}
	}
	for _, c := range g.stacks[f.Path] {
		take(c, "")
	}
	routes := make([]*diffRoute, 0, len(g.byFile[f.Path]))
	for _, id := range g.byFile[f.Path] {
		routes = append(routes, &g.routes[id])
	}
	slices.SortStableFunc(routes, func(a, b *diffRoute) int { return a.span.Start - b.span.Start })
	// The two routes in each function that go the furthest so far, of different handlers.
	last := map[int][2]*diffRoute{}
	calls := g.calls(f, 0, len(f.Content)+1)
	for i := range calls {
		c := &calls[i]
		for ; len(routes) > 0 && routes[0].span.Start <= c.Pos.Start; routes = routes[1:] {
			route, two := routes[0], last[routes[0].caller]
			switch {
			case two[0] == nil || route.span.End > two[0].span.End:
				if two[0] != nil && two[0].Handler != route.Handler {
					two[1] = two[0]
				}
				two[0] = route
			case two[0].Handler != route.Handler && (two[1] == nil || route.span.End > two[1].span.End):
				two[1] = route
			}
			last[route.caller] = two
		}
		if g.stop() {
			break
		}
		switch two := last[c.Caller]; {
		case two[0] == nil || c.Pos.Start >= two[0].span.End:
		case two[1] != nil && c.Pos.Start < two[1].span.End:
			take(c, "") // the handler of the one is no handler of the other
		default:
			take(c, two[0].Handler)
		}
	}
	return at
}

// guardNames returns the names of checks on a line, those of its own declaration left out.
// An import is no check, but one that brings another check under the same name counts.
func (s *diffSide) guardNames(line int) []string {
	if s.imports[line] != nil {
		return slices.DeleteFunc(s.altered(line), func(name string) bool { return !diffIsGuardName(name, true) })
	}
	from, to := int(s.f.offset(line)), min(int(s.f.offset(line+1)), len(s.f.Masked))
	text := s.f.Masked[from:to]
	named := reDiffNamed.MatchString(text)
	if named {
		text = s.code[line]
	}
	own := ""
	if id := s.owner[line]; id >= 0 && s.ix.Symbols[id].Line == line {
		own = s.ix.Symbols[id].Name
	}
	var names []string
	seen := map[string]bool{own: true}
	before := ""
	for i := 0; i < len(text) && len(names) < maxDiffNames; {
		if !isWordByte(text[i]) {
			if text[i] != ' ' {
				before = ""
			}
			i++
			continue
		}
		start := i
		for i < len(text) && isWordByte(text[i]) {
			i++
		}
		word := text[start:i]
		rest := strings.TrimLeft(text[i:], "?! ")
		used := named || strings.HasPrefix(rest, "(") || start > 0 && text[start-1] == '@' || strings.HasPrefix(strings.TrimSpace(text), "[")
		handed := named || s.handed[from+start]
		if !seen[word] && !diffDeclares[before] && (diffIsGuardName(word, used) || handed && readGuardName(word).inFront(false) != "") {
			seen[word] = true
			names = append(names, word)
		}
		before = word
	}
	return names
}
