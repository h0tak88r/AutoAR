package codegraph

import (
	"strings"

	"github.com/Autumn-27/artex/sourceintel"
)

// declaring are the names of the calls and annotations that declare a route, in the
// languages that sourceintel reads one line at a time.
var declaring = map[string]map[string]bool{
	"go":         words("Handle HandleFunc GET POST PUT DELETE PATCH HEAD OPTIONS Get Post Put Delete Patch Any"),
	"python":     words("route get post put delete patch options head path re_path"),
	"javascript": words("get post put delete patch all options head"),
	"typescript": words("get post put delete patch all options head"),
	"java":       words("GetMapping PostMapping PutMapping DeleteMapping PatchMapping RequestMapping"),
	"php":        words("get post put delete patch any match"),
}

// Of a declaration that is longer only the first line is read.
const (
	maxDeclareLines = 200
	maxDeclareBytes = 20_000
)

const blanks = " \t\r\n"

// chain is what a call goes on from, as r.With(a) in r.With(a).Get("/", h).
type chain struct {
	root  Span // its first name
	path  Span // the text of route("/a") in it
	start int  // of the chain, or behind the last declaration in it
	end   int  // its last character
}

// declaration is the place of one that scanRoutes put on a line.
type declaration struct {
	Span     // from the chain that it goes on from, without other routes, as far as it was read
	root int // where that chain starts
}

// openBracket is a bracket around the place that scanRoutes looks at. Others are named by
// their place in the list, -1 for none.
type openBracket struct {
	chain         // in front of name
	name     Span // of what is called
	at       int  // the bracket itself
	behind   int  // where the last declaration in front of it ended
	declares bool // a route
	waits    bool // the end of the declaration is not known yet
	holds    bool // another declaration is in it
	function bool // the argument that is read is one, so far
	outer    int  // the declaration that waits around this one
	args     int  // the declaration whose arguments it holds, itself or as f(...) and [...] in them
}

// scanRoutes reads the routes again when a declaration goes over several lines, goes on
// from a chain of calls or has an empty path. sourceintel gets it on one line, as far as
// the body of a function, with its path in it. The route has the line of the bracket.
func (f *FileInfo) scanRoutes() {
	verbs := declaring[f.Lang]
	if verbs == nil {
		return
	}
	js := f.Lang == "javascript" || f.Lang == "typescript"
	type joined struct {
		text        string
		from, to    int // in Content
		first, last int
	}
	var found []joined
	room := sourceintel.DefaultMaxFileBytes // for the lines that are added: many can repeat one long line
	clean := ""                             // Content without its comments
	declare := func(b openBracket, end int) {
		first, last := f.line(b.at), f.line(end)
		// On one line sourceintel needs no help with a chain in Go.
		chained := b.root.End > b.root.Start && (f.line(b.end) != first || f.Lang != "go" && f.Masked[b.end] == ')')
		empty := isEmptyPath(f.Lang, f.Masked[f.argument(b.at):])
		if name := f.Masked[b.name.Start:b.name.End]; f.Lang == "go" && len(f.Scan.Routes) == 0 && name != strings.ToUpper(name) {
			empty = false // a cache has a Get too: this is a route beside others only
		}
		short := first == last && !chained && !empty && !(js && strings.HasPrefix(strings.TrimLeft(f.Masked[end+1:], blanks), "."))
		if short || b.holds {
			return
		}
		if last-first >= maxDeclareLines || end-b.at > maxDeclareBytes || room <= 0 {
			f.Scan.Partial = true
			return
		}
		if clean == "" {
			clean = sourceintel.Mask(f.Lang, f.Content, false)
		}
		args := strings.TrimSuffix(strings.Trim(clean[b.at+1:end], blanks), ",")
		if args == "" {
			return
		}
		if b.path != (Span{}) {
			args = clean[b.path.Start:b.path.End] + ", " + args
		} else if empty {
			args = args[:1] + "/" + args[1:]
		}
		text := clean[max(int(f.offset(first)), b.behind) : b.at+1]
		if chained {
			object, link := clean[b.root.Start:b.root.End], "."
			switch f.Lang {
			case "go":
				object = clean[b.start : b.end+1]
			case "php": // the checks of the chain go in front
				object, link = clean[b.start:b.end+1]+" "+object, "::"
			}
			text = object + link + clean[b.name.Start:b.at+1]
		}
		text += args + clean[end:end+1]
		if !js { // where a chain goes on with the next route
			text += clean[end+1 : max(int(f.offset(last+1))-1, end+1)]
		}
		room -= len(text)
		found = append(found, joined{strings.Join(strings.Fields(text), " "), b.name.Start, end + 1, first, last})
		if f.declared == nil {
			f.declared = map[int]declaration{}
		}
		// Behind another declaration it starts with its own name: Go has the point on the line before.
		start := len(f.Masked) - len(strings.TrimLeft(f.Masked[b.start:], blanks+"."))
		f.declared[first] = declaration{Span{start, end + 1}, min(b.start, b.root.Start)}
	}

	var open []openBracket
	inner := -1 // the innermost declaration that waits
	behind := 0
	ended := chain{end: -1}
	for i := 0; i < len(f.Masked); i++ {
		top := len(open) - 1
		switch c := f.Masked[i]; c {
		case '(', '[', '{':
			b := openBracket{at: i, outer: inner, args: -1}
			if top >= 0 {
				b.args = open[top].args
			}
			switch {
			case c == '{' && b.args >= 0:
				// The body of a function ends what is read, {} of an object does not.
				if d := &open[b.args]; d.waits && open[top].function {
					declare(*d, i)
					d.waits, inner = false, d.outer
				}
				b.args = -1
			case c == '(':
				b.name = wordBefore(f.Masked, i)
				b.chain = f.chainBefore(b.name.Start, ended)
				if verbs[f.Masked[b.name.Start:b.name.End]] && (b.path != Span{} || f.startsWithPath(i)) {
					if inner >= 0 {
						open[inner].holds = true
					}
					b.declares, b.waits, b.behind, b.args, inner = true, true, behind, len(open), len(open)
				}
			}
			open = append(open, b)
		case '=', 'f':
			if top >= 0 && (strings.HasPrefix(f.Masked[i:], "=>") || strings.HasPrefix(f.Masked[i:], "func")) {
				open[top].function = true
			}
		case ',':
			if top >= 0 {
				open[top].function = false
			}
		case ')', ']', '}':
			if top < 0 {
				continue
			}
			b := open[top]
			open = open[:top]
			if b.waits {
				declare(b, i)
				inner = b.outer
			}
			if c == ')' {
				ended = b.chain
				if ended.root.End == ended.root.Start {
					ended.root = b.name
				}
				if b.declares {
					ended.start, behind = i+1, i+1
				}
				if f.Masked[b.name.Start:b.name.End] == "route" && f.startsWithPath(b.at) {
					ended.path = Span{f.argument(b.at), i}
				}
				ended.end = i
			}
		}
	}
	if len(found) == 0 {
		return
	}

	var view strings.Builder
	at, gap := 0, "\n"
	if f.Lang == "java" || f.Lang == "python" {
		gap = "\n@" // the lines above a decorator are looked at as far as there are others
	}
	for _, d := range found {
		view.WriteString(f.Content[at:d.from] + strings.Repeat(gap, d.last-f.line(d.from)))
		at = d.to
	}
	lines := strings.Split(view.String()+f.Content[at:], "\n")
	from := map[int]int{}
	for _, d := range found {
		// Python, Java and PHP look at the lines around a declaration. In the others a line
		// can hold more than one.
		if js || f.Lang == "go" {
			lines = append(lines, "")
			d.last = len(lines)
		}
		lines[d.last-1], from[d.last] = d.text, d.first
	}
	scan := sourceintel.ScanFile(f.Path, strings.Join(lines, "\n"))
	if scan.Language == "" { // too large with what was added
		f.Scan.Partial = true
		return
	}
	f.Scan.Routes = scan.Routes
	for i := range f.Scan.Routes {
		if first, ok := from[f.Scan.Routes[i].Line]; ok {
			f.Scan.Routes[i].Line = first
		}
	}
}

// chainBefore returns what stands in front of a name. ended is the last call before it.
func (f *FileInfo) chainBefore(name int, ended chain) chain {
	src := strings.TrimRight(f.Masked[:name], blanks)
	object := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(src, "."), "->"), "::")
	if object == src {
		return chain{start: name, root: Span{name, name}}
	}
	object = strings.TrimRight(object, blanks)
	if len(object) == ended.end+1 {
		return ended
	}
	root := wordBefore(object, len(object))
	return chain{root: root, start: root.Start, end: len(object) - 1}
}

// argument returns where the first argument behind a bracket starts.
func (f *FileInfo) argument(bracket int) int {
	return len(f.Masked) - len(strings.TrimLeft(f.Masked[bracket+1:], blanks))
}

// startsWithPath reports whether the first argument behind a bracket can be the path of a
// route.
func (f *FileInfo) startsWithPath(bracket int) bool {
	at := f.argument(bracket)
	if f.Lang == "java" { // its arguments can have names
		return true
	}
	if f.Lang == "python" && at < len(f.Masked) && isWordByte(f.Masked[at]) { // r"a"
		at++
	}
	if at+1 >= len(f.Masked) || strings.IndexByte("\"'`", f.Masked[at]) < 0 {
		return false
	}
	c := f.Content[at+1]
	return f.Lang == "python" || f.Lang == "php" || c == '/' || c == f.Content[at] || f.Lang == "go" && c >= 'A' && c <= 'Z'
}

// isEmptyPath reports whether masked source starts with an empty text that is the path
// of a route. A single argument is one only in Python.
func isEmptyPath(lang, src string) bool {
	for _, empty := range []string{`""`, "''", "``"} {
		if rest, ok := strings.CutPrefix(src, empty); ok {
			rest = strings.TrimLeft(rest, blanks)
			return strings.HasPrefix(rest, ",") || lang == "python" && strings.HasPrefix(rest, ")")
		}
	}
	return false
}

// wordBefore returns the word that ends at a place, with spaces between the two.
func wordBefore(src string, at int) Span {
	for at > 0 && (src[at-1] == ' ' || src[at-1] == '\t') {
		at--
	}
	end := at
	for at > 0 && isWordByte(src[at-1]) {
		at--
	}
	return Span{at, end}
}
