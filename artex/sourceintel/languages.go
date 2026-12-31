package sourceintel

import (
	"cmp"
	"path"
	"regexp"
	"slices"
	"strings"
)

// language is what the extractor knows of a language that has a file of its own, lang_*.go. Go, Python, JavaScript,
// TypeScript, Java and PHP are written out in extract.go and dataflow.go.
//
// All patterns run on single lines without comments, cut as cutLines does. A nil one finds nothing.
type language struct {
	exts    []string
	routes  func(relPath string, lines, code []string) []SourceRoute // code: the same lines without comments
	sinks   func(line string) []lineSink                             // one line without its comments
	entries func(relPath string, code []string) []Entrypoint
	// statements returns what sinks and the data flow read in the place of the lines of a
	// file: a statement that goes over several of them stands on its first one, and the
	// others are empty. It runs before the rest and may empty lines that hold nothing for
	// any of them, as tests. plain are the lines without the text of their strings.
	statements func(code, plain []string) (joined, joinedPlain []string)
	fills      func(line string) []fill // the variables that a line fills in a way reAssignMore does not see
	inputOnly  map[string]bool          // the kinds of sinks that count only with a request: a known parameter, or a route in the file
	// The first group that matched is the name, of a function with its class if it is
	// written there, as in A::b. Both see the lines without the text of their strings.
	funcDecl, classDecl *regexp.Regexp
	params              *regexp.Regexp // as requestParams
	bodies              *regexp.Regexp // as requestBodies
	indented            bool           // a block ends by its indentation, as in Python and Ruby, not by a brace
	testFile, generated *regexp.Regexp // as reTestFile and reGeneratedFile, of a file name
}

type lineSink struct{ kind, symbol string }

type fill struct {
	name  string // of the variable
	in    input  // what it holds, when the line tells
	from  string // else the code its value comes from
	keeps bool   // it also keeps what it holds
}

// moreLanguages are the languages with a file of their own. Their functions cannot use
// what reads this table, as languageForExt and codeLines do: Go refuses the cycle.
var moreLanguages = map[string]language{"c": langC, "cpp": langCPP, "rust": langRust, "csharp": langCSharp, "ruby": langRuby}

// A file can be one line, or many short ones. What stands behind these limits is not
// looked at in the languages above.
const (
	maxCodeLineBytes = 4000
	maxCodeLines     = 20000
)

// cutLines applies the limits in place.
func cutLines(lines []string) []string {
	lines = lines[:min(len(lines), maxCodeLines)]
	for i, line := range lines {
		lines[i] = line[:min(len(line), maxCodeLineBytes)]
	}
	return lines
}

// LanguageOf returns the language of a file name by its extension, "" when unknown. A
// header is one of C: see LanguageOfFile.
func LanguageOf(name string) string { return languageForExt(path.Ext(name)) }

var reCPPHeader = regexp.MustCompile(`\bnamespace(?:\s+[\w:]+)?\s*\{|\btemplate\s*<|\bclass\s+(?:\w+\s+){0,3}\w+\s*[:{]|\bpublic\s*:`)

// LanguageOfFile is LanguageOf for a file whose content is known, which tells the
// headers of C++ from those of C.
func LanguageOfFile(name, content string) string {
	lang := LanguageOf(name)
	if strings.EqualFold(path.Ext(name), ".h") && reCPPHeader.MatchString(content) && reCPPHeader.MatchString(Mask("cpp", content, true)) {
		return "cpp"
	}
	return lang
}

// SkipDir reports whether the walk leaves a directory out by its name: dependencies,
// build output and what tools keep.
func SkipDir(name string) bool { return skippedDirs[name] }

// FirstPartyPath reports whether a file is source of the application itself as far as
// its path tells: no test, no generated file, no dependency.
func FirstPartyPath(rel string) bool { return firstPartyPath(cleanSourcePath(rel)) }

// FileScan is what one file holds.
type FileScan struct {
	Language    string
	Routes      []SourceRoute
	Sinks       []SourceSink
	Entrypoints []Entrypoint
	Partial     bool // it has more lines, longer ones or more routes than are looked at in the languages of moreLanguages
}

// ScanFile returns what ExtractRoot finds in a file with this path and content, in the
// same order. Only the limits for the routes and sinks of a whole tree do not apply. A
// file that is too large or binary has nothing, as there, and no language.
func ScanFile(rel, content string) FileScan {
	if LanguageOf(rel) == "" || len(content) > DefaultMaxFileBytes || isBinary(content) {
		return FileScan{}
	}
	lang := LanguageOfFile(rel, content)
	var s Surface
	s.Routes, s.Sinks, s.Entrypoints = scanSourceFile(lang, normalizeRelFile(rel), content, DefaultMaxSnippetRunes)
	s.normalizeWithCaps(-1, -1, DefaultMaxSnippetRunes)
	scan := FileScan{Language: lang, Routes: s.Routes, Sinks: s.Sinks, Entrypoints: s.Entrypoints}
	if _, ok := moreLanguages[lang]; ok {
		lines := strings.Split(content, "\n")
		scan.Partial = len(lines) > maxCodeLines || len(s.Routes) >= maxFileRoutes || slices.ContainsFunc(lines, func(line string) bool { return len(line) > maxCodeLineBytes })
	}
	return scan
}

// HandlerRef is what the declaration of a route says about its function.
type HandlerRef struct {
	Owner, Name string // Owner is the object, module or class in front of the name
	Inline      bool   // written in the declaration. Name is then the method and the path
	Line        int    // of the function when the declaration of the route tells it, else 0
}

// HandlerRef reads the handler of a route.
func (r SourceRoute) HandlerRef() HandlerRef {
	if strings.Contains(r.Handler, "(func(") { // Go: http.HandlerFunc(func(w http.ResponseWriter, ...
		r.Handler = "inline"
	}
	h := handlerOf(r)
	line := r.seen.at
	if h.inline {
		line = r.Line
	}
	return HandlerRef{Owner: h.owner, Name: h.name, Inline: h.inline, Line: line}
}

// Kinds of Entrypoint.
const (
	EntryMain       = "main"
	EntryExported   = "exported" // other programs can call it: a symbol of a library
	EntryJNI        = "jni"
	EntryFuzzTarget = "fuzz_target"
	EntryNetwork    = "network" // accepts connections or handles a message
	EntryKernel     = "kernel"  // start of a module, ioctl and file operations
	EntryJob        = "job"     // background job or scheduled task
	EntryServerless = "serverless"
)

var entryKinds = map[string]bool{
	EntryMain: true, EntryExported: true, EntryJNI: true, EntryFuzzTarget: true,
	EntryNetwork: true, EntryKernel: true, EntryJob: true, EntryServerless: true,
}

// Entrypoint is a function that something outside the program calls, other than an HTTP route.
type Entrypoint struct {
	Kind string `json:"kind"` // see the constants
	Name string `json:"name"`
	File string `json:"file"`
	Line int    `json:"line"`
}

const maxEntrypoints = 200

// boundEntrypoints cleans, sorts and cuts a list of entry points. It reports whether
// some were left out.
func boundEntrypoints(in []Entrypoint) ([]Entrypoint, bool) {
	var out []Entrypoint
	for _, e := range in {
		e.Kind = strings.ToLower(strings.TrimSpace(e.Kind))
		e.Name, e.File, e.Line = BoundSnippet(e.Name, maxFunctionName), normalizeRelFile(e.File), max(e.Line, 0)
		if entryKinds[e.Kind] {
			out = append(out, e)
		}
	}
	slices.SortFunc(out, func(a, b Entrypoint) int {
		return cmp.Or(cmp.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Kind, b.Kind))
	})
	out = slices.Compact(out)
	if len(out) > maxEntrypoints {
		return slices.Clip(out[:maxEntrypoints]), true
	}
	return out, false
}
