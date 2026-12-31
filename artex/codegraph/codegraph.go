// Package codegraph indexes the functions of a source tree and the calls between them,
// for the audit of an application whose code is at hand. Go is read by go/parser, ten
// other languages by their tokens: nothing is built, run or downloaded.
//
// It names what it can tell: an edge is exact when an import, a type or the class it is in
// points to this function, and by name when only the name fits or when it is one of
// several. What a mixin or a macro does is not all seen, so an exact edge can still lead
// elsewhere. Reflection, generated code and calls that a framework makes are not seen, so
// a missing edge proves nothing.
package codegraph

import (
	"context"
	"slices"
	"strings"
	"time"
	"unsafe"

	"github.com/Autumn-27/artex/sourceintel"
)

// Limits bound what is read and kept. Zero values mean the defaults.
type Limits struct {
	MaxFiles     int       // 4000
	MaxFileBytes int64     // 512 KiB; a larger file is skipped and counted
	MaxTreeBytes int64     // 32 MiB
	MaxSymbols   int       // 60000
	MaxCalls     int       // 400000
	Deadline     time.Time // zero: none
}

func (l Limits) withDefaults() Limits {
	if l.MaxFiles <= 0 {
		l.MaxFiles = 4000
	}
	if l.MaxFileBytes <= 0 {
		l.MaxFileBytes = 512 << 10
	}
	if l.MaxTreeBytes <= 0 {
		l.MaxTreeBytes = 32 << 20
	}
	if l.MaxSymbols <= 0 {
		l.MaxSymbols = 60000
	}
	if l.MaxCalls <= 0 {
		l.MaxCalls = 400000
	}
	return l
}

func (l Limits) late(ctx context.Context) bool {
	return ctx.Err() != nil || !l.Deadline.IsZero() && time.Now().After(l.Deadline)
}

// Kinds of Symbol.
const (
	KindFunction  = "function"
	KindMethod    = "method"
	KindClass     = "class"
	KindStruct    = "struct"
	KindInterface = "interface"
	KindTrait     = "trait"
	KindEnum      = "enum"
	KindModule    = "module"
)

// Symbol is a function or something that holds functions. The handler of a route that is
// written in its declaration is a function too, named by method and path. Any other
// function without a name belongs to the one around it.
type Symbol struct {
	ID      int // place in Index.Symbols
	Kind    string
	Name    string
	Owner   string // type, class or module that holds it, "" for a plain function; nested ones joined with a dot
	Package string // Go: import path, or the directory without a go.mod; Java, C# and PHP: package or namespace; else the directory
	Lang    string
	File    string
	Line    int // first line of the header
	EndLine int // last line of the body
	Decl    int // line of the first annotation, attribute or decorator that belongs to it, else Line
	// Params are the names in order, without receiver, self and this. A pattern stands as
	// it is written, a parameter without a name is _.
	Params []string
	Test   bool // in a test file, or a test function

	from, to int32  // offsets, with annotations
	body     Span   // between the braces
	parent   int32  // the symbol around it, -1 at the top of a file
	inline   bool   // the handler that stands in the declaration of its route
	local    bool   // C: static, so that only its own file can call it
	hidden   bool   // a member of an object that has no name, or a class with a name of its own: nothing can refer to it
	fixed    bool   // no class below can put another in its place: private, final, static
	results  string // type of the result, as written; several in Go are joined with a tab
	minArgs  int32
	maxArgs  int32 // -1: any number
	owner    int32 // class that has it as a member, -1 for none
	class    int32 // the class it declares, -1 for a function
}

func (s *Symbol) callable() bool { return s.Kind == KindFunction || s.Kind == KindMethod }

// Qualified is the name with its owner, and for Go with its package in front.
func (s *Symbol) Qualified() string {
	name := s.Name
	if s.Owner != "" {
		name = s.Owner + "." + name
	}
	if s.Lang == "go" && s.Package != "" {
		name = s.Package + "." + name
	}
	return name
}

// Span is a range of byte offsets in the content of a file.
type Span struct{ Start, End int }

// Kinds of Call.
const (
	KindCall = "call"
	KindRef  = "ref" // the function is used as a value: a callback, the handler of a route
)

// Certainty of a call.
const (
	Exact     = "exact"     // an import, a type or the class it is in points to this function
	ByName    = "name"      // only the name fits, or it is one of several implementations
	Ambiguous = "ambiguous" // too many fit, or the standard library has the name as well: no Targets
)

// maxTargets is how many functions a call that is known by its name can mean.
const maxTargets = 8

// Call is a call, or a reference to a function of the tree.
type Call struct {
	Caller     int // Symbol.ID, -1 for code outside of functions
	File       string
	Kind       string
	Name       string // called name, last part
	Recv       string // text before it: a.b, Foo:: or this; "" for a plain call, ... for what is more than a chain of names
	Args       []Span // place of each argument
	Line       int
	Pos        Span   // with receiver and arguments
	Targets    []int  // symbols it can mean, sorted; empty for a call that leaves the tree
	Certainty  string // "" for a call that leaves the tree
	Candidates int    // for Ambiguous: how many functions have the name
}

// Import is a name that a file takes from elsewhere.
type Import struct {
	Alias  string // the name in this file, "" for none and * for every name
	Path   string // the module as it is written
	Name   string // what is taken from the module, "" for the module itself
	Line   int
	Target string // file, or directory of a Go package, in the tree; "" when it leaves it or is not known

	export bool // JavaScript: export ... from, which gives the name to others
	module bool // Python and Rust: the name is that of a module, Target
	// A function has the name for itself from here to there. Both are 0 for a whole file.
	from, to int32
}

// FileInfo is one file of the index.
type FileInfo struct {
	Path, Lang string
	Package    string // as in Symbol
	Content    string
	Masked     string               // sourceintel.Mask(Lang, Content, true)
	Scan       sourceintel.FileScan // of a file whose name is that of a test it is empty
	Imports    []Import
	Test       bool

	dir         string
	module      string              // Go: the name that the file gives its package
	complete    bool                // every name that it takes from another file is imported
	scope       string              // where its names at the top are visible: a package, or the file itself
	lines       []int32             // offset of each line
	declared    map[int]declaration // by the line of the route
	first, last int32               // its symbols are Index.Symbols[first:last]
}

// Index is the result of Build. It is not changed afterwards, so any number of
// goroutines can read it.
type Index struct {
	Files     []*FileInfo // sorted by path
	Symbols   []*Symbol   // sorted by file, then position
	Calls     []Call      // sorted by file, then position
	Truncated []string    // what was left out, and why

	byPath   map[string]*FileInfo
	roots    []string  // see Source.Roots
	from, to [][]int32 // calls by caller and by target
	tables   *tables
}

// File returns a file by its path, nil when the index does not have it.
func (ix *Index) File(path string) *FileInfo { return ix.byPath[path] }

// Line returns the line of an offset, counted from 1.
func (ix *Index) Line(f *FileInfo, offset int) int { return f.line(offset) }

func (f *FileInfo) line(offset int) int {
	n, found := slices.BinarySearch(f.lines, int32(offset))
	if found {
		n++
	}
	return max(n, 1)
}

// offset returns where a line starts, which can be behind the last one.
func (f *FileInfo) offset(line int) int32 {
	if line > len(f.lines) {
		return int32(len(f.Content)) + 1
	}
	return f.lines[max(line, 1)-1]
}

func lineStarts(s string) []int32 {
	lines := make([]int32, 1, strings.Count(s, "\n")+1)
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			lines = append(lines, int32(i+1))
		}
	}
	return lines
}

// FuncAt returns the innermost function around a line, its annotations included, or nil.
func (ix *Index) FuncAt(path string, line int) *Symbol {
	f := ix.File(path)
	if f == nil {
		return nil
	}
	var best *Symbol
	for _, s := range ix.Symbols[f.first:f.last] {
		if s.callable() && s.Decl <= line && line <= s.EndLine && (best == nil || s.EndLine-s.Decl <= best.EndLine-best.Decl) {
			best = s
		}
	}
	return best
}

// Body returns the file of a symbol and what stands between the braces of its body,
// behind the colon in Python, or the expression that is the body.
func (ix *Index) Body(id int) (*FileInfo, Span) {
	if id < 0 || id >= len(ix.Symbols) {
		return nil, Span{}
	}
	s := ix.Symbols[id]
	return ix.File(s.File), s.body
}

// CallsFrom returns the calls in a function, in their order.
func (ix *Index) CallsFrom(id int) []*Call { return ix.pick(ix.from, id) }

// CallsTo returns the calls that can mean a symbol, in the order of Calls.
func (ix *Index) CallsTo(id int) []*Call { return ix.pick(ix.to, id) }

func (ix *Index) pick(lists [][]int32, id int) []*Call {
	if id < 0 || id >= len(lists) {
		return nil
	}
	calls := make([]*Call, len(lists[id]))
	for i, n := range lists[id] {
		calls[i] = &ix.Calls[n]
	}
	return calls
}

// Bytes is about what the index keeps in memory.
func (ix *Index) Bytes() int64 {
	n := int64(len(ix.Symbols))*int64(unsafe.Sizeof(Symbol{})+400) + int64(len(ix.Calls))*int64(unsafe.Sizeof(Call{})+8)
	for _, f := range ix.Files {
		n += int64(len(f.Content)+len(f.Masked)+4*len(f.lines)) + 1000
	}
	for i := range ix.Calls {
		n += int64(16*len(ix.Calls[i].Args) + 8*len(ix.Calls[i].Targets))
	}
	return n
}
