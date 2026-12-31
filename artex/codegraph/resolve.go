package codegraph

import (
	"cmp"
	"path"
	"slices"
	"strconv"
	"strings"
)

// key is a name and where it is visible: a FileInfo.scope, or a whole family of languages.
type key struct{ scope, name string }

// class is a class, struct, interface or module with everything that belongs to it. Parts
// of it can stand in several places, as in C#, Ruby and Rust.
type class struct {
	name    string // with its owners
	scope   string // where the name is visible, see tables.scopeOf
	lang    string // the family
	kind    string // of the first symbol, "" when the tree only shows its methods
	file    int32
	syms    []int32
	bases   []typeRef
	parents []int32
	front   []int32 // Ruby: the parents that are asked before the class itself
	back    []int32 // and those of extend, for the class and not for its objects
	order   []int32 // it and those above it, see lineUp
	subs    []int32
	members map[string][]int32
	fields  map[string][]fieldRef
	methods []string // Go: what an interface asks for
}

// typeRef is a type as it is written in a file.
type typeRef struct {
	file, at int32
	text     string
	made     bool   // the text names the value that makes an object
	how      string // see base
}

type fieldRef struct {
	file, at int32
	expr     string
}

// tables are the names of all files.
type tables struct {
	ix        *Index
	parsed    []*parsed // nil after Build
	files     map[string]int32
	dirs      map[string]int32 // Go: scope of a package -> one of its files
	classes   []*class
	byKey     map[key]int32
	className map[key][]int32 // family and last part of the name -> classes
	// controllers are the classes whose names end so, by the last part in small letters.
	controllers map[key][]int32
	top         map[key][]int32    // functions at the top of a scope
	name        map[key][]int32    // family and name -> functions and methods
	vars        map[key][]fieldRef // Go: of a package; files for several systems can each have one
	sets        map[key][]fieldRef // Go: what functions assign to a variable of the package, the first ones
	testSets    map[key][]fieldRef // and those of test files
	// For each file: the name of an import -> its place in FileInfo.Imports.
	aliases []map[string][]int32
	inner   []bool // for each file: a function of it has a class or an import of its own
	failed  []int  // files that the tables could not be made of
	cut     []int  // files with a class whose ancestors exceeded maxAbove
}

func newTables(ix *Index, all []*parsed, stop func() bool) *tables {
	t := &tables{ix: ix, parsed: all, files: map[string]int32{}, dirs: map[string]int32{}, byKey: map[key]int32{}, className: map[key][]int32{}, controllers: map[key][]int32{},
		top: map[key][]int32{}, name: map[key][]int32{}, vars: map[key][]fieldRef{}, sets: map[key][]fieldRef{}, testSets: map[key][]fieldRef{}, aliases: make([]map[string][]int32, len(all)), inner: make([]bool, len(all))}
	for i, f := range ix.Files {
		t.files[f.Path] = int32(i)
		if f.Lang == "go" {
			if _, ok := t.dirs[f.scope]; !ok {
				t.dirs[f.scope] = int32(i)
			}
		}
	}
	for _, s := range ix.Symbols {
		s.owner, s.class = -1, -1
	}
	// What a file holds must cost that file only, as in parallel.
	one := func(i int, add func(i int)) (next bool) {
		next = true
		defer func() {
			if recover() != nil {
				t.failed = append(t.failed, i)
			}
		}()
		if stop() {
			return false
		}
		add(i)
		return true
	}
	each := func(add func(i int)) {
		for i := range ix.Files {
			if !one(i, add) {
				return
			}
		}
	}
	each(func(i int) { t.addTypes(int32(i), ix.Files[i], all[i]) })
	each(func(i int) {
		f := ix.Files[i]
		t.aliases[i] = map[string][]int32{}
		for n := range f.Imports {
			if stop() {
				return
			}
			im := &f.Imports[n]
			t.inner[i] = t.inner[i] || im.to > 0
			t.locate(int32(i), im)
			for _, name := range t.importNames(f, im) {
				t.aliases[i][name] = append(t.aliases[i][name], int32(n))
			}
		}
	})
	for id, c := range t.classes {
		if last := strings.ToLower(c.name[strings.LastIndexByte(c.name, '.')+1:]); len(c.syms) > 0 && strings.HasSuffix(last, "controller") {
			t.controllers[key{c.lang, last}] = append(t.controllers[key{c.lang, last}], int32(id))
		}
	}
	r := &resolver{tables: t}
	each(func(i int) { r.addMembers(int32(i), ix.Files[i], all[i]) })
	for id, c := range t.classes {
		if len(c.bases) == 0 {
			continue
		}
		next := one(int(c.file), func(int) {
			for _, b := range c.bases {
				if stop() {
					return
				}
				r.work = maxWork
				p, _ := r.classOf(b)
				if name, ok := strings.CutPrefix(b.how, "gives "); ok {
					if p >= 0 && len(c.members[name]) == 0 {
						c.members[name] = t.classes[p].members[name]
					}
				} else if p >= 0 && p != int32(id) && !slices.Contains(c.parents, p) {
					c.parents = append(c.parents, p)
					switch b.how {
					case "prepend":
						c.front = append(c.front, p)
					case "extend":
						c.back = append(c.back, p)
					}
					t.classes[p].subs = append(t.classes[p].subs, int32(id))
				}
			}
		})
		if !next {
			break
		}
	}
	for id := range t.classes {
		if stop() {
			break
		}
		t.lineUp(int32(id), 0)
	}
	return t
}

// maxAbove is how many classes above one are looked at.
const maxAbove = 50

// lineUp puts a class and those above it in the order in which a method is looked for. In
// Go the nearest one comes first, elsewhere each class before those above it, as in Python.
// Modules of Ruby and traits come before the parent class, the last module first. Where the
// parents contradict each other, the first one is taken.
func (t *tables) lineUp(id int32, depth int) []int32 {
	c := t.classes[id]
	if c.order != nil || depth > maxDepth { // or a class is above itself
		return t.line(id)
	}
	if c.lang == "go" {
		order := []int32{id}
		truncated := false
		for i := 0; i < len(order); i++ {
			for _, p := range t.classes[order[i]].parents {
				if !slices.Contains(order, p) {
					if len(order) >= maxAbove {
						truncated = true
						break
					}
					order = append(order, p)
				}
			}
			if truncated {
				break
			}
		}
		if truncated && c.file >= 0 {
			t.cut = append(t.cut, int(c.file))
		}
		c.order = order
		return order
	}
	truncated := len(c.parents) > maxAbove
	parents := slices.Clone(c.parents[:min(len(c.parents), maxAbove)])
	if c.lang == "ruby" {
		slices.Reverse(parents)
	}
	if c.lang == "ruby" || c.lang == "php" {
		mixed := func(p int32) int {
			if slices.Contains(c.back, p) {
				return 2
			} else if k := t.classes[p].kind; k == KindModule || k == KindTrait {
				return 0
			}
			return 1
		}
		slices.SortStableFunc(parents, func(a, b int32) int { return mixed(a) - mixed(b) })
	}
	var order []int32
	var front, lists [][]int32 // what has to keep its order, before and after the class itself
	for _, p := range parents {
		if above := t.lineUp(p, depth+1); slices.Contains(c.front, p) {
			front = append(front, above)
		} else {
			lists = append(lists, above)
		}
	}
	merge := func(src [][]int32, reserveSelf bool) bool {
		for {
			for n := range src {
				for len(src[n]) > 0 && slices.Contains(order, src[n][0]) {
					src[n] = src[n][1:]
				}
			}
			src = slices.DeleteFunc(src, func(l []int32) bool { return len(l) == 0 })
			if len(src) == 0 {
				return false
			}
			limit := maxAbove
			if reserveSelf && !slices.Contains(order, id) {
				limit = maxAbove - 1
			}
			if len(order) >= limit {
				return true
			}
			// The first one that has to stand behind no other.
			n := slices.IndexFunc(src, func(l []int32) bool {
				return !slices.ContainsFunc(src, func(o []int32) bool { return slices.Index(o, l[0]) > 0 })
			})
			order = append(order, src[max(n, 0)][0])
		}
	}
	if merge(front, true) {
		truncated = true
	}
	if !slices.Contains(order, id) && len(order) < maxAbove {
		order = append(order, id)
	}
	if c.lang == "python" {
		lists = append(lists, parents)
	}
	if merge(lists, false) {
		truncated = true
	}
	if truncated && c.file >= 0 {
		t.cut = append(t.cut, int(c.file))
	}
	c.order = order
	return order
}

// line returns a class and those above it in their order.
func (t *tables) line(id int32) []int32 {
	if order := t.classes[id].order; order != nil {
		return order
	}
	return []int32{id}
}

// within is the scope of the names that a function has for itself, or of a class that has
// its name for itself.
func within(symbol int32) string { return "#" + strconv.Itoa(int(symbol)) }

// scopeOf returns where the name of a class is visible: in the function around it, else
// where those of its file are.
func (t *tables) scopeOf(f *FileInfo, s *Symbol) string {
	if s.hidden {
		return within(int32(s.ID))
	}
	if s.parent < 0 {
		return f.scope
	}
	if p := t.ix.Symbols[s.parent]; !p.callable() {
		return t.classes[p.class].scope
	}
	return within(s.parent)
}

// classFor returns the class with this name in a scope, a new one if there is none.
func (t *tables) classFor(file int32, scope, name string) int32 {
	k := key{scope, name}
	if id, ok := t.byKey[k]; ok {
		return id
	}
	lang := family(t.ix.Files[file].Lang)
	last := key{lang, name[strings.LastIndexByte(name, '.')+1:]}
	id := int32(len(t.classes))
	t.classes = append(t.classes, &class{name: name, scope: scope, lang: lang, file: file, members: map[string][]int32{}, fields: map[string][]fieldRef{}})
	t.byKey[k] = id
	if scope[0] != '#' {
		t.className[last] = append(t.className[last], id)
	}
	return id
}

// local returns the class that a function around the symbol n has for itself under a name,
// or that class when it is around it, or -1.
func (t *tables) local(file, n int32, name string) int32 {
	if !t.inner[file] {
		return -1
	}
	for ; n >= 0; n = t.ix.Symbols[n].parent {
		if id, ok := t.byKey[key{within(n), name}]; ok && (t.ix.Symbols[n].callable() || t.ix.Symbols[n].Name == name) {
			return id
		}
	}
	return -1
}

// objectScope returns where an object of JavaScript is visible that a variable holds.
func (r *resolver) objectScope(file int32, v variable) string {
	if v.from < 0 {
		return r.ix.Files[file].scope
	}
	return "#" + strconv.Itoa(int(file)) + ":" + strconv.Itoa(int(v.from))
}

// ownerAt returns the class that what stands at a place, in the symbol n, belongs to.
func (r *resolver) ownerAt(file, at, n int32, name string) int32 {
	for p := n; p >= 0; p = r.ix.Symbols[p].parent {
		if c := r.ix.Symbols[p].class; c >= 0 && r.classes[c].name == name {
			return c
		}
	}
	if id := r.local(file, n, name); id >= 0 {
		return id
	}
	if first, _, _ := strings.Cut(name, "."); family(r.ix.Files[file].Lang) == "javascript" {
		if v, ok := r.variable(file, at, first); ok && v.from >= 0 {
			return r.classFor(file, r.objectScope(file, v), name)
		}
	}
	return r.ownerFor(file, name)
}

// ownerFor returns the class that a file adds methods to.
func (r *resolver) ownerFor(file int32, name string) int32 {
	f := r.ix.Files[file]
	if _, ok := r.byKey[key{f.scope, name}]; !ok {
		switch last := name[strings.LastIndexByte(name, '.')+1:]; f.Lang {
		case "c", "cpp": // void Foo::bar() of the only Foo, which is in a namespace
			if same := r.className[key{"c", last}]; len(same) == 1 {
				return same[0]
			}
		case "rust": // impl Foo of a Foo of another file
			r.work = maxWork
			if id := r.findClass(file, name, 0); id >= 0 {
				return id
			}
			if same := r.className[key{"rust", last}]; len(same) == 1 && len(r.aliases[file][last]) == 0 {
				if c := r.classes[same[0]]; len(c.syms) > 0 && strings.HasSuffix(c.name, name) && r.crateRoot(r.ix.Files[c.file]) == r.crateRoot(f) {
					return same[0]
				}
			}
		}
	}
	return r.classFor(file, f.scope, name)
}

func (t *tables) addTypes(n int32, f *FileInfo, p *parsed) {
	for _, s := range t.ix.Symbols[f.first:f.last] {
		if s.callable() {
			continue
		}
		scope := t.scopeOf(f, s)
		t.inner[n] = t.inner[n] || scope[0] == '#'
		s.class = t.classFor(n, scope, joinName(s.Owner, s.Name))
		c := t.classes[s.class]
		if c.syms = append(c.syms, int32(s.ID)); c.kind == "" || c.kind == KindModule {
			c.kind, c.file = s.Kind, n
		}
		if c.methods == nil {
			c.methods = p.methods[s.Name]
		}
	}
}

func (r *resolver) addMembers(n int32, f *FileInfo, p *parsed) {
	lang := family(f.Lang)
	for _, s := range r.ix.Symbols[f.first:f.last] {
		if !s.callable() {
			continue
		}
		id := int32(s.ID)
		if s.Owner != "" {
			s.owner = r.ownerAt(n, s.from, s.parent, s.Owner)
			m := r.classes[s.owner].members
			m[s.Name] = append(m[s.Name], id)
		} else if s.local = lang == "c" && !strings.HasPrefix(path.Ext(f.Path), ".h") && slices.Contains(strings.Fields(f.Masked[s.from:s.body.Start]), "static"); !s.local && !s.hidden && (s.parent < 0 || !r.ix.Symbols[s.parent].callable()) {
			r.top[key{f.scope, s.Name}] = append(r.top[key{f.scope, s.Name}], id)
		}
		if !s.hidden || s.Owner != "" {
			r.name[key{lang, s.Name}] = append(r.name[key{lang, s.Name}], id)
		}
	}
	for _, b := range p.bases {
		c := r.classes[r.ownerAt(n, b.at, r.symbolAt(f, b.at), b.class)]
		c.bases = append(c.bases, typeRef{file: n, at: b.at, text: b.name, how: b.how})
	}
	for _, fd := range p.fields {
		if lang == "go" && fd.class == "" {
			sets, k := r.sets, key{f.scope, fd.name}
			if f.Test {
				sets = r.testSets
			}
			if len(sets[k]) <= maxTargets {
				sets[k] = append(sets[k], fieldRef{n, fd.at, fd.expr})
			}
			continue
		}
		c := r.classes[r.ownerAt(n, fd.at, r.symbolAt(f, fd.at), fd.class)]
		c.fields[fd.name] = append(c.fields[fd.name], fieldRef{n, fd.at, fd.expr})
	}
	if lang == "go" {
		for name, vs := range p.vars {
			if v := vs[0]; v.from == 0 {
				r.vars[key{f.scope, name}] = append(r.vars[key{f.scope, name}], fieldRef{n, v.at, v.expr})
			}
		}
	}
}

// resolver finds what calls mean. It keeps what it found, so each goroutine has its own.
type resolver struct {
	*tables
	types    map[typeRef]int32
	impls    map[key][]int32
	branches map[int32][]int32
	found    map[wanted][]int32
	asked    []key // variables of Go whose values are being looked up, and names of files
	work     int   // steps left for one call
}

// wanted is what pick was asked for.
type wanted struct {
	what, lang, name string
	test             bool
}

// maxWork bounds the search for the target of one call.
const maxWork = 400

func (r *resolver) tired() bool {
	r.work--
	return r.work < 0
}

// value is what an expression stands for.
type value struct {
	kind  byte
	file  int32
	at    int32   // where text stands
	text  string  // valueType: the type, as it is written in file. valueFunc: that of the result, when no function tells it
	class int32   // valueClass, or valueType without a text
	above bool    // only the parents of the class are meant: super
	made  bool    // valueType: an object of just this class, and of none below it
	funcs []int32 // valueFunc
	sure  bool    // the source says that it is one of funcs
	below bool    // it is a method, or one that a class below has in its place
	split bool    // it is one of several, another branch gives the name another value
	again bool    // outside: the imports only lead back to a name that is being looked up
	added int32   // class + 1: what the file itself puts on the object
	typ   *value  // valueFunc: the other value, or the declared type of the variable, which can have methods
}

const (
	unknown     = 0
	outside     = 'o' // known, and not in the tree
	valueType   = 't' // a value of a type
	valueClass  = 'c' // the class itself
	valueFunc   = 'f'
	valueModule = 'm' // a file, or a package of Go
)

// wrappers are types that stand for what is in them.
var wrappers = words("Arc Rc Box Option Result RefCell Cell Mutex RwLock Cow Promise Task ValueTask unique_ptr shared_ptr Optional Awaitable Final Annotated ClassVar State Data Json Depends")

// anyTypes are types that say nothing about a value.
var anyTypes = words("any Any dynamic mixed")

// typeName returns the name in a type, its parts joined with dots: a.Foo for *a.Foo[T].
func typeName(t string) string {
	for range maxSteps {
		t = strings.TrimLeft(t, "*&? ")
		for _, w := range []string{"mut ", "const ", "dyn ", "impl ", "struct ", "readonly "} {
			t = strings.TrimPrefix(t, w)
		}
		if strings.HasPrefix(t, "[]") || strings.HasSuffix(t, "[]") {
			return ""
		}
		if strings.Contains(t, "|") {
			only := ""
			for part := range strings.SplitSeq(t, "|") {
				if part = strings.TrimSpace(part); part == "None" || part == "null" || part == "undefined" {
					continue
				} else if only != "" {
					return ""
				}
				only = part
			}
			t = only
		}
		open := strings.IndexAny(t, "<[")
		if open < 0 {
			break
		}
		head, args := t[:open], t[open+1:]
		if !wrappers[head[strings.LastIndexAny(head, ".:")+1:]] {
			t = head
			break
		}
		t = firstArg(args)
	}
	t = strings.TrimRight(t, "*&? ")
	if strings.ContainsAny(t, "<>[]() ,|{}") {
		return ""
	}
	return dotted(t)
}

// firstArg returns the first type of a list that ends with its bracket.
func firstArg(s string) string {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '<', '[', '(':
			depth++
		case '>', ']', ')':
			depth--
		}
		if depth < 0 || depth == 0 && s[i] == ',' {
			return s[:i]
		}
	}
	return s
}

// elementType returns the type of the elements of a list or of the values of a map.
func elementType(t string) string {
	t = strings.TrimLeft(t, "*& ")
	if e, ok := strings.CutPrefix(t, "[]"); ok {
		return e
	}
	if e, ok := strings.CutSuffix(t, "[]"); ok {
		return e
	}
	args := t[strings.IndexAny(t, "<[")+1:]
	depth, start := 0, 0
	for i := 0; i < len(args) && len(args) < len(t); i++ {
		switch args[i] {
		case '<', '[', '(':
			depth++
		case '>', ']', ')':
			if depth--; depth < 0 {
				return strings.TrimSpace(args[start:i])
			}
		case ',':
			if depth == 0 {
				start = i + 1
			}
		}
	}
	return "" // it has none, or nothing closes them
}

// classOf returns the class that a type names, -1 when the tree does not have it. ok is
// false when the text does not say which type it is.
func (r *resolver) classOf(ref typeRef) (id int32, ok bool) {
	name := typeName(ref.text)
	if name == "" {
		return -1, false
	}
	if lang := family(r.ix.Files[ref.file].Lang); lang != "python" && !(lang == "javascript" && ref.made) && !r.inner[ref.file] {
		ref.at = 0 // it is the same everywhere
	}
	if id, ok := r.types[ref]; ok {
		return id, true
	}
	id = r.classNear(ref.file, ref.at, name, ref.made, 0)
	if r.types == nil {
		r.types = map[typeRef]int32{}
	}
	r.types[ref] = id
	return id, true
}

// classNear finds a class by the name that it has at a place of a file. value says that the
// name is one of a value, which in JavaScript is not that of a type.
func (r *resolver) classNear(file, at int32, name string, value bool, depth int) int32 {
	first, _, _ := strings.Cut(name, ".")
	if lang := family(r.ix.Files[file].Lang); r.parsed != nil && (lang == "python" || lang == "rust" || lang == "javascript" && value) {
		if _, ok := r.variable(file, at, first); ok {
			if v := r.eval(file, at, name, depth+1); v.kind == valueClass {
				return v.class
			}
			return -1
		}
	}
	if id := r.local(file, r.symbolAt(r.ix.Files[file], at), name); id >= 0 {
		return id
	}
	return r.findClass(file, name, depth)
}

func (r *resolver) inScope(scope, name string) int32 {
	if id, ok := r.byKey[key{scope, name}]; ok && (len(r.classes[id].syms) > 0 || r.classes[id].lang == "rust" || r.classes[id].lang == "javascript") {
		return id
	}
	return -1
}

// findClass finds a class by the name that a file has for it.
func (r *resolver) findClass(file int32, name string, depth int) int32 {
	f := r.ix.Files[file]
	if depth > maxSteps || r.tired() {
		return -1
	}
	if id := r.inScope(f.scope, name); id >= 0 {
		return id
	}
	first, rest, _ := strings.Cut(name, ".")
	lang := family(f.Lang)
	if lang == "python" { // import a.b
		for i := strings.LastIndexByte(name, '.'); i > len(first); i = strings.LastIndexByte(name[:i], '.') {
			if len(r.aliases[file][name[:i]]) > 0 {
				first, rest = name[:i], name[i+1:]
				break
			}
		}
	}
	for _, i := range r.aliases[file][first] {
		im := &f.Imports[i]
		if im.to > 0 { // of a function, see variable
			continue
		}
		switch lang {
		case "go":
			return r.inScope("go:"+im.Path, rest)
		case "java", "csharp", "php":
			if id := r.inScope(lang+":"+dotted(im.Path), joinName(im.Name, rest)); id >= 0 || lang != "csharp" {
				return id
			}
		default:
			if im.Target == "" {
				return -1
			}
			if name := rest; im.module || lang != "rust" && im.Name == "" {
				return r.classIn(r.files[im.Target], name, depth+1)
			}
			return r.classIn(r.files[im.Target], joinName(im.Name, rest), depth+1)
		}
	}
	switch lang {
	case "go":
		return -1
	case "java", "csharp", "php":
		// The packages that are open to the file, those around its own in C#, and the
		// full name.
		for _, i := range r.aliases[file]["*"] {
			if id := r.inScope(lang+":"+f.Imports[i].Path, name); id >= 0 {
				return id
			}
		}
		if lang == "csharp" {
			for scope := f.scope; strings.Contains(scope, "."); {
				scope = scope[:strings.LastIndexByte(scope, '.')]
				if id := r.inScope(scope, name); id >= 0 {
					return id
				}
			}
		}
		for i := strings.IndexByte(name, '.'); i > 0; {
			if id := r.inScope(lang+":"+name[:i], name[i+1:]); id >= 0 {
				return id
			}
			next := strings.IndexByte(name[i+1:], '.')
			if next < 0 {
				break
			}
			i += 1 + next
		}
	}
	// One that is nested in another of this file; in C++ the only one of the tree with this
	// name; in Ruby one that is nested in a module that the file opens.
	found := int32(-1)
	same := r.className[key{lang, name[strings.LastIndexByte(name, '.')+1:]}]
	for _, id := range same[:min(len(same), 500)] {
		c := r.classes[id]
		if len(c.syms) == 0 || c.file != file && lang != "c" && lang != "ruby" || c.name != name && !strings.HasSuffix(c.name, "."+name) {
			continue
		}
		if lang == "ruby" && c.name != name && !r.opens(file, c.name[:len(c.name)-len(name)-1]) {
			continue
		}
		if found >= 0 {
			return -1
		}
		found = id
	}
	if found < 0 && lang != "c" && lang != "ruby" {
		for _, i := range r.aliases[file]["*"] {
			if im := &f.Imports[i]; im.Target != "" && !im.export {
				if id := r.classIn(r.files[im.Target], name, depth+1); id >= 0 {
					return id
				}
			}
		}
	}
	return found
}

// opens reports whether a class or module of Ruby stands in a file, maybe among others.
func (r *resolver) opens(file int32, name string) bool {
	id := r.inScope(r.ix.Files[file].scope, name)
	if id < 0 {
		return false
	}
	syms := r.classes[id].syms
	i, _ := slices.BinarySearch(syms, r.ix.Files[file].first)
	return i < len(syms) && syms[i] < r.ix.Files[file].last
}

// classIn finds a class that another file offers.
func (r *resolver) classIn(file int32, name string, depth int) int32 {
	f := r.ix.Files[file]
	if name == "" || depth > maxSteps || r.tired() {
		return -1
	}
	if id := r.inScope(f.scope, name); id >= 0 {
		return id
	}
	if expr := r.exported(file, name); expr != "" && expr != name && !strings.ContainsAny(expr, "{}()[]") {
		return r.findClass(file, expr, depth+1)
	}
	first, rest, _ := strings.Cut(name, ".")
	for _, i := range slices.Concat(r.aliases[file][first], r.aliases[file]["*"]) {
		im := &f.Imports[i]
		if im.Target == "" || im.to > 0 || !im.export && f.Lang != "python" && f.Lang != "rust" {
			continue
		}
		next := ""
		switch {
		case im.Alias == "*":
			next = name
		case im.module:
			next = rest
		default:
			next = joinName(im.Name, rest)
		}
		if next != "" {
			if id := r.classIn(r.files[im.Target], next, depth+1); id >= 0 {
				return id
			}
		}
	}
	return -1
}

func (r *resolver) exported(file int32, name string) string {
	if r.parsed == nil {
		return ""
	}
	return r.parsed[file].exports[name]
}

// importNames returns the names that an import can have in its file.
func (t *tables) importNames(f *FileInfo, im *Import) []string {
	if im.Alias != "" || f.Lang != "go" {
		return []string{im.Alias}
	}
	if n, ok := t.dirs["go:"+im.Path]; ok {
		return []string{t.ix.Files[n].module}
	}
	base := path.Base(im.Path)
	if len(base) > 1 && base[0] == 'v' && base[1] >= '0' && base[1] <= '9' {
		base = path.Base(path.Dir(im.Path))
	}
	base, _, _ = strings.Cut(base, ".v")
	return slices.Compact([]string{base, strings.TrimPrefix(base, "go-"), strings.TrimSuffix(base, "-go")})
}

// parent returns the class that one extends, or -1.
func (t *tables) parent(id int32) int32 {
	for _, p := range t.classes[id].parents {
		if k := t.classes[p].kind; k != KindInterface && k != KindTrait {
			return p
		}
	}
	return -1
}

// member returns the functions that a class or its parents have under a name.
func (r *resolver) member(id int32, name string, above bool) []int32 {
	if above && r.classes[id].lang != "python" { // not the interfaces and traits of the class
		if id, above = r.parent(id), false; id < 0 {
			return nil
		}
	}
	for _, c := range r.line(id) {
		if m := r.classes[c].members[name]; len(m) > 0 && !(above && c == id) {
			return m
		}
	}
	return nil
}

// field returns what is known of a field of a class or of its parents.
func (r *resolver) field(id int32, name string, depth int) (value, bool) {
	for _, c := range r.line(id) {
		if fs := r.classes[c].fields[name]; len(fs) > 0 {
			expr, from := "", fieldRef{}
			for n, f := range fs {
				if strings.HasPrefix(f.expr, "{") { // its type is written
					expr, from = f.expr, f
					break
				}
				if f.expr == exprNull {
					continue
				}
				if from.expr != "" && f.expr != from.expr || n > maxSteps {
					expr = ""
					break
				}
				expr, from = f.expr, f
			}
			v := r.eval(from.file, from.at, expr, depth+1)
			v.made = false // another function can have given it a value
			return v, true
		}
	}
	return value{}, false
}

// implementers returns the methods of this name in the types that implement a class. It
// stops when there are many.
func (r *resolver) implementers(id int32, name string) []int32 {
	k := key{strconv.Itoa(int(id)), name}
	if found, ok := r.impls[k]; ok {
		return found
	}
	c := r.classes[id]
	var found []int32
	if c.lang == "go" {
		if !slices.Contains(c.methods, name) {
			return nil
		}
		all := r.name[key{"go", name}]
		for _, m := range all[:min(len(all), 500)] {
			s := r.ix.Symbols[m]
			if s.owner >= 0 && r.classes[s.owner].kind != KindInterface && !slices.ContainsFunc(c.methods, func(want string) bool { return len(r.member(s.owner, want, false)) == 0 }) {
				found = append(found, m)
			}
		}
	} else {
		found = slices.Clone(r.member(id, name, false))
		if len(r.name[key{c.lang, name}]) > len(found) { // another class has it, too
			for _, sub := range r.below(id) {
				m := r.classes[sub].members[name]
				if len(r.classes[sub].parents) > 1 && c.lang != "c" { // it can have the one of another parent
					m = r.member(sub, name, false)
				}
				if len(m) > 0 && (len(found) > 500 || !slices.Contains(found, m[0])) {
					found = append(found, m...)
				}
			}
		}
	}
	if r.impls == nil {
		r.impls = map[key][]int32{}
	}
	r.impls[k] = found
	return found
}

// below returns a class and those below it, the nearest ones first. It stops when there are
// many.
func (r *resolver) below(id int32) []int32 {
	if list, ok := r.branches[id]; ok {
		return list
	}
	list, seen := []int32{id}, map[int32]bool{}
	for i := 0; i < len(list) && i < 500; i++ {
		for _, sub := range r.classes[list[i]].subs {
			if !seen[sub] {
				seen[sub] = true
				list = append(list, sub)
			}
		}
	}
	if r.branches == nil {
		r.branches = map[int32][]int32{}
	}
	r.branches[id] = list
	return list
}

// classAt returns the class whose method or body is around an offset.
func (r *resolver) classAt(file, at int32) int32 {
	f := r.ix.Files[file]
	for n := r.symbolAt(f, at); n >= 0; n = r.ix.Symbols[n].parent {
		if s := r.ix.Symbols[n]; s.owner >= 0 && s.callable() {
			return s.owner
		} else if s.class >= 0 {
			return s.class
		}
	}
	return -1
}

// outer returns the class around another, whose members go by their names in it, or -1.
func (r *resolver) outer(id int32) int32 {
	c := r.classes[id]
	if dot := strings.LastIndexByte(c.name, '.'); dot >= 0 {
		if out, ok := r.byKey[key{c.scope, c.name[:dot]}]; ok {
			return out
		}
	}
	if c.scope[0] == '#' && len(c.syms) > 0 {
		if s := r.ix.Symbols[c.syms[0]]; s.from > 0 {
			return r.classAt(r.files[s.File], s.from-1)
		}
	}
	return -1
}

func (t *tables) symbolAt(f *FileInfo, at int32) int32 {
	syms := t.ix.Symbols[f.first:f.last]
	i, _ := slices.BinarySearchFunc(syms, at, func(s *Symbol, at int32) int {
		if s.from <= at {
			return -1
		}
		return 1
	})
	for n := int32(i) - 1 + f.first; n >= f.first; n = t.ix.Symbols[n].parent {
		if at < t.ix.Symbols[n].to {
			return n
		}
	}
	return -1
}

// variable returns what is known of a name at an offset. ok is false when the file does
// not say that it is a variable there.
func (r *resolver) variable(file, at int32, name string) (v variable, ok bool) {
	vs := r.parsed[file].vars[name]
	i, _ := slices.BinarySearchFunc(vs, at, func(v variable, at int32) int {
		if v.from <= at {
			return -1
		}
		return 1
	})
	first, own := max(i-200, 0), 0
	for n := i - 1; n >= first; n-- {
		c := vs[n]
		if at < c.to && (!ok || c.to-c.from < v.to-v.from || c.from == v.from && c.to == v.to && !c.loose && c.expr != "") { // f(a: T) { a = b; }
			v, ok, own = c, true, n
		}
	}
	if !ok {
		return v, false
	}
	// Another assignment can have changed it, but not the type that it is declared with.
	expr := v.expr
	for n := first; n < min(i+200, len(vs)); n++ {
		c := vs[n]
		if v.expr == "this" && c.from != v.from { // self of a function inside a method
			continue
		}
		v.param = v.param || !c.loose && c.from == v.from && n != own
		if c.loose && c.expr != exprNull && c.at != v.at && c.at >= v.from && c.at < v.to {
			if c.expr != v.made {
				v.made = ""
			}
			if c.expr == expr && expr != "" || strings.HasPrefix(v.expr, "{") && !strings.HasPrefix(v.expr, "{new ") {
				continue
			}
			if expr == exprNull {
				expr, v.at = c.expr, c.at
				continue
			}
			v.expr, v.at = "", -1
			return v, true
		}
	}
	v.expr = expr
	return v, true
}

// defined returns the function, or the object with functions, that a variable gets where
// it is declared: const f = () => 1.
func (r *resolver) defined(file int32, v variable, name string) value {
	f := r.ix.Files[file]
	n := r.symbolAt(f, v.at)
	if n >= 0 && r.ix.Symbols[n].callable() {
		if s := r.ix.Symbols[n]; s.Name == name && int(v.at) < s.body.Start {
			return value{kind: valueFunc, funcs: []int32{n}, sure: true}
		}
		if id := r.local(file, n, name); id >= 0 {
			return value{kind: valueClass, class: id}
		}
	}
	if id, ok := r.byKey[key{r.objectScope(file, v), name}]; ok && r.classes[id].lang == "javascript" {
		return value{kind: valueClass, class: id}
	}
	return value{}
}

// eval returns what an expression stands for at a place of a file.
func (r *resolver) eval(file, at int32, expr string, depth int) value {
	if expr == "" || expr == exprNull || depth > maxSteps || r.tired() {
		return value{}
	}
	if first, rest, ok := strings.Cut(expr, "\n"); ok {
		return either(r.eval(file, at, first, depth+1), r.eval(file, at, rest, depth+1))
	}
	var v value
	lang := r.ix.Files[file].Lang
	if expr[0] == '{' {
		end := strings.IndexByte(expr, '}')
		if end < 2 {
			return value{}
		}
		typ, made := strings.CutPrefix(expr[1:end], "new ")
		v, expr = value{kind: valueType, file: file, at: at, text: typ, made: made, class: -1}, expr[end+1:]
		if lang == "go" && r.parsed != nil {
			if _, ok := r.variable(file, at, typeName(v.text)); ok { // a type of the function hides that of the package
				return value{}
			}
		}
	} else if expr[0] == '<' {
		end := strings.IndexByte(expr, '>')
		n, _ := strconv.Atoi(expr[1:end])
		v, expr = r.imported(&r.ix.Files[file].Imports[n], depth+1), expr[end+1:]
	} else if rest, ok := strings.CutPrefix(expr, "module.exports"); ok && family(lang) == "javascript" {
		v, expr = value{kind: valueModule, file: file}, rest
	} else if scope, ok := strings.CutSuffix(expr, `\`); ok { // a function of a namespace of PHP
		return value{kind: valueModule, file: -1, text: "php:" + dotted(scope)}
	} else {
		end := strings.IndexAny(expr, ".([")
		if end < 0 {
			end = len(expr)
		}
		var module []int32
		if lang == "python" { // import a.b, which any function can do for the whole file
			for i, dots := end, 0; i < len(expr) && expr[i] == '.' && dots < maxSteps; dots++ {
				if next := strings.IndexAny(expr[i+1:], ".(["); next >= 0 {
					i += 1 + next
				} else {
					i = len(expr)
				}
				if ims := r.aliases[file][expr[:i]]; len(ims) > 0 {
					first, _, _ := strings.Cut(expr, ".")
					if r.parsed != nil {
						if own, ok := r.variable(file, at, first); ok && !strings.HasPrefix(own.expr, "<") {
							break // it is not the module here
						}
					}
					end, module = i, ims
				}
			}
		}
		if len(module) > 0 {
			v = r.imported(&r.ix.Files[file].Imports[module[0]], depth+1)
		} else {
			v = r.lookup(file, at, expr[:end], depth)
		}
		expr = expr[end:]
	}
	for expr != "" && (v.kind != unknown && v.kind != outside || v.added > 0) {
		split := v.split
		switch expr[0] {
		case '.':
			end := strings.IndexAny(expr[1:], ".([") + 1
			if end == 0 {
				end = len(expr)
			}
			if v.kind == valueFunc && lang == "ruby" {
				v = r.result(v, 0)
			}
			name, typ := expr[1:end], v.text
			if v = r.step(v, name, depth); len(v.funcs) > 0 && name != "clone" {
				if v = onWrapper(name, typ, true, v); v.kind == outside {
					v = value{} // unless it was an arrow
				}
			}
			expr = expr[end:]
		case '(':
			n := 0
			if expr = expr[2:]; len(expr) > 1 && expr[0] == '#' {
				n = int(expr[1] - '0')
				expr = expr[2:]
			}
			v = r.result(v, n)
		case '[':
			expr = expr[2:]
			if v.kind != valueType || v.text == "" {
				return value{}
			}
			if v.text, v.made = elementType(v.text), false; v.text == "" {
				return value{}
			}
		default:
			return value{}
		}
		v.split = v.split || split
	}
	return v
}

// either returns what a variable stands for that has one value or another. Only functions
// are told apart: other values have the type of the first one.
func either(a, b value) value {
	if a.kind != valueFunc && b.kind != valueFunc || slices.Equal(a.funcs, b.funcs) {
		if a.kind == valueClass || a.kind == valueModule {
			a.split = a.split || b.kind != a.kind || b.class != a.class || b.file != a.file
		}
		return a
	}
	if a.kind != valueFunc {
		typ := a
		a, b = b, value{}
		a.typ = &typ
	}
	a.funcs, a.sure, a.below = slices.Concat(a.funcs, b.funcs), false, true
	return a
}

// oneOf is either for values that can be missing.
func oneOf(a, b value) value {
	switch {
	case b.kind == outside:
		return a
	case a.kind == unknown:
		return b
	}
	return either(a, b)
}

// throughRust are methods that give the value they are called on, as far as its type goes.
var throughRust = words("unwrap expect clone as_ref as_mut borrow borrow_mut lock read write to_owned unwrap_or_default into_inner get_ref")

// throughJava are methods of Optional that give what is in it.
var throughJava = words("get orElse orElseGet orElseThrow")

// sameRust are those of throughRust that leave the types around it.
var sameRust = words("clone as_ref as_mut to_owned")

// step returns the member of a value.
func (r *resolver) step(v value, name string, depth int) value {
	if r.tired() {
		return value{}
	}
	if own := v.added - 1; own >= 0 {
		if found := r.member(own, name, false); len(found) > 0 {
			return value{kind: valueFunc, funcs: found, sure: true}
		}
		v.added = 0
		next := r.step(v, name, depth)
		if inner := r.inScope(r.classes[own].scope, r.classes[own].name+"."+name); inner >= 0 {
			next.added = inner + 1
		}
		return next
	}
	switch v.kind {
	case valueModule:
		return r.offered(v, name, depth+1)
	case valueType, valueClass:
	case outside:
		return v
	case valueFunc:
		if v.typ != nil {
			return r.step(*v.typ, name, depth)
		}
		return value{}
	default:
		return value{}
	}
	if own, ok := strings.CutPrefix(v.text, "Optional<"); ok && r.ix.Files[v.file].Lang == "java" {
		if throughJava[name] {
			return value{kind: valueFunc, file: v.file, at: v.at, text: strings.TrimSuffix(own, ">")}
		}
		return value{kind: outside}
	}
	id := v.class
	if v.text != "" {
		var ok bool
		if id, ok = r.classOf(typeRef{file: v.file, at: v.at, text: v.text, made: v.made}); !ok {
			return value{}
		}
	}
	if id < 0 {
		if len(v.text) <= 2 || anyTypes[v.text] { // T: some type
			return value{}
		}
		return value{kind: outside}
	}
	c := r.classes[id]
	if c.lang == "ruby" && name == "new" && v.kind == valueClass {
		return value{kind: valueType, class: id, made: true}
	} else if name == "__class__" {
		return v
	}
	if c.lang == "go" { // of a struct and the types in it, the nearest one that has the name
		for _, p := range r.line(id) {
			near := r.classes[p]
			if len(near.members[name]) > 0 || slices.Contains(near.methods, name) {
				id, c = p, near
				break
			} else if f, ok := r.field(p, name, depth); ok && len(near.fields[name]) > 0 {
				return f
			}
		}
	}
	if c.kind == KindInterface || c.kind == KindTrait {
		if v.above { // the class that uses the trait says which parent it is
			return value{}
		}
		if found := r.implementers(id, name); len(found) > 0 {
			f := value{kind: valueFunc, funcs: found}
			for _, own := range c.fields[name+"()"] {
				f.file, f.text = own.file, strings.Trim(own.expr, "{}")
			}
			return f
		}
	}
	if v.kind == valueClass && len(c.members[name]) == 0 {
		for _, m := range slices.Backward(c.back) {
			if found := r.member(m, name, false); len(found) > 0 {
				return value{kind: valueFunc, funcs: found, sure: true}
			}
		}
	}
	if found := r.member(id, name, v.above); len(found) > 0 {
		if v.kind == valueClass || v.above || v.made || r.ix.Files[v.file].Lang == "cpp" && v.text != "" && !strings.ContainsAny(v.text, "*&<") {
			return value{kind: valueFunc, funcs: found, sure: true}
		}
		return r.method(id, name, found)
	}
	if own := c.fields[name+"()"]; len(own) > 0 {
		return value{kind: valueFunc, file: own[0].file, text: strings.Trim(own[0].expr, "{}")}
	}
	if f, ok := r.field(id, name, depth); ok {
		return f
	}
	if inner := r.inScope(c.scope, c.name+"."+name); inner >= 0 {
		return value{kind: valueClass, class: inner}
	}
	if c.kind == KindEnum && v.kind == valueClass {
		return value{kind: valueType, class: id}
	}
	if c.lang == "rust" && throughRust[name] {
		text := cmp.Or(v.text, c.name)
		if !sameRust[name] {
			text = typeName(text)
		}
		return value{kind: valueFunc, file: v.file, text: text}
	}
	if !v.above {
		if found := r.implementers(id, name); len(found) > 0 { // an abstract class
			return value{kind: valueFunc, funcs: found}
		}
	}
	return value{kind: outside}
}

// method returns what the call of a method means that the class of the object, or a parent,
// has: found, or what a class below puts in its place.
func (r *resolver) method(id int32, name string, found []int32) value {
	v := value{kind: valueFunc, funcs: found, sure: true}
	c := r.classes[id]
	if len(c.subs) == 0 || c.lang == "go" || (c.lang == "c" || c.lang == "csharp") && !r.virtual(id, name) ||
		!slices.ContainsFunc(found, func(m int32) bool { return !r.ix.Symbols[m].fixed }) {
		return v
	}
	below := r.implementers(id, name)
	if len(below) <= 500 { // else there are too many in any case
		below = slices.DeleteFunc(slices.Clone(below), func(m int32) bool { return slices.Contains(found, m) })
	}
	if len(below) > 0 {
		v.funcs, v.sure, v.below = slices.Concat(found, below), false, true
	}
	return v
}

// virtual reports whether a class of C++ or C#, or one of its parents, lets those below it
// put another method in the place of this one.
func (r *resolver) virtual(id int32, name string) bool {
	return slices.ContainsFunc(r.line(id), func(c int32) bool { return len(r.classes[c].fields["virtual "+name]) > 0 })
}

// result returns the n-th result of calling a value.
func (r *resolver) result(v value, n int) value {
	switch v.kind {
	case outside:
		return v
	case valueClass:
		return value{kind: valueType, class: v.class, made: true}
	case valueType:
		if v.text == "" && v.class >= 0 && r.classes[v.class].lang == "ruby" { // Foo.new()
			return v
		}
		return value{}
	case valueFunc:
	default:
		return value{}
	}
	if v.text != "" {
		return value{kind: valueType, file: v.file, at: v.at, text: v.text, class: -1}
	}
	if len(v.funcs) == 0 {
		return value{}
	}
	s := r.ix.Symbols[v.funcs[0]]
	types := strings.Split(s.results, "\t")
	if n >= len(types) || types[n] == "" {
		return value{}
	}
	switch name := typeName(types[n]); {
	case s.owner >= 0 && (name == "Self" || name == "self" || name == "static" || name == "this"):
		return value{kind: valueType, class: s.owner}
	}
	return value{kind: valueType, file: r.files[s.File], at: s.from - 1, text: types[n], class: -1}
}

// offered returns what a module has under a name.
func (r *resolver) offered(v value, name string, depth int) value {
	k := key{"", name}
	if v.file >= 0 {
		k.scope = r.ix.Files[v.file].Path
	}
	if slices.Contains(r.asked, k) { // use crate::X in a test of the file that has X
		return value{kind: outside, again: true}
	}
	if depth > maxSteps || r.tired() {
		return value{}
	}
	if v.file < 0 { // only the scope is known
		if found := r.top[key{v.text, name}]; len(found) > 0 {
			return value{kind: valueFunc, funcs: found, sure: true}
		}
		return value{kind: outside}
	}
	f := r.ix.Files[v.file]
	r.asked = append(r.asked, k)
	defer func() { r.asked = r.asked[:len(r.asked)-1] }()
	if expr := r.exported(v.file, name); expr != "" && expr != name {
		if found := r.eval(v.file, int32(len(f.Content)), expr, depth+1); found.kind != unknown {
			return found
		}
	}
	if found, ok := r.packageVar(f, name, -1, depth); ok {
		return found
	}
	if found := r.top[key{f.scope, name}]; len(found) > 0 {
		return r.importedAny(value{kind: valueFunc, funcs: found, sure: true}, f, found, name, depth)
	}
	if id, ok := r.byKey[key{f.scope, name}]; ok {
		return r.importedAny(value{kind: valueClass, class: id}, f, r.classes[id].syms, name, depth)
	}
	if f.Lang == "go" {
		return value{kind: outside}
	}
	if own, ok := r.variable(v.file, int32(len(f.Content))-1, name); ok {
		return r.eval(v.file, own.at, own.expr, depth+1)
	}
	var found value
	again := false
	for _, names := range [][]int32{r.aliases[v.file][name], r.aliases[v.file]["*"]} {
		if found.kind != unknown {
			return found
		}
		for _, i := range names {
			im := &f.Imports[i]
			if im.Target == "" || im.to > 0 || !im.export && f.Lang != "python" && f.Lang != "rust" {
				continue
			}
			var next value
			if im.Alias == "*" {
				next = r.offered(value{kind: valueModule, file: r.files[im.Target]}, name, depth+1)
			} else {
				next = r.imported(im, depth+1)
			}
			found, again = oneOf(found, next), again || next.again
		}
	}
	if found.kind != unknown {
		return found
	}
	if sub := r.submodule(f, name); sub != "" {
		return value{kind: valueModule, file: r.files[sub]}
	}
	return value{kind: outside, again: again}
}

// packageVar returns what a variable of a package of Go holds for a file, or for none when
// from is -1.
func (r *resolver) packageVar(f *FileInfo, name string, from int32, depth int) (value, bool) {
	k := key{f.scope, name}
	v, ok := r.declaredVar(k, from, depth)
	sets := r.sets[k]
	if from >= 0 && r.ix.Files[from].Test { // the replacement that a test makes is for tests
		sets = slices.Concat(sets, r.testSets[k])
	}
	if !ok && len(sets) > 0 { // var name = func() {}
		v, ok = value{kind: valueFunc, funcs: r.top[k], sure: true}, true
	}
	if !slices.Contains(r.asked, k) { // old := hook; hook = f; hook = old
		r.asked = append(r.asked, k)
		for _, set := range sets {
			v = either(v, r.eval(set.file, set.at, set.expr, depth+1))
		}
		r.asked = r.asked[:len(r.asked)-1]
	}
	return v, ok
}

// declaredVar returns the value that a variable of a package of Go starts with. When several
// files declare it, each for its own system, it is one of their functions.
func (r *resolver) declaredVar(k key, from int32, depth int) (value, bool) {
	vars := r.vars[k]
	if len(vars) == 0 {
		return value{}, false
	}
	if n := slices.IndexFunc(vars, func(own fieldRef) bool { return own.file == from }); n >= 0 {
		vars = vars[n : n+1]
	}
	funcs := slices.Clone(r.top[k]) // var name = func() {}
	for n, own := range vars[:min(len(vars), maxSteps)] {
		v := r.eval(own.file, own.at, own.expr, depth+1)
		if len(vars) == 1 && (len(funcs) == 0 || own.file == from) {
			return v, true
		}
		if v.kind != valueFunc {
			if n > 0 || len(funcs) > 0 || slices.ContainsFunc(vars, func(o fieldRef) bool { return o.expr != own.expr }) {
				v = value{}
			}
			return v, true
		}
		funcs = append(funcs, v.funcs...)
	}
	slices.Sort(funcs)
	return value{kind: valueFunc, funcs: slices.Compact(funcs), sure: true}, true
}

// imported returns what an import stands for.
func (r *resolver) imported(im *Import, depth int) value {
	if im.Target == "" {
		return value{kind: outside}
	}
	module := value{kind: valueModule, file: r.files[im.Target]}
	if im.module || im.Name == "" {
		return module
	}
	found := r.offered(module, im.Name, depth+1)
	found.made = false // other files can have given it another value
	if im.Name == "default" && (found.kind == outside || found.kind == unknown) {
		return module // module.exports = { ... }
	}
	return found
}

// importedAny returns what a name of a file stands for that it can have from v, the value of
// own, symbols of the file, or from each of its imports: in Python those of try and except,
// in Rust those for several systems.
func (r *resolver) importedAny(v value, f *FileInfo, own []int32, name string, depth int) value {
	if f.Lang != "python" && f.Lang != "rust" {
		return v
	}
	line := 0
	if len(own) > 0 {
		if s := r.ix.Symbols[own[len(own)-1]]; s.from == 0 || f.Content[s.from-1] == '\n' {
			line = s.Line // it is in no branch: the imports before it are gone
		}
	}
	for n, i := range r.aliases[r.files[f.Path]][name] {
		if im := &f.Imports[i]; im.to == 0 && im.Line >= line && n < maxSteps {
			switch next := r.imported(im, depth+1); {
			case v.kind == unknown || v.again:
				v = next
			case next.again:
			case v.kind == outside && next.kind != unknown:
				v, v.split = next, true
			case next.kind == outside:
				v.split = true
			default:
				v = either(v, next)
			}
		}
	}
	return v
}

// lookup returns what a name means at a place of a file, the nearest meaning first.
func (r *resolver) lookup(file, at int32, name string, depth int) value {
	f := r.ix.Files[file]
	lang := family(f.Lang)
	if name == "self" && lang == "php" {
		if id := r.classAt(file, at); id >= 0 {
			return value{kind: valueType, class: id, made: true}
		}
		return value{}
	}
	if name == "this" || name == "super" {
		id := r.classAt(file, at)
		if lang == "rust" && name == "super" {
			if id >= 0 && r.classes[id].kind == KindModule { // mod tests in the file
				return value{kind: valueModule, file: file}
			}
			if above := r.parentModule(f); above != "" {
				return value{kind: valueModule, file: r.files[above]}
			}
			return value{}
		}
		if id < 0 {
			return value{}
		}
		return value{kind: valueType, class: id, above: name == "super"}
	}
	if r.parsed != nil {
		if v, ok := r.variable(file, at, name); ok && (lang != "go" || v.from > 0) { // else see packageVar
			var added value
			if v.at >= 0 {
				if added = r.defined(file, v, name); added.kind == valueFunc || v.expr == "" && added.kind != unknown {
					return added
				}
			} else {
				v.at = max(v.from-1, -1) // the type of a parameter stands in what is around the function
			}
			own := r.eval(file, min(v.at, at), cmp.Or(v.made, v.expr), depth+1)
			own.made = own.made && !v.param
			if added.kind == valueClass && (own.kind != valueClass || own.class != added.class) {
				own.added = added.class + 1
			}
			if found, from := r.inFile(f, at, name); len(found) > 0 && from >= v.from {
				def := value{kind: valueFunc, funcs: found, sure: true}
				if from > v.from { // def x() in a function hides the x around it
					return def
				}
				return either(def, own) // x = y beside def x()
			}
			return own
		}
		if lang == "javascript" && name == "exports" {
			return value{kind: valueModule, file: file}
		}
	}
	if lang == "c" || lang == "java" || lang == "csharp" || lang == "ruby" || lang == "rust" || lang == "javascript" {
		// The class around the place, and those around it. Only a module counts where a
		// method needs this in front of it.
		id := r.classAt(file, at)
		for n := 0; id >= 0 && n < maxSteps; n++ {
			c := r.classes[id]
			switch {
			case lang == "ruby" && n > 0: // self is an object of the innermost one
			case lang != "rust" && lang != "javascript" || c.kind == KindModule:
				if found := r.member(id, name, false); len(found) > 0 {
					return r.method(id, name, found)
				}
				if v, ok := r.field(id, name, depth); ok {
					return v
				}
				if found := r.implementers(id, name); len(found) > 0 && c.kind != KindModule {
					return value{kind: valueFunc, funcs: found}
				}
			}
			if inner := r.inScope(c.scope, c.name+"."+name); inner >= 0 && (lang != "rust" && lang != "javascript" || c.kind == KindModule) {
				return value{kind: valueClass, class: inner}
			}
			id = r.outer(id)
		}
	}
	if id := r.local(file, r.symbolAt(f, at), name); id >= 0 {
		return value{kind: valueClass, class: id}
	}
	if v, ok := r.packageVar(f, name, file, depth); ok {
		return v
	}
	if found, _ := r.inFile(f, at, name); len(found) > 0 {
		return r.importedAny(value{kind: valueFunc, funcs: found, sure: true}, f, found, name, depth)
	}
	if id, ok := r.byKey[key{f.scope, name}]; ok && (len(r.classes[id].syms) > 0 || lang == "javascript" || lang == "rust") {
		return r.importedAny(value{kind: valueClass, class: id}, f, r.classes[id].syms, name, depth)
	}
	for _, i := range r.aliases[file][name] {
		im := &f.Imports[i]
		if im.to > 0 {
			continue
		}
		switch lang {
		case "go":
			if n, ok := r.dirs["go:"+im.Path]; ok {
				return value{kind: valueModule, file: n}
			}
			return value{kind: outside}
		case "java", "csharp", "php":
			if owner, ok := strings.CutPrefix(im.Path, "static "); ok {
				if id := r.findClass(file, owner, depth); id >= 0 {
					return r.step(value{kind: valueClass, class: id}, im.Name, depth+1)
				}
				return value{kind: outside}
			}
			if id := r.findClass(file, name, depth); id >= 0 {
				return value{kind: valueClass, class: id}
			}
			if found := r.top[key{lang + ":" + dotted(im.Path), im.Name}]; len(found) > 0 {
				return value{kind: valueFunc, funcs: found, sure: true}
			}
			return value{kind: outside}
		}
		if lang == "python" || lang == "rust" {
			return r.importedAny(value{}, f, nil, name, depth)
		}
		return r.imported(im, depth+1)
	}
	if found := r.top[key{f.scope, name}]; len(found) > 0 {
		sure := lang == "go" || lang == "php" && f.scope != "php:"
		if !sure { // the whole program shares its names: those of this directory first
			near := slices.DeleteFunc(slices.Clone(found[:min(len(found), 500)]), func(id int32) bool { return path.Dir(r.ix.Symbols[id].File) != f.dir })
			if len(near) > 0 {
				found, sure = near, true
			}
		}
		return value{kind: valueFunc, funcs: found, sure: sure}
	}
	if lang == "php" {
		if found := r.top[key{"php:", name}]; len(found) > 0 && f.scope != "php:" {
			return value{kind: valueFunc, funcs: found}
		}
	}
	if id := r.findClass(file, dotted(name), depth); id >= 0 {
		return value{kind: valueClass, class: id}
	}
	var found value
	for _, i := range r.aliases[file]["*"] {
		if im := &f.Imports[i]; !im.export {
			if owner, ok := strings.CutPrefix(im.Path, "static "); ok {
				if id := r.findClass(file, owner, depth); id >= 0 {
					found = oneOf(found, r.step(value{kind: valueClass, class: id}, name, depth+1))
				}
			} else if im.Target != "" {
				found = oneOf(found, r.offered(value{kind: valueModule, file: r.files[im.Target]}, name, depth+1))
			}
		}
	}
	if found.kind != unknown {
		return found
	}
	if lang == "rust" {
		if name == "crate" {
			if root := r.crateRoot(f); root != "" {
				return value{kind: valueModule, file: r.files[root]}
			}
		}
		if sub := r.submodule(f, name); sub != "" {
			return value{kind: valueModule, file: r.files[sub]}
		}
	}
	if f.complete {
		return value{kind: outside}
	}
	return value{}
}

// inFile returns the functions of a file that are visible under a name at a place: those
// in the innermost function around the place that has some, else those at its top. from is
// where that function starts, -1 for the file.
func (r *resolver) inFile(f *FileInfo, at int32, name string) (found []int32, from int32) {
	var inner int32 = -1 // the function around the ones that were found
	all := r.name[key{family(f.Lang), name}]
	i, _ := slices.BinarySearch(all, f.first)
	for n := i; n < len(all) && all[n] < f.last && n < i+500; n++ {
		s := r.ix.Symbols[all[n]]
		if s.Owner != "" {
			continue
		}
		around := s.parent
		for around >= 0 && !r.ix.Symbols[around].callable() {
			around = r.ix.Symbols[around].parent
		}
		if around >= 0 && (at < r.ix.Symbols[around].from || at >= r.ix.Symbols[around].to) || around < inner {
			continue
		}
		if around > inner {
			found, inner = nil, around
		}
		found = append(found, all[n])
	}
	if inner < 0 {
		return found, -1
	}
	return found, r.ix.Symbols[inner].from
}
