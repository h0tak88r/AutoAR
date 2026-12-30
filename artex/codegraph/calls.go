package codegraph

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

// commonNames are names that the standard library of some language has as well. On a
// value of an unknown type they say nothing about the function that is meant.
var commonNames = words(`get set add put push pop remove delete del clear size length count len find filter map reduce forEach each every some includes
	indexOf contains has keys values items entries sort reverse join split slice splice concat append extend insert update copy clone close open read
	write flush seek print println printf format replace match test exec search trim strip lower upper toLowerCase toUpperCase startsWith endsWith
	startswith endswith toString to_s to_i to_a inspect equals hashCode compareTo next hasNext iterator iter then catch finally apply call bind start
	stop run join wait notify lock unlock send receive recv emit on off once parse stringify encode decode load save dump loads dumps execute commit
	rollback fetch query prepare init reset cancel done err error Error String Close Read Write Get Set Add Done Wait Lock Unlock Run Start Stop Len
	Next Scan Do Send Sum Reset Flush Exec Query Close Name Value Key Type Index first last min max sum any all empty is_empty is_some is_none unwrap
	into from iter collect push_str as_str to_string begin end back front at data create destroy new show render log info warn debug warning getName getId
	setName getValue setValue build of valueOf Equal Parse Append Equals Add Remove Contains Count ToString Select Where First Any All ToList Invoke Dispose
	ok map_err unwrap_or unwrap_or_else and_then write_all read_exact read_to_end floor ceil round abs pow sqrt cmp eq hash fmt rev as_bytes into_iter iter_mut
	unwrap_err or_else is_ok is_err chars bytes lines nth peek take skip zip fold chain cloned copied
	Bytes Addr URL Kind Method Path Header Body Handler Error Err Text Str
	name id type value key status url path body header headers json text params present? blank? nil? include? empty? key? is_a? respond_to?`)

// fits reports whether a function takes this many arguments, -1 for an unknown number.
func fits(s *Symbol, n int) bool {
	switch s.Lang {
	case "javascript", "typescript", "php", "ruby":
		return true
	}
	return n < 0 || !s.callable() || int32(n) >= s.minArgs && (s.maxArgs < 0 || int32(n) <= s.maxArgs)
}

// resolveCalls finds the targets of the calls of file n, as far as there is time.
func resolveCalls(ix *Index, all []*parsed, n int, stop func() bool) []Call {
	r := &resolver{tables: ix.tables}
	f, raw := ix.Files[n], all[n].calls
	calls := make([]Call, 0, len(raw))
	for i := range raw {
		if stop() {
			break
		}
		rc := &raw[i]
		r.work = maxWork
		c := Call{Caller: r.caller(f, rc.at), File: f.Path, Kind: rc.kind, Name: rc.name, Recv: rc.recv, Args: rc.args, Line: f.line(int(rc.at)), Pos: rc.pos}
		found, how := r.targets(int32(n), rc)
		if how == conversion {
			continue
		}
		r.settle(&c, rc, found, how)
		if len(c.Targets) == 0 && (rc.kind == KindRef || rc.bare && (c.Candidates == 0 || how == guessed)) {
			if f.Lang != "ruby" || len(rc.args) == 0 || readGuardName(rc.name).inFront(false) == "" {
				continue // a name like any other, and not a check such as authorize @paper
			}
		}
		calls = append(calls, c)
	}
	plain := len(calls)
	for _, s := range ix.Symbols[f.first:f.last] {
		if s.inline {
			c := Call{Caller: -1, File: f.Path, Kind: KindRef, Name: s.Name, Line: s.Line, Pos: Span{int(s.from), int(s.to)}, Targets: []int{s.ID}, Certainty: Exact}
			if s.parent >= 0 {
				c.Caller = r.caller(f, ix.Symbols[s.ID].from-1)
			}
			calls = append(calls, c)
		}
	}
	if len(calls) > plain {
		slices.SortStableFunc(calls, func(a, b Call) int { return a.Pos.Start - b.Pos.Start })
	}
	return calls
}

func (r *resolver) caller(f *FileInfo, at int32) int {
	n := r.symbolAt(f, at)
	for n >= 0 && !r.ix.Symbols[n].callable() {
		n = r.ix.Symbols[n].parent
	}
	return int(n)
}

// What targets says besides Exact and ByName.
const (
	guessed    = "guessed"    // ByName, and nothing is known but the name itself
	conversion = "conversion" // Go: a type in the place of a function
)

func howSure(sure bool) string {
	if sure {
		return Exact
	}
	return ByName
}

// settle writes the functions that a call can mean into it.
func (r *resolver) settle(c *Call, rc *rawCall, found []int32, how string) {
	if len(found) > 500 || len(found) > 0 && how == guessed && commonNames[rc.name] {
		c.Certainty, c.Candidates = Ambiguous, len(found)
		return
	}
	args := len(rc.args)
	if rc.splat {
		args = -1
	}
	if fit := slices.DeleteFunc(slices.Clone(found), func(id int32) bool { return !fits(r.ix.Symbols[id], args) }); len(fit) > 0 {
		found = fit
	} else {
		how = ByName
	}
	switch {
	case len(found) == 0:
		return
	case len(found) > maxTargets:
		c.Certainty, c.Candidates = Ambiguous, len(found)
		return
	case len(found) == 1 && how == Exact:
		c.Certainty = Exact
	default:
		c.Certainty = ByName
	}
	for _, id := range found {
		c.Targets = append(c.Targets, int(id))
	}
	slices.Sort(c.Targets)
	c.Targets = slices.Compact(c.Targets)
}

// callsParent is the word with which a constructor calls that of the parent class.
var callsParent = map[string]string{"python": "super", "java": "super", "csharp": "base", "javascript": "super", "typescript": "super"}

// targets returns the functions that a call can mean, and how that is known.
func (r *resolver) targets(file int32, rc *rawCall) (found []int32, how string) {
	f := r.ix.Files[file]
	var v value
	expr, at, isClass := rc.expr, rc.at, rc.name == "cls"
	if first := cmp.Or(rc.recv, rc.name); f.Lang == "python" && (strings.HasPrefix(first, "self") || strings.HasPrefix(first, "cls")) {
		first = first[:len(first)-len(strings.TrimLeft(first, "abcdefghijklmnopqrstuvwxyz_"))]
		if own, ok := r.variable(file, rc.at, first); ok && objectWord(f.Lang, first) != "" {
			if own.expr == "this" || own.expr == "this.__class__" || strings.HasSuffix(own.expr, ".__new__()") {
				at = own.from // of the method, which can have a class in it
			} else { // cls = pick()
				expr, isClass = strings.Replace(expr, "this", first, 1), false
			}
		}
	}
	if f.Lang == "rust" && rc.kind == KindRef { // a.b is a field there
		if _, ok := r.variable(file, rc.at, rc.name); ok && rc.recv == "" || rc.recv != "" && !strings.HasSuffix(rc.recv, "::") {
			return nil, ""
		}
	}
	switch {
	case rc.new:
		name := rc.name
		if rc.recv != "" {
			name = strings.TrimSuffix(strings.TrimSuffix(rc.recv, "::"), `\`) + "." + name
		}
		id := int32(-1)
		if name == "self" || name == "static" || name == "this" || name == "base" {
			if id = r.classAt(file, rc.at); id >= 0 && (name == "static" || name == "this") {
				return r.anyConstructor(id)
			}
		} else if id = r.classNear(file, rc.at, dotted(name), true, 0); id < 0 {
			if v := r.lookup(file, rc.at, name, 0); v.kind == valueClass {
				id = v.class
			} else if v.kind == valueFunc && f.Lang != "cpp" { // function Foo() of JavaScript
				return v.funcs, howSure(v.sure)
			}
		}
		if id < 0 {
			return nil, ""
		}
		return r.constructor(id), Exact
	case rc.recv == "" && callsParent[f.Lang] != "" && rc.kind == KindCall && (rc.name == callsParent[f.Lang] || rc.name == "this" || isClass):
		id := r.classAt(file, at)
		if id < 0 {
			return nil, ""
		}
		if isClass {
			return r.anyConstructor(id)
		} else if rc.name == "this" {
			return r.constructor(id), Exact
		}
		if id = r.parent(id); id < 0 {
			return nil, ""
		}
		return r.constructor(id), Exact
	case rc.expr == "" && rc.recv == "":
		if _, ok := r.variable(file, rc.at, rc.name); ok && rc.bare {
			return nil, ""
		}
		v = r.lookup(file, rc.at, rc.name, 0)
		if v.kind == unknown {
			if _, ok := r.variable(file, rc.at, rc.name); ok || rc.kind == KindRef {
				return nil, ""
			}
			return r.plain(f, rc), guessed
		}
	default:
		if v = r.eval(file, at, expr, 0); v.kind == valueFunc && f.Lang == "ruby" {
			v = r.result(v, 0)
		}
		if v.kind != unknown || v.added > 0 {
			typ, split := v.text, v.split
			v = onWrapper(rc.name, typ, f.Masked[max(rc.at-1, 0)] == '.', r.step(v, rc.name, 0))
			v.split = v.split || split
		}
		if v.kind == unknown {
			if rc.kind == KindRef {
				return nil, ""
			}
			return r.byName(f, rc), guessed
		}
	}
	exact := howSure(!v.split)
	switch v.kind {
	case valueFunc:
		v.sure = v.sure && !v.split
		if rc.kind == KindRef && !v.sure && !v.below && f.Lang != "go" {
			return nil, ""
		}
		return v.funcs, howSure(v.sure)
	case valueType:
		if rc.name == "new" && f.Lang == "ruby" {
			return r.constructor(v.class), exact
		}
	case valueClass:
		if f.Lang == "go" {
			return nil, conversion
		}
		if rc.kind == KindCall {
			return r.constructor(v.class), exact
		}
	case valueModule: // a module that is called: what it exports by default
		if v = r.offered(v, "default", 0); v.kind == valueFunc && rc.kind == KindCall {
			return v.funcs, howSure(v.sure)
		}
	}
	return nil, ""
}

// ownMethods are types around another one that have methods with common names as well.
var ownMethods = regexp.MustCompile(`^(&|mut |std::|Arc<|Rc<|Box<)*(Option|Result|RefCell|Cell|Mutex|RwLock|Promise|Task|ValueTask)<`)

// ofPointers are methods of unique_ptr, shared_ptr and weak_ptr.
var ofPointers = words("get release reset swap use_count expired lock owner_before")

// onWrapper takes back what step says of a method that can be, or is, that of the type
// around the type it looked at: p.reset() of a unique_ptr. dot says that no arrow stands
// before the name.
func onWrapper(name, typ string, dot bool, v value) value {
	switch {
	case v.kind != valueFunc:
	case dot && ofPointers[name] && strings.Contains(typ, "_ptr<"):
		return value{kind: outside}
	case commonNames[name] && ownMethods.MatchString(typ), name == "clone" && (strings.Contains(typ, "Arc<") || strings.Contains(typ, "Rc<")):
		v.split = true
	}
	return v
}

func constructorName(c *class) string {
	switch c.lang {
	case "javascript":
		return "constructor"
	case "python":
		return "__init__"
	case "php":
		return "__construct"
	case "ruby":
		return "initialize"
	case "java", "csharp", "c":
		return c.name[strings.LastIndexByte(c.name, '.')+1:]
	}
	return ""
}

// anyConstructor returns that of a class, or of one below it: cls(), new static.
func (r *resolver) anyConstructor(id int32) ([]int32, string) {
	v := r.method(id, constructorName(r.classes[id]), r.constructor(id))
	return v.funcs, howSure(v.sure)
}

// constructor returns the function that makes an object of a class, or the class itself
// when it has none.
func (r *resolver) constructor(id int32) []int32 {
	c := r.classes[id]
	name := constructorName(c)
	if found := c.members[name]; len(found) > 0 {
		return found
	}
	if len(c.syms) == 0 { // function Foo() of JavaScript, with methods in its prototype
		return r.top[key{r.ix.Files[c.file].scope, c.name}]
	}
	if c.lang != "java" && c.lang != "csharp" && c.lang != "c" { // there it is not inherited
		if found := r.member(id, name, false); len(found) > 0 {
			return found
		}
	}
	if c.lang == "ruby" && rubyCore[c.name] { // the tree only adds methods to it
		return nil
	}
	return c.syms[:1]
}

var rubyCore = words("Array Class Date DateTime Dir Exception File Float Hash IO Integer Module Object Proc Range Regexp Set String Struct Symbol Thread Time")

// plain returns the functions of the tree that have the name of a call without a
// receiver, whose file does not say where it comes from.
func (r *resolver) plain(f *FileInfo, rc *rawCall) []int32 {
	found := r.pick(f, "plain", rc.name, func(s *Symbol) bool { return s.Kind == KindFunction || s.Lang == "ruby" })
	return slices.DeleteFunc(slices.Clone(found), func(id int32) bool { s := r.ix.Symbols[id]; return s.local && s.File != f.Path })
}

// byName returns the methods of the tree that have the name of a call whose receiver is
// not known.
func (r *resolver) byName(f *FileInfo, rc *rawCall) []int32 {
	return r.pick(f, "method", rc.name, func(s *Symbol) bool { return s.owner >= 0 })
}

// pick returns the functions with a name that keep accepts. Tests count only for tests.
func (r *resolver) pick(f *FileInfo, what, name string, keep func(*Symbol) bool) []int32 {
	k := wanted{what, family(f.Lang), name, f.Test}
	if found, ok := r.found[k]; ok {
		return found
	}
	var found []int32
	for _, id := range r.name[key{k.lang, name}] {
		if s := r.ix.Symbols[id]; keep(s) && (f.Test || !s.Test) {
			found = append(found, id)
		}
	}
	if r.found == nil {
		r.found = map[wanted][]int32{}
	}
	r.found[k] = found
	return found
}
