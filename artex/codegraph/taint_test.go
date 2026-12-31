package codegraph

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// taintSlice runs a query that has to work.
func taintSlice(t *testing.T, ix *Index, q SliceQuery) SliceResult {
	t.Helper()
	res, err := ix.Slice(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// taintLines shows paths, one line for each step.
func taintLines(paths []SlicePath) []string {
	var out []string
	for _, p := range paths {
		line := fmt.Sprintf("%s: %s to %s", p.Certainty, p.Source, p.Sink)
		if p.Kind != "" {
			line += " " + p.Kind
		}
		if p.Sanitized {
			line += fmt.Sprintf(", %s in line %d", p.Sanitizer.Name, p.Sanitizer.Line)
		}
		out = append(out, line)
		for _, s := range p.Steps {
			line := fmt.Sprintf("%s:%d %s %s", s.File, s.Line, s.What, s.Var)
			if s.Callee != "" {
				line += fmt.Sprintf(" to %s(%s) %s", s.Callee[strings.LastIndexByte(s.Callee, '/')+1:], s.Param, s.Certainty)
			} else if s.Certainty != "" {
				line += " " + s.Certainty
			}
			if s.Argument > 0 {
				line += fmt.Sprintf(" #%d", s.Argument)
			}
			if s.Receiver {
				line += " receiver"
			}
			for _, c := range s.Checks {
				line += fmt.Sprintf(" [%d %s]", c.Line, c.Name)
			}
			out = append(out, line)
		}
	}
	return out
}

func TestSliceSteps(t *testing.T) {
	ix := build(t, `
-- go.mod --
module example.com/app
-- a.go --
package app

import "example.com/app/lib"

type store struct{ name string }

func handle(w Writer, r Request) {
	name := r.FormValue("name")
	if !validName(name) {
		return
	}
	size := r.FormValue("size")
	if size == "" {
		return
	}
	dir, err := lib.Join("x", name)
	if err != nil {
		return
	}
	lib.Run(dir)
}

func (s *store) fill(r Request) {
	s.name = r.FormValue("x")
}

func (s *store) use() {
	if s.name != "" {
		s.name.Exec("x")
	}
}

func input(r Request) string {
	return r.FormValue("y")
}

func top(r Request) {
	Exec("x", input(r))
}
-- lib/b.go --
package lib

func Join(a, b string) (string, error) {
	c := a + "/" + b
	return c, nil
}

func Run(dir string) {
	assert(dir)
	checkDir(dir)
	os.Exec(dir)
}
`)
	res := taintSlice(t, ix, SliceQuery{Sources: []string{"r.FormValue"}, Sinks: []string{"Exec"}})
	compare(t, "paths", taintLines(res.Paths), `
		exact: r.FormValue to Exec
		a.go:34 source r.FormValue
		a.go:34 returned r.FormValue exact
		a.go:38 sink input #2
		exact: r.FormValue to Exec
		a.go:8 source r.FormValue
		a.go:8 assigned name
		a.go:16 passed name to lib.Join(b) exact [9 validName]
		lib/b.go:4 assigned c
		lib/b.go:5 returned c
		a.go:16 assigned dir
		a.go:20 passed dir to lib.Run(dir) exact
		lib/b.go:11 sink dir #1 [9 ] [10 checkDir]
		name: r.FormValue to Exec
		a.go:24 source r.FormValue
		a.go:24 assigned s.name
		a.go:24 field name to app.store.use() name
		a.go:29 sink s.name receiver [28 ]
	`)
	if res.PathsTotal != 3 || res.BlockedTotal != 0 || res.NotEntered != 0 || len(res.Unmatched) != 0 || res.Partial != "" || len(res.Truncated) != 0 || res.Note == "" {
		t.Errorf("counts are wrong: %+v", res)
	}
	if !reflect.DeepEqual(res.Sources, []SliceMatch{{"r.FormValue", 4}}) || !reflect.DeepEqual(res.Sinks, []SliceMatch{{"Exec", 3}}) {
		t.Errorf("places: %v, %v", res.Sources, res.Sinks)
	}
	s := res.Paths[1].Steps[2]
	if s.Function != "example.com/app.handle" || s.Text != `dir, err := lib.Join("x", name)` || s.Checks[0].Text != "if !validName(name) {" || s.Checks[0].File != "a.go" {
		t.Errorf("a step is wrong: %+v", s)
	}
	// input, top, handle, Join, Run, fill and use
	if res.Functions != 7 {
		t.Errorf("%d functions, want 7", res.Functions)
	}
}

func TestSliceBlocked(t *testing.T) {
	ix := build(t, `
-- a.py --
def one():
    a = request.args
    b = html.escape(a)
    run(b)

def two():
    a = request.args
    escape(a)
    run(a)

def three():
    a = request.args
    if on:
        a = html.escape(a)
    run(a)

def four():
    a = request.args
    a = a.escaped
    run(clean_up(a))

def clean_up(a):
    return html.escape(a)
`)
	res := taintSlice(t, ix, SliceQuery{Sources: []string{"request.args"}, Sinks: []string{"run"}, Sanitizers: []string{"escape", "escaped"}})
	compare(t, "paths", taintLines(res.Paths), `
		exact: request.args to run
		a.py:7 source request.args
		a.py:7 assigned a
		a.py:9 sink a #1 [8 escape]
		exact: request.args to run
		a.py:12 source request.args
		a.py:12 assigned a
		a.py:15 sink a #1 [14 escape]
	`)
	compare(t, "blocked paths", taintLines(res.Blocked), `
		exact: request.args to run, escape in line 3
		a.py:2 source request.args
		a.py:2 assigned a
		a.py:3 assigned b
		a.py:4 sink b #1
		exact: request.args to run, escape in line 14
		a.py:12 source request.args
		a.py:12 assigned a
		a.py:14 assigned a
		a.py:15 sink a #1
		exact: request.args to run, escaped in line 19
		a.py:18 source request.args
		a.py:18 assigned a
		a.py:19 assigned a
		a.py:20 passed a to clean_up(a) exact
		a.py:23 returned a [23 escape]
		a.py:20 sink clean_up #1
	`)
	if res.PathsTotal != 2 || res.BlockedTotal != 3 {
		t.Errorf("%d paths and %d blocked", res.PathsTotal, res.BlockedTotal)
	}
}

func TestSliceChecks(t *testing.T) {
	ix := build(t, `
-- a.js --
function f(req, other) {
  const a = req.body
  if (isValid(other)) { log(a) }
  if (a.length > 5) {
    throw new Error('x')
  }
  if (a.b) log('x')
  while (a.c) { log('x') }
  if (a !== 'x') {
    allow(a), quote(a), checkIt(a), verify(a), escapeIt(a), sanitizeIt(a)
    run(a)
  }
  permitted(a)
}
function g(req) {
  const o = req.body
  if (o.size > 5) return
  if (o.name === '') return
  const n = o.name
  assert(n !== '')
  run(n)
}
-- b.rb --
def f
  a = params[:a]
  return if a.empty?
  raise 'x' unless a =~ /x/
  system a
end
-- C.java --
class C {
    void f(Request req) {
        String a = req.body;
        for (String p : list) {
            if (a.equals(p)) continue;
            run(a);
        }
    }
}
`)
	res := taintSlice(t, ix, SliceQuery{Sources: []string{"req.body", "params"}, Sinks: []string{"run", "system"}})
	compare(t, "paths", taintLines(res.Paths), `
		exact: req.body to run
		C.java:3 source req.body
		C.java:3 assigned a
		C.java:6 sink a #1 [5 ]
		exact: req.body to run
		a.js:2 source req.body
		a.js:2 assigned a
		a.js:11 sink a #1 [4 ] [9 ] [10 allow] [10 quote] [10 checkIt]
		exact: params to system rce
		b.rb:2 source params
		b.rb:2 assigned a
		b.rb:5 sink a [3 ] [4 ]
		exact: req.body to run
		a.js:16 source req.body
		a.js:16 assigned o
		a.js:19 assigned n [18 ]
		a.js:21 sink n #1 [20 ]
	`)
	compare(t, "truncated", res.Truncated, "only the first 5 checks in front of a step are shown")
}

// A call that can enter up to three functions is followed into each, as a guess.
func TestSliceCertainty(t *testing.T) {
	text := "-- a.py --\ndef f(x):\n    x.deliver(get())\n"
	for i := range 4 {
		text += fmt.Sprintf("class A%[1]d:\n    def deliver(self, a):\n        run(a, %[1]d)\n", i)
		res := taintSlice(t, build(t, text), SliceQuery{Sources: []string{"get"}, Sinks: []string{"run"}})
		if want := (i + 1) % 4; res.PathsTotal != want {
			t.Errorf("%d targets: %d paths", i+1, res.PathsTotal)
		}
		for _, p := range res.Paths {
			if p.Certainty != ByName || p.Steps[1].Certainty != ByName || p.Steps[1].What != StepPassed {
				t.Errorf("%d targets: %+v", i+1, p)
			}
		}
	}
}

func TestSliceKnownSinks(t *testing.T) {
	ix := build(t, `
-- a.py --
import os, subprocess

def f():
    a = request.args["a"]
    b = eval(a); subprocess.call("ls " + a, shell=True)
    os.system("ls")
    c = "x"
    cursor.execute("SELECT * FROM t WHERE a = " + c)
    cursor.execute("SELECT * FROM t WHERE a = " + a)
    password = "not-a-real-password-1"
    if os.system(a) != 0:
        b()
    if a == "x" and not os.system("ls"):
        b()
-- a.go --
package a

func f(r *http.Request) {
	a := r.FormValue("a")
	b := ""
	db.QueryRow("SELECT * FROM t WHERE a = " + a).Scan(&b)
	exec.Command("sh", "-c", b)
}
-- b.php --
<?php
shell_exec("ls " . $_GET['a']);
shell_exec("ls " . $b);
-- a_test.py --
def test_f():
    os.system(request.args["a"])
`)
	res := taintSlice(t, ix, SliceQuery{Sources: []string{"request.args", "$_GET", "r.FormValue"}})
	var got []string
	for _, p := range res.Paths {
		last := p.Steps[len(p.Steps)-1]
		got = append(got, fmt.Sprintf("%s:%d %s %s", last.File, last.Line, p.Kind, p.Sink))
	}
	slices.Sort(got)
	compare(t, "sinks", got, `
		a.go:6 sqli (known dangerous calls)
		a.py:11 rce (known dangerous calls)
		a.py:5 rce (known dangerous calls)
		a.py:5 rce (known dangerous calls)
		a.py:9 sqli (known dangerous calls)
		b.php:2 rce (known dangerous calls)
	`)
	if !reflect.DeepEqual(res.Sinks, []SliceMatch{{taintKnownSinks, 11}}) {
		t.Errorf("sinks: %v", res.Sinks)
	}
	res = taintSlice(t, build(t, "-- a.py --\na = request.args\n"), SliceQuery{Sources: []string{"request.args"}})
	if len(res.Paths) != 0 || !slices.Equal(res.Unmatched, []string{taintKnownSinks}) {
		t.Errorf("a project without sinks: %+v", res)
	}
}

// A sink that the worker names gets the first kind that is known for its line.
func TestSliceKindOfNamedSink(t *testing.T) {
	ix := build(t, `
-- a.py --
def f():
    a = request.args["a"]
    requests.get(a); os.system(a)
`)
	res := taintSlice(t, ix, SliceQuery{Sources: []string{"request.args"}, Sinks: []string{"os.system"}})
	if len(res.Paths) != 1 || res.Paths[0].Kind != "rce" {
		t.Errorf("%+v", res.Paths)
	}
}

func TestSlicePatterns(t *testing.T) {
	ix := build(t, `
-- a.php --
<?php
function f($a) { exec($a); shell_exec($a); $b->exec($a); $GLOBALS['x']; \exec($a); }
-- a.go --
package x

func exec(r Request) {
	a := r . Form . Get("exec(")
	x.Run(a, "exec(") // exec(a)
	myexec(a, r.FormGet, r.form.Get, xr.Form.Get)
	s := m["key"].Name
}
-- a.cpp --
void f() { std::system(a->b); std :: system(a.b); *p = 1; }
-- a.js --
function outer() { function inner(b) { return b }; inner(1) }
`)
	for _, c := range []struct {
		pattern string
		places  int
	}{
		{"exec", 3}, {"exec(", 3}, {" exec() ", 3}, {"b.exec", 1}, {"$b->exec", 1}, {"$a", 4}, {"a", 9},
		{"r.Form.Get", 1}, {"Form.Get", 2}, {"Get", 3}, {"form.Get", 1}, {"m[].Name", 0},
		{"std::system", 2}, {"a->b", 2}, {"a.b", 2}, {"system", 2}, {"Exec", 0}, {"shell", 0},
		{"re:exec", 5}, {"re:^exec", 1}, {`re:\bx\.Run\(a,.*exec`, 1}, {`re:"key"`, 1}, {`re:m\["key"\]`, 1}, {"re:(?i)EXEC\\(\\$a\\)", 4},
		{"re:exec\\(a\\)$", 0}, {`re:Get\("exec\("\)`, 1}, {`re:\b`, 0}, {"re:key", 0}, {`re:key"\]`, 0}, {"inner", 1},
	} {
		// A sink has the same places as a source.
		res := taintSlice(t, ix, SliceQuery{Sources: []string{c.pattern}, Sinks: []string{c.pattern}, Sanitizers: []string{c.pattern}})
		for _, m := range [][]SliceMatch{res.Sources, res.Sinks, res.Sanitizers} {
			if len(m) != 1 || m[0].Places != c.places || m[0].Pattern != c.pattern {
				t.Errorf("%q: %v, want %d places", c.pattern, m, c.places)
			}
		}
		if want := c.places == 0; want != slices.Equal(res.Unmatched, []string{c.pattern}) {
			t.Errorf("%q: unmatched %q", c.pattern, res.Unmatched)
		}
	}
}

func TestSliceErrors(t *testing.T) {
	ix := build(t, "-- a.py --\nrun(get())\n")
	many := slices.Repeat([]string{"get"}, 21)
	for _, c := range []struct {
		q    SliceQuery
		want string
	}{
		{SliceQuery{}, "sources is empty"},
		{SliceQuery{Sinks: []string{"run"}}, "sources is empty"},
		{SliceQuery{Sources: many}, "sources: 21 patterns, at most 20"},
		{SliceQuery{Sources: []string{"get"}, Sinks: many}, "sinks: 21 patterns"},
		{SliceQuery{Sources: []string{"get"}, Sanitizers: many}, "sanitizers: 21 patterns"},
		{SliceQuery{Sources: []string{strings.Repeat("a", 201)}}, "201 bytes, at most 200"},
		{SliceQuery{Sources: []string{""}}, "holds no name"},
		{SliceQuery{Sources: []string{"get"}, Sinks: []string{"()"}}, "holds no name"},
		{SliceQuery{Sources: []string{"re:"}}, "is empty"},
		{SliceQuery{Sources: []string{"re: "}}, "is empty"},
		{SliceQuery{Sources: []string{"re:(a"}}, "no regular expression"},
		{SliceQuery{Sources: []string{"re:.*"}}, "fits everywhere"},
		{SliceQuery{Sources: []string{`get("a")`}}, "has a quote"},
	} {
		if _, err := ix.Slice(t.Context(), c.q); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%.80v: %v, want %q", c.q, err, c.want)
		}
	}
	res := taintSlice(t, ix, SliceQuery{Sources: append(many[:19:19], strings.Repeat("a", 200)), Sinks: []string{"run"}})
	if len(res.Paths) != 1 || len(res.Sources) != 20 || len(res.Unmatched) != 1 {
		t.Errorf("20 patterns: %+v", res)
	}
}

// taintSyntax writes small programs: a function with its parameters, and what stands
// around all of them.
var taintSyntax = map[string]struct{ file, begin, end, open, param, shut, declare, name, semi, first, other, loop, close string }{
	"go":         {"a.go", "package a\n", "", "func %s(%s) string {\n", "%s string", "}\n", "%s := %s\n", "%s", "\n", "if on() {\n", "} else {\n", "for on() {\n", "}\n"},
	"python":     {"a.py", "", "", "def %s(%s):\n", "%s", "\n", "%s = %s\n", "%s", "\n", "if on():\n", "else:\n", "while on():\n", ""},
	"javascript": {"a.js", "", "", "function %s(%s) {\n", "%s", "}\n", "let %s = %s\n", "%s", "\n", "if (on()) {\n", "} else {\n", "while (on()) {\n", "}\n"},
	"typescript": {"a.ts", "", "", "function %s(%s): string {\n", "%s: string", "}\n", "let %s: string = %s\n", "%s", ";\n", "if (on()) {\n", "} else {\n", "while (on()) {\n", "}\n"},
	"java":       {"A.java", "class A {\n", "}\n", "static String %s(%s) {\n", "String %s", "}\n", "String %s = %s;\n", "%s", ";\n", "if (on()) {\n", "} else {\n", "while (on()) {\n", "}\n"},
	"csharp":     {"A.cs", "class A {\n", "}\n", "static string %s(%s) {\n", "string %s", "}\n", "string %s = %s;\n", "%s", ";\n", "if (on()) {\n", "} else {\n", "while (on()) {\n", "}\n"},
	"php":        {"a.php", "<?php\n", "", "function %s(%s) {\n", "$%s", "}\n", "$%s = %s;\n", "$%s", ";\n", "if (on()) {\n", "} else {\n", "while (on()) {\n", "}\n"},
	"c":          {"a.c", "", "", "char *%s(%s) {\n", "char *%s", "}\n", "char *%s = %s;\n", "%s", ";\n", "if (on()) {\n", "} else {\n", "while (on()) {\n", "}\n"},
	"cpp":        {"a.cpp", "", "", "std::string %s(%s) {\n", "std::string %s", "}\n", "std::string %s = %s;\n", "%s", ";\n", "if (on()) {\n", "} else {\n", "while (on()) {\n", "}\n"},
	"rust":       {"a.rs", "", "", "fn %s(%s) -> String {\n", "%s: &str", "}\n", "let mut %s = %s;\n", "%s", ";\n", "if on() {\n", "} else {\n", "while on() {\n", "}\n"},
	"ruby":       {"a.rb", "", "", "def %s(%s)\n", "%s", "end\n", "%s = %s\n", "%s", "\n", "if on()\n", "else\n", "while on()\n", "end\n"},
}

// TestSliceDepth goes three calls down with an argument, and up with a result.
func TestSliceDepth(t *testing.T) {
	for lang, l := range taintSyntax {
		var b strings.Builder
		b.WriteString(l.begin)
		fn := func(name, param, body string) {
			if param != "" {
				param = fmt.Sprintf(l.param, param)
			}
			fmt.Fprintf(&b, l.open, name, param)
			b.WriteString("  " + body + l.semi + l.shut)
		}
		a := fmt.Sprintf(l.name, "a")
		fn("d0", "", "d1(source())")
		fn("d1", "a", "d2("+a+")")
		fn("d2", "a", "d3("+a+")")
		fn("d3", "a", "sink("+a+")")
		fn("u0", "", "sink(u1())")
		fn("u1", "", "return u2()")
		fn("u2", "", "return u3()")
		fn("u3", "", "return source()")
		b.WriteString(l.end)
		ix := Build(t.Context(), &Source{Files: []File{{l.file, b.String()}}}, Limits{})
		for depth, want := range map[int]int{0: 2, 1: 0, 2: 0, 3: 2, 4: 2, 5: 2, 99: 2} {
			res := taintSlice(t, ix, SliceQuery{Sources: []string{"source"}, Sinks: []string{"sink"}, MaxDepth: depth})
			if len(res.Paths) != want || (res.NotEntered > 0) != (want == 0) {
				t.Errorf("%s, depth %d: %d paths, %d calls not entered\n%s", lang, depth, len(res.Paths), res.NotEntered, strings.Join(taintLines(res.Paths), "\n"))
			}
		}
	}
	deep := "-- a.py --\ndef f0():\n    f1(source())\n"
	for i := 1; i < 7; i++ {
		deep += fmt.Sprintf("def f%d(a):\n    f%d(a)\n", i, i+1)
	}
	res := taintSlice(t, build(t, deep+"def f7(a):\n    sink(a)\n"), SliceQuery{Sources: []string{"source"}, Sinks: []string{"sink"}, MaxDepth: 99})
	if len(res.Paths) != 0 || res.NotEntered == 0 {
		t.Errorf("seven calls deep: %+v", res)
	}
}

// taintProgram is a random program that is written in every language, and a second
// reading of it that says what the slicer has to find.
type taintProgram struct {
	r     *rand.Rand
	funcs []taintFunc
	sinks int
}

type taintFunc struct {
	params int
	body   []taintOp
	result int
}

type taintOp struct {
	what       string // set, add, short, sink, call, if, while, leave
	to, a, b   int    // variables. a and b can be -1 for a text and -2 for the source
	callee     int
	body, rest []taintOp
}

const taintVars = 4

func (p *taintProgram) value() int { return max(p.r.IntN(taintVars+3)-3, -3) }

func (p *taintProgram) ops(depth, fn int) []taintOp {
	var out []taintOp
	for range 1 + p.r.IntN(5) {
		op := taintOp{to: p.r.IntN(taintVars), a: p.value(), b: p.value()}
		switch n := p.r.IntN(12); {
		case n < 4:
			op.what = []string{"set", "set", "add", "short"}[n]
		case n < 7:
			op.what = "sink"
			op.callee = p.sinks
			p.sinks++
		case n < 9 && fn > 0:
			op.what = "call"
			op.callee = p.r.IntN(fn)
		case n < 11 && depth < 2:
			op.what = "if"
			op.body = p.ops(depth+1, fn)
			if p.r.IntN(3) == 0 {
				op.body = append(op.body, taintOp{what: "leave", a: p.value()})
			}
			if p.r.IntN(2) == 0 {
				op.rest = p.ops(depth+1, fn)
			}
		case depth < 2:
			op.what = "while"
			op.body = p.ops(depth+1, fn)
		default:
			op.what = "set"
		}
		out = append(out, op)
	}
	return out
}

// taintWrite writes the program in a language. Each sink has a name of its own.
func (p *taintProgram) write(lang string) string {
	l := taintSyntax[lang]
	var b strings.Builder
	value := func(v int) string {
		switch {
		case v == -2:
			return "source()"
		case v < 0:
			return `"k"`
		}
		return fmt.Sprintf(l.name, fmt.Sprintf("v%d", v))
	}
	plus := map[bool]string{true: " . ", false: " + "}[lang == "php"]
	var ops func(in string, ops []taintOp)
	ops = func(in string, list []taintOp) {
		shut := in + l.close
		if l.close == "" {
			shut = ""
		}
		for _, op := range list {
			b.WriteString(in)
			switch op.what {
			case "set":
				b.WriteString(value(op.to) + " = " + value(op.a))
				if op.b >= -2 {
					b.WriteString(plus + value(op.b))
				}
				b.WriteString(l.semi)
			case "add":
				b.WriteString(value(op.to) + strings.TrimRight(plus, " ") + "= " + value(op.a) + l.semi)
			case "short":
				set := value(op.to) + " = " + value(op.a)
				switch lang {
				case "python":
					b.WriteString("if on(): " + set + l.semi)
				case "ruby":
					b.WriteString(set + " if on()" + l.semi)
				case "go", "rust":
					b.WriteString("if on() { " + set + " }" + l.semi)
				default:
					b.WriteString("if (on()) " + set + l.semi)
				}
			case "leave":
				b.WriteString("return " + value(op.a) + l.semi)
			case "sink":
				fmt.Fprintf(&b, "sink%d(%s, %s)%s", op.callee, value(op.a), value(op.b), l.semi)
			case "call":
				fmt.Fprintf(&b, "%s = f%d(%s)%s", value(op.to), op.callee, strings.Join([]string{value(op.a), value(op.b)}[:p.funcs[op.callee].params], ", "), l.semi)
			case "if":
				b.WriteString(l.first)
				ops(in+"  ", op.body)
				if op.rest != nil {
					b.WriteString(in + l.other)
					ops(in+"  ", op.rest)
				}
				b.WriteString(shut)
			case "while":
				b.WriteString(l.loop)
				ops(in+"  ", op.body)
				b.WriteString(shut)
			}
		}
	}
	b.WriteString(l.begin)
	for i, f := range p.funcs {
		var params []string
		for n := range f.params {
			params = append(params, fmt.Sprintf(l.param, fmt.Sprintf("v%d", n)))
		}
		fmt.Fprintf(&b, l.open, fmt.Sprintf("f%d", i), strings.Join(params, ", "))
		for n := f.params; n < taintVars; n++ {
			fmt.Fprintf(&b, "  "+l.declare, fmt.Sprintf("v%d", n), `"k"`)
		}
		ops("  ", f.body)
		b.WriteString("  return " + value(f.result) + l.semi + l.shut)
	}
	b.WriteString(l.end)
	return b.String()
}

// run follows the values through a function and notes the sinks that they reach.
func (p *taintProgram) run(fn int, args []bool, reached map[int]bool) bool {
	f := p.funcs[fn]
	var vars [taintVars]bool
	copy(vars[:], args)
	result := false
	var ops func(list []taintOp, vars [taintVars]bool) [taintVars]bool
	ops = func(list []taintOp, vars [taintVars]bool) [taintVars]bool {
		join := func(a, b [taintVars]bool) [taintVars]bool {
			for i := range a {
				a[i] = a[i] || b[i]
			}
			return a
		}
		for _, op := range list {
			has := func(v int) bool { return v == -2 || v >= 0 && vars[v] }
			switch op.what {
			case "set":
				vars[op.to] = has(op.a) || has(op.b)
			case "add", "short":
				vars[op.to] = vars[op.to] || has(op.a)
			case "leave":
				result = result || has(op.a)
				vars = [taintVars]bool{}
			case "sink":
				if has(op.a) || has(op.b) {
					reached[op.callee] = true
				}
			case "call":
				vars[op.to] = p.run(op.callee, []bool{has(op.a), has(op.b)}[:p.funcs[op.callee].params], reached)
			case "if":
				vars = join(ops(op.body, vars), ops(op.rest, vars))
			case "while":
				for range taintVars + 1 {
					vars = join(vars, ops(op.body, vars))
				}
			}
		}
		return vars
	}
	vars = ops(f.body, vars)
	return result || f.result == -2 || f.result >= 0 && vars[f.result]
}

// TestSlicePrograms compares the slicer with a second reading of random programs.
func TestSlicePrograms(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 11))
	count := 300
	if slowdown > 1 {
		count = 12
	}
	found, clean := 0, 0
	for n := range count {
		p := &taintProgram{r: r}
		for i := range 4 {
			p.funcs = append(p.funcs, taintFunc{params: r.IntN(3), body: p.ops(0, i), result: r.IntN(taintVars+2) - 2})
		}
		want := map[int]bool{}
		for i, f := range p.funcs { // each function can be the first
			p.run(i, make([]bool, f.params), want)
		}
		for lang, l := range taintSyntax {
			text := p.write(lang)
			ix := Build(t.Context(), &Source{Files: []File{{l.file, text}}}, Limits{})
			res := taintSlice(t, ix, SliceQuery{Sources: []string{"source"}, Sinks: []string{`re:\bsink\d+\(`}, MaxDepth: 5, Limit: 50})
			sl := map[int]bool{}
			for _, p := range res.Paths {
				s := p.Steps[len(p.Steps)-1]
				var i int
				if _, err := fmt.Sscanf(strings.TrimSpace(s.Text), "sink%d(", &i); err != nil {
					t.Fatalf("%q: %v", s.Text, err)
				}
				sl[i] = true
			}
			if res.PathsTotal > 50 {
				continue
			}
			if !reflect.DeepEqual(sl, want) {
				t.Fatalf("program %d, %s: got %v, want %v\n%s", n, lang, sl, want, text)
			}
			found += len(want)
			clean += p.sinks - len(want)
		}
	}
	if least := 10 * count / 3; found < least || clean < least {
		t.Errorf("%d sinks with a path and %d without are too few", found, clean)
	}
}

func TestSliceLimits(t *testing.T) {
	text := "-- a.py --\n"
	for i := range 70 {
		text += fmt.Sprintf("def f%d():\n    run(get())\n    run(clean(get()))\n", i)
	}
	ix := build(t, text)
	q := SliceQuery{Sources: []string{"get"}, Sinks: []string{"run"}, Sanitizers: []string{"clean"}}
	for limit, want := range map[int]int{0: 20, -1: 20, 5: 5, 50: 50, 1000: 50} {
		q.Limit = limit
		res := taintSlice(t, ix, q)
		if len(res.Paths) != want || res.PathsTotal != 70 || len(res.Blocked) != 10 || res.BlockedTotal != 70 {
			t.Errorf("limit %d: %d of %d, %d of %d blocked", limit, len(res.Paths), res.PathsTotal, len(res.Blocked), res.BlockedTotal)
		}
		compare(t, "truncated", res.Truncated, fmt.Sprintf("10 of 70 blocked paths are shown\n%d of 70 paths are shown", want))
	}

	// A long way is cut in the middle, and says so.
	text = "-- a.py --\ndef f():\n    a0 = get()\n"
	for i := range 100 {
		text += fmt.Sprintf("    a%d = a%d\n", i+1, i)
	}
	res := taintSlice(t, build(t, text+"    run(a100)\n"), q)
	if p := res.Paths[0]; len(p.Steps) != 40 || p.StepsCut != 63 || p.Steps[19].Var != "a18" || p.Steps[20].Var != "a82" || p.Steps[39].What != StepSink {
		t.Errorf("a long path: %d steps, %d cut, %+v", len(p.Steps), p.StepsCut, p.Steps[18:22])
	}

	// A name with too many sources.
	text = "-- a.py --\ndef f():\n    a = []\n"
	for range 20 {
		text += "    a.append(get())\n"
	}
	if res := taintSlice(t, build(t, text+"    run(a)\n"), q); res.PathsTotal != maxTaintFacts || len(res.Truncated) == 0 {
		t.Errorf("many sources: %d paths, %q", res.PathsTotal, res.Truncated)
	}

	// A field that too many methods use.
	for methods, want := range map[int]int{maxTaintUsers - 1: 1, maxTaintUsers: 0} {
		text = "-- a.py --\nclass A:\n    def f(self):\n        self.a = get()\n    def g(self):\n        run(self.a)\n"
		for i := range methods - 1 {
			text += fmt.Sprintf("    def m%d(self):\n        b(self.a)\n", i)
		}
		if res := taintSlice(t, build(t, text), q); res.PathsTotal != want || len(res.Truncated) != 1-want {
			t.Errorf("a field in %d methods: %d paths, %q", methods+1, res.PathsTotal, res.Truncated)
		}
	}

	// A function that is too long.
	text = "-- a.py --\ndef f():\n    a = get()\n    run(a)\n" + strings.Repeat("    b()\n", maxTaintStatements) + "    run(a)\n"
	if res := taintSlice(t, build(t, text), q); res.PathsTotal != 1 || len(res.Truncated) != 1 || !strings.Contains(res.Truncated[0], "a.py: f") {
		t.Errorf("a long function: %d paths, %q", res.PathsTotal, res.Truncated)
	}

	// Nothing is found, but not everything was searched.
	text = "-- a.py --\ndef f():\n" + strings.Repeat("    b()\n", maxTaintStatements) + "    run(get())\n"
	res = taintSlice(t, build(t, text+strings.ReplaceAll(text, "a.py", "b.py")[1:]), SliceQuery{Sources: []string{"re:get"}, Sinks: []string{"re:run"}})
	compare(t, "nothing found", res.Truncated, "only the first statements of 2 long functions are read, as in a.py: f")

	// Rounds of a loop, and of a function that is called for each element.
	for n, want := range map[int]string{4: "", 30: "a loop was left before it was settled"} {
		body := "run(a0); "
		for i := range n {
			body += fmt.Sprintf("a%d = a%d; ", i, i+1)
		}
		body += fmt.Sprintf("a%d = get(); ", n)
		for _, loop := range []string{"while (b) { %s}", "b.forEach(() => { %s})"} {
			res := taintSlice(t, build(t, "-- a.js --\nfunction f() { "+fmt.Sprintf(loop, body)+" }\n"), q)
			if strings.Join(res.Truncated, "") != want || res.PathsTotal == 0 && want == "" {
				t.Errorf("%s with %d names: %d paths, %q", loop, n, res.PathsTotal, res.Truncated)
			}
		}
	}

	// Functions in variables that call each other.
	for n, want := range map[int]string{maxTaintHolds: "", maxTaintHolds + 1: "functions in variables that call each other are followed for 50 calls"} {
		text = "-- a.py --\ndef f():\n"
		for i := range n - 1 {
			text += fmt.Sprintf("    g%d = lambda x: g%d(x)\n", i, i+1)
		}
		text += fmt.Sprintf("    g%d = lambda x: run(x)\n    g0(get())\n    run(get())\n", n-1)
		res := taintSlice(t, build(t, text), q)
		if paths := map[bool]int{true: 2, false: 1}[want == ""]; strings.Join(res.Truncated, "") != want || res.PathsTotal != paths {
			t.Errorf("%d functions in variables: %d paths, %q", n, res.PathsTotal, res.Truncated)
		}
	}
	text = "-- a.py --\ndef f():\n"
	for i := range maxTaintHolds + 1 {
		text += fmt.Sprintf("    g%[1]d = lambda x: run(x)\n    g%[1]d(get())\n", i)
	}
	if res := taintSlice(t, build(t, text), q); res.PathsTotal != maxTaintHolds+1 || strings.Contains(strings.Join(res.Truncated, ""), "variables") {
		t.Errorf("functions in variables one after the other: %d paths, %q", res.PathsTotal, res.Truncated)
	}

	// Calls that max_depth keeps closed: up to the callers, and into the methods that use a field.
	up := "-- a.py --\ndef f():\n    return get()\ndef g():\n    return f()\ndef h():\n    run(g())\n"
	field := "-- a.py --\nclass A:\n    def set(self, a):\n        self.a = a\n    def use(self):\n        run(self.a)\ndef f(o: A):\n    o.set(get())\n"
	for _, text := range []string{up, field} {
		for depth, want := range map[int]int{1: 0, 2: 1} {
			q.MaxDepth = depth
			if res := taintSlice(t, build(t, text), q); res.PathsTotal != want || res.NotEntered != 1-want {
				t.Errorf("depth %d: %d paths, %d calls not entered\n%s", depth, res.PathsTotal, res.NotEntered, text)
			}
		}
	}

	// A secret in a line is not shown, and a long line is clipped.
	text = "-- a.py --\ndef f():\n    run(get(), password=\"not-a-real-password-1\")\n    run(get(), " + strings.Repeat("b, ", 5000) + ")\n"
	res = taintSlice(t, build(t, text), q)
	if len(res.Paths) != 2 {
		t.Fatalf("%d paths", len(res.Paths))
	}
	for _, p := range res.Paths {
		for _, s := range p.Steps {
			if strings.Contains(s.Text, "not-a-real-password-1") || len(s.Text) > 200 || s.Text == "" {
				t.Errorf("the text of a step: %q", s.Text)
			}
		}
	}
}

// All patterns together have a limit of places. A few of too many paths would be no answer.
func TestSliceTooMany(t *testing.T) {
	var files []File
	lines := maxTaintStatements
	if slowdown > 1 {
		lines /= 10
	}
	line := "f(" + strings.Repeat("a, ", 8*maxTaintStatements/lines-1) + "a)\n"
	for i := range 5 { // 200,000 times a, and 25,000 times f
		files = append(files, File{fmt.Sprintf("d/m%d.js", i), strings.Repeat(line, lines)})
	}
	long := "re:a" + strings.Repeat("|not_in_the_answer", 10)
	built := map[string]*Index{}
	var ix *Index
	for _, c := range []struct {
		q     SliceQuery
		more  string
		wrong string
	}{
		{q: SliceQuery{Sources: []string{"a"}, Sinks: []string{"nothing"}}},
		{q: SliceQuery{Sources: []string{"a"}, Sinks: []string{"nothing"}}, more: "g(a)\n", wrong: `sources: the patterns have more than 200000 places, most of them "a": give a narrower one`},
		{q: SliceQuery{Sources: []string{"b"}, Sinks: []string{"f", "re:a"}}, wrong: `sinks: the patterns have more than 200000 places, most of them "re:a": give a narrower one`},
		{q: SliceQuery{Sources: []string{"f"}, Sinks: []string{"nothing"}, Sanitizers: []string{"f", long}}, wrong: "sanitizers: the patterns have more than 200000 places, most of them \"re:a|not_in"},
	} {
		if slowdown > 1 && c.more == "" { // the same places without an index of their own
			c.more, c.q.Under = "g(a)\n", "d"
		}
		if built[c.more] == nil {
			built[c.more] = Build(t.Context(), &Source{Files: append(files[:5:5], File{"n.js", c.more})}, Limits{})
		}
		ix = built[c.more]
		res, err := ix.Slice(t.Context(), c.q)
		switch {
		case c.wrong == "":
			if err != nil || res.Sources[0].Places != maxTaintPlaces || res.Partial != "" {
				t.Errorf("%.60v: %v, %v, %q", c.q, err, res.Sources, res.Partial)
			}
		case err == nil || !strings.HasPrefix(err.Error(), c.wrong) || len(err.Error()) > 200:
			t.Errorf("%.60v: %v, want %s", c.q, err, c.wrong)
		}
	}
	// One file does not keep more either.
	sl := &taintSlicer{ix: ix, ctx: t.Context(), files: map[string]*taintFile{}, units: map[int]*taintUnit{}, notes: map[string]bool{}}
	patterns, err := newTaintPatterns("sources", []string{"re:a"})
	if err != nil {
		t.Fatal(err)
	}
	u := newTaintFile(ix, ix.Files[0]).outerUnits(sl)[0]
	if hits := u.search(sl, &patterns[0], 0, 7); len(hits) != 7 || len(u.search(sl, &patterns[0], 0, maxTaintPlaces)) != 40000 {
		t.Errorf("%d places of 7", len(hits))
	}
	// The search has a limit of its own.
	sl.searched = maxTaintSearch
	if _, err := sl.findPlaces([taintRoles][]taintPattern{patterns, patterns, nil}, ""); err != nil || !strings.HasPrefix(sl.partial, "work limit") {
		t.Errorf("a search that is too long: %v, %q", err, sl.partial)
	}
}

// A long statement is searched in pieces, so that the end of the time is seen.
func TestSliceLongStatement(t *testing.T) {
	const cut = "in a long statement only the short matches of a re: pattern are found"
	q := func(pattern string) SliceQuery {
		return SliceQuery{Sources: []string{pattern}, Sinks: []string{"run"}}
	}
	// Each place is found once, wherever a piece ends.
	name := strings.Repeat("a", 160)
	var text strings.Builder
	count := 990
	if slowdown > 1 {
		count /= 2
	}
	for i := range count {
		fmt.Fprintf(&text, "%s%d + b%d, ", name, i, i)
	}
	for _, size := range []int{1, 60} { // the bigger expression gets smaller pieces
		pattern := fmt.Sprintf("re:a+\\d+ \\+ b\\d{1,%d}", size)
		res := taintSlice(t, build(t, "-- a.js --\nrun("+text.String()[:3000]+")\n"), q(pattern))
		if res.Sources[0].Places != 17 || slices.Contains(res.Truncated, cut) {
			t.Errorf("a short statement: %v, %q", res.Sources, res.Truncated)
		}
		res = taintSlice(t, build(t, "-- a.js --\nrun("+text.String()+")\n"), q(pattern))
		if res.Sources[0].Places != count || !slices.Contains(res.Truncated, cut) {
			t.Errorf("a long statement: %v, %q", res.Sources, res.Truncated)
		}
	}
	ix := build(t, "-- a.js --\nrun("+text.String()+")\n")
	for i := 376; i < 386; i++ { // around the end of the first piece
		if slowdown > 1 && i%3 > 0 {
			continue
		}
		pattern := fmt.Sprintf("re:a+%[1]d \\+ b%[1]d,|a+%[2]d \\+ b%[2]d,", i, i+1)
		if res := taintSlice(t, ix, q(pattern)); res.Sources[0].Places != 2 {
			t.Errorf("%s: %v", pattern, res.Sources)
		}
	}
	// What goes over more than a piece is not found, and the answer says so.
	ix = build(t, "-- a.js --\nrun(get(\""+strings.Repeat("abcd ", hostileSize/5)+"\", get()), src())\n")
	for pattern, want := range map[string]int{`re:get\(`: 2, `re:src`: 1, `re:run.*src`: 0} {
		if res := taintSlice(t, ix, q(pattern)); res.Sources[0].Places != want || !slices.Contains(res.Truncated, cut) {
			t.Errorf("%s: %v, %q", pattern, res.Sources, res.Truncated)
		}
	}
	// Nested repeats cost the most.
	var hard []string
	for i := range maxTaintPatterns {
		hard = append(hard, fmt.Sprintf("re:(.{0,30}){0,%d}ZQ", 30-i))
	}
	const limit = 200 * time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), limit)
	defer cancel()
	start := time.Now()
	res, err := ix.Slice(ctx, SliceQuery{Sources: hard, Sinks: hard, Sanitizers: hard})
	if took := time.Since(start); took > limit+time.Second*slowdown {
		t.Errorf("a limit of %v took %v", limit, took)
	}
	if err != nil || !strings.HasPrefix(res.Partial, "time") || len(res.Unmatched) != 0 {
		t.Errorf("%v, %q, unmatched %q", err, res.Partial, res.Unmatched)
	}
}

// A module or a class holds nothing: what one of its functions is given is not in the next.
func TestSliceModules(t *testing.T) {
	for name, text := range map[string]string{
		"a.go":   "package a\nimport (\n\"io\"\n\"os\"\n)\nfunc f(w io.Writer) {\n a := get()\n os.WriteFile(p, a)\n os.run(p)\n append(q, a)\n run(q)\n io.Copy(w, a)\n run(w) // HIT\n}\n",
		"a.java": "class A {\n void f() {\n  String a = get();\n  Files.write(p, a);\n  Files.run(p);\n  CACHE.put(a);\n  Lists.addAll(q, a);\n  run(q); // HIT\n }\n void g() {\n  Files.run(p);\n  run(CACHE); // HIT\n }\n}\n",
		"a.cs":   "using System;\nclass A {\n List<string> Items { get; set; }\n void f() {\n  var a = get();\n  File.WriteAllText(p, a);\n  File.run(p);\n  Items.Add(a);\n }\n void g() {\n  File.run(p);\n  run(Items); // HIT\n }\n}\n",
		"a.cpp":  "void A::f() {\n auto a = get();\n Log::write(a);\n Log::run(q);\n std::copy(b, a);\n run(b); // HIT\n Lines.push_back(a);\n run(Lines); // HIT\n}\nvoid A::g() {\n Log::run(q);\n}\n",
		"a.py":   "import json\nfrom b import items\ndef f():\n    a = get()\n    json.write(a)\n    json.run(q)\n    Log.write(a)\n    Log.run(q)\n    items.append(a)\n    run(items) # HIT\n",
		"a.js":   "const fs = require('fs')\nfunction f() {\n  const a = get()\n  fs.writeFile('x', a)\n  fs.run(q)\n  Object.assign(b, a)\n  Object.run(q)\n  run(b) // HIT\n}\n",
		"a.rs":   "fn f() {\n let a = get();\n fs::write(p, a);\n fs::run(p);\n v.push(a);\n run(v); // HIT\n}\n",
		"a.rb":   "def f\n  a = get()\n  File.write(p, a)\n  File.run(p)\n  LIST.push(a)\n  run(LIST) # HIT\nend\n",
		"a.php":  "<?php\nfunction f() {\n $a = get();\n Log::write($a);\n Log::run($q);\n array_push($b, $a);\n run($b); // HIT\n}\n",
		"a.c":    "void f() {\n char *a = get();\n list_append(l, a);\n run(l); // HIT\n}\n",
	} {
		ix := Build(t.Context(), &Source{Files: []File{{name, text}}}, Limits{})
		got := map[int]bool{}
		for _, p := range taintSlice(t, ix, SliceQuery{Sources: []string{"get"}, Sinks: []string{"re:\\brun\\("}}).Paths {
			got[p.Steps[len(p.Steps)-1].Line] = true
		}
		for i, line := range strings.Split(text, "\n") {
			if got[i+1] != strings.Contains(line, "HIT") {
				t.Errorf("%s:%d %s: a path is %v", name, i+1, line, got[i+1])
			}
		}
	}
}

// taintStops is a context that ends when it was asked a number of times.
type taintStops struct {
	context.Context
	left int
}

func (c *taintStops) Err() error {
	if c.left--; c.left < 0 {
		return context.DeadlineExceeded
	}
	return nil
}

// taintPanics is a context that panics when it is asked for the third time: in the search
// of a regular expression, or else when the first functions are run.
type taintPanics struct {
	context.Context
	calls *atomic.Int32
}

func (c *taintPanics) Err() error {
	if c.calls.Add(1) == 3 {
		panic("a mistake")
	}
	return nil
}

func TestSliceStops(t *testing.T) {
	text := "-- a.py --\n"
	for i := range 500 {
		text += fmt.Sprintf("def f%d():\n    a = get()\n    b = a\n    run(b)\n", i)
	}
	ix := build(t, text)
	q := SliceQuery{Sources: []string{"get"}, Sinks: []string{"run"}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	res, err := ix.Slice(ctx, q)
	if err != nil || !strings.HasPrefix(res.Partial, "time") || len(res.Paths) != 0 || res.Paths == nil {
		t.Errorf("an ended context: %v, %+v", err, res)
	}
	res, err = ix.Slice(&taintStops{t.Context(), 4}, q)
	if err != nil || !strings.HasPrefix(res.Partial, "time") || res.PathsTotal == 0 || res.PathsTotal == 500 {
		t.Errorf("a context that ends: %v, %q, %d paths", err, res.Partial, res.PathsTotal)
	}
	if res = taintSlice(t, ix, q); res.Partial != "" || res.PathsTotal != 500 {
		t.Errorf("without an end: %q, %d paths", res.Partial, res.PathsTotal)
	}
	// A mistake in the slicer costs the answer and nothing else.
	for _, q := range []SliceQuery{q, {Sources: []string{"re:get"}, Sinks: []string{"run"}}} {
		res, err = ix.Slice(&taintPanics{t.Context(), new(atomic.Int32)}, q)
		if err != nil || !strings.HasPrefix(res.Partial, "failed") {
			t.Errorf("a mistake: %v, %q", err, res.Partial)
		}
	}
	sl := &taintSlicer{ctx: t.Context(), work: maxTaintWork}
	if sl.tick(0) || !sl.tick(1) || !strings.HasPrefix(sl.partial, "work limit") {
		t.Errorf("the work limit: %q", sl.partial)
	}
}

func TestSliceUnder(t *testing.T) {
	ix := build(t, `
-- api/a.py --
from lib.b import send, fetch

def f():
    send(get())

def h():
    run(fetch())
-- lib/b.py --
def send(a):
    run(a)

def fetch():
    return get()
-- tests/test_a.py --
from lib.b import fetch

def test_f():
    run(get())
    run(fetch())
`)
	for under, want := range map[string]string{
		"":              "api/a.py:4 lib/b.py:2, lib/b.py:5 api/a.py:7",
		"api/":          "api/a.py:4 lib/b.py:2",
		"./api":         "api/a.py:4 lib/b.py:2",
		"lib/":          "lib/b.py:5 api/a.py:7",
		"tests/":        "tests/test_a.py:4 tests/test_a.py:4",
		"no/such/place": "",
	} {
		res := taintSlice(t, ix, SliceQuery{Sources: []string{"get"}, Sinks: []string{"run"}, Under: under})
		var got []string
		for _, p := range res.Paths {
			a, b := p.Steps[0], p.Steps[len(p.Steps)-1]
			got = append(got, fmt.Sprintf("%s:%d %s:%d", a.File, a.Line, b.File, b.Line))
		}
		slices.Sort(got)
		if strings.Join(got, ", ") != want {
			t.Errorf("under %q: %q, want %q", under, got, want)
		}
	}
}

func TestSliceDeterministic(t *testing.T) {
	text := strings.ReplaceAll(allFixtures(), "\n-- a", "\n-- x/a")
	for lang, part := range taintMarked {
		text += strings.ReplaceAll(part, "\n-- ", "\n-- "+lang+"/")
	}
	q := SliceQuery{Sources: []string{"src.get", "re:param|query"}, Sinks: []string{"run", "re:exec|open"}, Sanitizers: []string{"scrub"}, Limit: 50, MaxDepth: 5}
	var first string
	for range 4 {
		data, err := json.Marshal(taintSlice(t, build(t, text), q))
		if err != nil {
			t.Fatal(err)
		}
		if first == "" {
			first = string(data)
			if len(first) < 10000 {
				t.Fatalf("too small: %s", first)
			}
		}
		if string(data) != first {
			t.Fatal("two runs differ")
		}
	}
}

// TestSliceAnySource cuts and mixes files. Nothing may crash, and each step has to stand
// where it says.
func TestSliceAnySource(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 5))
	count := 1500
	if slowdown > 1 {
		count = 250
	}
	langs := make([]string, 0, len(taintMarked))
	for lang := range taintMarked {
		langs = append(langs, lang)
	}
	slices.Sort(langs)
	const marks = "(){}[];:'\"`,.=|&<>\n\r\t\xff#"
	paths := 0
	for range count {
		lang := langs[r.IntN(len(langs))]
		text := []string{taintMarked[lang], taintMore[lang], taintScopes[lang], taintDecides[lang], cmp.Or(taintCalled[lang], taintMore[lang])}[r.IntN(5)]
		for range 1 + r.IntN(6) {
			a, b := r.IntN(len(text)), r.IntN(len(text))
			switch a, b := min(a, b), max(a, b); r.IntN(5) {
			case 0:
				text = text[:a] + text[min(len(text), a+r.IntN(40)):]
			case 1:
				text = text[:b] + text[a:min(b, a+200)] + text[b:]
			case 2:
				text = text[:a] + marks[r.IntN(len(marks)):][:1] + text[a:]
			case 3:
				text = strings.ReplaceAll(text, "\n", "\r\n")
			case 4:
				text = text[:b]
			}
			if len(text) == 0 {
				text = " "
			}
		}
		ix := build(t, text)
		res := taintSlice(t, ix, SliceQuery{Sources: []string{"get", "re:src.get\\("}, Sinks: []string{"run", "re:run"}, Sanitizers: []string{"scrub"}, Limit: 50, MaxDepth: 5})
		if res.Partial != "" {
			t.Fatalf("partial: %s\n%s", res.Partial, text)
		}
		for _, p := range slices.Concat(res.Paths, res.Blocked) {
			paths++
			if len(p.Steps) < 2 && p.StepsCut == 0 {
				t.Fatalf("a path of %d steps", len(p.Steps))
			}
			for _, s := range p.Steps {
				f := ix.File(s.File)
				if f == nil || s.Line < 1 || s.Line > len(f.lines) || s.What == "" || s.What == taintStart {
					t.Fatalf("a step is wrong: %+v\n%s", s, text)
				}
			}
		}
	}
	if paths < count {
		t.Errorf("only %d paths", paths)
	}
}

// taintHostile returns files that are made to take long.
func taintHostile(size int) map[string]string {
	repeat := func(s string) string { return strings.Repeat(s, size/len(s)) }
	many := func(format string, n int) string {
		var b strings.Builder
		for i := 0; i < n && b.Len() < size; i++ {
			fmt.Fprintf(&b, format, i, i+1)
		}
		return b.String()
	}
	return map[string]string{
		"one line":     repeat("run(a);"),
		"nested calls": "a = get(); " + strings.Repeat("run(", size/10) + "a" + strings.Repeat(")", size/10),
		"open":         "a = get(); " + repeat("run("),
		"braces":       "a = get(); " + repeat("{ "),
		"chain":        "a = get()" + repeat(".b(a)"),
		"path":         "a = get(); " + repeat("a.b."),
		"index":        "a = get(); a" + repeat("[a") + repeat("]"),
		"equals":       "a = get(); " + repeat("a = b = "),
		"targets":      "a = get(); " + repeat("a, ") + " = a",
		"variables":    "a0 = get();\n" + many("a%[2]d = a%[1]d;\n", size),
		"long path":    "a = get();\n" + many("b%[1]d = a; a = b%[1]d;\n", 2400) + strings.Repeat("run(a);\n", 90),
		"sum":          "x = get()" + repeat(" + a.b"),
		"loops":        "a = get();\n" + repeat("while (a) { a = b; b = a; run(a);\n"),
		"loops 2":      many("for (a%d in b) { b = get(); run(b);\n", 150),
		"ifs":          "a = get();\n" + repeat("if (a) { a = b; } else "),
		"ifs 2":        "a = get();\n" + repeat("if (a) a = b;\n"),
		"cases":        "switch (a) {\n" + repeat("case 1: a = get(); run(a);\n"),
		"arrows":       "a = get(); " + repeat("a.map(b => "),
		"lambdas":      "a = get(); " + repeat("lambda a: "),
		"closures":     "a = get(); " + repeat("f(a, function (b) { run(b); "),
		"bars":         "a = get(); " + repeat("a.each { |a| "),
		"do":           "a = get()\n" + repeat("a.each do |a|\n"),
		"doubling":     "function f0(a) { run(a); return a; }\n" + many("function f%[2]d(a) { f%[1]d(a); f%[1]d(a); return f%[1]d(a) + f%[1]d(a); }\n", size) + "f9(get());",
		"recursion":    "function f(a, b) { f(b, a); g(a); return f(a, get()); }\nfunction g(a) { f(a, a); run(a); return a; }\n",
		"callers":      "function f(a) { return get(); }\n" + many("function g%d(a) { run(f(%d)); }\n", size),
		"fields":       "class A {\n" + many("m%[1]d() { this.f%[1]d = get(); run(this.f%[2]d); }\n", size) + "}",
		"one field":    "class A {\n" + many("m%d() { this.f = this.f + get(); run(this.f); }\n", size) + "}",
		"sources":      "function f() {\n" + repeat("a = a + get(); run(a);\n") + "}",
		"names":        "function f() {\n" + many("a%d = get(); ", size) + "\n" + many("run(a%d); ", size) + "\n}",
		"quotes":       "a = get(); " + repeat("'"),
		"heredoc":      "a = get(); " + repeat("<<A "),
		"patterns":     "let {" + repeat("a: {") + " = get();",
		"not text":     repeat("get\xff(\x00"),
	}
}

func TestSliceHostile(t *testing.T) {
	size := hostileSize / 4
	if slowdown > 1 {
		size /= 4 // 33 texts in 11 languages are a lot for a -race build
	}
	texts := taintHostile(size)
	for i, ext := range []string{"go", "py", "ts", "js", "java", "cs", "php", "rb", "rs", "c", "cpp"} {
		t.Run(ext, func(t *testing.T) {
			for n, what := range slices.Sorted(maps.Keys(texts)) {
				if slowdown > 1 && n%11 != i { // each text in one language
					continue
				}
				text := texts[what]
				switch ext {
				case "go":
					text = "package a\nfunc f() {\n" + text
				case "php":
					text = "<?php\n" + text
				}
				ix := Build(t.Context(), &Source{Files: []File{{"a." + ext, text}}}, Limits{})
				start := time.Now()
				res := taintSlice(t, ix, SliceQuery{Sources: []string{"get", "re:g.*t"}, Sinks: []string{"run", "re:r.n"}, MaxDepth: 5})
				if took := time.Since(start); took > 4*time.Second*slowdown {
					t.Errorf("%s took %v", what, took)
				}
				if data, err := json.Marshal(res); err != nil || len(data) > 1<<20 {
					t.Errorf("%s: %d bytes, %v", what, len(data), err)
				}
			}
		})
	}
}
