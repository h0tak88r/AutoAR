package codegraph

import (
	"fmt"
	"strings"
	"testing"
)

// Cases that a reader or the search for the target got wrong once, or easily could.
func TestDetails(t *testing.T) {
	for _, c := range []struct{ name, files, symbols, edges string }{
		{"js class behind a member named default", `
-- a.js --
var _x = require("./b");
class A extends _x.default {
  one(a) { (0, _x.two)(a); this.three(this); }
  three(b) {}
}
export default { run(a) { a(); } };
-- b.js --
exports.two = function (a, b) {};
`, `
a.js:2-5 class A
a.js:3-3 method A.one(a)
a.js:4-4 method A.three(b)
a.js:6-6 function run(a)
b.js:1-1 function two(a, b)
`, `
a.js:1 (file) -> require?
a.js:3 A.one -> two exact
a.js:3 A.one -> A.three exact
a.js:6 run -> a?
`},
		{"js names of wrapped functions and patterns", `
-- a.tsx --
type Props = { onDone: (x: string) => void; run(): void };
const save = useCallback(async (x) => { store(x); }, []);
const total = items.map((i) => i.price), rows = pick((i) => i.price);
const Panel = memo(function Panel({ a = "secret", b: { c }, ...rest }: Props) { return save(a); });
function store([first, second = 2]) {}
`, `
a.tsx:2-2 function save(x)
a.tsx:4-4 function Panel({a, b: { c }, ...rest})
a.tsx:5-5 function store([first, second])
`, `
a.tsx:2 save -> useCallback?
a.tsx:2 save -> store exact
a.tsx:3 (file) -> items.map?
a.tsx:3 (file) -> pick?
a.tsx:4 Panel -> memo?
a.tsx:4 Panel -> save exact
`},
		{"js names that are taken elsewhere", `
-- a.ts --
import { find } from "library";
import { gone } from "./b";
import * as b from "./b";
export function go(list: any, find2: any) {
  find(1);
  gone();
  b.gone();
  list.find(1);
  list.special(1);
  find2(1);
}
-- b.ts --
export { deep as moved } from "./c";
export * from "./c";
-- c.ts --
export function deep() {}
export function find(a) {}
export class Row { find() {} special() {} }
-- d.ts --
import { moved, deep } from "./b";
moved();
deep();
`, `
a.ts:4-11 function go(list, find2)
c.ts:1-1 function deep()
c.ts:2-2 function find(a)
c.ts:3-3 class Row
c.ts:3-3 method Row.find()
c.ts:3-3 method Row.special()
`, `
a.ts:5 go -> find?
a.ts:6 go -> gone?
a.ts:7 go -> b.gone?
a.ts:8 go -> list.find? ambiguous 1
a.ts:9 go -> Row.special name
a.ts:10 go -> find2?
d.ts:2 (file) -> deep exact
d.ts:3 (file) -> deep exact
`},
		{"c prototypes in extern C", `
-- a.h --
#ifdef __cplusplus
extern "C" {
#endif
int f(int);
char *strange(char *, int);
static inline int g(int a) { return f(a); }
#ifdef __cplusplus
}
#endif
-- a.c --
#include "a.h"
int f(int a) { return a; }
-- b.c --
static int f(int a) { return 2; }
int h(void) { return f(1); }
`, `
a.c:2-2 function f(a)
a.h:6-6 function g(a)
b.c:1-1 function f(a)
b.c:2-2 function h()
`, `
a.h:6 g -> f exact
b.c:2 h -> f exact
`},
		{"c braces that do not match", `
-- a.c --
int one(void)
{
#ifdef A
	if (a()) {
#endif
	b();
}

int two(void)
{
	one();
}
#ifdef A
}
#endif
int three(void) { two(); }
`, `
a.c:1-7 function one()
a.c:9-12 function two()
a.c:16-16 function three()
`, `
a.c:4 one -> a?
a.c:6 one -> b?
a.c:11 two -> one exact
a.c:16 three -> two exact
`},
		{"branches of the preprocessor that both open a brace", `
-- a.cpp --
namespace n {
    int one() {
#ifdef A
        if (a()) {
#else
        if (b()) {
#endif
            c();
        }
        return 1;
    }
    int two() { return one(); }
}
`, `
a.cpp:1-13 module n
a.cpp:2-11 function n.one()
a.cpp:12-12 function n.two()
`, `
a.cpp:4 n.one -> a?
a.cpp:6 n.one -> b?
a.cpp:8 n.one -> c?
a.cpp:12 n.two -> n.one exact
`},
		{"ruby constants, attributes and bare names", `
-- a.rb --
module Outer
  class Item
    attr_reader :size
    def initialize(a) end
    def size; 1; end
    def check(size)
      size
      Item.new(1)
      String.new("a")
      other = size
      other
    end
    def other
      got = call_other
      got
    end
    def call_other; other; end
  end
end
class String
  def shout; end
end
-- b.rb --
def make; Item.new(2); end
`, `
a.rb:1-19 module Outer
a.rb:2-18 class Outer.Item
a.rb:4-4 method Outer.Item.initialize(a)
a.rb:5-5 method Outer.Item.size()
a.rb:6-12 method Outer.Item.check(size)
a.rb:13-16 method Outer.Item.other()
a.rb:17-17 method Outer.Item.call_other()
a.rb:20-22 class String
a.rb:21-21 method String.shout()
b.rb:1-1 function make()
`, `
a.rb:8 Outer.Item.check -> Outer.Item.initialize exact
a.rb:9 Outer.Item.check -> String.new?
a.rb:14 Outer.Item.other -> Outer.Item.call_other exact
a.rb:17 Outer.Item.call_other -> Outer.Item.other exact
b.rb:1 make -> Item.new?
`},
		{"rust patterns, fields and an impl elsewhere", `
-- src/lib.rs --
mod shape;
pub struct Big { count: u32 }
pub struct Pair(u32, u32);
fn count() {}
fn x() {}
fn go(b: Big, o: Option<u32>) {
    take(count);
    take(b.count);
    if let Some(x) = o { take(x); }
    let f = |count| take(count);
    b.grow();
}
fn take<T>(t: T) {}
fn more(b: Big, p: Option<(u32, u32)>) {
    match p { Some((count, x)) => {} None => {} }
    let (count, x) = b.both();
    for (x, y) in b.all() { b.each(count, Shape); }
    match b { Big { x } => { take(x); } }
}
pub fn Shape() {}
-- src/shape.rs --
use crate::Big;
impl Big { pub fn grow(&self) {} }
`, `
src/lib.rs:2-2 struct Big
src/lib.rs:3-3 struct Pair
src/lib.rs:4-4 function count()
src/lib.rs:5-5 function x()
src/lib.rs:6-12 function go(b, o)
src/lib.rs:13-13 function take(t)
src/lib.rs:14-19 function more(b, p)
src/lib.rs:20-20 function Shape()
src/shape.rs:2-2 method Big.grow()
`, `
src/lib.rs:7 go -> take exact
src/lib.rs:7 go ~> count exact
src/lib.rs:8 go -> take exact
src/lib.rs:9 go -> take exact
src/lib.rs:10 go -> take exact
src/lib.rs:11 go -> Big.grow exact
src/lib.rs:16 more -> b.both?
src/lib.rs:17 more -> b.all?
src/lib.rs:17 more -> b.each?
src/lib.rs:18 more -> take exact
`},
		{"python shadows, decorators and nested classes", `
-- a.py --
from b import *
import c as d

def outer(helper, items):
    helper(1)
    for step in items:
        step()
    def step2(): pass
    step2()
    return [run for run in items]

def helper(x): pass
def run(): pass

class A:
    class B:
        def go(self): self.stop(); A.make()
        def stop(self): pass
    @classmethod
    def make(cls): return cls()
    @property
    def size(self): return shared(self)

def both(): d.shared(1); d.gone()
-- b.py --
def shared(x): pass
-- c.py --
def shared(x): pass
`, `
a.py:4-10 function outer(helper, items)
a.py:8-8 function step2()
a.py:12-12 function helper(x)
a.py:13-13 function run()
a.py:15-22 class A
a.py:16-18 class A.B
a.py:17-17 method A.B.go()
a.py:18-18 method A.B.stop()
a.py:19/20-20 method A.make()
a.py:21/22-22 method A.size()
a.py:24-24 function both()
b.py:1-1 function shared(x)
c.py:1-1 function shared(x)
`, `
a.py:5 outer -> helper?
a.py:7 outer -> step?
a.py:9 outer -> step2 exact
a.py:17 A.B.go -> A.B.stop exact
a.py:17 A.B.go -> A.make exact
a.py:20 A.make -> A exact
a.py:22 A.size -> shared exact
a.py:24 both -> shared exact
a.py:24 both -> d.gone?
`},
		{"java overloads, interfaces and a name of two packages", `
-- a/A.java --
package a;
import b.Tool;
class A {
  interface Shape { double area(); }
  class Sq implements Shape { public double area() { return 1; } }
  class Ci implements Shape { public double area() { return 2; } }
  double all(Shape s, Sq q, Unknown u) { u.special(1); u.each(x -> { x.special(1); x.get(); }); return s.area() + q.area() + Tool.of(1); }
  void special(int a) {}
  Object get() { return null; }
}
-- b/Tool.java --
package b;
public class Tool { public static double of(int a) { return a; } static double of(int a, int b) { return a; } }
-- c/Tool.java --
package c;
public class Tool { public static double of(int a) { return a; } }
`, `
a/A.java:3-10 class A
a/A.java:4-4 interface A.Shape
a/A.java:5-5 class A.Sq
a/A.java:5-5 method A.Sq.area()
a/A.java:6-6 class A.Ci
a/A.java:6-6 method A.Ci.area()
a/A.java:7-7 method A.all(s, q, u)
a/A.java:8-8 method A.special(a)
a/A.java:9-9 method A.get()
b/Tool.java:2-2 class Tool
b/Tool.java:2-2 method Tool.of(a)
b/Tool.java:2-2 method Tool.of(a, b)
c/Tool.java:2-2 class Tool
c/Tool.java:2-2 method Tool.of(a)
`, `
a/A.java:7 A.all -> u.special?
a/A.java:7 A.all -> u.each?
a/A.java:7 A.all -> A.special name
a/A.java:7 A.all -> x.get? ambiguous 1
a/A.java:7 A.all -> A.Sq.area | A.Ci.area name
a/A.java:7 A.all -> A.Sq.area exact
a/A.java:7 A.all -> Tool.of exact
`},
		{"go types that hide, alias and several results", `
-- go.mod --
module m
-- a.go --
package m

type A struct{}

func (A) one() {}
func (A) two() {}

type B struct{}

func (B) one() {}

type C A
type D = A

func pair() (A, B)   { return A{}, B{} }
func takes(a A, b B) {}
func use(x any, c C, d D) {
	a, b := pair()
	a.two()
	b.one()
	takes(pair())
	switch v := x.(type) {
	case A:
		v.one()
	case B:
		v.one()
	}
	c.two()
	d.two()
}
func hidden() {
	type B struct{ one func() }
	var b B
	b.one()
}
`, `
a.go:3-3 struct m.A
a.go:5-5 method m.A.one()
a.go:6-6 method m.A.two()
a.go:8-8 struct m.B
a.go:10-10 method m.B.one()
a.go:12-12 class m.C
a.go:13-13 class m.D
a.go:15-15 function m.pair()
a.go:16-16 function m.takes(a, b)
a.go:17-30 function m.use(x, c, d)
a.go:31-35 function m.hidden()
`, `
a.go:18 m.use -> m.pair exact
a.go:19 m.use -> m.A.two exact
a.go:20 m.use -> m.B.one exact
a.go:21 m.use -> m.takes exact
a.go:21 m.use -> m.pair exact
a.go:24 m.use -> m.A.one exact
a.go:26 m.use -> m.B.one exact
a.go:28 m.use -> c.two?
a.go:29 m.use -> m.A.two exact
a.go:34 m.hidden -> m.A.one | m.B.one name
`},
		{"python values that change and inner functions", `
-- a.py --
class A:
    def work(self): pass
    @staticmethod
    def build(name): pass
class B:
    def work(self): pass
class H:
    def __init__(self):
        self.x = A()
        self.y = None
        self.y = B()
    def other(self):
        self.x = B()
    def go(self):
        self.x.work()
        self.y.work()
        v = A()
        v.work()
        w = A()
        w = B()
        w.work()
def helper(): pass
def f():
    def helper(): pass
    helper()
`, `
a.py:1-4 class A
a.py:2-2 method A.work()
a.py:3/4-4 method A.build(name)
a.py:5-6 class B
a.py:6-6 method B.work()
a.py:7-21 class H
a.py:8-11 method H.__init__()
a.py:12-13 method H.other()
a.py:14-21 method H.go()
a.py:22-22 function helper()
a.py:23-25 function f()
a.py:24-24 function helper()
`, `
a.py:9 H.__init__ -> A exact
a.py:11 H.__init__ -> B exact
a.py:13 H.other -> B exact
a.py:15 H.go -> A.work | B.work name
a.py:16 H.go -> B.work exact
a.py:17 H.go -> A exact
a.py:18 H.go -> A.work exact
a.py:19 H.go -> A exact
a.py:20 H.go -> B exact
a.py:21 H.go -> A.work | B.work name
a.py:25 f -> helper exact
`},
		{"modules by an alias and above, nested classes of one name", `
-- web/src/a.ts --
import { load } from "@/lib/b";
import { gone } from "@/lib/c";
export function f(): { a: string; b: { c: number } } { load(); gone(); return { a: "", b: { c: 1 } }; }
-- web/src/lib/b.ts --
export const load = () => 1;
-- src/lib.rs --
mod deep;
fn take(a: u32) {}
-- src/deep.rs --
use super::take;
fn d() { take(1); super::take(2); }
-- J.java --
class A { static class X { static void work() {} } }
class B { static class X { static void work() {} } }
class C { void f() { X.work(); A.X.work(); } }
`, `
J.java:1-1 class A
J.java:1-1 class A.X
J.java:1-1 method A.X.work()
J.java:2-2 class B
J.java:2-2 class B.X
J.java:2-2 method B.X.work()
J.java:3-3 class C
J.java:3-3 method C.f()
src/deep.rs:2-2 function d()
src/lib.rs:2-2 function take(a)
web/src/a.ts:3-3 function f()
web/src/lib/b.ts:1-1 function load()
`, `
J.java:3 C.f -> X.work?
J.java:3 C.f -> A.X.work exact
src/deep.rs:2 d -> take exact
src/deep.rs:2 d -> take exact
web/src/a.ts:3 f -> load exact
web/src/a.ts:3 f -> gone?
`},
	} {
		t.Run(c.name, func(t *testing.T) {
			ix := build(t, c.files)
			compare(t, "symbols", symbolLines(ix), c.symbols)
			compare(t, "edges", edgeLines(ix), c.edges)
		})
	}
}

func TestCertainty(t *testing.T) {
	var b strings.Builder
	for i := range 9 {
		fmt.Fprintf(&b, "-- d%d.py --\nclass C%d:\n    def nine(self): pass\n", i, i)
		if i < 8 {
			b.WriteString("    def eight(self): pass\n")
		}
	}
	b.WriteString(`-- app.py --
def go(x):
    x.eight()
    x.nine()
    x.get()
    only_in_tests()
    C1().nine()
    x.tried()
class D:
    def get(self): pass
-- tests/t.py --
def only_in_tests(): pass
def more(): only_in_tests()
class T:
    def tried(self): pass
-- a.c --
int go(void) { return only() + both(); }
-- b.c --
static int only(void) { return 1; }
int both(void) { return only(); }
-- c.js --
nine();
`)
	compare(t, "edges", edgeLines(build(t, b.String())), `
a.c:1 go -> only?
a.c:1 go -> both exact
app.py:2 go -> C0.eight | C1.eight | C2.eight | C3.eight | C4.eight | C5.eight | C6.eight | C7.eight name
app.py:3 go -> x.nine? ambiguous 9
app.py:4 go -> x.get? ambiguous 1
app.py:5 go -> only_in_tests?
app.py:6 go -> C1?
app.py:6 go -> ...nine?
app.py:7 go -> x.tried?
b.c:2 both -> only exact
c.js:1 (file) -> nine?
tests/t.py:2 more -> only_in_tests exact
`)
}
