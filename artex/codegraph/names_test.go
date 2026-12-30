package codegraph

import (
	"context"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// targetLines shows the calls of each line as "file:line name=target", with ~ for targets
// that go by the name, ? for none and & in front of a reference.
func targetLines(ix *Index) []string {
	var out []string
	last := ""
	for i := range ix.Calls {
		c := &ix.Calls[i]
		what := c.Name
		if c.Kind == KindRef {
			what = "&" + what
		}
		switch c.Certainty {
		case "":
			what += "?"
		case Exact:
			what += "="
		case Ambiguous:
			what += fmt.Sprint("~", c.Candidates)
		default:
			what += "~"
		}
		for n, id := range c.Targets {
			s := ix.Symbols[id]
			if n > 0 {
				what += "|"
			}
			what += s.Qualified() + "@"
			if s.File != c.File {
				what += s.File + ":"
			}
			what += fmt.Sprint(s.Line)
		}
		if at := fmt.Sprintf("%s:%d", c.File, c.Line); at != last {
			out, last = append(out, at), at
		}
		out[len(out)-1] += " " + what
	}
	return out
}

var targetCases = []struct{ name, files, want string }{
	// A name that a pattern, a parameter or a loop binds hides the function of that name where it holds.
	{"names of JavaScript", `
-- api.ts --
export function load(x) {}
export function helper(x) {}
export default function other() {}
-- a.ts --
import { load, helper } from "./api";
import def from "./api";
function a1({ helper, load }) { helper(1); load(2); }
function a2({ load: helper }) { helper(1); load(2); }
function a3({ a: { load }, b: [helper] }) { helper(1); load(2); }
function a4({ load = helper }) { load(1); helper(2); }
function a5({ ...load }) { load(1); helper(1); }
function a6([load, , helper = 1]) { load(1); helper(1); }
function a7() { const { load } = useStore(); load(1); helper(1); }
function a8() { const { data: load, x: { helper } } = q(); load(1); helper(1); }
function a9() { const [load, helper] = q(); load(1); helper(1); }
function b1() { const a = 1, load = q(); load(1); helper(1); }
function b2() { let a, load; load(1); helper(1); }
function b3(xs) { for (const { load } of xs) load(1); load(2); }
function b4(xs) { for (const [helper, load] of xs) { load(1); helper(1); } load(2); }
function b5() { try { q(); } catch ({ load }) { load(1); } load(2); }
function b6(xs) { xs.map(({ load }) => load(1)); load(2); }
function b7(xs) { xs.map(([load]) => { load(1); }); load(2); }
function b8() { let load; ({ load } = q()); load(1); }
function b9() { const { load: z } = q(); load(1); z(2); }
class P { run = ({ load }) => load(1); go({ load }) { load(1); helper(1); } }
function c3(x) { if (x) { let load = q(); load(1); } load(2); }
function c4(x) { if (x) { var load = q(); } load(2); }
function c5() { let h = () => 1; h(1); let k = () => 1; ({ k } = q()); k(1); let m = () => 1; [m] = q(); m(1); }
function c6(xs) { let h = () => 1; for ([h] of xs) h(1); const { f = () => 1, g: z = helper } = q(); f(1); z(1); }
function c1(o) { use({ load: 1 }); load(1); f([load]); const x = { helper }; helper(1); }
function c2() { def(1); const { default: def2 } = q(); def2(1); }
-- r.js --
function load() {}
function k1() { const { load } = require("./u"); load(1); }
function k2() { const { save: load } = require("./u"); load(1); }
function k3() { const u = require("./u"); u.load(1); }
async function k4() { const { load } = await import("./u.js"); load(1); }
function k5() { const { load, gone } = require("./u"), save = require("./u").save; load(1); gone(1); save(1); }
class V { m() {} }
-- u.js --
exports.load = function () {};
exports.save = function () {};
`, `
a.ts:3 helper? load?
a.ts:4 helper? load=load@api.ts:1
a.ts:5 helper? load?
a.ts:6 &helper=helper@api.ts:2 load? helper=helper@api.ts:2
a.ts:7 load? helper=helper@api.ts:2
a.ts:8 load? helper?
a.ts:9 useStore? load? helper=helper@api.ts:2
a.ts:10 q? load? helper?
a.ts:11 q? load? helper?
a.ts:12 q? load? helper=helper@api.ts:2
a.ts:13 load? helper=helper@api.ts:2
a.ts:14 load? load=load@api.ts:1
a.ts:15 load? helper? load=load@api.ts:1
a.ts:16 q? load? load=load@api.ts:1
a.ts:17 map? load? load=load@api.ts:1
a.ts:18 map? load? load=load@api.ts:1
a.ts:19 q? load?
a.ts:20 q? load=load@api.ts:1 z?
a.ts:21 load? load? helper=helper@api.ts:2
a.ts:22 q? load? load=load@api.ts:1
a.ts:23 q? load?
a.ts:24 h=h@24 q? k? q? m?
a.ts:25 h? q? f? z?
a.ts:26 use? load=load@api.ts:1 f? &load=load@api.ts:1 &helper=helper@api.ts:2 helper=helper@api.ts:2
a.ts:27 def=other@api.ts:3 q? def2?
r.js:2 require? load=load@u.js:1
r.js:3 require? load=save@u.js:2
r.js:4 require? load=load@u.js:1
r.js:5 import? load=load@u.js:1
r.js:6 require? require? load=load@u.js:1 gone? save?
`},
	{"names in classes, switches and requires", `
-- u.js --
exports.load = function () {};
exports.save = function () {};
exports.K = class { m() {} };
-- r.js --
function k5() { const save = require("./u").save; save(1); }
function k6() { const x = 1, save = require("./u").save; save(1); }
const top = require("./u").save;
function k7() { top(1); new Kx().m(); }
const { K: Kx } = require("./u");
function k8() { const u = require("./u"), v = require("./u"); u.load(); v.save(); const k = new u.K(); k.m(); }
var o = { a: 1, load() {} }, p = { load: 2 };
function k9() { o.load(); let [q] = [1]; for (var i = 0, load = o.load; i < 2; i++) load(); }
switch (1) { case 1: class Z { z() {} } }
function l1() { new Z().z(); function inner() { class Y { y() { this.y(); } } return new Y(); } }
function l2() { return new Y(); }
`, `
r.js:1 require? save?
r.js:2 require? save?
r.js:3 require?
r.js:4 top? Kx=K@u.js:3 m=K.m@u.js:3
r.js:5 require?
r.js:6 require? require? load=load@u.js:1 save=save@u.js:2 K=K@u.js:3 m=K.m@u.js:3
r.js:8 load=o.load@7 &load=o.load@7 load=o.load@7
r.js:10 Z? z~Z.z@9 y=Y.y@10 Y=Y@10
r.js:11 Y?
`},
	// An object belongs to the function that makes it.
	{"objects of a function", `
-- a.js --
function one() { const o = { load() {}, in: { x() {} } }; o.load(); o.in.x(); return { o }; }
function two() { var a = 1, o = { load() {} }; o.load(); }
const o = { load() {}, more() { o.load(); } };
function three() { o.load(); }
function four(api) { api.go = function () {}; api.go(); }
function five(api) { api.go(); }
each(function () { var q = { m() { q.n(); }, n() {} }; q.m(); });
each(function () { var q = { m() {} }; q.m(); });
o.late = function () {};
function six() { o.late(); o.later = () => 1; o.later(); }
function seven() { o.later(); }
var ns = ns || {};
ns.f = function () { ns.g(); };
ns.g = function () {};
function eight() { let u; u = { go() {} }; u.go(); }
`, `
a.js:1 load=o.load@1 x=o.in.x@1
a.js:2 load=o.load@2
a.js:3 load=o.load@3
a.js:4 load=o.load@3
a.js:5 go~api.go@5|u.go@15
a.js:6 go~api.go@5|u.go@15
a.js:7 each? n=q.n@7 m=q.m@7
a.js:8 each? m=q.m@8
a.js:10 late=o.late@9 later=o.later@10
a.js:11 later=o.later@10
a.js:13 g=ns.g@14
a.js:15 go=u.go@15
`},
	{"names of Python", `
-- u.py --
def load(x): pass
def helper(x): pass
class Store:
    def find(self): pass
-- b.py --
from u import load, helper
f = lambda load: load(1)
def a1(): return lambda helper, *a: helper(load(1))
def a2(xs):
    for (a, load) in xs:
        load(1)
    helper(1)
def a3(xs):
    for a, *helper in xs:
        helper(1)
    load(2)
def a4(xs):
    with open(1) as (load, b), open(2) as helper:
        load(1)
        helper(2)
def a5(xs):
    a = load = xs
    load(1)
    helper(1)
def a6(xs):
    (a, load) = xs
    [helper, c] = xs
    load(1); helper(1)
def a7(xs):
    a, *load = xs
    load(1)
def a8(xs):
    if (load := xs.get(1)):
        load(1)
    helper(1)
def a9(x):
    match x:
        case {"a": load}:
            load(1)
        case [helper, *b] if helper:
            helper(1)
def b1():
    from u import helper as load
    load(1)
    helper(1)
def b2():
    import u
    u.load(1)
def b3():
    from os import load
    load(1)
def b4(xs):
    ys = [load(1) for load in xs]
    zs = {a: helper(a) for a, helper in xs}
    load(2)
    helper(2)
def b5(xs):
    xs[load(1)] = helper(1)
    xs.load = 3
    f(load=1)
    load(1)
def b6(x):
    match x:
        case u.load: pass
        case load(a=1): pass
    load(1)
def b7():
    import u as load
    load.helper(1)
def b8():
    from u import Store
    Store().find()
    s: Store = 1
    s.find()
def b9(xs):
    load: int = 3
    load(1)
def c1(xs):
    global load
    load(1)
def c2():
    import u.sub
    import os.path
def c3(xs):
    for load in xs: load(1)
def c5(xs):
    ys = [lambda load: load(1), load(2)]
    f(lambda load: load(1), load(2))
    return {"a": lambda load: load(1), "b": load(2)}
def c6():
    from u import helper as only
    only(1)
def c7():
    only(1)
def c4(xs):
    a = [f for f in load(1)]
    b = load(2) if a else helper(3)
    x = {"k": load, "l": lambda q: helper(q)}
`, `
b.py:2 load?
b.py:3 helper? load=load@u.py:1
b.py:6 load?
b.py:7 helper=helper@u.py:2
b.py:10 helper?
b.py:11 load=load@u.py:1
b.py:13 open? open?
b.py:14 load?
b.py:15 helper?
b.py:18 load?
b.py:19 helper=helper@u.py:2
b.py:23 load? helper?
b.py:26 load?
b.py:28 get?
b.py:29 load?
b.py:30 helper=helper@u.py:2
b.py:34 load?
b.py:36 helper?
b.py:39 load=helper@u.py:2
b.py:40 helper=helper@u.py:2
b.py:43 load=load@u.py:1
b.py:46 load?
b.py:48 load?
b.py:49 helper?
b.py:50 load=load@u.py:1
b.py:51 helper=helper@u.py:2
b.py:53 load=load@u.py:1 helper=helper@u.py:2
b.py:55 f?
b.py:56 load=load@u.py:1
b.py:60 load=load@u.py:1
b.py:61 load=load@u.py:1
b.py:64 helper=helper@u.py:2
b.py:67 Store=Store@u.py:3 find=Store.find@u.py:4
b.py:69 find=Store.find@u.py:4
b.py:72 load?
b.py:75 load=load@u.py:1
b.py:80 load?
b.py:82 load? load=load@u.py:1
b.py:83 f? load? load=load@u.py:1
b.py:84 load? load=load@u.py:1
b.py:87 only=helper@u.py:2
b.py:89 only?
b.py:91 load=load@u.py:1
b.py:92 load=load@u.py:1 helper=helper@u.py:2
b.py:93 &load=load@u.py:1 helper=helper@u.py:2
`},
	// import a.b makes b a part of a for the whole file, where a is still the module.
	{"modules in modules of Python", `
-- p/__init__.py --

-- p/low.py --
def go(): pass
-- p/deep.py --
def go(): pass
-- a.py --
import p
import p.deep
def d1():
    import p.low
    p.low.go()
def d2():
    p.low.go()
    p.deep.go()
def d3(p):
    p.low.go()
    p.deep.go()
def d4():
    import p.low as low
    low.go()
    for p in []: p.deep.go()
`, `
a.py:5 go=go@p/low.py:1
a.py:7 go=go@p/low.py:1
a.py:8 go=go@p/deep.py:1
a.py:10 go?
a.py:11 go?
a.py:14 go=go@p/low.py:1
a.py:15 go?
`},
	{"names of Rust", `
-- e.rs --
fn free(x: i32) {}
fn a1((free, b): (F, i32)) { free(1); }
fn a2(S { free, .. }: S) { free(1); }
fn a3([free, b]: [F; 2]) { free(1); }
fn a4() { let (free, b) = q(); free(1); }
fn a5() { let S { x: free, .. } = q(); free(1); }
fn a6() { let [free, ..] = q(); free(1); }
fn a7(x: O) { if let Some(free) = x { free(1); } free(2); }
fn a8(x: O) { match x { Some(free) => free(1), None => free(2), } }
fn a9(v: V) { v.map(|free| free(1)); free(2); }
fn b1(v: V) { v.map(|(a, free)| free(1)); free(2); }
fn b2(v: V) { for (a, free) in v { free(1); } free(2); }
fn b3(v: V) { while let Some(free) = v.next() { free(1); } free(2); }
fn b4() { let Some(free) = q() else { return; }; free(1); }
fn b5() { let x = free(1) | free(2); let y = a || free(3); }
fn b6() { use crate::m::free; free(1); }
fn b7(free: impl Fn(i32)) { free(1); }
fn b8() { let S { x, .. } = q(); free(1); match x { free if free(1) => free(2), _ => {} } }
fn b9(x: O) { match x { Some(m::free) => q(), _ => q() } }
mod m { pub fn free(x: i32) {} }
`, `
e.rs:2 free?
e.rs:3 free?
e.rs:4 free?
e.rs:5 q? free?
e.rs:6 q? free?
e.rs:7 q? free?
e.rs:8 free? free=free@1
e.rs:9 free? free=free@1
e.rs:10 map? free? free=free@1
e.rs:11 map? free? free=free@1
e.rs:12 free? free=free@1
e.rs:13 next? free? free=free@1
e.rs:14 q? free?
e.rs:15 free=free@1 free=free@1 free=free@1
e.rs:16 free?
e.rs:17 Fn? free?
e.rs:18 q? free=free@1 free? free?
e.rs:19 q? q?
`},
	// super of a module that is written in the file is the file.
	{"modules of Rust in a file", `
-- src/lib.rs --
mod foo;
pub struct SetErr(());
pub struct Meta { l: u8 }
impl Meta { pub fn builder() -> Meta { Meta { l: 1 } } pub fn level(&self) -> u8 { self.l } }
pub fn top() {}
pub fn both() {}
#[cfg(test)]
mod tests {
    use super::top;
    #[test]
    fn a() { use super::SetErr; let e = SetErr(()); }
    #[test]
    fn b() { use super::Meta; let m = Meta::builder(); m.level(); top(); }
    #[test]
    fn c() { use super::{top as t, Meta}; t(); Meta::builder(); }
    mod deep { fn d() { use super::super::top; top(); } }
}
fn e() { use self::top as u; u(); use crate::Meta as N; N::builder(); }
-- src/foo.rs --
pub fn both() {}
fn up() { use super::both; both(); }
mod tests {
    use super::both;
    fn a() { both(); }
    fn b() { use super::super::both as c; c(); }
    fn d() { use super::both as c; c(); }
}
`, `
src/foo.rs:2 both=both@src/lib.rs:6
src/foo.rs:5 both=both@1
src/foo.rs:6 c=both@src/lib.rs:6
src/foo.rs:7 c=both@1
src/lib.rs:11 SetErr=SetErr@2
src/lib.rs:13 builder=Meta.builder@4 level=Meta.level@4 top=top@5
src/lib.rs:15 t=top@5 builder=Meta.builder@4
src/lib.rs:16 top=top@5
src/lib.rs:18 u=top@5 builder=Meta.builder@4
`},
	// A bare word is a call where the class has the method, unless it is a variable, a symbol or a key.
	{"bare words of Ruby", `
-- a.rb --
class Base
  def shared; end
  def two; 1; end
end
module Mix
  def mixed; end
end
class A < Base
  include Mix
  def use(*a); end
  def one(x)
    use(two)
    use(1, two)
    use two
    use [two], {a: two}, { :b => two }
    use "a#{two}b"
    go(self.two)
    x + two
    y = two
    use(mixed, shared)
    use(:two, two: 1)
    use(x ? two : shared)
  end
  def none(two)
    use(two)
    use two
    use "#{two}"
  end
  def none2
    two = 3
    use(two)
    [1].each { |shared| use(shared) }
    use(shared)
    [1].each do |mixed, k|
      use(mixed)
    end
    use(gone)
    f = ->(two) { use(two) }
    f = lambda { |a, two| use(two) }
    use(nil, true, self)
  end
  def two; 2; end
  def three
    use(two { |q| q })
    use(&mixed)
    use(*mixed)
    alias two mixed
    for shared in [1]
      use(shared)
    end
    case x
    in { shared:, k: mixed } then use(shared, mixed)
    end
  end
end
class Deep < Base
  def use(*a); end
  def one
    f = ->(two) { use(two) }
    g = -> two, k { use(two) }
    use(two)
  end
end
class UsersController
  def create
    @user = User.new(user_params)
    if two
      puts two
    end
    redirect_to users_path, notice: message
  end
  private
  def user_params
    params.require(:user).permit(:name)
  end
  def message = "x"
end
class User
  def initialize(x); end
end
`, `
a.rb:12 use=A.use@10 two=A.two@42
a.rb:13 use=A.use@10 two=A.two@42
a.rb:14 use=A.use@10 two=A.two@42
a.rb:15 use=A.use@10 two=A.two@42 two=A.two@42 two=A.two@42
a.rb:16 use=A.use@10 two=A.two@42
a.rb:17 go? two=A.two@42
a.rb:18 two=A.two@42
a.rb:19 two=A.two@42
a.rb:20 use=A.use@10 mixed=Mix.mixed@6 shared=Base.shared@2
a.rb:21 use=A.use@10
a.rb:22 use=A.use@10 two=A.two@42 shared=Base.shared@2
a.rb:25 use=A.use@10
a.rb:26 use=A.use@10
a.rb:27 use=A.use@10
a.rb:31 use=A.use@10
a.rb:32 use=A.use@10
a.rb:33 use=A.use@10 shared=Base.shared@2
a.rb:35 use=A.use@10
a.rb:37 use=A.use@10
a.rb:38 use=A.use@10
a.rb:39 use=A.use@10
a.rb:40 use=A.use@10
a.rb:44 use=A.use@10 two=A.two@42
a.rb:45 use=A.use@10
a.rb:46 use=A.use@10
a.rb:49 use=A.use@10
a.rb:52 use=A.use@10
a.rb:59 use=Deep.use@57
a.rb:60 use=Deep.use@57
a.rb:61 use=Deep.use@57 two=Base.two@3
a.rb:66 new=User.initialize@79 user_params=UsersController.user_params@73
a.rb:67 two~Base.two@3|A.two@42
a.rb:68 two~Base.two@3|A.two@42
a.rb:70 message=UsersController.message@76
a.rb:74 require? permit?
`},
	{"bare word with many targets", `
-- r.rb --
class Base
  def go
    x.y
    step
  end
  def run
    other_thing
  end
  def step; end
end
class S1 < Base
  def step; end
end
class S2 < Base
  def step; end
end
class S3 < Base
  def step; end
end
class S4 < Base
  def step; end
end
class S5 < Base
  def step; end
end
class S6 < Base
  def step; end
end
class S7 < Base
  def step; end
end
class S8 < Base
  def step; end
end
class S9 < Base
  def step; end
end
-- q.rb --
class Q
  def four
    use(&own)
    use(*own)
  end
  def own; end
end
`, `
q.rb:3 use? own=Q.own@6
q.rb:4 use? own=Q.own@6
r.rb:4 step~10
`},
	// A call that finds its method when it runs has those of the classes below as well.
	{"overridden methods", `
-- b.java --
class JBase { void run() { step(); this.step(); fin(); priv(); st(); JBase.st(); } void step() {} final void fin() {} private void priv() {} static void st() {} }
class JChild extends JBase { void step() { super.step(); } void fin() {} void priv() {} static void st() {} }
class JUse { JBase f = new JBase(); void u(JBase b, JChild c) { b.step(); c.step(); new JBase().step(); JBase d = new JBase(); d.step(); JBase e = new JChild(); e.step(); JBase g = new JBase(); g = b; g.step(); f.step(); var v = new JBase(); v.step(); JBase an = new JBase() { void step() {} }; an.step(); } }
-- c.cpp --
class CBase { public: void run() { step(); st(); } virtual void step(); void st() {} };
void CBase::step() {}
class CChild : public CBase { public: void step() override {} void st() {} };
class CLow : public CChild { public: void step() {} };
class CMid : public CBase { };
class CEnd : public CMid { public: void step() override {} };
void cm(CMid *m) { m->step(); m->st(); }
void cu(CBase* b, CBase &r, CBase v, CChild *c) { b->step(); b->st(); r.step(); v.step(); CBase d; d.step(); CBase *p = new CBase(); p->step(); auto u = std::make_unique<CBase>(); u->step(); c->step(); }
-- e.cs --
class SBase { public void Run() { Step(); St(); } public virtual void Step() {} public void St() {} }
class SChild : SBase { public override void Step() { base.Step(); } public new void St() {} }
class SLow : SChild { public override void Step() {} }
class SUse { void U(SBase b, SChild c) { b.Step(); b.St(); new SBase().Step(); c.Step(); } }
-- f.php --
<?php
class PBase { function run() { $this->step(); self::st(); static::st(); self::step(); $this->priv(); $this->fin(); } function step() {} static function st() {} private function priv() {} final function fin() {} }
class PChild extends PBase { function step() { parent::step(); } static function st() {} function priv() {} }
function pu(PBase $b) { $b->step(); $n = new PBase(); $n->step(); PBase::st(); (new PBase)->step(); }
-- g.rb --
class RBase
  def run; step; self.step; end
  def step; end
  def self.make; new.step; build; end
  def self.build; end
end
class RChild < RBase
  def step; super; end
  def self.build; end
end
class RUse
  def u; RBase.new.step; b = RBase.new; b.step; RBase.build; end
end
-- a.py --
class Base:
    def run(self): self.step(); self.__own()
    def step(self): pass
    def __own(self): pass
    @classmethod
    def mk(cls): cls().step(); cls.other()
    @staticmethod
    def other(): pass
class Child(Base):
    def step(self): super().step(); super(Child, self).step(); Base.step(self)
    def __own(self): pass
    @staticmethod
    def other(): pass
def use(b: Base):
    b.step()
    Base().step()
    c = Base()
    c.step()
    c.run()
    Base.mk()
    d = Base()
    if b: d = b
    d.step()
    with Base() as e: e.step()
    app.add(c.step, b.step)
class Holder:
    def __init__(self): self.kept = Base()
    def go(self): self.kept.step()
-- h.rs --
trait T { fn step(&self); fn run(&self) { self.step(); } fn dft(&self) {} }
struct X;
impl T for X { fn step(&self) { self.dft(); } }
impl X { fn own(&self) { self.step(); } }
fn u(t: &dyn T, x: X) { t.step(); x.step(); X.step(); }
-- i.go --
package a
type G struct{}
func (g *G) Step() {}
func (g *G) Run() { g.Step() }
type H struct{ *G }
func (h *H) Step() { h.G.Step() }
func gu(g *G, h *H) { g.Step(); h.Run() }
-- D.java --
interface Base2 { default void deflt() {} default void other2() {} }
interface Mid2 extends Base2 { }
interface Mid3 extends Mid2, Gone { }
class K2 implements Mid3 { public void deflt() {} }
class D { void f(Mid2 a, Mid3 b) { a.deflt(); b.deflt(); a.other2(); b.other2(); } }
`, `
D.java:5 deflt~Base2.deflt@1|K2.deflt@4 deflt~Base2.deflt@1|K2.deflt@4 other2~Base2.other2@1 other2~Base2.other2@1
a.py:2 step~Base.step@3|Child.step@10 __own=Base.__own@4
a.py:6 cls=Base@1 step~Base.step@3|Child.step@10 other~Base.other@8|Child.other@13
a.py:10 step=Base.step@3 step=Base.step@3 step~Base.step@3
a.py:15 step~Base.step@3|Child.step@10
a.py:16 Base=Base@1 step=Base.step@3
a.py:17 Base=Base@1
a.py:18 step=Base.step@3
a.py:19 run=Base.run@2
a.py:20 mk=Base.mk@6
a.py:21 Base=Base@1
a.py:23 step~Base.step@3|Child.step@10
a.py:24 Base=Base@1 step=Base.step@3
a.py:25 add? &step=Base.step@3 &step~Base.step@3|Child.step@10
a.py:27 Base=Base@1
a.py:28 step~Base.step@3|Child.step@10
b.java:1 step~JBase.step@1|JChild.step@2|JUse.JBase$1.step@3 step~JBase.step@1|JChild.step@2|JUse.JBase$1.step@3 fin=JBase.fin@1 priv=JBase.priv@1 st=JBase.st@1 st=JBase.st@1
b.java:2 step=JBase.step@1
b.java:3 JBase=JBase@1 step~JBase.step@1|JChild.step@2|JUse.JBase$1.step@3 step=JChild.step@2 JBase=JBase@1 step=JBase.step@1 JBase=JBase@1 step=JBase.step@1 JChild=JChild@2 step~JBase.step@1|JChild.step@2|JUse.JBase$1.step@3 JBase=JBase@1 step~JBase.step@1|JChild.step@2|JUse.JBase$1.step@3 step~JBase.step@1|JChild.step@2|JUse.JBase$1.step@3 JBase=JBase@1 step=JBase.step@1 JBase=JBase@1 step~JBase.step@1|JChild.step@2|JUse.JBase$1.step@3
c.cpp:1 step~CBase.step@2|CChild.step@3|CLow.step@4|CEnd.step@6 st=CBase.st@1
c.cpp:7 step~CBase.step@2|CEnd.step@6 st=CBase.st@1
c.cpp:8 step~CBase.step@2|CChild.step@3|CLow.step@4|CEnd.step@6 st=CBase.st@1 step~CBase.step@2|CChild.step@3|CLow.step@4|CEnd.step@6 step=CBase.step@2 step=CBase.step@2 CBase=CBase@1 step=CBase.step@2 make_unique? step=CBase.step@2 step~CChild.step@3|CLow.step@4
e.cs:1 Step~SBase.Step@1|SChild.Step@2|SLow.Step@3 St=SBase.St@1
e.cs:2 Step=SBase.Step@1 void?
e.cs:4 Step~SBase.Step@1|SChild.Step@2|SLow.Step@3 St=SBase.St@1 SBase=SBase@1 Step=SBase.Step@1 Step~SChild.Step@2|SLow.Step@3
f.php:2 step~PBase.step@2|PChild.step@3 st=PBase.st@2 st~PBase.st@2|PChild.st@3 step=PBase.step@2 priv=PBase.priv@2 fin=PBase.fin@2
f.php:3 step=PBase.step@2
f.php:4 step~PBase.step@2|PChild.step@3 PBase=PBase@2 step=PBase.step@2 st=PBase.st@2 step~PBase.step@2|PChild.step@3 PBase=PBase@2
g.rb:2 step~RBase.step@3|RChild.step@8 step~RBase.step@3|RChild.step@8
g.rb:4 step~RBase.step@3|RChild.step@8 build~RBase.build@5|RChild.build@9
g.rb:12 step=RBase.step@3 new=RBase@1 step=RBase.step@3 build=RBase.build@5
h.rs:1 step~X.step@3
h.rs:3 dft=T.dft@1
h.rs:4 step=X.step@3
h.rs:5 step~X.step@3 step=X.step@3 step=X.step@3
i.go:4 Step=G.Step@3
i.go:6 Step=G.Step@3
i.go:7 Step=G.Step@3 Run=G.Run@4
`},
	{"overridden methods of TypeScript", `
-- t.ts --
interface I { step(): void }
class A implements I { constructor(private o: O) {} step() { this.o.go(); } run() { this.step(); this.#p(); this.q(); } #p() {} private q() {} static s() { this.s2(); } static s2() {} }
class B extends A { step() { super.step(); } #p() {} q() {} static s2() {} }
class O { go() {} }
const one = new A();
let two = new A();
two = make();
export const three = new A();
function f(a: A, i: I) { a.step(); i.step(); new A().step(); const b = new A(); b.step(); let c = new A(); c = a; c.step(); one.step(); two.step(); let d: A = new A(); d.step(); let e: A = new B(); e.step(); B.s(); A.s2(); new B().step(); on("x", a.step); let h: A = new A(); h = a; h.step(); three.step(); }
-- v.ts --
import { three } from "./t";
function g() { three.step(); }
`, `
t.ts:2 go=O.go@4 step~A.step@2|B.step@3 #p=A.#p@2 q=A.q@2 s2~A.s2@2|B.s2@3
t.ts:3 step=A.step@2
t.ts:5 A=A.constructor@2
t.ts:6 A=A.constructor@2
t.ts:7 make?
t.ts:8 A=A.constructor@2
t.ts:9 step~A.step@2|B.step@3 step~A.step@2|B.step@3 A=A.constructor@2 step=A.step@2 A=A.constructor@2 step=A.step@2 A=A.constructor@2 step~A.step@2|B.step@3 step=A.step@2 step~A.step@2|B.step@3 A=A.constructor@2 step=A.step@2 B=A.constructor@2 step~A.step@2|B.step@3 s=A.s@2 s2=A.s2@2 B=A.constructor@2 step=B.step@3 on? &step~A.step@2|B.step@3 A=A.constructor@2 step~A.step@2|B.step@3 step=A.step@2
v.ts:2 step~A.step@t.ts:2|B.step@t.ts:3
`},
	{"values that change", `
-- u.py --
class Store:
    def find(self): pass
class Low(Store):
    def find(self): pass
class Lone:
    def x(self): pass
def load(x): pass
-- script.py --
class Script:
    def __init__(self):
        self.utilities = self.get_utilities()
    def get_utilities(self) -> "Utilities": pass
class Sub(Script):
    def get_utilities(self) -> "Utilities": pass
class Utilities:
    def sel(self): pass
-- a.py --
import script
from u import Store, Lone
def f1(store=None):
    if store is None:
        store = Store()
    store.find()
def f2(store: Store):
    store = other()
    store.find()
def f3(lone=None):
    lone = lone or Lone()
    lone.x()
def f4(lone=None):
    if not lone: lone = Lone()
    lone.x()
def f5():
    global late, load
    from u import load
    late = Store()
def f6():
    late.find()
    load(1)
class G:
    def __init__(self, script: script.Script):
        self._s = script
    def go(self):
        self._s.utilities.sel()
`, `
a.py:5 Store=Store@u.py:1
a.py:6 find~Store.find@u.py:2|Low.find@u.py:4
a.py:8 other?
a.py:9 find~Store.find@u.py:2|Low.find@u.py:4
a.py:11 Lone=Lone@u.py:5
a.py:12 x~Lone.x@u.py:6
a.py:14 Lone=Lone@u.py:5
a.py:15 x=Lone.x@u.py:6
a.py:17 &load=load@u.py:7
a.py:19 Store=Store@u.py:1
a.py:21 find=Store.find@u.py:2
a.py:22 load=load@u.py:7
a.py:27 sel~Utilities.sel@script.py:8
script.py:3 get_utilities~Script.get_utilities@4|Sub.get_utilities@6
`},
	{"assignments", `
-- b.js --
var split, un;
split = function (a) {};
function g1() { split(1); un(1); }
class A { m() {} }
class B extends A { m() {} }
function g2(a) { a = new A(); a.m(); }
function g3() { let a; a = new A(); a.m(); }
function g4() { let a; a = new A(); a = q(); a.m(); }
`, `
b.js:3 split=split@2 un?
b.js:6 A=A@4 m~A.m@4|B.m@5
b.js:7 A=A@4 m=A.m@4
b.js:8 A=A@4 q? m~A.m@4|B.m@5
`},
	// Each function has its own.
	{"classes of one name", `
-- two.py --
def one():
    class A:
        def __init__(self): pass
        def go(self): pass
    a = A()
    a.go()
    return A
def two():
    class A:
        def __init__(self): pass
        def go(self): self.go2()
        def go2(self): pass
    a = A()
    a.go()
    class B(A):
        def go(self): super().go()
    B().go2()
def three():
    A()
class A:
    def go(self): pass
def four():
    A().go()
`, `
two.py:5 A=A.__init__@3
two.py:6 go=A.go@4
two.py:11 go2=A.go2@12
two.py:13 A=A.__init__@10
two.py:14 go=A.go@11
two.py:16 go=A.go@11
two.py:17 B=A.__init__@10 go2=A.go2@12
two.py:19 A=A@20
two.py:23 A=A@20 go=A.go@21
`},
	{"classes without a name in Java", `
-- A.java --
class Outer {
  Runnable r = new Runnable() { public void run() { go(); } };
  static final Base b = new Base() { void go() { run(); } };
  Object o = wrap(new a.b.Base(1) { void x() { y(); } });
  void run() {}
  void go() { run(); }
  void y() {}
  void m() { b.go(); r.run(); Base c = new Base() { void go() { this.run(); } void only() {} }; c.go(); c.only(); }
}
class Base { Base() {} Base(int i) {} void run() {} void go() {} }
enum E { ONE { void f() { g(); } }, TWO(1) { void f() {} }, THREE; void f() {} void g() {} Runnable q = new Runnable() { public void run() { g(); } }; }
-- S.cs --
class Outer { Action a = new Action(1) { X = 1 }; Base b = new Base { P = Go(1) }; void Go(int i) {} void M() { var c = new Base() { P = Go(2) }; } }
class Base { int P; }
`, `
A.java:2 Runnable? go=Outer.go@6
A.java:3 Base=Base.Base@10 run=Base.run@10
A.java:4 wrap? Base? y=Outer.y@7
A.java:6 run=Outer.run@5
A.java:8 go~Outer.Base$2.go@3|Outer.Base$4.go@8|Base.go@10 run? Base=Base.Base@10 run=Base.run@10 go~Outer.Base$2.go@3|Outer.Base$4.go@8|Base.go@10 only~Outer.Base$4.only@8
A.java:11 g=E.g@11 Runnable? g=E.g@11
S.cs:1 Action? Base=Base@2 Go=Outer.Go@1 Base=Base@2 Go=Outer.Go@1
`},
	// One that several files declare has the functions of all.
	{"variables of a package", `
-- a_linux.go --
package a
var setIt = func(x int) {}
var other = realLinux
var same = shared
var num = 1
func realLinux() {}
func inLinux() { other() }
-- a_other.go --
package a
var setIt = func(x int) {}
var other = realOther
var same = shared
var num = 2
func realOther() {}
func shared() {}
-- b.go --
package a
var lone = shared
var fn func()
func use() { setIt(1); other(); same(); lone(); num(); fn(); go other(); register(other) }
func byos() {}
-- c_linux.go --
package a
func byos2() {}
-- c_other.go --
package a
func byos2() {}
func use2() { byos2() }
-- d/d.go --
package d
import "x/a"
func use3() { a.Setx() }
-- go.mod --
module x
`, `
a_linux.go:3 &realLinux=x.realLinux@6
a_linux.go:4 &shared=x.shared@a_other.go:7
a_linux.go:7 other=x.realLinux@6
a_other.go:3 &realOther=x.realOther@6
a_other.go:4 &shared=x.shared@7
b.go:2 &shared=x.shared@a_other.go:7
b.go:4 setIt~x.setIt@a_linux.go:2|x.setIt@a_other.go:2 other~x.realLinux@a_linux.go:6|x.realOther@a_other.go:6 same=x.shared@a_other.go:7 lone=x.shared@a_other.go:7 num? fn? other~x.realLinux@a_linux.go:6|x.realOther@a_other.go:6 register? &other~x.realLinux@a_linux.go:6|x.realOther@a_other.go:6
c_other.go:3 byos2=x.byos2@2
d/d.go:3 Setx?
`},
	{"bind", `
-- r.js --
app.get("/a", this.load.bind(this));
class W { load() {} reg() { app.get("/a", this.load.bind(this)); on("x", load.bind(null, 1)); const f = this.load.bind(this); f(); this.load.binder(this); } }
-- u.js --
exports.load = function () {};
exports.save = function () {};
`, `
r.js:1 get? bind?
r.js:2 get? &load=W.load@2 bind? on? bind? &load=W.load@2 bind? f=W.load@2 binder?
`},
	// It is not the class that new finds in the rest of the file.
	{"class as a property", `
-- url.mjs --
test("a", () => { vm.run({ URL: class extends URL { static x() {} }, b: 1 }); });
function mk() { return new URL("a"); }
const C = class D { m() { return new D(); } };
function mk2() { new C(); new D(); }
const E = class E { };
exports.F = class F { };
exports.G = class H { };
function mk3() { new E(); new F(); new H(); }
-- v.mjs --
const u = require("./url.mjs");
new u.F();
new u.G();
const W = require("./w");
new W();
-- w.js --
module.exports = class Own { };
`, `
url.mjs:1 test? run?
url.mjs:2 URL?
url.mjs:3 D=D@3
url.mjs:4 C? D?
url.mjs:8 E=E@5 F=F@6 H?
v.mjs:1 require?
v.mjs:2 F=F@url.mjs:6
v.mjs:3 G?
v.mjs:4 require?
v.mjs:5 W?
`},
	// The object is of the class of the call or of one below it.
	{"constructors at run time", `
-- a.py --
class Base:
    def __init__(self): pass
    @classmethod
    def make(cls): return cls()
class Child(Base):
    def __init__(self): super().__init__()
class Lone:
    def __init__(self): pass
    @classmethod
    def make(cls): return cls()
-- b.php --
<?php
class PBase { function __construct() {}
  static function a() { return new static(); }
  static function b() { return new self(); } }
class PChild extends PBase { function __construct() {} }
-- c.js --
class A { constructor() {}
  static a() { return new this(); }
  static b() { return new A(); } }
class B extends A { constructor() { super(); } }
`, `
a.py:4 cls~Base.__init__@2|Child.__init__@6
a.py:6 __init__=Base.__init__@2
a.py:10 cls=Lone.__init__@8
b.php:3 static~PBase.__construct@2|PChild.__construct@5
b.php:4 self=PBase.__construct@2
c.js:2 this~A.constructor@1|B.constructor@4
c.js:3 A=A.constructor@1
c.js:4 super=A.constructor@1
`},
	// Their arguments and brackets declare nothing.
	{"types of TypeScript", `
-- e.ts --
export class Err { constructor(a: string) {} }
export type Proj = (a: number) => void;
export const mk = (a: number): Result<never, Err> => { return new Err("x"); };
const lt = 1 < 2, helper = q();
export function use() { helper(1); return new Err("y"); }
export function helper2() {}
const z1 = new Map<string, helper2>(), z2 = helper2;
function u2() { helper2(); z2(); }
-- f.ts --
import { Err, helper2 } from "./e";
import { z } from "zod";
const run = async (): Promise<Array<z.x, z>> => z.object(1);
const run2 = (): Result<void, Err> =>
  new Err("a");
const keep = (op: string, project: Proj): readonly [string, Proj] => [op, project];
type Proj = (a: number) => void;
function c() { new Err("b"); release.bind(helper2(1)).go(); const f = helper2.bind(null); f(); }
`, `
e.ts:3 Err=Err.constructor@1
e.ts:4 q?
e.ts:5 helper? Err=Err.constructor@1
e.ts:7 Map? &helper2=helper2@6
e.ts:8 helper2=helper2@6 z2=helper2@6
f.ts:3 object?
f.ts:5 Err=Err.constructor@e.ts:1
f.ts:6 &Proj=Proj@7 &Proj=Proj@7
f.ts:8 Err=Err.constructor@e.ts:1 bind? go? helper2=helper2@e.ts:6 &helper2=helper2@e.ts:6 bind? f=helper2@e.ts:6
`},
	// parent, base, self and cls are only in some languages the object or its parent class.
	{"names of objects", `
-- a.py --
class Node:
    def load(self): pass
class Tree:
    def load(self): pass
class Leaf(Node):
    def up(self, parent: Tree, base: Tree): parent.load(); base.load(); super().load()
-- a.ts --
class Node1 { load() {} }
class Tree1 { load() {} }
class Leaf1 extends Node1 { up(parent: Tree1, base: Tree1, self: Tree1) { parent.load(); base.load(); self.load(); super.load(); } }
-- A.java --
class Node2 { void load() {} }
class Tree2 { void load() {} }
class Leaf2 extends Node2 { void up(Tree2 parent, Tree2 base, Tree2 self) { parent.load(); base.load(); self.load(); super.load(); } }
-- a.cpp --
class Node3 { public: void load() {} };
class Tree3 { public: void load() {} };
class Leaf3 : public Node3 { void up(Tree3 *parent, Tree3 *base, Tree3 *cls) { parent->load(); base->load(); cls->load(); this->load(); } };
-- A.cs --
class Node4 { public void Load() {} }
class Tree4 { public void Load() {} }
class Leaf4 : Node4 { void Up(Tree4 parent, Tree4 self) { parent.Load(); self.Load(); base.Load(); } }
-- a.php --
<?php
class Node5 { function load() {} }
class Leaf5 extends Node5 { function up() { parent::load(); static::up(); self::up(); } }
-- a.rb --
class Node6; def load; end; end
class Tree6; def load; end; end
class Leaf6 < Node6
  def up
    parent = Tree6.new
    parent.load()
    self.load()
  end
end
-- a.rs --
struct Tree7;
impl Tree7 { fn load(&self) {} fn up(&self, parent: Tree7) { parent.load(); self.load(); } }
`, `
A.cs:3 Load=Tree4.Load@2 Load=Tree4.Load@2 Load=Node4.Load@1
A.java:3 load=Tree2.load@2 load=Tree2.load@2 load=Tree2.load@2 load=Node2.load@1
a.cpp:3 load=Tree3.load@2 load=Tree3.load@2 load=Tree3.load@2 load=Node3.load@1
a.php:3 load=Node5.load@2 up=Leaf5.up@3 up=Leaf5.up@3
a.py:6 load=Tree.load@4 load=Tree.load@4 load=Node.load@2
a.rb:5 new=Tree6@2
a.rb:6 load?
a.rb:7 load=Node6.load@1
a.rs:2 load=Tree7.load@2 load=Tree7.load@2
a.ts:3 load=Tree1.load@2 load=Tree1.load@2 load=Tree1.load@2 load=Node1.load@1
`},
	{"C outside of functions", `
-- a.c --
int load(int x) { return x; }
EXPORT(int) take(int x);
DEFINE(load);
EXPORT(int) take2(int x) { return load(x); }
int v = load(1);
struct ops o = { .run = WRAP(load), .go = load };
struct s { int a load(8); };
typedef struct { int a load(9); } S;
int part(int y load(1), int z load(2)) { return load(y); }
int (*table[load(3)])(void);
module_init(load);
enum e { A = load(4), B };
-- b.cpp --
int mk(int x) { return x; }
static Foo f(mk(1));
DEFINE(port, mk(2));
TEST(a, b) { mk(3); }
int w = mk(4);
class K { int a = mk(5); Foo b{mk(6)}; mk(7) int c; };
namespace n { mk(8); int x = mk(9); }
`, `
a.c:3 &load=load@1
a.c:4 load=load@1
a.c:5 load=load@1
a.c:6 WRAP? &load=load@1 &load=load@1
a.c:9 load=load@1
a.c:11 &load=load@1
a.c:12 load=load@1
b.cpp:2 mk=mk@1
b.cpp:3 mk=mk@1
b.cpp:4 mk=mk@1
b.cpp:5 mk=mk@1
b.cpp:6 mk=mk@1 mk=mk@1
b.cpp:7 mk=mk@1
`},
	{"order of the parents", `
-- a.py --
class Root:
    def step(self): pass
    def far(self): pass
class Left(Root): pass
class Right(Root):
    def step(self): pass
class Both(Left, Right):
    def go(self): self.step(); super().far()
class Odd(Root, Right):
    def go(self): self.step()
class Loop(Loop2):
    def go(self): self.own()
class Loop2(Loop):
    def own(self): pass
class R1(R1, R2, R3, R4): pass
class R2(R1, R2, R3, R4): pass
class R3(R1, R2, R3, R4): pass
class R4(R1, R2, R3, R4): pass
-- a.rb --
class Base
  def step; end
  def deep; end
end
module One
  def step; end
  def deep; end
end
module Two
  def step; end
end
module Front
  def own; end
end
class Mine < Base
  include One
  include Two
  prepend Front
  def own; end
  def go
    step
    deep
    own
  end
end
class Plain < Base
  extend One
  extend Two
  def self.deep; end
  def go; step; end
end
Plain.step; Plain.deep; Plain.new.step
class Open
  include One
end
class Open < Base
  def go; step; end
end
module Sub
  include One
  def deep; end
end
class Twice
  include Sub
  include One
  def go; deep; end
end
-- a.php --
<?php
trait T { function step() {} }
class Base { function step() {} }
class Mine extends Base { use T; function go() { $this->step(); } }
-- a.go --
package a
type Deep struct{}
func (Deep) Step() {}
type Near struct{}
func (Near) Step() {}
type Mid struct{ Deep }
type Mine struct { Mid; Near }
func (m Mine) Go() { m.Step() }
`, `
a.go:8 Step=Near.Step@5
a.php:4 step=T.step@2
a.py:8 step=Right.step@6 far=Root.far@3
a.py:10 step=Root.step@2
a.py:12 own=Loop2.own@14
a.rb:21 step=Two.step@10
a.rb:22 deep=One.deep@7
a.rb:23 own=Front.own@13
a.rb:30 step=Base.step@2
a.rb:32 step=Two.step@10 deep=Plain.deep@29 step=Base.step@2
a.rb:37 step=One.step@6
a.rb:46 deep=Sub.deep@41
`},
	{"a method that comes from beside", `
-- a.py --
class Base:
    def step(self): pass
    def run(self): self.step()
    def alone(self): pass
    def run2(self): self.alone()
class Mix:
    def step(self): pass
class Mine(Mix, Base): pass
class Late(Base, Mix): pass
class L1(Mix, Base): pass
class L2(Mix, Base): pass
class L3(Mix, Base): pass
class L4(Mix, Base): pass
class L5(Mix, Base): pass
class L6(Mix, Base): pass
class L7(Mix, Base): pass
class L8(Mix, Base): pass
class L9(Mix, Base): pass
-- b.py --
class Up:
    def step(self): pass
    def run(self): self.step()
class Other:
    def step(self): pass
class Down(Up, Other): pass
-- a.rb --
class Base
  def step; end
  def run; step; end
end
module Mix
  def step; end
end
class Mine < Base
  include Mix
end
-- a.php --
<?php
trait T { function step() {} }
class Base { function step() {} function run() { $this->step(); } }
class Mine extends Base { use T; }
`, `
a.php:3 step~T.step@2|Base.step@3
a.py:3 step~Base.step@2|Mix.step@7
a.py:5 alone=Base.alone@4
a.rb:3 step~Base.step@2|Mix.step@6
b.py:3 step=Up.step@2
`},
	{"values of a function variable of Go", `
-- a.go --
package a
type S struct{}
func (*S) Do() {}
var run, hook, keep = real, one, one
var made = func() {}
var s *S
func real() {}
func fake() {}
func one() {}
func two() {}
func set(x bool) { if x { hook = two; keep = one; made = two; s = pick(); _ = two } }
func use() { run(); hook(); keep(); made(); s.Do() }
func local(c bool) { f, g, k := one, one, one; if c { f = two; k = nil }; f(); g(); k() }
func outer() { f := one; func() { f = two }(); f() }
func unset() { var f func(); f = one; f(); f = other.Get(); f() }
func shadow() { hook := one; hook = one; hook() }
func later() { hook = real }
func typed() { var h Handler; h = two; h() }
func swap() { f, err := one, two; f, err = q(); f(); err() }
-- a_test.go --
package a
func test() { run = fake; run() }
-- b_test.go --
package a_test
import "a"
func test2() { a.Run() }
`, `
a.go:4 &one=one@9 &one=one@9
a.go:11 &two=two@10 &one=one@9 &two=two@10 pick? &two=two@10
a.go:12 run=real@7 hook~real@7|one@9|two@10 keep=one@9 made~made@5|two@10 Do=S.Do@3
a.go:13 &one=one@9 &one=one@9 &one=one@9 &two=two@10 f~one@9|two@10 g=one@9 k=one@9
a.go:14 &one=one@9 &two=two@10 f~one@9|two@10
a.go:15 &one=one@9 f~one@9 Get? f~one@9
a.go:16 &one=one@9 &one=one@9 hook=one@9
a.go:18 &two=two@10 h~two@10
a.go:19 &one=one@9 &two=two@10 q? f~one@9 err~two@10
a_test.go:2 &fake=fake@a.go:8 run~real@a.go:7|fake@a.go:8
b_test.go:3 Run?
`},
	{"self and cls as other names", `
-- a.py --
class Up:
    def load(self): pass
class Reg(Up):
    def make(self): pass
    pick = lambda self, cls: (self.make(), cls.make())
    def all(self, classes):
        for cls in classes: cls.make(); cls()
    def one(self, cls: Up): cls.load(); return cls(1)
    @classmethod
    def two(cls):
        cls.make(); cls()
        cls = Up; cls.load(); cls()
    def three(self):
        x = lambda self: self.make()
        def inner(self): self.make()
        def inner2(): self.make(); selfish.make()
        def inner3(): self = q()
        self.make()
    def four(self):
        self = q(); self.make()
    def __new__(cls):
        self = object.__new__(cls); self.make()
    @staticmethod
    def five(self): self.make()
def deco(cls):
    class In:
        def own(cls): pass
        def go(cls): cls.own()
    cls.own()
`, `
a.py:5 make=Reg.make@4 make~Reg.make@4
a.py:7 make~Reg.make@4 cls?
a.py:8 load=Up.load@2 cls?
a.py:11 make~Reg.make@4 cls?
a.py:12 load~1 cls?
a.py:14 make~Reg.make@4
a.py:15 make~Reg.make@4
a.py:16 make=Reg.make@4 make?
a.py:17 q?
a.py:18 make=Reg.make@4
a.py:20 q? make~Reg.make@4
a.py:22 __new__? make=Reg.make@4
a.py:24 make~Reg.make@4
a.py:28 own=In.own@27
a.py:29 own~In.own@27
`},
	{"functions put on another name of an object", `
-- a.js --
(function (exports, $) {
  var api = wp.customize, ui = $.fn;
  api.utils.go = function () {};
  api.go2 = function () {};
  ui.tip = function () {};
  api.utils.go(); api.go2(); api.go3(); api.utils.go4(); ui.tip();
})(wp, jQuery);
var app = window.app || {}, e = module.exports, lib = require("lib");
app.run = function () {};
e.save = function () {};
lib.own = function () {};
app.run(); e.save(); lib.own(); lib.other(); e.other();
-- b.js --
function other() {}
var x = { go3() {}, go4() {}, other() {} };
`, `
a.js:6 go=api.utils.go@3 go2=api.go2@4 go3? go4? tip=ui.tip@5
a.js:8 require?
a.js:12 run=app.run@9 save=e.save@10 own=lib.own@11 other? other?
`},
	{"parents from modules with dots", `
-- app/__init__.py --
-- app/views.py --
class Base:
    def step(self): pass
    class Inner:
        def step(self): pass
-- app/deep/__init__.py --
-- app/deep/more.py --
class Low:
    def step(self): pass
-- a.py --
import app.views
import app.deep.more
class Mine(app.views.Base):
    def go(self): self.step()
class Mine2(app.deep.more.Low):
    def go(self): self.step()
class Mine4(app.views.Base.Inner):
    def go(self): self.step()
class Mine3(app.gone.Base):
    def go(self): self.step()
`, `
a.py:4 step=Base.step@app/views.py:2
a.py:6 step=Low.step@app/deep/more.py:2
a.py:8 step=Base.Inner.step@app/views.py:4
a.py:10 step?
`},
	{"methods of what is around a type", `
-- a.rs --
struct Foo;
impl Foo { fn go(&self) {} fn map(&self) {} fn insert(&self) {} fn get(&self) {} fn read(&self) {} }
impl Clone for Foo { fn clone(&self) -> Foo { Foo } }
fn a(o: Option<Foo>, m: Arc<Mutex<Foo>>, p: Arc<Foo>, f: &Foo, w: Arc<RwLock<Foo>>) {
  o.map(); o.go(); o.unwrap().map(); o.as_ref().map();
  m.lock().unwrap().insert();
  p.get(); p.clone(); f.clone(); w.read();
}
-- a.cpp --
class Foo { public: void reset() {} void go() {} };
void a(std::unique_ptr<Foo> p, Foo &r, Foo *q) {
  p.reset(); p->reset(); r.reset(); q->go();
  auto s = std::make_shared<Foo>(); s.reset(); s->reset();
  auto n = new Foo(); n->reset();
}
-- A.java --
class Foo { boolean isPresent() { return true; } void go() {} }
class U { void f(Optional<Foo> o, Foo p) { o.isPresent(); p.isPresent(); } }
-- a.cs --
class Bar { public void Wait() {} public void Go() {} }
class V { void F(Task<Bar> t, Bar b) { t.Wait(); b.Wait(); t.Go(); } }
-- a.ts --
class Foo { then(f: any) {} go() {} }
async function f(p: Promise<Foo>, q: Foo) { p.then(1); q.then(1); const x = await p; x.go(); }
`, `
A.java:2 isPresent? isPresent=Foo.isPresent@1
a.cpp:3 reset? reset=Foo.reset@1 reset=Foo.reset@1 go=Foo.go@1
a.cpp:4 make_shared? reset? reset=Foo.reset@1
a.cpp:5 Foo=Foo@1 reset=Foo.reset@1
a.cs:2 Wait~Bar.Wait@1 Wait=Bar.Wait@1 Go=Bar.Go@1
a.rs:5 map~Foo.map@2 go=Foo.go@2 unwrap? map=Foo.map@2 as_ref? map~Foo.map@2
a.rs:6 lock? unwrap? insert=Foo.insert@2
a.rs:7 get=Foo.get@2 clone~Foo.clone@3 clone=Foo.clone@3 read~Foo.read@2
a.ts:2 then~Foo.then@1 then=Foo.then@1 go=Foo.go@1
`},
	{"a name with two values", `
-- fast.py --
def load(x): pass
class K:
    def go(self): pass
-- slow.py --
def load(x): pass
class K:
    def go(self): pass
-- a.py --
try:
    from fast import load, K
    import fast as mod
except ImportError:
    from slow import load, K
    import slow as mod
load(1); K().go(); mod.load(1)
def own(x): pass
try:
    from fast import load as own
except ImportError: pass
own(1)
from slow import load as last
def last(x): pass
last(1)
from fast import load as once
from fast import load as once
once(1)
try:
    from gone import load as some
except ImportError:
    from slow import load as some
some(1)
try:
    from slow import load as other
except ImportError:
    from gone import load as other
other(1)
try:
    from fast import load as mine
except ImportError:
    def mine(x): pass
mine(1)
try:
    from fast import load as two
except ImportError:
    def two(x): pass
def two(x): pass
two(1)
def h(x): pass
def h2(x): pass
if X: h = h2
h(1)
def w(x): pass
w = deco(w)
w(1)
def g():
    w = 1
    w(1)
def g2():
    from slow import load as once
from fast import K as Same
from fast import K as Same
Same()
class T: pass
from slow import K as T
T()
from fast import K as Q
class Q: pass
Q()
try:
    from gone import Q as V
except ImportError:
    class V: pass
V()
-- a.js --
function go() {}
function alt() {}
if (x) go = alt;
go();
function keep() {}
function u() { let keep = alt; keep(); }
keep();
`, `
a.js:3 &alt=alt@2
a.js:4 go~go@1|alt@2
a.js:6 &alt=alt@2 keep=alt@2
a.js:7 keep=keep@5
a.py:7 load~load@fast.py:1|load@slow.py:1 K~K@fast.py:2 go~K.go@fast.py:3 load~load@fast.py:1
a.py:12 own~own@8|load@fast.py:1
a.py:15 last=last@14
a.py:18 once=load@fast.py:1
a.py:23 some~load@slow.py:1
a.py:28 other~load@slow.py:1
a.py:33 mine~mine@32|load@fast.py:1
a.py:39 two~two@37|two@38
a.py:42 &h2=h2@41
a.py:43 h~h@40|h2@41
a.py:45 deco? &w~w@44
a.py:46 w~w@44
a.py:49 w?
a.py:54 Same=K@fast.py:2
a.py:57 T~T@55
a.py:60 Q=Q@59
a.py:65 V~V@64
`},
	{"parent of a class with traits", `
-- a.php --
<?php
trait Boots { function boot() {} function __construct() {} }
class Base { function boot() {} function __construct() {} }
class User extends Base { use Boots; function run() { parent::boot(); parent::__construct(); $this->boot(); } }
class Kid extends User { function go() { parent::boot(); } }
trait Own { use Boots; function fly() { parent::boot(); } }
class Alone { use Boots; function go() { parent::boot(); } }
trait A1 { function step() {} function far() {} }
trait B1 { function step() {} function far() {} }
class C1 { use A1, B1 { B1::step insteadof A1; A1::far insteadof B1; } function go() { $this->step(); $this->far(); } }
class C2 { use A1, B1 { \B1::step insteadof A1; B1::far insteadof A1; } function far() {} function go() { $this->step(); $this->far(); } }
class C3 { use A1 { A1::step insteadof Gone; } function go() { $this->step(); } }
class C4 { use A1, B1 { B1::step insteadof A1; } }
function f(C4 $c) { $c->step(); }
trait B2 { function only() {} }
class C5 { use A1 { Gone::far insteadof A1; } use B2; function go() { $this->only(); } }
-- b.php --
<?php
A1::step insteadof B1;
function late() {}
late();
-- a.js --
class First { constructor() {} boot() {} }
class Own { constructor() { super(); } }
-- a.py --
class B:
  def near(self): pass
class C:
  def far(self): pass
class K(B, C):
  def go(self): super().near(); super().far()
-- a.rb --
module Mix
  def step; end
end
class Base
  def step; end
end
class Kid < Base
  include Mix
  def step; super(); end
end
`, `
a.js:2 super?
a.php:4 boot=Base.boot@3 __construct=Base.__construct@3 boot=Boots.boot@2
a.php:5 boot=Boots.boot@2
a.php:6 boot~Boots.boot@2|Base.boot@3
a.php:7 boot?
a.php:10 step=B1.step@9 far=A1.far@8
a.php:11 step=B1.step@9 far=C2.far@11
a.php:12 step=A1.step@8
a.php:14 step=B1.step@9
a.php:16 only=B2.only@15
a.py:6 near=B.near@2 far=C.far@4
b.php:4 late=late@3
`},
	{"several modules in one line", `
-- a.rb --
module One
  def step; end
end
module Two
  def step; end
end
class A
  include One, Two
  def go; step; end
end
class B
  prepend One, Two
  def step; end
  def go; step; end
end
class C
  extend One, Two
  def self.go; step; end
end
class D
  include One
  include Two
  def go; step; end
end
class Base
  def step; end
end
class Kid < Base
  class << self
    def make; end
    include One
  end
  def go; step; make; end
end
class Kid2 < Base
  class << self; include One; end
  def go; step; end
end
class Kid3 < Base
  extend One
  def go; step; end
end
class Kid4 < Base
  class << self
    def make; end
  end
  include One
  def go; step; end
end
class Kid5 < Base
  class << self; attr_accessor :x; end
  include One
  def meta; class << self; self; end; end
  def go; step; meta; end
end
class Kid6 < Base; class << self; attr_accessor :x; end; include One; def go; step; end; end
Kid.step
Kid2.step
module Tool
  class << self
    include One
    def go; step; end
  end
end
Tool.step
def outer(base)
  class << base
    n = 1
    n.gone
  end
  step
end
`, `
a.rb:9 step=One.step@2
a.rb:14 step=One.step@2
a.rb:18 step=One.step@2
a.rb:23 step=Two.step@5
a.rb:33 step=Base.step@26 make=Kid.make@30
a.rb:37 step=Base.step@26
a.rb:41 step=Base.step@26
a.rb:48 step=One.step@2
a.rb:54 step=One.step@2 meta=Kid5.meta@53
a.rb:56 step=One.step@2
a.rb:57 step=One.step@2
a.rb:58 step=One.step@2
a.rb:62 step=One.step@2
a.rb:65 step=One.step@2
a.rb:71 step~One.step@2|Two.step@5|B.step@13|Base.step@26
`},
	{"variables behind a singleton class", `
-- a.rb --
def head; end
def size; end
def read(base)
  class << base
    def gone; end
  end
  head = pick
  head.each { |size| head << size }
  head
end
def other
  head
end
`, `
a.rb:12 head=head@1
`},
	{"what a catch block declares", `
-- a.js --
function e(t) {}
function g() {}
function run() {
  try { g(e); } catch (e) { g(e); e(); }
  e();
}
`, `
a.js:4 g=g@2 &e=e@1 g=g@2 e?
a.js:5 e=e@1
`},
	{"parents outside of the tree", `
-- A.java --
package a;
interface P { default void go() {} }
interface Q extends P {}
class A extends lib.Base implements P {
  A(int x) { super(x); }
  void go() { super.go(); }
}
class B extends A implements Q {
  B() { super(1); }
  void go() { super.go(); }
}
-- a.cs --
interface IA { void Go(); }
class C1 : Lib.Base, IA {
  C1(int x) : base(x) { }
  public void Go() { base.Go(); }
}
class C2 : C1, IA {
  C2() : base(1) { }
  public void Go() { base.Go(); }
}
-- a.php --
<?php
interface IP { public function go(); }
class D extends \Lib\Base implements IP {
  function __construct() { parent::__construct(); }
  function go() { parent::go(); }
}
class E extends D implements IP {
  function __construct() { parent::__construct(); }
  function go() { parent::go(); }
}
-- a.ts --
interface IT { go(): void }
class F extends Base implements IT {
  constructor() { super(); }
  go() { super.go(); }
}
`, `
A.java:5 super?
A.java:6 go?
A.java:9 super=A.A@5
A.java:10 go=A.go@6
a.cs:3 base?
a.cs:4 Go?
a.cs:6 &C1=C1.C1@3
a.cs:7 base=C1.C1@3
a.cs:8 Go=C1.Go@4
a.php:4 __construct?
a.php:5 go?
a.php:8 __construct=D.__construct@4
a.php:9 go=D.go@5
a.ts:3 super?
a.ts:4 go?
`},
	{"a name that a file has from itself", `
-- src/lib.rs --
pub mod naive;
pub mod prelude {
    pub use crate::{Date};
}
pub use naive::Date;
mod tests {
    use crate::Date;
    fn t() { Date::make(); }
}
-- src/naive/mod.rs --
pub mod date;
pub use self::date::Date;
mod tests {
    use crate::Date;
    fn t() { Date::make(); }
}
-- src/naive/date.rs --
pub struct Date;
impl Date { pub fn make() -> Date { Date } }
mod tests {
    use crate::Date;
    fn t() { Date::make(); }
}
-- src/read.rs --
use crate::Date;
pub struct Enc;
impl Enc { pub fn make() {} }
fn f() { Date::make(); Enc::make(); }
mod tests {
    use crate::read::{Enc};
    fn t() { Enc::make(); }
}
-- src/two.rs --
#[cfg(unix)]
use crate::naive::Date;
#[cfg(windows)]
use other::Date;
fn f() { Date::make(); }
-- web/index.ts --
export * from "./a";
export { one, two as deux } from "./b";
-- web/a.ts --
export * from "./index";
export function two() {}
-- web/b.ts --
export { one, two } from "./index";
export * from "./c";
-- web/c.ts --
export function one() {}
-- web/d.ts --
import { one, deux } from "./index";
one(); deux();
-- pkg/__init__.py --
from .a import run
-- pkg/a.py --
from .b import run
def go():
    from pkg import run
    run()
-- pkg/b.py --
try:
    from pkg import run
except ImportError:
    def run(): pass
-- c.py --
from pkg import run
run()
`, `
c.py:2 run=run@pkg/b.py:4
pkg/a.py:4 run=run@pkg/b.py:4
src/lib.rs:8 make=Date.make@src/naive/date.rs:2
src/naive/date.rs:5 make=Date.make@2
src/naive/mod.rs:5 make=Date.make@src/naive/date.rs:2
src/read.rs:4 make=Date.make@src/naive/date.rs:2 make=Enc.make@3
src/read.rs:7 make=Enc.make@3
src/two.rs:5 make~Date.make@src/naive/date.rs:2
web/d.ts:2 one=one@web/c.ts:1 deux=two@web/a.ts:2
`},
	{"imports that lead back", `
-- src/x.rs --
pub struct Date;
impl Date { pub fn make() {} }
mod tests {
    use crate::Date;
    fn t() { Date::make(); }
}
-- src/lib.rs --
pub use y::Date;
#[cfg(windows)]
pub use z::Date;
-- src/y.rs --
pub use crate::Date;
-- src/z.rs --
types!();
-- pkg/__init__.py --
from .a import run as start
-- pkg/a.py --
try:
    from pkg import start
except ImportError:
    from .b import start
run = start
-- pkg/b.py --
def start(): pass
-- c.py --
from pkg import start
start()
`, `
c.py:2 start=start@pkg/b.py:1
pkg/a.py:5 &start=start@pkg/b.py:1
src/x.rs:5 make=Date.make@2
`},
	{"function types with methods", `
-- a.go --
package a
import "x/b"
type Foo struct{}
func (*Foo) Go() {}
type H func() *Foo
func (H) Go() {}
func (H) Only() {}
func one() *Foo { return nil }
func two() *Foo { return nil }
func f(c bool) {
	var h H = one
	if c { h = two }
	y := h()
	y.Go()
	h.Go()
	h.Only()
}
func g() {
	var h H = one
	y := h()
	y.Go()
	h.Go()
}
var hook H = one
func set() { hook = two }
func use() {
	y := hook()
	y.Go(); hook.Go()
}
func k() {
	h := one
	h = two
	h().Go()
}
func p(h H) {
	h()
	h = two
	h()
}
var plain func() *Foo = one
var other H = Foo.gone
func q() { plain(); other(); plain().Go() }
var far func() = b.Three
func s() { far() }
-- b/b.go --
package b
func Three() {}
-- go.mod --
module x
`, `
a.go:11 &one=x.one@8
a.go:12 &two=x.two@9
a.go:13 h~x.one@8|x.two@9
a.go:14 Go=x.Foo.Go@4
a.go:15 Go=x.H.Go@6
a.go:16 Only=x.H.Only@7
a.go:19 &one=x.one@8
a.go:20 h~x.one@8
a.go:21 Go=x.Foo.Go@4
a.go:22 Go=x.H.Go@6
a.go:24 &one=x.one@8
a.go:25 &two=x.two@9
a.go:27 hook~x.one@8|x.two@9
a.go:28 Go=x.Foo.Go@4 Go=x.H.Go@6
a.go:31 &one=x.one@8
a.go:32 &two=x.two@9
a.go:33 h~x.one@8|x.two@9 Go=x.Foo.Go@4
a.go:36 h~x.two@9
a.go:37 &two=x.two@9
a.go:38 h~x.two@9
a.go:40 &one=x.one@8
a.go:42 plain=x.one@8 other? plain=x.one@8 Go=x.Foo.Go@4
a.go:43 &Three=x/b.Three@b/b.go:2
a.go:44 far=x/b.Three@b/b.go:2
`},
	{"names of several modules through another file", `
-- base.py --
def load(x): pass
class K: pass
-- dev.py --
def load(x): pass
def only(x): pass
class K: pass
-- compat.py --
try:
  from base import load, K
except ImportError:
  from dev import load, K
-- compat2.py --
try:
  from base import load, K
except ImportError:
  def load(x): pass
  class K: pass
-- compat3.py --
from base import load
def load(x): pass
-- stars.py --
from base import *
from dev import *
load(1)
only(1)
gone(1)
-- b.py --
from compat import load, K
load(1); K()
from compat2 import load as two, K as K2
two(1); K2()
import compat
compat.load(1)
from stars import load as three
three(1)
from compat3 import load as four
four(1)
from compat import gone
gone(1)
`, `
b.py:2 load~load@base.py:1|load@dev.py:1 K~K@base.py:2
b.py:4 two~load@base.py:1|load@compat2.py:4 K2~K@compat2.py:5
b.py:6 load~load@base.py:1|load@dev.py:1
b.py:8 three~load@base.py:1|load@dev.py:1
b.py:10 four=load@compat3.py:2
b.py:12 gone?
stars.py:3 load~load@base.py:1|load@dev.py:1
stars.py:4 only=only@dev.py:2
stars.py:5 gone?
`},
	{"a function and a variable of one name in a function", `
-- a.py --
def outer(fast):
  def step(x): pass
  if fast:
    step = quick
  step(1)
def quick(x): pass
def step(x): pass
def other():
  step(1)
def deep():
  step = quick
  def inner():
    def step(x): pass
    step(1)
  step(1)
def loop():
  for step in quick: pass
  step(1)
-- a.js --
function outer(fast) { function step(x) {} if (fast) step = quick; step(1); }
function quick(x) {}
function deep() { let step = quick; function inner() { function step(x) {} step(1); } step(1); }
function deep2() { let step = quick; function inner() { step(1); } }
`, `
a.js:1 &quick=quick@2 step~step@1|quick@2
a.js:3 &quick=quick@2 step=step@3 step=quick@2
a.js:4 &quick=quick@2 step=quick@2
a.py:4 &quick=quick@6
a.py:5 step~step@2|quick@6
a.py:9 step=step@7
a.py:11 &quick=quick@6
a.py:14 step=step@13
a.py:15 step=quick@6
a.py:18 step?
`},
	{"a method of what is around a type in a chain", `
-- A.java --
class Bar { void go() {} }
class Foo { Bar get() { return null; } void go() {} Bar next() { return null; } }
class A {
  void a(Optional<Foo> o, Foo f, Optional<Bar> b) {
    o.get().go();
    o.orElse(f).go();
    o.map(x).go();
    f.get().go();
    o.get().get().go();
    o.get().next().go();
    o.next(); o.get(); b.get();
  }
}
-- a.cpp --
struct Bar { void go() {} };
struct Foo { Bar *get() { return 0; } void go() {} Bar *next() { return 0; } };
void a(std::unique_ptr<Foo> p, Foo *q) {
  p.get()->go();
  p->get()->go();
  p->next()->go();
  q->get()->go();
}
struct Low { void reset() {} void go() {} };
void b(Low *p) { auto a = *p; a.reset(); a.go(); }
void c() { auto s = std::make_unique<Low>(); s.reset(); s->reset(); s->go(); }
void e() { auto o = std::make_optional<Low>(); o.reset(); o->go(); }
struct A { virtual void step() {} };
struct B { virtual void step() {} };
struct D : public B, public A {};
void d(A *a, B *b) { a->step(); b->step(); }
-- a.rs --
struct Bar;
struct Foo;
impl Bar { fn go(&self) {} }
impl Foo { fn go(&self) {} fn next(&self) -> Bar { Bar } fn near(&self) -> Bar { Bar } }
fn a(m: Mutex<Foo>, f: Foo) {
  m.next().go();
  m.near().go();
  f.next().go();
}
struct Own;
impl Own { fn go(&self) {} }
impl Clone for Own { fn clone(&self) -> Own { Own } }
fn b(a: Arc<Own>, c: Rc<Own>, d: Own) { a.clone().go(); c.clone(); d.clone(); }
-- a.ts --
class Foo { go() {} get() { return this; } }
type Optional<T> = T | undefined;
function f(o: Optional<Foo>) { o.go(); }
`, `
A.java:5 get? go=Foo.go@2
A.java:6 orElse? go=Foo.go@2
A.java:7 map? go?
A.java:8 get=Foo.get@2 go=Bar.go@1
A.java:9 get? get=Foo.get@2 go=Bar.go@1
A.java:10 get? next=Foo.next@2 go=Bar.go@1
A.java:11 next? get? get?
a.cpp:4 get? go~Bar.go@1|Foo.go@2|Low.go@9
a.cpp:5 get=Foo.get@2 go~Bar.go@1|Foo.go@2|Low.go@9
a.cpp:6 next=Foo.next@2 go=Bar.go@1
a.cpp:7 get=Foo.get@2 go=Bar.go@1
a.cpp:10 reset=Low.reset@9 go=Low.go@9
a.cpp:11 make_unique? reset? reset=Low.reset@9 go=Low.go@9
a.cpp:12 make_optional? reset~1 go~Bar.go@1|Foo.go@2|Low.go@9
a.cpp:16 step=A.step@13 step=B.step@14
a.rs:6 next~Foo.next@4 go~Bar.go@3
a.rs:7 near=Foo.near@4 go=Bar.go@3
a.rs:8 next=Foo.next@4 go=Bar.go@3
a.rs:13 clone~Own.clone@12 go=Own.go@11 clone~Own.clone@12 clone=Own.clone@12
a.ts:3 go=Foo.go@1
`},
	{"the class by a name of its own", `
-- a.py --
class A:
  def __init__(self, x): pass
  def make(self):
    cls = self.__class__
    cls(1)
    cls.table()
  def make2(self):
    cls = type(self)
    cls(1)
    cls.table()
  def make3(self):
    kind = type(self)
    kind(1)
    kind.table()
    type(self).table()
    type(self)(1)
    type(x).table()
    type(self.x).table()
  def make4(self):
    self.__class__.table()
    self.__class__(1)
    self.__class__.__name__.lower()
  @classmethod
  def table(cls): pass
class H:
  def test(self):
    class In:
      def send(h): pass
      def get(h):
        self.send()
        h.send()
    return In
  def send(self): pass
class L:
  def test(self):
    cls = self.__class__
    class In:
      def __init__(h): pass
      def get(h):
        cls(1)
    return In
  def __init__(self, x): pass
-- a.js --
class A { go() {} }
class B { go() {} m() { type(this).go(); } }
function type(x) { return new A(); }
`, `
a.js:2 type=type@3 go~A.go@1|B.go@2
a.js:3 A=A@1
a.py:5 cls=A.__init__@2
a.py:6 table=A.table@24
a.py:8 type?
a.py:9 cls=A.__init__@2
a.py:10 table=A.table@24
a.py:12 type?
a.py:13 kind?
a.py:14 table=A.table@24
a.py:15 type? table=A.table@24
a.py:16 type?
a.py:17 type? table?
a.py:18 type? table?
a.py:20 table=A.table@24
a.py:21 __class__?
a.py:22 lower?
a.py:30 send=H.send@33
a.py:31 send=In.send@28
a.py:40 cls=L.__init__@42
`},
	{"the nearest method in a struct", `
-- a.go --
package a
type base struct{}
func (base) Read() {}
func (base) Far() {}
type wrap struct{ base }
type Reader interface{ Read() }
type C struct { wrap; Reader }
type O struct { base; Read func() }
type Store interface{ Get() }
type Db struct{}
func (Db) Get() {}
type Svc struct { Store }
type Plain struct { wrap }
type In struct { Read func() }
type Mid struct { In }
func (Mid) Read() {}
type Top struct { Mid }
func g(m Mid, t Top) { m.Read(); t.Read() }
func f(c C, o O, s Svc, p Plain) {
	c.Read()
	o.Read()
	s.Get()
	p.Read()
	c.Far()
	o.Far()
}
`, `
a.go:18 Read=Mid.Read@16 Read=Mid.Read@16
a.go:20 Read~base.Read@3|Mid.Read@16
a.go:21 Read~2
a.go:22 Get~Db.Get@11
a.go:23 Read=base.Read@3
a.go:24 Far=base.Far@4
a.go:25 Far=base.Far@4
`},
	{"names from two modules", `
-- lib.rs --
mod one; mod two; mod a; mod b; mod c; mod d;
-- a.rs --
#[cfg(unix)]
use crate::one::run;
#[cfg(windows)]
use crate::two::run;
use crate::one::far;
fn a() { run(); far(); }
-- one.rs --
pub fn run() {}
pub fn far() {}
-- two.rs --
pub fn run() {}
-- b.rs --
pub use crate::a::run;
fn b() { run(); }
-- c.rs --
use crate::one::*;
use crate::two::*;
fn c() { run(); far(); }
-- d.rs --
use crate::one::run;
fn run() {}
fn d() { run(); }
-- e.js --
import { x as far } from "./gone.js";
export { load } from "./f.js";
export * from "./g.js";
far();
-- f.js --
export function load() {}
-- g.js --
export function load() {}
export function only() {}
-- h.js --
import { load, only } from "./e.js";
load(); only();
-- a/B.java --
package a;
public class B { public static void load() {} }
-- a/C.java --
package a;
public class C { public static void save() {} }
-- b/D.java --
package b;
import static a.B.*;
import static a.C.*;
class D { void go() { load(); save(); } }
`, `
a.rs:6 run~run@one.rs:1|run@two.rs:1 far=far@one.rs:2
b.rs:2 run~run@one.rs:1|run@two.rs:1
b/D.java:4 load=B.load@a/B.java:2 save=C.save@a/C.java:2
c.rs:3 run~run@one.rs:1|run@two.rs:1 far=far@one.rs:2
d.rs:3 run=run@2
e.js:4 far?
h.js:2 load=load@f.js:1 only=only@g.js:2
`},
}

func TestCallTargets(t *testing.T) {
	for _, c := range targetCases {
		ix := build(t, c.files)
		check(t, ix)
		compare(t, c.name, targetLines(ix), c.want)
	}
}

// What a variable can hold and how many classes above one count is limited.
func TestManyValuesAndParents(t *testing.T) {
	var src strings.Builder
	src.WriteString("package a\nvar hook = f0\nfunc use() { hook() }\nfunc g() { l := f0\n")
	for i := range 300 {
		fmt.Fprintf(&src, "l, hook = f%d, f%d\n", i, i)
	}
	src.WriteString("l() }\n")
	for i := range 20 { // each class above is reached in many ways
		fmt.Fprintf(&src, "type A%d struct { *A%d; *B%d }\ntype B%d struct { *A%d; *B%d }\n", i, i+1, i+1, i, i+1, i+1)
	}
	src.WriteString("type A20 struct{}\nfunc (A20) deep() {}\ntype B20 struct{}\nfunc (a A0) use() { a.deep() }\n")
	for i := range 300 {
		fmt.Fprintf(&src, "func f%d() {}\n", i)
	}
	p := parsed{vars: map[string][]variable{}}
	readGo(&FileInfo{Path: "a.go", Lang: "go", Content: src.String()}, &p)
	if n := len(p.vars["l"][0].expr); n < 100 || n > maxNameBytes+10 {
		t.Errorf("%d bytes of values", n)
	}
	var py strings.Builder
	py.WriteString("class C0:\n  def far(self): pass\nclass C1(C0):\n  def near(self): pass\n")
	for i := 2; i <= maxAbove; i++ {
		fmt.Fprintf(&py, "class C%d(C%d): pass\n", i, i-1)
	}
	fmt.Fprintf(&py, "class Z(C%d):\n  def go(self): self.near(); self.far()\n", maxAbove-1)
	py.WriteString("class A0:\n  def low(self): self.low()\nclass B0: pass\n")
	for i := range 12 { // and each class below
		fmt.Fprintf(&py, "class A%d(A%d, B%d): pass\nclass B%d(A%d, B%d): pass\n", i+1, i, i, i+1, i, i)
	}
	py.WriteString("class Last(A12):\n  def low(self): pass\n")
	ix := Build(context.Background(), &Source{Files: []File{{"a.go", src.String()}, {"a.py", py.String()}}}, Limits{})
	asked := 0
	tables := newTables(ix, []*parsed{{}, readFile(ix.Files[1], func() bool { return false })}, func() bool { asked++; return false })
	want := 3*len(ix.Files) + len(tables.classes)
	for _, c := range tables.classes {
		if len(c.bases) > 0 {
			want += 1 + len(c.bases)
		}
	}
	if asked != want {
		t.Errorf("asked %d times whether to stop, want %d", asked, want)
	}
	for _, c := range ix.Calls {
		switch c.Name {
		case "hook":
			if c.Certainty != Ambiguous || c.Candidates > maxTargets+2 {
				t.Errorf("hook: %s, %d", c.Certainty, c.Candidates)
			}
		case "near", "far", "deep":
			if (len(c.Targets) == 1) != (c.Name != "far") {
				t.Errorf("%s: %v", c.Name, c.Targets)
			}
		case "low":
			if len(c.Targets) != 2 || c.Certainty != ByName {
				t.Errorf("%s: %s, %v", c.Name, c.Certainty, c.Targets)
			}
		}
	}
}

// The classes below one are gathered once, and only for a name that another class has, too.
func TestClassesBelow(t *testing.T) {
	ix := build(t, "-- a.py --\nclass A:\n  def own(self): pass\n  def both(self): pass\nclass B(A):\n  def both(self): pass\nclass C(B): pass\n")
	r := &resolver{tables: ix.tables, work: maxWork}
	a := int32(slices.IndexFunc(ix.tables.classes, func(c *class) bool { return c.name == "A" }))
	if found := r.implementers(a, "own"); len(found) != 1 || len(r.branches) != 0 {
		t.Errorf("own: %v, %v", found, r.branches)
	}
	if found := r.implementers(a, "both"); len(found) != 2 || len(r.branches) != 1 {
		t.Errorf("both: %v, %v", found, r.branches)
	}
	if all := r.below(a); len(all) != 3 || &all[0] != &r.below(a)[0] {
		t.Errorf("below: %v", all)
	}
}

// What functions assign to a variable of a package is looked at once for each call, also
// when it is the variable itself.
func TestPackageVariablePutBack(t *testing.T) {
	src := "-- a.go --\npackage a\nvar hook = f\nfunc f() {}\nfunc g() {}\n"
	for i := range 30 {
		src += fmt.Sprintf("func g%d() { old := hook; hook = g; hook(); hook = old }\n", i)
	}
	ix := build(t, src+"-- a_test.go --\npackage a\nfunc h() {}\nfunc in() {"+strings.Repeat(" hook = h;", 5*maxTargets)+" }\n")
	never := func() bool { return false }
	r := &resolver{tables: newTables(ix, []*parsed{readFile(ix.Files[0], never), readFile(ix.Files[1], never)}, never), work: maxWork}
	for file, want := range []int{2, 3} {
		v := r.lookup(int32(file), 0, "hook", 0)
		slices.Sort(v.funcs)
		if n := len(slices.Compact(v.funcs)); n != want || v.sure {
			t.Errorf("file %d: %d functions, sure %v", file, n, v.sure)
		}
	}
	if used := maxWork - r.work; used > 100 {
		t.Errorf("%d steps", used)
	}
	for _, n := range []int{len(r.sets[key{ix.Files[0].scope, "hook"}]), len(r.testSets[key{ix.Files[0].scope, "hook"}])} {
		if n != maxTargets+1 {
			t.Errorf("%d values are kept", n)
		}
	}
}

// The tables answer after the build as well, when the variables of the files are gone.
func TestPackageVariableAfterBuild(t *testing.T) {
	ix := build(t, "-- a_linux.go --\npackage a\nvar run = one\nfunc one() {}\n-- a_other.go --\npackage a\nvar run = two\nfunc two() {}\n-- b.go --\npackage a\n")
	for file, want := range []string{"one", "two", "one two"} {
		r := &resolver{tables: ix.tables, work: maxWork}
		var got []string
		for _, id := range r.lookup(int32(file), 0, "run", 0).funcs {
			got = append(got, ix.Symbols[id].Name)
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s: %q, want %s", ix.Files[file].Path, got, want)
		}
	}
}

func TestRubyPrependFibonacciAndTruncation(t *testing.T) {
	// 30-module Fibonacci prepend hierarchy: Mi prepends Mi-1 and Mi-2.
	var fib strings.Builder
	fib.WriteString("-- fib.rb --\nmodule M0\n  def hit; end\nend\nmodule M1\n  def hit; end\nend\n")
	for i := 2; i < 30; i++ {
		fmt.Fprintf(&fib, "module M%d\n  prepend M%d\n  prepend M%d\n", i, i-1, i-2)
		if i == 29 {
			fib.WriteString("  def go; hit; end\n")
		}
		fib.WriteString("end\n")
	}
	src := tree(fib.String())
	var before, after runtime.MemStats
	start := time.Now()
	runtime.ReadMemStats(&before)
	ix := Build(context.Background(), src, Limits{})
	runtime.ReadMemStats(&after)
	took := time.Since(start)
	if took > 2*time.Second*slowdown {
		t.Errorf("Fibonacci Ruby prepend took %v", took)
	}
	// Buggy expansion allocated ~24.3 MB (1.66M entries); bounded expansion stays small.
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 8<<20 {
		t.Errorf("Fibonacci Ruby prepend allocated %d bytes", alloc)
	}
	if len(ix.Truncated) != 0 {
		t.Errorf("30 distinct ancestors should not truncate: %q", ix.Truncated)
	}
	var m29 *class
	for _, c := range ix.tables.classes {
		if len(c.order) > 30 {
			t.Errorf("%s has %d ancestors, want <= 30", c.name, len(c.order))
		}
		seen := map[int32]bool{}
		for _, id := range c.order {
			if seen[id] {
				t.Errorf("%s has duplicate ancestor %s", c.name, ix.tables.classes[id].name)
			}
			seen[id] = true
		}
		if c.name == "M29" {
			m29 = c
		}
	}
	if m29 == nil || len(m29.order) != 30 {
		t.Fatalf("M29 order len = %v, want 30", m29)
	}
	// Ruby MRO for Mi prepending Mi-1 then Mi-2 places M0 first and M29 last.
	if got0, gotLast := ix.tables.classes[m29.order[0]].name, ix.tables.classes[m29.order[29]].name; got0 != "M0" || gotLast != "M29" {
		t.Errorf("M29 order starts with %s and ends with %s, want M0..M29", got0, gotLast)
	}
	hitResolved := false
	for _, c := range ix.Calls {
		if c.Name == "hit" {
			hitResolved = true
			if c.Certainty != Exact || len(c.Targets) != 1 || ix.Symbols[c.Targets[0]].Owner != "M0" {
				t.Errorf("hit resolved to %s %v, want exact M0.hit", c.Certainty, c.Targets)
			}
		}
	}
	if !hitResolved {
		t.Error("expected call to hit in M29.go")
	}

	// Distinct ancestors exceeding maxAbove must stay bounded, keep self, and report truncation.
	var deep strings.Builder
	deep.WriteString("-- deep.rb --\nmodule D0\n  def base; end\nend\n")
	for i := 1; i <= maxAbove+10; i++ {
		fmt.Fprintf(&deep, "module D%d\n  prepend D%d\n", i, i-1)
		if i == maxAbove+10 {
			deep.WriteString("  def own; end\n  def run; own; end\n")
		}
		deep.WriteString("end\n")
	}
	ixDeep := build(t, deep.String())
	for _, c := range ixDeep.tables.classes {
		if len(c.order) > maxAbove {
			t.Errorf("%s has %d ancestors, want <= %d", c.name, len(c.order), maxAbove)
		}
	}
	if !slices.ContainsFunc(ixDeep.Truncated, func(s string) bool { return strings.Contains(s, "ancestors") }) {
		t.Errorf("expected ancestor truncation note, got %q", ixDeep.Truncated)
	}
	ownResolved := false
	for _, c := range ixDeep.Calls {
		if c.Name == "own" {
			ownResolved = true
			wantOwner := fmt.Sprintf("D%d", maxAbove+10)
			if c.Certainty != Exact || len(c.Targets) != 1 || ixDeep.Symbols[c.Targets[0]].Owner != wantOwner {
				t.Errorf("own resolved to %s %v, want exact %s.own", c.Certainty, c.Targets, wantOwner)
			}
		}
	}
	if !ownResolved {
		t.Error("expected own method call to resolve on truncated class")
	}
}
