package codegraph

import (
	"strings"
	"testing"
)

// taintScopes has names that are declared once more inside of a block or a statement. The
// marks are those of taintMarked.
var taintScopes = map[string]string{
	"go": `
-- a.go --
package a

func header() {
	x := "c"
	if x := src.get("a"); x != "" {
		db.run(x) // HIT
	} else if y := x; y != "" {
		db.run(y) // HIT
	} else {
		db.run(x) // HIT
	}
	db.run(x)
}

func block() {
	x, y := "c", "c"
	if on() {
		x := src.get("a")
		y = src.get("a")
		db.run(x) // HIT
	}
	db.run(x)
	db.run(y) // HIT
}

func clean() {
	x := src.get("a")
	if on() {
		x := "c"
		db.run(x)
	}
	db.run(x) // HIT
	if x := "c"; on() {
		db.run(x)
	}
	db.run(x) // HIT
}

func loops() {
	name, i := "c", src.get("a")
	for _, name := range src.get("a") {
		db.run(name) // HIT
	}
	db.run(name)
	for i := 0; i < 3; i++ {
		db.run(i)
	}
	db.run(i) // HIT
	for _, name = range src.get("a") {
		on()
	}
	db.run(name) // HIT
	for x := src.get("a"); x != ""; x = next(x) {
		db.run(x) // HIT
	}
	for x := "c"; x != ""; x = "d" {
		db.run(x)
	}
}

func partly() {
	x := "c"
	if on() {
		x, err := src.get("a"), on()
		db.run(x) // HIT
		x, more := "c", err
		db.run(x, more)
	}
	db.run(x)
	if on() {
		x = src.get("a")
		x := "c"
		db.run(x)
	}
	db.run(x) // HIT
}

func empty() {
	x := "c"
	for {
		var x string
		db.run(x)
		x = src.get("a")
		db.run(x) // HIT
	}
	db.run(x)
}

func last() {
	x := "c"
	if on() {
		if x := src.get("a"); on() {
			db.run(x) // HIT
		}
	}
	db.run(x)
	p := &item{}
	p.name = src.get("a")
	{
		p := &item{}
		db.run(p.name)
	}
	db.run(p.name) // HIT
}

func closure() {
	x, y := "c", "c"
	each(func() {
		x := src.get("a")
		y = src.get("a")
		db.run(x) // HIT
	})
	db.run(x)
	db.run(y) // HIT
	z := src.get("a")
	each(func(z string) {
		db.run(z)
	})
	db.run(z) // HIT
}

func cases(k int, c chan string) {
	x, y := "c", "c"
	switch k {
	case 1:
		x := src.get("a")
		db.run(x) // HIT
	case 2:
		db.run(x)
		y = src.get("a")
	case 3:
		y := "c"
		db.run(y)
	}
	db.run(x)
	db.run(y) // HIT
	switch x := src.get("a").(type) {
	case string:
		db.run(x) // HIT
	}
	db.run(x)
	if on() {
		z := src.get("a")
		switch k {
		case 1:
			on()
		}
		db.run(z) // HIT
	}
	db.run(z)
}

func leaves() {
	x := src.get("a")
	if on() {
		x := "c"
		db.run(x)
		return
	} else {
		x = "c"
	}
	db.run(x)
}

func given(p *item, q *item) {
	if on() {
		p := &item{}
		p.name = src.get("a")
		db.run(p.name) // HIT
	}
	q.name = src.get("a")
}

func gives() {
	p, q := &item{}, &item{}
	given(p, q)
	db.run(p.name)
	db.run(q.name) // HIT
}

var (
	a = "c"
	b = src.get("a")
)
`,
	"javascript": `
-- a.js --
function block() {
  let x = 'c', y = 'c', z = src.get('a')
  if (on()) {
    const x = src.get('a')
    y = src.get('a')
    let w = 'c', z = 'c'
    db.run(x) // HIT
    db.run(z)
  }
  db.run(x)
  db.run(y) // HIT
  db.run(z) // HIT
}

function loops() {
  let x = 'c', y = 'c'
  for (const x of src.get('a')) {
    db.run(x) // HIT
  }
  db.run(x)
  for (y of src.get('a')) on()
  db.run(y) // HIT
  for (const x of src.get('a')) db.run(x) // HIT
  db.run(x)
  x = src.get('a')
  for (const x of list) db.run(x)
  for (let x = 0, y = 0; x < 3; x++) { db.run(x, y) }
  db.run(x) // HIT
  db.run(y) // HIT
}

function patterns() {
  let a = 'c', b = 'c', c = 'c'
  {
    const { a, b: [b] } = src.get('a')
    ;({ c } = src.get('a'))
    db.run(a) // HIT
    db.run(b) // HIT
  }
  db.run(a)
  db.run(b)
  db.run(c) // HIT
}

function whole() {
  if (on()) {
    var x = src.get('a')
  }
  db.run(x) // HIT
  var y = 'c'
  each(function () {
    if (on()) {
      var y = src.get('a')
    }
    db.run(y) // HIT
  })
  db.run(y)
}

function caught() {
  let e = src.get('a')
  try {
    on()
  } catch (e) {
    db.run(e)
  }
  db.run(e) // HIT
  let x = 'c'
  try {
    let x = src.get('a')
    db.run(x) // HIT
  } finally {
    db.run(x)
  }
  db.run(x)
}

function empty() {
  let x = 'c'
  if (on()) {
    let x
    x = src.get('a')
    db.run(x) // HIT
  }
  db.run(x)
}

function branches(k) {
  let x = src.get('a')
  if (k) x = 'c'
  else x = 'd'
  db.run(x)
  switch (k) {
    case 1: {
      const x = src.get('a')
      db.run(x) // HIT
      break
    }
    default:
      db.run(x)
  }
  db.run(x)
}
`,
	"typescript": `
-- a.ts --
function block(k: number): void {
  let x: string = 'c', y: string = 'c'
  if (on()) {
    const x: string = src.get('a')
    y = src.get('a')
    db.run(x) // HIT
  }
  db.run(x)
  db.run(y) // HIT
  for (const [x, z] of Object.entries(src.get('a'))) {
    db.run(z) // HIT
  }
  db.run(x)
}
`,
	"java": `
-- A.java --
class A {
    String x = "c", y = "c";

    void block(int k) {
        if (k > 1) {
            String x = src.get("a"), z = "c";
            db.run(x); // HIT
            db.run(z);
        }
        db.run(x);
        for (String x : src.get("a")) {
            db.run(x); // HIT
        }
        db.run(x);
        try (Reader x = src.get("a")) {
            db.run(x); // HIT
        } catch (IOException x) {
            db.run(x);
        }
        db.run(x);
    }

    void either(boolean on) {
        if (on) y = "c";
        else y = src.get("a");
    }

    void reads() {
        db.run(this.y); // HIT
    }
}
`,
	"csharp": `
-- A.cs --
class A {
    void Block(int k) {
        var y = "c";
        if (k > 1) {
            var x = src.get("a");
            y = src.get("a");
            db.run(x); // HIT
        }
        using (var x = src.get("a")) {
            db.run(x); // HIT
        }
        foreach (var x in src.get("a")) {
            db.run(x); // HIT
        }
        db.run(x);
        db.run(y); // HIT
        if (k > 2) {
            using var z = src.get("a");
            db.run(z); // HIT
        }
        db.run(z);
    }
}
`,
	"c": `
-- a.c --
void block(int k) {
    char *x = "c", *y = "c", *z = "c";
    if (k) {
        char *x = src.get("a"), *z = src.get("b");
        y = src.get("a");
        db.run(x); // HIT
        db.run(z); // HIT
    }
    db.run(x);
    db.run(y); // HIT
    db.run(z);
    while (k) {
        char *x;
        db.run(x);
        x = src.get("a");
        db.run(x); // HIT
    }
    db.run(x);
    switch (k) {
    case 1:
        x = "d";
        char *z = src.get("a");
    case 2:
        db.run(z); // HIT
    }
    db.run(z);
}
`,
	"cpp": `
-- a.cpp --
void block(int k) {
    std::string x = "c", y = "c";
    if (auto x = src.get("a"); k) {
        db.run(x); // HIT
    }
    db.run(x);
    for (const auto& x : src.get("a")) {
        db.run(x); // HIT
    }
    db.run(x);
    {
        std::string x(src.get("a"));
        auto [y, z] = src.get("a");
        db.run(x); // HIT
        db.run(y); // HIT
    }
    db.run(x);
    db.run(y);
    if (k) {
        delete y;
        y = src.get("a");
    }
    db.run(y); // HIT
}
`,
	"rust": `
-- a.rs --
fn block(k: i32) {
    let x = "c";
    let mut y = "c";
    if k > 1 {
        let x = src.get("a");
        y = src.get("a");
        db.run(x); // HIT
    }
    db.run(x);
    db.run(y); // HIT
    if let Some(x) = src.get("a") {
        db.run(x); // HIT
    }
    db.run(x);
    for x in src.get("a") {
        db.run(x); // HIT
    }
    db.run(x);
    match src.get("a") {
        Some(x) => {
            db.run(x); // HIT
        }
        None => db.run(x),
    }
    db.run(x);
}
`,
	// The languages without a scope for a block.
	"python": `
-- a.py --
def block():
    x = "c"
    if on():
        x = src.get("a")
    db.run(x)  # HIT
    for y in src.get("a"):
        pass
    db.run(y)  # HIT
    with src.get("a") as z:
        pass
    db.run(z)  # HIT
    w = "c"
    v = [w for w in src.get("a")]
    db.run(w)
    v = each(lambda w: src.get("a"))
    db.run(w)
`,
	"ruby": `
-- a.rb --
def block
  x = 'c'
  if on
    x = src.get('a')
  end
  db.run(x) # HIT
  for y in src.get('a') do
    on
  end
  db.run(y) # HIT
end
`,
	"php": `
-- a.php --
<?php
function block() {
    $x = 'c';
    if (on()) {
        $x = $src->get('a');
    }
    $db->run($x); // HIT
    foreach ($src->get('a') as $y) {
        on();
    }
    $db->run($y); // HIT
}
`,
}

func TestSliceScopes(t *testing.T) { taintMarked2(t, taintScopes) }

// taintDecides has values that only decide which other value is taken.
var taintDecides = map[string]string{
	"go": `
-- a.go --
package a

func compared() string {
	x := src.get("a")
	ok := x == "1"
	db.run(ok)
	db.run(x != "1", x >= "1")
	db.run(x < "1" && on())
	db.run(!on(x))
	db.run(x + "1") // HIT
	db.run(on(x) || on()) // HIT
	db.run(list[x == "1"])
	m := map[bool]string{x == "1": "a"}
	db.run(m)
	n := a.b<x
	db.run(n) // HIT
	return x
}

func inner() {
	x := src.get("a")
	ok := passes(x) == "1"
	db.run(ok)
	db.run(tells(x))
}

func passes(x string) string {
	db.run(x) // HIT
	return x
}

func tells(x string) bool {
	return x == "1"
}
`,
	"python": `
-- a.py --
def compared(rows):
    x = src.get("a")
    y = "a" if x == "1" else "b"
    db.run(y)
    y = "a" if x else "b"
    db.run(y)
    y = x if on() else "b"
    db.run(y)  # HIT
    y = "a" if on() else x
    db.run(y)  # HIT
    y = x if x else "b"
    db.run(y)  # HIT
    y = x or "b"
    db.run(y)  # HIT
    db.run(x in rows, x not in rows, x is None, not x)
    db.run(rows[0] if check(x) else rows[1])
    y = [r for r in rows if r != x]
    db.run(y)
    y = [r for r in x if r != "1"]
    db.run(y)  # HIT
    y = {"a": x == "1", "b": "c"}
    db.run(y)
    y = {"a": x, "b": "c" == "d"}
    db.run(y)  # HIT
    y = (x == "1") or on()
    db.run(y)
    y = (lambda v: v == x)
    db.run(y)
    db.run(a=x == "1")
    db.run(a="1" == "2", b=x)  # HIT
    if x == "1": db.run("a")
    if db.run(x) == "1" or on():  # HIT
        on()
`,
	"javascript": `
-- a.js --
function compared(o) {
  const x = src.get('a')
  let y = x ? 'a' : 'b'
  db.run(y)
  y = x === '1' ? 'a' : 'b'
  db.run(y)
  y = on() ? x : 'b'
  db.run(y) // HIT
  y = on() ? 'a' : x
  db.run(y) // HIT
  y = on() ? 'a' : x ? 'b' : 'c'
  db.run(y)
  y = x ? on() ? 'a' : 'b' : 'c'
  db.run(y)
  y = x || 'b'
  db.run(y) // HIT
  y = x ?? 'b'
  db.run(y) // HIT
  y = o === '1' || x
  db.run(y) // HIT
  y = x !== '1' && o
  db.run(y)
  y = !x
  db.run(y)
  y = x in o
  db.run(y)
  y = x instanceof A
  db.run(y)
  db.run({ a: x ? 'a' : 'b' }, [x > 3])
  db.run({ a: on() ? 'a' : 'b', b: x }) // HIT
  db.run(o, () => x === '1')
  db.run(` + "`a ${x ? 'b' : 'c'}`" + `)
  db.run(` + "`a ${on() ? x : 'c'}`" + `) // HIT
  for (const k in x) db.run(k) // HIT
  const page = <Page a={x} > b </Page>
  db.run(page) // HIT
}
`,
	"typescript": `
-- a.ts --
function compared(o?: string, p?: number): string {
  const x = src.get('a')
  const y: string = x ? 'a' : 'b'
  db.run(y)
  const m = new Set<string>([x!])
  db.run(m) // HIT
  return x === o ? 'a' : 'b'
}

function uses() {
  db.run(compared())
}
`,
	"java": `
-- A.java --
class A {
    void compared(String o) {
        String x = src.get("a");
        String y = x == null ? "a" : "b";
        db.run(y);
        y = o == null ? x : "b";
        db.run(y); // HIT
        boolean k = x instanceof String;
        db.run(k);
        List<String> l = new ArrayList<String>(x);
        db.run(l); // HIT
    }
}
`,
	"csharp": `
-- A.cs --
class A {
    void Compared(string? o) {
        var x = src.get("a");
        string? y = x == null ? "a" : "b";
        db.run(y);
        y = o is null ? x : "b";
        db.run(y); // HIT
        var k = x is null;
        db.run(k);
        y = x ?? "b";
        db.run(y); // HIT
        while ((y = src.get("a")) != null) {
            db.run(y); // HIT
        }
        if (src.get("a") is string s && s != "") {
            db.run(s); // HIT
        }
    }
}
`,
	"php": `
-- a.php --
<?php
function compared($o) {
    $x = $src->get('a');
    $y = $x ? 'a' : 'b';
    $db->run($y);
    $y = $x ?: 'b';
    $db->run($y); // HIT
    $y = $o === null ? $x : 'b';
    $db->run($y); // HIT
    $y = !$x;
    $db->run($y);
    $y = ['a' => $x == '1', 'b' => 'c'];
    $db->run($y);
}
`,
	"c": `
-- a.c --
void compared(char *o) {
    char *x = src.get("a");
    char *y = x ? "a" : "b";
    db.run(y);
    y = o ? x : "b";
    db.run(y); // HIT
    int k = x == o;
    db.run(k);
    k = o->a > x[0];
    db.run(k);
    if ((y = src.get("a")) != 0 && k > 1) {
        db.run(y); // HIT
    }
}
`,
	"cpp": `
-- a.cpp --
void compared(std::string o) {
    auto x = src.get("a");
    auto y = x.empty() ? "a" : "b";
    db.run(y);
    y = o.empty() ? x : "b";
    db.run(y); // HIT
    std::ostringstream s;
    s << "a" << x;
    db.run(s); // HIT
}
`,
	"rust": `
-- a.rs --
fn compared(o: &str) {
    let x = src.get("a");
    let y = if x == "1" { "a" } else { "b" };
    db.run(y);
    let y = if on(x) { "a" } else { "b" };
    db.run(y);
    let y = if o == "1" { x } else { "b" };
    db.run(y); // HIT
    let k = !x;
    db.run(k);
    let z = format!("{}", x);
    db.run(z); // HIT
}
`,
	"ruby": `
-- a.rb --
def compared(o)
  x = src.get('a')
  y = x ? 'a' : 'b'
  db.run(y)
  y = o == 'a' ? x : 'b'
  db.run(y) # HIT
  y = x =~ /a/
  db.run(y)
  y = not(x)
  db.run(y)
  y = x || 'b'
  db.run(y) # HIT
end
`,
}

func TestSliceDecides(t *testing.T) { taintMarked2(t, taintDecides) }

// taintCalled has functions that are written where they are used: they are called in
// place or through a variable, or take a value apart.
var taintCalled = map[string]string{
	"go": `
-- a.go --
package a

func inPlace() {
	x := src.get("a")
	go func(y string) {
		db.run(y) // HIT
	}(x)
	defer func(y, z string) {
		db.run(y)
		db.run(z) // HIT
	}("c", x)
	func(y string) {
		db.run(y)
	}("c")
	n := func(y string) string { return y }(x)
	db.run(n) // HIT
}

func variable() {
	h := func(p, q string) {
		db.run(p) // HIT
		db.run(q)
	}
	k := func(p string) {
		db.run(p)
	}
	x := src.get("a")
	h(x, "c")
	k("c")
	x = "c"
	h(x, x)
}

func later() {
	h := func(p string) string {
		db.run(p) // HIT
		return p
	}
	h("c")
	db.run(h(src.get("b"), "c")) // HIT
}

func again(on bool) {
	var h func(p string, n int)
	h = func(p string, n int) {
		db.run(p) // HIT
		if n > 0 {
			h(p+"c", n-1)
		}
	}
	h(src.get("a"), 3)
}

func others() {
	h := func(p string) { db.run(p) }
	o.h(src.get("a"))
	h("c")
}

func filled() {
	out := ""
	add := func(p string) {
		out = p
	}
	db.run(out)
	add(src.get("a"))
	db.run(out) // HIT
}
`,
	"javascript": `
-- a.js --
function inPlace() {
  const x = src.get('a');
  (function (y) {
    db.run(y) // HIT
  })(x);
  ((y, z) => {
    db.run(y)
    db.run(z) // HIT
  })('c', x);
  (y => db.run(y))(x); // HIT
  (y => db.run(y))('c');
  (function (y) { db.run(y) }('c'));
  (function (y) { db.run(y) }(x)); // HIT
}

function variable() {
  let h
  h = function (p) {
    db.run(p) // HIT
  }
  h(src.get('a'))
  let k = function (p) { db.run(p) }
  k('c')
}
`,
	"python": `
-- a.py --
def variable():
    run = lambda c, d: db.run(c)  # HIT
    x = src.get("a")
    run(x, "c")
    other = lambda c, d: db.run(d)
    other(x, "c")
    (lambda c: db.run(c))(x)  # HIT
    (lambda c: db.run(c))("c")
    keyed = lambda c, d: db.run(d)  # HIT
    keyed(d=x, c="c")

def cases(k):
    match src.get("a"):
        case {"cmd": c}:
            db.run(c)  # HIT
        case [a, *rest] if a != "c":
            db.run(rest)  # HIT
        case Item(name=n, size=Size.BIG) | n:
            db.run(n)  # HIT
            db.run(Size)
            db.run(name)
        case (str() | None) as s:
            db.run(s)  # HIT
        case _:
            db.run(k)
    match k:
        case {"cmd": c}:
            db.run(c)
    match src.get("a"):
        case {"cmd": e}:
            on()
    db.run(e)  # HIT
`,
	"rust": `
-- a.rs --
fn cases(k: Option<String>) {
    match src.get("a") {
        Some(a) => {
            db.run(a); // HIT
        }
        None => {}
    }
    match src.get("a") {
        Some(a) => db.run(a), // HIT
        None => {}
    }
    match k {
        Some(a) => db.run(a),
        None => {}
    }
}

fn variable() {
    let x = src.get("a");
    let h = |p: &str| db.run(p); // HIT
    h(x);
    let k = |p| { db.run(p); };
    k("c");
}
`,
	"java": `
-- A.java --
class A {
    void chained() {
        String x = src.get("a");
        StringBuilder sb = new StringBuilder();
        sb.append("a").append("b");
        db.run(sb);
        sb.append("a").append(x).append("b");
        db.run(sb.toString()); // HIT
        List<Object> l = new ArrayList<>();
        l.get(0).append(x);
        db.run(l);
    }

    void variable() {
        Consumer<String> h = p -> db.run(p); // HIT
        h.accept(src.get("a"));
        Consumer<String> k = p -> db.run(p);
        k.accept("c");
    }

    void cases(Object k) {
        switch (src.get("a")) {
            case String s -> db.run(s); // HIT
            default -> db.run(k);
        }
    }
}
`,
	"csharp": `
-- A.cs --
class A {
    void Chained() {
        var x = src.get("a");
        var sb = new StringBuilder();
        sb.Append("a").Append("b");
        db.run(sb);
        sb.Append("a").Append(x);
        db.run(sb); // HIT
        Action<string> h = p => db.run(p); // HIT
        h(x);
        Action<string> k = p => db.run(p);
        k.Invoke("c");
    }

    void Cases(object k) {
        switch (src.get("a")) {
            case string s:
                db.run(s); // HIT
                break;
            case 1:
                db.run(k);
                break;
        }
    }
}
`,
	"php": `
-- a.php --
<?php
function variable() {
    $x = $src->get('a');
    $h = function ($p) use ($db) {
        $db->run($p); // HIT
    };
    $h($x);
    $k = fn($p) => $db->run($p);
    $k('c');
    (function ($p) use ($db) {
        $db->run($p); // HIT
    })($x);
}
`,
	"cpp": `
-- a.cpp --
void variable() {
    auto x = src.get("a");
    auto h = [&](const std::string& p) { db.run(p); }; // HIT
    h(x);
    auto k = [](std::string p) { db.run(p); };
    k("c");
    [&](std::string p) { db.run(p); }(x); // HIT
}
`,
	"ruby": `
-- a.rb --
def variable
  x = src.get('a')
  h = lambda { |p| db.run(p) } # HIT
  h.call(x)
  k = lambda { |p| db.run(p) }
  k.call('c')
  b = []
  b.push('c').push(x)
  db.run(b) # HIT
end
`,
}

func TestSliceCalled(t *testing.T) { taintMarked2(t, taintCalled) }

// taintNamed has variables that are called like a word of another language, or like one that
// is a name here because of what is behind it.
var taintNamed = map[string]string{
	"go": `
-- a.go --
package a

func words() {
	match := src.get("a")
	db.run(match) // HIT
	catch := "c"
	db.run(catch)
	panic, b := "c", src.get("a")
	db.run(panic)
	db.run(b) // HIT
	super, this := src.get("a"), "c"
	db.run(super) // HIT
	db.run(this)
}

func leaves() {
	a := src.get("a")
	panic("c")
	db.run(a)
}
`,
	"python": `
-- a.py --
class A(B):
    def __init__(self, base):
        self.base = base
        self.cmd = 'c'

    def use(self):
        db.run(self.base) # HIT
        db.run(self.cmd)

def fill():
    return A(src.get('a'))

class C:
    def objects(self):
        base = src.get('a')
        parent = 'c'
        db.run(parent)
        db.run(base) # HIT
        static = src.get('a')
        db.run(static) # HIT
        db.run(self.cmd)

    @classmethod
    def made(cls):
        cls.made = src.get('a')
        db.run(cls.made) # HIT
        db.run(cls.dir)

def given(base='c'):
    parent = src.get('a')
    db.run(base)
    db.run(parent) # HIT

def words():
    a = src.get('a')
    exit = 'c'
    exit += 'c'
    exit.b()
    db.run(a) # HIT
    exit()
    db.run(a)
`,
	"javascript": `
-- a.js --
function objects() {
  const parent = src.get('a')
  const base = 'c'
  db.run(parent) // HIT
  db.run(base)
}
function words() {
  let a = src.get('a')
  exit('c')
  db.run(a) // HIT
  strcpy(a, 'c')
  db.run(a) // HIT
}
`,
	"java": `
-- A.java --
class A {
    String cmd = "c";
    void objects() {
        String parent = src.get("a");
        db.run(cmd);
        String base = "c";
        db.run(base);
        db.run(parent); // HIT
    }
    void given(String in, String out) {
        db.run(in); // HIT
        db.run(out);
    }
    void gives() { given(src.get("a"), "c"); }
}
`,
	"csharp": `
-- A.cs --
class A : B {
    string cmd = "c";
    void Objects() {
        var parent = src.get("a");
        db.run(cmd);
        db.run(parent); // HIT
    }
    void Own() {
        base.dir = src.get("a");
        db.run(this.dir); // HIT
        db.run(this.cmd);
    }
    void Given(in string a, ref string b) {
        db.run(a); // HIT
        db.run(b);
    }
    void Gives() { var c = "c"; Given(src.get("a"), ref c); }
}
`,
	"cpp": `
-- a.cpp --
void A::objects() {
    std::string parent = src.get("a");
    db.run(this->cmd);
    std::string self = "c";
    db.run(self);
    db.run(parent); // HIT
}
void copies() {
    char buf[100];
    strcpy(buf, src.get("a"));
    db.run(buf); // HIT
    strcpy(buf, "c");
    db.run(buf);
}
`,
	"rust": `
-- a.rs --
fn objects() {
    let base = src.get("a");
    let parent = String::from("c");
    db.run(parent);
    db.run(base); // HIT
}
`,
	"ruby": `
-- a.rb --
class A
  def objects
    parent = src.get('a')
    base = 'c'
    db.run(@cmd)
    db.run(base)
    db.run(parent) # HIT
  end

  def own
    self.own = src.get('a')
    db.run(@own) # HIT
    db.run(@dir)
  end
end
`,
	"php": `
-- a.php --
<?php
class A extends B {
    function own() {
        static::$cmd = $src->get('a');
        $db->run(parent::$cmd); // HIT
        $db->run(self::$cmd); // HIT
        $ase = $src->get('a');
        $db->run(base);
        $db->run(self::$dir);
    }
}
`,
	"c": `
-- a.c --
void copies(char *k) {
    char buf[100], other[100];
    char *h = src.get("a");
    strcpy(buf, h);
    if (k[0]) strcpy(buf, "c");
    db.run(buf); // HIT
    strcpy(buf, "c");
    db.run(buf);
    strcat(buf, h);
    db.run(buf); // HIT
    strcat(buf, "c");
    db.run(buf); // HIT
    snprintf(buf, 100, "%s %s", buf, k);
    db.run(buf); // HIT
    memcpy(buf, other, 100);
    db.run(buf);
    sprintf(buf, "%s", h);
    sprintf(buf + 4, "c");
    db.run(buf); // HIT
    strcpy(&buf[4], "c");
    db.run(buf); // HIT
    memcpy(&buf, "c", 2);
    db.run(buf); // HIT
    char *at = strcpy(buf + 4, "c");
    db.run(at); // HIT
    strncpy(buf, "c", 2);
    db.run(buf);
    strcpy(buf, h);
    sprintf(buf, "%s", k);
    db.run(buf);
    strcpy(buf, h);
    snprintf(buf, 9, "c");
    db.run(buf);
}

void parts(struct job *j) {
    j->cmd = src.get("a");
    strcpy(j->dir, "c");
    db.run(j->dir);
    strcpy(j->cmd, "c");
    db.run(j->cmd); // HIT
}

void leaves(char *a) {
    a = src.get("a");
    if (a[0]) exit(1);
    int abort = 1;
    db.run(a); // HIT
    abort = 2;
    db.run(a); // HIT
    char *exit = "c";
    if (abort) exit = src.get("a");
    else abort = 3;
    db.run(exit); // HIT
}

void ends(char *a) {
    a = src.get("a");
    exit(1);
    db.run(a);
}

void given(const char *in, char *out, unsigned long) {
    db.run(in); // HIT
    db.run(out);
}
void gives() { given(src.get("a"), "c", 1); }
`,
}

func TestSliceNamed(t *testing.T) { taintMarked2(t, taintNamed) }

// A word that a language does not have is a name in it.
func TestSliceForeignWords(t *testing.T) {
	for lang, text := range map[string]string{
		"go":         "a.go|package a\nfunc f() {\n\ta := src()\n\tW := \"c\"\n\trun(a)\n\tW = src()\n\trun(W)\n}\n",
		"python":     "a.py|def f():\n    a = src()\n    W = 'c'\n    run(a)\n    W = src()\n    run(W)\n",
		"javascript": "a.js|function f() {\n  let a = src(), W;\n  W('c');\n  run(a);\n  W = src();\n  run(W);\n}\n",
		"java":       "A.java|class A { void f() {\n  var a = src();\n  W('c');\n  run(a);\n  var W = src();\n  run(W);\n} }\n",
		"csharp":     "A.cs|class A { void f() {\n  var a = src();\n  W('c');\n  run(a);\n  var W = src();\n  run(W);\n} }\n",
		"php":        "a.php|<?php\nfunction f() {\n  $a = src();\n  W('c');\n  run($a);\n  $W = src();\n  run($W);\n}\n",
		"ruby":       "a.rb|def f\n  a = src()\n  W('c')\n  run(a)\n  W = src()\n  run(W)\nend\n",
		"rust":       "a.rs|fn f() {\n  let a = src();\n  W('c');\n  run(a);\n  let W = src();\n  run(W);\n}\n",
		"c":          "a.c|void f() {\n  char *a = src();\n  W('c');\n  run(a);\n  char *W = src();\n  run(W);\n}\n",
		"cpp":        "a.cpp|void f() {\n  auto a = src();\n  W('c');\n  run(a);\n  auto W = src();\n  run(W);\n}\n",
	} {
		file, text, _ := strings.Cut(text, "|")
		for w, has := range taintOnly {
			if has[lang] {
				continue
			}
			res := taintSlice(t, build(t, "-- "+file+" --\n"+strings.ReplaceAll(text, "W", w)), SliceQuery{Sources: []string{"src"}, Sinks: []string{"run"}})
			if res.PathsTotal != 2 {
				t.Errorf("%s in %s: %d paths", w, lang, res.PathsTotal)
			}
		}
	}
}

func taintMarked2(t *testing.T, texts map[string]string) {
	for lang, text := range texts {
		t.Run(lang, func(t *testing.T) {
			taintMarks(t, text, SliceQuery{Sources: []string{"src.get"}, Sinks: []string{"db.run"}, Limit: 50})
		})
	}
}
