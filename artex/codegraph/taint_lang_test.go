package codegraph

import (
	"fmt"
	"strings"
	"testing"
)

// taintMarked holds one project for each language. Every call of db.run is a sink, and
// src.get is the source. A sink with HIT behind it has a path, one with CUT has a path
// through the sanitizer scrub, and all others have none.
var taintMarked = map[string]string{
	"go": `
-- go.mod --
module example.com/app
-- app/a.go --
package app

import "example.com/app/app/lib"

func direct() {
	db.run(src.get("a")) // HIT
}

func local() {
	a := src.get("a")
	db.run("x", a) // HIT
	db.run("x")
}

func order() {
	a := "x"
	db.run(a)
	a = src.get("a")
	db.run(a) // HIT
	a = "y"
	db.run(a)
}

func round() {
	a := ""
	for i := 0; i < 3; i++ {
		db.run(a) // HIT
		a = src.get("a")
	}
}

func branch(on bool) {
	a := src.get("a")
	if on {
		a = "x"
		db.run(a)
	}
	db.run(a) // HIT
	if on {
		a = "x"
	} else {
		a = "y"
	}
	db.run(a)
}

func leave(on bool) {
	a := src.get("a")
	if on {
		db.run(a) // HIT
		return
	} else {
		a = "x"
	}
	db.run(a)
}

func helper() {
	a := src.get("a")
	put("x", a)
}

func put(a, b string) {
	db.run(a)
	db.run(b) // HIT
}

func second() {
	_, b := two()
	db.run(b) // HIT
	a, _ := two()
	db.run(a)
}

func two() (string, string) {
	return "x", src.get("a")
}

func result() {
	a, err := lib.Fetch()
	if err != nil {
		db.run(err)
	}
	db.run(a) // HIT
}

func wrapped() {
	a := src.get("a")
	db.run(lib.Pass("x", a)) // HIT
	db.run(lib.Pass(a, "x"))
}

func build() {
	a := src.get("a")
	b := "x" + strings.TrimSpace(a)
	b += "y"
	q := fmt.Sprintf("%s", b)
	db.run(q) // HIT
}

func listed() {
	var all []string
	for _, a := range src.get("a") {
		all = append(all, a)
	}
	m := map[string]string{}
	m["a"] = all[0]
	db.run(m["a"]) // HIT
}

func washed() {
	a := src.get("a")
	b := scrub(a)
	db.run(b) // CUT
	db.run(a) // HIT
	db.run(scrub(a)) // CUT
}

func looksLike() {
	a := src.get("a")
	db.run("a") // a
	b := "db.run(a)"
	other(a, b)
	// db.run(a)
}

func handler() {
	web.Handle("/", func(w Writer, r Request) {
		a := src.get("a")
		db.run(a) // HIT
	})
	a := src.get("a")
	go func() {
		db.run(a) // HIT
	}()
	defer func(a string) {
		db.run(a)
	}("x")
}

type store struct {
	name string
	size string
}

func (s *store) fill() {
	s.name = src.get("a")
	db.run(s.name) // HIT
	db.run(s.size)
}

func (s *store) use() {
	db.run(s.name) // HIT
	db.run(s.size)
}

func fields() {
	var s store
	s.name = src.get("a")
	db.run(s.name) // HIT
	db.run(s.size)
	db.run(s) // HIT
}

func chosen(k int) {
	a := src.get("a")
	switch k {
	case 1:
		db.run(a) // HIT
		a = "x"
	case 2:
		db.run(a) // HIT
		a = src.get("a")
	case 3:
		a = "x"
	default:
		a = "x"
	}
	db.run(a) // HIT
	switch k {
	case 1:
		a = "x"
	default:
		a = "y"
	}
	db.run(a)
	switch k {
	case 1:
		a = src.get("a")
	case 2:
		db.run(a)
	}
	db.run(a) // HIT
}

func channel(c chan string) {
	c <- src.get("a")
	b := <-c
	db.run(b) // HIT
}

func pointer() {
	var a string
	json.Unmarshal(src.get("a"), &a)
	db.run(a) // HIT
}

func again(n int, a string) {
	if n > 0 {
		again(n-1, src.get("a"))
	}
	db.run(a) // HIT
}

func shadow() {
	a := "x"
	db.run(a)
}
-- app/lib/b.go --
package lib

func Fetch() (string, error) {
	a := src.get("a")
	return a, nil
}

func Pass(a, b string) string {
	return b
}
`,
	"python": `
-- a.py --
from b import fetch, keep

def direct():
    db.run(src.get("a"))  # HIT

def local():
    a = src.get("a")
    db.run("x", a)  # HIT
    db.run("x")

def order():
    a = "x"
    db.run(a)
    a = src.get("a")
    db.run(a)  # HIT
    a = "y"
    db.run(a)

def round():
    a = ""
    while more():
        db.run(a)  # HIT
        a = src.get("a")

def branch(on):
    a = src.get("a")
    if on:
        a = "x"
        db.run(a)
    db.run(a)  # HIT
    if on:
        a = "x"
    elif more():
        a = "z"
    else:
        a = "y"
    db.run(a)

def inline(on):
    a = src.get("a")
    if on: a = "x"
    db.run(a)  # HIT
    if on: return
    a = "x"; db.run(a)

def helper():
    a = src.get("a")
    put("x", a)
    put(b="x", a=a)
    named(second=a)

def put(a, b):
    db.run(a)  # HIT
    db.run(b)  # HIT

def named(first="x", second=None):
    db.run(first)
    db.run(second)  # HIT

def pair():
    a, b = "x", src.get("a")
    db.run(a)
    db.run(b)  # HIT
    c, d = two()
    db.run(c)
    db.run(d)  # HIT

def two():
    return "x", src.get("a")

def result():
    a = fetch()
    db.run(a)  # HIT
    db.run(keep(a, "x"))  # HIT
    db.run(keep("x", a))

def build():
    a = src.get("a")
    q = f"x {a}"
    db.run(q)  # HIT
    q = "x {a}"
    db.run(q)
    q = "x %s" % (
        a,
    )
    db.run(q)  # HIT

def listed():
    parts = []
    parts.append(src.get("a"))
    db.run(" ".join(parts))  # HIT
    rows = [p.strip() for p in parts if p]
    db.run(rows)  # HIT
    for n, p in enumerate(parts):
        db.run(p)  # HIT

def washed():
    a = src.get("a")
    b = scrub(a)
    db.run(b)  # CUT
    a = scrub(a)
    db.run(a)  # CUT

def looks_like():
    a = src.get("a")
    db.run("a")  # a
    b = "db.run(a)"
    """ db.run(a) """
    # db.run(a)

def opened():
    with open(src.get("a")) as f, open("x") as g:
        db.run(f)  # HIT
        db.run(g)
    try:
        a = src.get("a")
    except ValueError:
        a = "x"
    db.run(a)  # HIT

def closures():
    a = src.get("a")
    def inner():
        db.run(a)  # HIT
    inner()
    f = lambda b: db.run(b)
    run(lambda: db.run(a))  # HIT

@app.route("/")
def handler():
    if (a := src.get("a")):
        db.run(a)  # HIT

class Store:
    def __init__(self, name):
        self.name = name
        self.size = "x"

    def fill(self):
        self.label = src.get("a")

    def use(self):
        db.run(self.label)  # HIT
        db.run(self.size)

    def show(self):
        db.run(self.name)  # HIT

def objects():
    s = Store(src.get("a"))
    s.show()

def index():
    d = {}
    d["a"] = src.get("a")
    db.run(d["a"])  # HIT
    db.run(d["b"])
    db.run(d)  # HIT

db.run(src.get("a"))  # HIT
-- b.py --
def fetch():
    return src.get("a")

def keep(a, b):
    return a
`,
	"javascript": `
-- a.js --
const { fetchIt, keep } = require('./b')

function direct() {
  db.run(src.get('a')) // HIT
}

function local() {
  const a = src.get('a')
  db.run('x', a) // HIT
  db.run('x')
}

function order() {
  let a = 'x'
  db.run(a)
  a = src.get('a')
  db.run(a) // HIT
  a = 'y'
  db.run(a)
}

function round() {
  let a = ''
  for (let i = 0; i < 3; i++) {
    db.run(a) // HIT
    a = src.get('a')
  }
}

function branch(on) {
  let a = src.get('a')
  if (on) {
    a = 'x'
    db.run(a)
  }
  db.run(a) // HIT
  if (on) a = 'x'
  else a = 'y'
  if (on)
    return db.run(a)
  if (on) { a = 'x' } else { a = 'y' }
  db.run(a)
}

function helper() {
  const a = src.get('a')
  put('x', a)
  opts({ first: 'x', second: a })
}

function put(a, b) {
  db.run(a)
  db.run(b) // HIT
}

function opts({ first, second = 'x' }) {
  db.run(second) // HIT
}

function result() {
  const a = fetchIt()
  db.run(a) // HIT
  db.run(keep(a, 'x')) // HIT
  db.run(keep('x', a))
}

function shapes() {
  const { a, b: c } = src.get('a')
  db.run(a) // HIT
  db.run(c) // HIT
  db.run(b)
  const [d, ...e] = src.get('a')
  db.run(e) // HIT
  const f = { g: d }
  db.run(f) // HIT
}

function build() {
  const a = src.get('a')
  const q = ` + "`x ${a}`" + `
  db.run(q) // HIT
  const r = 'x ${a}'
  db.run(r)
  let s = 'x'
  s += a
  s += 'y'
  db.run(s) // HIT
}

function listed() {
  const parts = []
  parts.push(src.get('a'))
  db.run(parts.join(' ')) // HIT
  for (const p of parts) db.run(p) // HIT
  parts.forEach((p) => {
    db.run(p) // HIT
  })
  parts.map(p => db.run(p)) // HIT
  others.map(p => db.run(p))
}

function washed() {
  const a = src.get('a')
  const b = scrub(a)
  db.run(b) // CUT
  db.run(a) // HIT
}

function looksLike() {
  const a = src.get('a')
  db.run('a') // a
  const b = 'db.run(a)'
  // db.run(a)
}

app.get('/x', (req, res) => {
  const a = src.get('a')
  db.run(a) // HIT
  load(a, (err, rows) => {
    db.run(rows) // HIT
  })
})

app.post('/y', async function (req, res) {
  await db.run(src.get('a')) // HIT
})

class Store {
  constructor(name) {
    this.name = name
    this.size = 'x'
  }
  fill() {
    this.label = src.get('a')
  }
  use() {
    db.run(this.label) // HIT
    db.run(this.size)
  }
  show() {
    db.run(this.name) // HIT
  }
}

function objects() {
  const s = new Store(src.get('a'))
  s.show()
}

function chosen(k) {
  const a = src.get('a')
  switch (k) {
    case 1:
      db.run('x')
      break
    default:
      db.run(a) // HIT
  }
  let b = 'x'
  switch (k) {
    case 1:
      b = a
    case 2:
      db.run(b) // HIT
      break
    case 3:
      b = a
      break
    case 4:
      db.run(b)
  }
  let d = a
  switch (k) {
    case 1:
      d = 'x'
      break
  }
  db.run(d) // HIT
  if (k) {
    d = 'x'
  } else return
  db.run(d)
  outer: while (k) {
    db.run(c) // HIT
    c = a
  }
  try {
    db.run(a?.b) // HIT
  } catch (e) {
    db.run(e)
  }
}

element.innerHTML = src.get('a')
db.run(src.get('a')) // HIT
-- b.js --
function fetchIt() {
  return src.get('a')
}

const keep = (a, b) => a

module.exports = { fetchIt, keep }
`,
	"typescript": `
-- a.ts --
import { fetchIt } from './b'

function direct(): void {
  db.run(src.get<string>('a')) // HIT
}

function local(): void {
  const a: string = src.get('a') as string
  const n: Map<string, number> = new Map()
  db.run('x', a!) // HIT
  db.run(n)
}

function order(): void {
  let a: string = 'x'
  db.run(a)
  a = src.get('a')
  db.run(a) // HIT
  a = 'y'
  db.run(a)
}

function helper(): void {
  put('x', src.get('a'))
}

function put(a: string, b?: string): void {
  db.run(a)
  db.run(b) // HIT
}

async function result(): Promise<void> {
  const a = await fetchIt()
  db.run(a) // HIT
  const b = scrub(a)
  db.run(b) // CUT
}

class Store {
  private label: string = 'x'
  constructor(private readonly size: string) {}

  fill(): void {
    this.label = src.get('a')
  }

  use(): string {
    db.run(this.size)
    return db.run(this.label) // HIT
  }
}

const handler = async (req: Request): Promise<void> => {
  const { a }: { a: string } = src.get('a')
  db.run(a) // HIT
}

function looksLike(): void {
  const a = src.get('a')
  db.run('a') // a
  const b = 'db.run(a)'
}

function round(rows: string[]): void {
  let a = ''
  for (const row of rows) {
    db.run(a) // HIT
    a = src.get(row)
  }
}
-- b.ts --
export async function fetchIt(): Promise<string> {
  return src.get('a')
}
`,
	"java": `
-- app/A.java --
package app;

import app.lib.B;

public class A {
    private String label;
    private String size;

    void direct() {
        db.run(src.get("a")); // HIT
    }

    void local() {
        String a = src.get("a");
        db.run("x", a); // HIT
        db.run("x");
    }

    void order() {
        String a = "x";
        db.run(a);
        a = src.get("a");
        db.run(a); // HIT
        a = "y";
        db.run(a);
    }

    void round() {
        String a = "";
        for (int i = 0; i < 3; i++) {
            db.run(a); // HIT
            a = src.get("a");
        }
    }

    void branch(boolean on) {
        String a = src.get("a");
        if (on)
            a = "x";
        db.run(a); // HIT
        if (on) {
            throw new Error(a);
        }
        if (on) {
            a = "x";
        } else {
            a = "y";
        }
        db.run(a);
    }

    void helper() {
        String a = src.get("a");
        put("x", a);
    }

    void put(String a, String b) {
        db.run(a);
        db.run(b); // HIT
    }

    void result() {
        String a = B.fetch();
        db.run(a); // HIT
        db.run(B.keep(a, "x")); // HIT
        db.run(B.keep("x", a));
    }

    void build() {
        StringBuilder q = new StringBuilder("x");
        q.append(src.get("a"));
        db.run(q.toString()); // HIT
        String s = String.format("%s", q);
        db.run(s); // HIT
    }

    void listed() {
        List<String> all = new ArrayList<>();
        all.add(src.get("a"));
        for (String p : all) {
            db.run(p); // HIT
        }
        all.forEach(p -> db.run(p)); // HIT
        all.stream().map(p -> {
            return db.run(p); // HIT
        });
        String[] parts = {"x", all.get(0)};
        db.run(parts[1]); // HIT
    }

    void washed() {
        String a = src.get("a");
        String b = scrub(a);
        db.run(b); // CUT
        db.run(a); // HIT
    }

    void looksLike() {
        String a = src.get("a");
        db.run("a"); // a
        String b = "db.run(a)";
        /* db.run(a); */
    }

    void fill() {
        this.label = src.get("a");
    }

    void use() {
        db.run(label); // HIT
        db.run(size);
        size = src.get("a");
        db.run(this.size); // HIT
        size = "x";
        db.run(size);
    }

    void tried() {
        String a = "x";
        try (Reader r = open(src.get("a"))) {
            a = r.read();
            db.run(a); // HIT
        } catch (Exception e) {
            db.run(e);
        } finally {
            db.run(a); // HIT
        }
    }

    void inner() {
        String a = src.get("a");
        new Thread(new Runnable() {
            public void run() {
                db.run(a); // HIT
            }
        }).start();
    }
}
-- app/lib/B.java --
package app.lib;

public class B {
    public static String fetch() {
        return src.get("a");
    }

    public static String keep(String a, String b) {
        return a;
    }
}
`,
	"php": `
-- a.php --
<?php
require 'b.php';

function direct() {
    $db->run($src->get('a')); // HIT
}

function local() {
    $a = $src->get('a');
    $db->run('x', $a); // HIT
    $db->run('x');
}

function order() {
    $a = 'x';
    $db->run($a);
    $a = $src->get('a');
    $db->run($a); // HIT
    $a = 'y';
    $db->run($a);
}

function round() {
    $a = '';
    while (more()) {
        $db->run($a); // HIT
        $a = $src->get('a');
    }
}

function branch($on) {
    $a = $src->get('a');
    if ($on) {
        $a = 'x';
        $db->run($a);
    } elseif (more()) {
        $db->run($a); // HIT
    }
    $db->run($a); // HIT
}

function helper() {
    $a = $src->get('a');
    put('x', $a);
}

function put($a, $b) {
    $db->run($a);
    $db->run($b); // HIT
}

function result() {
    $a = fetch_it();
    $db->run($a); // HIT
    $db->run(keep($a, 'x')); // HIT
    $db->run(keep('x', $a));
}

function build() {
    $a = $src->get('a');
    $q = "x $a y";
    $db->run($q); // HIT
    $r = 'x $a y';
    $db->run($r);
    $s = 'x';
    $s .= $a;
    $s .= 'y';
    $db->run($s); // HIT
    $t = ['k' => $a, 'l' => 'x'];
    $db->run($t['k']); // HIT
}

function listed() {
    $all = [];
    $all[] = $src->get('a');
    foreach ($all as $k => $p) {
        $db->run($p); // HIT
    }
    array_map(function ($p) {
        return $db->run($p); // HIT
    }, $all);
    array_map(fn($p) => $db->run($p), $all); // HIT
    [$b, $c] = $all;
    $db->run($c); // HIT
}

function washed() {
    $a = $src->get('a');
    $b = scrub($a);
    $db->run($b); // CUT
    $db->run($a); // HIT
}

function looksLike() {
    $a = $src->get('a');
    $db->run('a'); // $a
    $b = '$db->run($a)';
    # $db->run($a)
}

class Store {
    private $label;
    private $size;

    function fill() {
        $this->label = $src->get('a');
    }

    function use() {
        $db->run($this->label); // HIT
        $db->run($this->size);
    }
}

$a = $src->get('a');
if ($a):
    $db->run($a); // HIT
endif;
-- b.php --
<?php
function fetch_it() {
    return $src->get('a');
}

function keep($a, $b) {
    return $a;
}
`,
	"c": `
-- a.c --
#include "b.h"

void direct(void) {
    db.run(src.get("a")); // HIT
}

void local(void) {
    char *a = src.get("a");
    db.run("x", a); // HIT
    db.run("x");
}

void order(void) {
    char *a = "x";
    db.run(a);
    a = src.get("a");
    db.run(a); // HIT
    a = "y";
    db.run(a);
}

void round_trip(void) {
    char *a = "";
    while (more()) {
        db.run(a); // HIT
        a = src.get("a");
    }
}

void branch(int on) {
    char *a = src.get("a");
    if (on)
        a = "x";
    db.run(a); // HIT
    if (on) goto end;
    a = "x";
    db.run(a);
end:
    return;
}

static void put(const char *a, const char *b) {
    db.run(a);
    db.run(b); // HIT
}

void helper(void) {
    char *a = src.get("a");
    put("x", a);
}

void result(void) {
    char *a = fetch_it();
    db.run(a); // HIT
    db.run(keep(a, "x")); // HIT
    db.run(keep("x", a));
}

void copies(void) {
    char q[64], r[64], e[64];
    char *a = src.get("a");
    snprintf(q, sizeof(q), "x %s", a);
    db.run(q); // HIT
    strcpy(r, q);
    db.run(r); // HIT
    db.run(e);
    fill(a, r);
}

void out(char *into) {
    strcpy(into, src.get("a"));
}

void taken(void) {
    char b[64];
    out(b);
    db.run(b); // HIT
}

void washed(void) {
    char *a = src.get("a");
    char *b = scrub(a);
    db.run(b); // CUT
    db.run(a); // HIT
}

void looks_like(void) {
    char *a = src.get("a");
    db.run("a"); // a
    char *b = "db.run(a)";
    /* db.run(a); */
}

struct box { char *name; char *size; };

void fields(struct box *b) {
    b->name = src.get("a");
    db.run(b->name); // HIT
    db.run(b->size);
}

void chosen(int k) {
    char *a = src.get("a");
    switch (k) {
    case 1:
        a = "x";
        db.run(a);
        break;
    default:
        db.run(a); // HIT
    }
}
-- b.h --
char *fetch_it(void);
char *keep(char *a, char *b);
-- b.c --
#include "b.h"

char *fetch_it(void) {
    return src.get("a");
}

char *keep(char *a, char *b) {
    return a;
}
`,
	"cpp": `
-- a.cpp --
#include "b.hpp"

void direct() {
    db.run(src.get("a")); // HIT
}

void local() {
    const std::string a = src.get("a");
    std::map<std::string, int> n;
    db.run("x", a.c_str()); // HIT
    db.run(n);
}

void order() {
    auto a = std::string("x");
    db.run(a);
    a = src.get("a");
    db.run(a); // HIT
    a = "y";
    db.run(a);
}

void round_trip(const std::vector<std::string>& all) {
    std::string a;
    for (const auto& row : all) {
        db.run(a); // HIT
        db.run(row);
        a = src.get("a");
    }
}

void put(const std::string& a, const std::string& b) {
    db.run(a);
    db.run(b); // HIT
}

void helper() {
    put("x", src.get("a"));
}

void result() {
    auto a = lib::fetch_it();
    db.run(a); // HIT
}

void build() {
    std::ostringstream q;
    q << "x " << src.get("a");
    db.run(q.str()); // HIT
    std::vector<std::string> v;
    v.push_back(q.str());
    db.run(v[0]); // HIT
}

void closure() {
    auto a = src.get("a");
    std::for_each(v.begin(), v.end(), [&](int p) {
        db.run(a); // HIT
        db.run(p);
    });
}

void washed() {
    auto a = src.get("a");
    auto b = scrub(a);
    db.run(b); // CUT
}

void looks_like() {
    auto a = src.get("a");
    db.run("a"); // a
    auto b = "db.run(a)";
}

class Store {
    std::string label_;
    std::string size_;
public:
    void fill() {
        label_ = src.get("a");
    }
    void use() {
        db.run(label_); // HIT
        db.run(size_);
    }
};

void Other::fill() {
    this->name = src.get("a");
    db.run(this->name); // HIT
}
-- b.hpp --
namespace lib {
inline std::string fetch_it() {
    return src.get("a");
}
}
`,
	"rust": `
-- src/main.rs --
mod b;

fn direct() {
    db.run(src.get("a")); // HIT
}

fn local() {
    let a: String = src.get("a")?;
    db.run("x", &a); // HIT
    db.run("x");
}

fn order() {
    let mut a = "x";
    db.run(a);
    a = src.get("a");
    db.run(a); // HIT
    let a = "y";
    db.run(a);
}

fn round() {
    let mut a = String::new();
    for i in 0..3 {
        db.run(a); // HIT
        db.run(i);
        a = src.get("a");
    }
}

fn branch(on: bool) {
    let a = if on { src.get("a") } else { "x" };
    db.run(a); // HIT
    let b = match on {
        true => src.get("a"),
        _ => "x",
    };
    db.run(b); // HIT
}

fn some() {
    if let Some(a) = src.get("a") {
        db.run(a); // HIT
    }
    match src.get("a") {
        Ok(a) => db.run(a), // HIT
        Err(_) => db.run("x"),
    }
}

fn helper() {
    let a = src.get("a");
    put("x", &a);
}

fn put(a: &str, b: &str) {
    db.run(a);
    db.run(b); // HIT
}

fn result() {
    let a = b::fetch_it();
    db.run(a); // HIT
    db.run(b::keep(a, "x")); // HIT
    db.run(b::keep("x", a));
}

fn build() {
    let a = src.get("a");
    let q = format!("x {}", a);
    db.run(q); // HIT
    let mut s = String::from("x");
    s.push_str(&a);
    db.run(&s); // HIT
}

fn listed() {
    let all = src.get("a");
    all.iter().for_each(|p| db.run(p)); // HIT
    all.iter().map(|p| {
        db.run(p) // HIT
    });
}

fn washed() {
    let a = src.get("a");
    let b = scrub(&a);
    db.run(b); // CUT
    db.run(a); // HIT
}

fn looks_like() {
    let a = src.get("a");
    db.run("a"); // a
    let b = "db.run(a)";
}

struct Store {
    label: String,
    size: String,
}

impl Store {
    fn fill(&mut self) {
        self.label = src.get("a");
    }

    fn show(&self) {
        db.run(self.label); // HIT
        db.run(self.size);
    }
}
-- src/b.rs --
pub fn fetch_it() -> String {
    let a = src.get("a");
    a
}

pub fn keep(a: &str, b: &str) -> String {
    a.to_string()
}
`,
	"csharp": `
-- A.cs --
using System;

namespace App {
    public class A {
        private string label;
        private string size;

        void Direct() {
            db.run(src.get("a")); // HIT
        }

        void Local() {
            var a = src.get("a");
            db.run("x", a); // HIT
            db.run("x");
        }

        void Order() {
            string a = "x";
            db.run(a);
            a = src.get("a");
            db.run(a); // HIT
            a = "y";
            db.run(a);
        }

        void Round(string[] all) {
            string a = "";
            foreach (var row in all) {
                db.run(a); // HIT
                db.run(row);
                a = src.get("a");
            }
        }

        void Helper() {
            string a = src.get("a");
            Put("x", a);
            Named(second: a);
        }

        void Put(string a, string b) {
            db.run(a);
            db.run(b); // HIT
        }

        void Named(string first = "x", string second = "y") {
            db.run(first);
            db.run(second); // HIT
        }

        void Result() {
            var a = B.Fetch();
            db.run(a); // HIT
            db.run(B.Keep(a, "x")); // HIT
            db.run(B.Keep("x", a));
        }

        void Build() {
            string a = src.get("a");
            var q = $"x {a}";
            db.run(q); // HIT
            q = "x {a}";
            db.run(q);
            var o = new Command { Text = a };
            db.run(o); // HIT
        }

        void Listed() {
            var all = new List<string>();
            all.Add(src.get("a"));
            all.ForEach(p => db.run(p)); // HIT
            all.ForEach(p => {
                db.run(p); // HIT
            });
        }

        void Washed() {
            string a = src.get("a");
            string b = scrub(a);
            db.run(b); // CUT
            db.run(a); // HIT
        }

        void Out() {
            Take(src.get("a"), out var b);
            db.run(b); // HIT
        }

        void LooksLike() {
            string a = src.get("a");
            db.run("a"); // a
            string b = "db.run(a)";
        }

        void Fill() {
            this.label = src.get("a");
        }

        void Use() {
            db.run(label); // HIT
            db.run(size);
        }

        void Used() {
            using (var r = Open(src.get("a"))) {
                db.run(r); // HIT
            }
        }
    }
}
-- B.cs --
namespace App {
    public static class B {
        public static string Fetch() {
            return src.get("a");
        }

        public static string Keep(string a, string b) => a;
    }
}
`,
	"ruby": `
-- a.rb --
require_relative 'b'

def direct
  db.run(src.get('a')) # HIT
end

def local
  a = src.get('a')
  db.run('x', a) # HIT
  db.run 'x', a # HIT
  db.run('x')
end

def order
  a = 'x'
  db.run(a)
  a = src.get('a')
  db.run(a) # HIT
  a = 'y'
  db.run(a)
end

def round
  a = ''
  while more
    db.run(a) # HIT
    a = src.get('a')
  end
end

def branch(on)
  a = src.get('a')
  if on
    a = 'x'
    db.run(a)
  end
  db.run(a) # HIT
  a = 'x' if on
  db.run(a) # HIT
  if on
    a = 'x'
  else
    a = 'y'
  end
  db.run(a)
end

def helper
  a = src.get('a')
  put('x', a)
end

def put(a, b)
  db.run(a)
  db.run(b) # HIT
end

def result
  a = fetch_it
  db.run(a) # HIT
  db.run(keep(a, 'x')) # HIT
  db.run(keep('x', a))
end

def build
  a = src.get('a')
  q = "x #{a}"
  db.run(q) # HIT
  q = 'x #{a}'
  db.run(q)
  s = 'x'
  s << a
  db.run(s) # HIT
end

def listed
  all = [src.get('a')]
  all.each do |p|
    db.run(p) # HIT
  end
  all.each { |p| db.run(p) } # HIT
  others.each { |p| db.run(p) }
  b, c = 'x', all
  db.run(b)
  db.run(c) # HIT
end

def washed
  a = src.get('a')
  b = scrub(a)
  db.run(b) # CUT
  db.run(a) # HIT
end

def looks_like
  a = src.get('a')
  db.run('a') # a
  b = 'db.run(a)'
  c = :a
  db.run(:a)
end

class Store
  def fill
    @label = src.get('a')
  end

  def show
    db.run(@label) # HIT
    db.run(@size)
  end
end

begin
  a = src.get('a')
rescue StandardError
  a = 'x'
end
db.run(a) # HIT
-- b.rb --
def fetch_it
  src.get('a')
end

def keep(a, b)
  a
end
`,
}

// taintMarks compares the paths of a project with the marks in it.
func taintMarks(t *testing.T, text string, q SliceQuery) {
	t.Helper()
	ix := build(t, text)
	res, err := ix.Slice(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	mark := func(paths []SlicePath, what string) {
		for _, p := range paths {
			last := p.Steps[len(p.Steps)-1]
			if last.What != StepSink || p.Steps[0].What != StepSource {
				t.Errorf("a path does not go from a source to a sink: %+v", p)
			}
			got[fmt.Sprintf("%s:%d", last.File, last.Line)] += what
		}
	}
	mark(res.Paths, " HIT")
	mark(res.Blocked, " CUT")
	seen := 0
	for _, f := range ix.Files {
		for i, line := range strings.Split(f.Content, "\n") {
			key := fmt.Sprintf("%s:%d", f.Path, i+1)
			have := got[key]
			want := ""
			for _, m := range []string{" HIT", " CUT"} {
				if strings.HasSuffix(line, m) {
					want = m
					seen++
				}
			}
			if want == "" && have != "" || want != "" && !strings.Contains(have, want) || want == " CUT" && strings.Contains(have, " HIT") {
				t.Errorf("%s %s\n got %q, want %q", key, strings.TrimSpace(line), have, want)
			}
		}
	}
	if seen == 0 {
		t.Error("the project has no mark")
	}
	if res.Partial != "" || len(res.Truncated) > 0 {
		t.Errorf("partial %q, truncated %q", res.Partial, res.Truncated)
	}
}

func TestSliceLanguages(t *testing.T) {
	for lang, text := range taintMarked {
		t.Run(lang, func(t *testing.T) {
			taintMarks(t, text, SliceQuery{Sources: []string{"src.get"}, Sinks: []string{"db.run"}, Sanitizers: []string{"scrub"}, Limit: 50})
		})
	}
}
