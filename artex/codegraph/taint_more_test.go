package codegraph

import "testing"

// taintMore holds what the languages write in ways of their own. The marks are those of
// taintMarked. An object holds in each field all that it was made of.
var taintMore = map[string]string{
	"go": `
-- go.mod --
module example.com/app
-- a.go --
package app

type item struct {
	name, size string
}

func newItem(name string) *item {
	return &item{name: name}
}

func (i *item) SetSize(size string) {
	i.size = size
}

func (i *item) Size() string { return i.size }

func (i *item) Send() {
	db.run(i.name) // HIT
}

func objects() {
	i := newItem(src.get("a"))
	i.Send()
	j := &item{}
	j.SetSize(src.get("a"))
	db.run(j.Size()) // HIT
	db.run(j.name)
}

func typed(v any) {
	v = src.get("a")
	switch x := v.(type) {
	case string:
		db.run(x) // HIT
	default:
		db.run("x")
	}
	if x, ok := v.(string); ok && x != "" {
		db.run(x) // HIT
	}
	var b, c string = "x", src.get("a")
	db.run(b)
	db.run(c) // HIT
}

func waits(ch chan string) {
	select {
	case a := <-ch:
		db.run(a)
	case <-done:
		a := src.get("a")
		db.run(a) // HIT
	}
}

func spread() {
	all := []string{"x"}
	all = append(all, src.get("a"))
	many("x", all...)
	many("x", "y", src.get("a"))
}

func many(first string, rest ...string) {
	db.run(first)
	for _, r := range rest {
		db.run(r) // HIT
	}
}

func onlyKey(table map[string]string) {
	a := src.get("a")
	db.run(table[a])
	db.run(table["x"], len(a))
	db.run(a[1:]) // HIT
	n := len(a)
	db.run(n)
}

func plainError() {
	a := src.get("a")
	n, err := strconv.Atoi(a)
	db.run(err)
	db.run(n) // HIT
	err = fmt.Errorf("bad %s", a)
	db.run(err) // HIT
	n, err = other()
	db.run(err)
}

func rows() {
	a := src.get("a")
	b := ""
	store.QueryRow("SELECT b FROM t WHERE a = $1", a).Scan(&b)
	db.run(b)
	e := Item{ID: a}
	store.QueryRow(a).Scan(&e.Name, &b)
	db.run(b)
	db.run(e) // HIT
	list, _ := store.Query(a)
	db.run(list)
	db.run(a.Query("x")) // HIT
	db.run(a) // HIT
	for i, x := range a {
		db.run(i)
		db.run(x) // HIT
	}
	for k, x := range a {
		db.run(k) // HIT
		db.run(x) // HIT
	}
}

func labels() {
	a := ""
outer:
	for {
		for {
			db.run(a) // HIT
			a = src.get("a")
			continue outer
		}
	}
}

func inline() {
	run := func(a string) {
		db.run(a)
	}
	run("x")
	if a := src.get("a"); a != "" {
		db.run(a) // HIT
	} else if b := "x"; b != "" {
		db.run(b)
	}
}

func bracketed() {
	db.run(struct{ a string }{src.get("a")}, // HIT
		"x")
	db.run("x", // HIT
		src.get("a"))
}

func (i item) String() string {
	a := src.get("a")
	i.name = a
	other(i)
	return "x"
}
`,
	"python": `
-- a.py --
import os

async def waits():
    a = await src.get("a")
    async with open(a) as f:
        async for row in f:
            db.run(row)  # HIT
    for i, (k, v) in enumerate(rows):
        db.run(v)

def star(*args, **kw):
    db.run(args)  # HIT
    db.run(kw)

def calls():
    star("x", src.get("a"))
    a = src.get("a")
    return db.run(  # HIT
        "x",
        a,  # comment
    )

def nested(on):
    a = src.get("a")
    for i in range(3):
        if on:
            continue
        else:
            db.run(a)  # HIT
    else:
        a = "x"
    db.run("x"
           "y")
    a = {
        "k": src.get("a"),
    }
    db.run(a["k"])  # HIT
    db.run(a["l"])  # HIT

def merged(a=src.get("a"), b="x"):
    db.run(b)

def pair(a, b):
    db.run(b)  # HIT

def fills(p):
    p = src.get("a")

def spreads():
    a = src.get("a")
    pair(*a)
    x = "x"
    fills(x)
    db.run(x)
    y = [p for p in a]
    db.run(p)
    db.run(y)  # HIT

def swap():
    a = src.get("a")
    b = "x"
    a, b = b, a
    db.run(a)
    db.run(b)  # HIT
    c = d = b
    db.run(c)  # HIT
    db.run(d)  # HIT
    d: str = "x"
    db.run(d)

def compared():
    a = src.get("a")
    if a == "x":
        db.run("x")
    b = "y" if a else "z"
    first, *rest = a.split(",")
    db.run(rest)  # HIT
    del a

def matched(cmd):
    cmd = src.get("a")
    match cmd:
        case "x":
            db.run(cmd)  # HIT
        case _:
            pass

def guarded():
    a = src.get("a")
    with lock:
        a = "x"
    db.run(a)

class Base:
    def store(self):
        self.a = "x"

class Child(Base):
    @property
    def label(self):
        return self._label

    def fill(self):
        self._label = src.get("a")
        self.show(self._label)

    def show(self, a, *, b=None):
        db.run(a)  # HIT
        db.run(b)

    @staticmethod
    def helper(a):
        db.run(a)  # HIT

    def more(self):
        Child.helper(src.get("a"))

def yields():
    yield src.get("a")

def reads():
    for a in yields():
        db.run(a)  # HIT

def text():
    a = src.get("a")
    q = """
      select """ + a + """
    """
    db.run(q)  # HIT
    db.run(f"{a!r:>10}")  # HIT
    db.run("%s" % a)  # HIT
    db.run(r"{a}")
`,
	"javascript": `
-- a.js --
const first = async () => {
  const [a, b] = await Promise.all([src.get('a'), 'x'])
  db.run(a) // HIT
}

exports.second = function (x) {
  const o = { a: src.get('a'), run() { db.run('x') } }
  db.run(o.a) // HIT
  db.run(o.b) // HIT
  const { a: { c } } = o
  db.run(c) // HIT
}

function chain() {
  fetch('/x').then((r) => r.text()).then((t) => { db.run(t) })
  src.get('a')
    .trim()
    .then((t) => { db.run(t) }) // HIT
}

function either(q) {
  const a = src.get('a') || 'x'
  db.run(a) // HIT
  const b = q ? 'x' : 'y'
  db.run(b)
  let c
  if (q) c = src.get('a')
  db.run(c) // HIT
  c = 'x'
  db.run(c)
}

function tagged() {
  const a = src.get('a')
  db.run(` + "`a ${ f(`b ${a}`) } c`" + `) // HIT
  db.run(` + "`a`" + `)
  const re = /db.run(a)/g
}

function regular(a) {
  a = src.get('a')
  return a
    ? db.run(a) // HIT
    : db.run('x')
}

function kept() {
  let out = ''
  do {
    out = out + src.get('a')
  } while (out.length < 3)
  db.run(out) // HIT
  const m = new Map()
  m.set('k', src.get('a'))
  db.run(m.get('k')) // HIT
  const table = { x: 'y' }
  db.run(table[src.get('a')])
}

class A {
  #a = 'x'
  handle = () => {
    db.run(src.get('a')) // HIT
  }
  static make(a) { return new A(a) }
}

const list = src.get('a').map(function (row) {
  return row.name
})
db.run(list) // HIT
for (const k in list) {
  db.run(k) // HIT
}
label: for (;;) { break label }
`,
	"typescript": `
-- a.ts --
interface Row { a: string; b(x: string): void }

export default class Store<T extends Row> {
  constructor(private db2: Db) { }

  async load(@Body() body: { a: string }, id?: number): Promise<Array<Row>> {
    const rows = (await src.get<Row[]>('a')) as Row[]
    const a = <string>rows[0].a
    db.run(a) // HIT
    db.run(id)
    return rows.filter((r): r is Row => r.a !== '')
  }
}

function over(a: string): void
function over(a: number): void
function over(a: any) {
  db.run(a) // HIT
}

over(src.get('a'))

enum Kind { A = 'a' }
type Fn = (a: string) => void
const fn: Fn = (a) => db.run(a)
const o: { a: string } = { a: src.get('a')! }
db.run(o.a satisfies string) // HIT
`,
	"java": `
-- A.java --
public class A extends B implements C {
    static final String[] NAMES = {"a", "b"};

    A(String name) {
        this.name = name;
    }

    void use() {
        db.run(this.name); // HIT
    }

    static void make() {
        A a = new A(src.get("a"));
        a.use();
        for (int i = 0, n = NAMES.length; i < n; i++) db.run(NAMES[i]);
    }

    String chosen(int k) {
        String a = src.get("a");
        String b = switch (k) {
            case 1 -> a;
            default -> "x";
        };
        db.run(b); // HIT
        switch (k) {
            case 1:
                a = "x";
                break;
            case 2:
                db.run(a); // HIT
        }
        return k > 0 ? a : "x";
    }

    @Override
    public void annotated(@Param("a") final String a, Map<String, List<Integer>> m) throws Exception {
        String b = a;
        Object o = (Object) src.get("a");
        if (o instanceof String s && !s.isEmpty()) {
            db.run(o); // HIT
        }
        synchronized (this) {
            db.run(b);
        }
        do {
            b = b + o;
        } while (more());
        db.run(b); // HIT
    }

    enum Kind { X, Y; void f(String a) { db.run(a); } }
}
`,
	"php": `
-- a.php --
<html><?= $src->get('a') ?></html>
<?php
namespace App;
use App\Lib\Db;

function sinks() {
    $a = $src->get('a');
    [$b, 'k' => $c] = $a;
    list($d, $e) = $a;
    $db->run($e); // HIT
    $f = $a ?? 'x';
    $db->run($f); // HIT
    $g = function () use ($a) {
        $db->run($a); // HIT
    };
    $h = $on ? 'x' : 'y';
    $db->run($h);
    $q = <<<SQL
select $a
SQL;
    $db->run($q); // HIT
    $r = <<<'SQL'
select $a
SQL;
    $db->run($r);
    $db->run("x {$a['k']} y"); // HIT
    if ($on) $a = 'x'; else $a = 'y';
    $db->run($a);
}

function by_ref(&$into) {
    $into = $src->get('a');
}

function refs() {
    by_ref($b);
    $db->run($b); // HIT
}

final class Store extends Base {
    public function __construct(private string $name) {
        parent::__construct($name);
        self::send($name);
    }
    private static function send(string $a, ?string $b = null): void {
        $db->run($a); // HIT
        $db->run($b);
    }
    public static function make() {
        return new self($src->get('a'));
    }
}

foreach ($src->get('a') as $k => $v):
    $db->run($k); // HIT
    $db->run($v); // HIT
endforeach;
$x = match ($k) {
    'a' => $src->get('a'),
    default => 'x',
};
$db->run($x); // HIT
`,
	"c": `
-- a.c --
#define RUN(x) db.run(x)

typedef struct node { struct node *next; char buf[10]; } node_t;

int main(int argc, char **argv) {
    char *a, *b = "x";
    a = src.get(argv[1]);
    db.run(b);
    if ((b = strchr(a, 'x')) != NULL)
        db.run(b); // HIT
    char list[2][10] = { "x", "y" };
    for (int i = 0; i < 2; i++)
        db.run(list[i]);
    *b = 0;
    node_t *n = malloc(sizeof(node_t));
    memcpy(n->buf, a, 10);
    db.run(n->buf); // HIT
    db.run(n->next);
    do {
        a++;
    } while (*a);
    return db.run(a) ? 1 : 0; // HIT
}

void reads(int fd) {
    char buf[10], other[10];
    src.get(fd, buf, sizeof(buf));
    db.run(buf); // HIT
    db.run(other);
}
`,
	"cpp": `
-- a.cpp --
template <typename T>
class Box {
public:
    explicit Box(std::string name) : name_(name) {}
    void send() const { db.run(name_); }
    std::string name_;
};

std::string Store::load(const std::string &key, int n) {
    if (auto it = src.get(key); it != nullptr) {
        db.run(it->second); // HIT
    }
    std::string line;
    while (std::getline(in, line)) {
        db.run(line);
    }
    auto p = std::make_unique<Row>(Row{1, src.get("a")});
    db.run(p->name); // HIT
    std::string s{src.get("a")};
    db.run(s); // HIT
    int x = n ? 1 : 2;
    db.run(x);
    auto f = [this, &s](const auto& v) -> int { return db.run(v); };
    try {
        s = "x";
    } catch (const std::exception& e) {
        db.run(e.what());
    }
    db.run(s); // HIT
    return s;
}
`,
	"rust": `
-- a.rs --
pub struct Item<'a> { name: &'a str, size: String }

impl<'a> Item<'a> {
    pub fn new(name: &'a str) -> Self {
        Self { name, size: String::new() }
    }
    fn send(&self) -> Result<(), Error> {
        db.run(self.name)?; // HIT
        Ok(())
    }
}

fn measures() {
    let a = src.get("a");
    db.run(a.len());
    db.run(a.trim()); // HIT
}

async fn waits() -> Result<(), Error> {
    let item = Item::new(src.get("a").await?);
    item.send()?;
    let a = match src.get("a") {
        Some(v) if !v.is_empty() => v,
        _ => return Ok(()),
    };
    db.run(a); // HIT
    while let Some(row) = rows.next().await {
        db.run(row);
    }
    let Some(b) = src.get("a") else {
        return Ok(());
    };
    db.run(b); // HIT
    let (c, d) = ("x", b);
    db.run(d); // HIT
    let v: Vec<String> = vec![c.to_string()];
    db.run(v);
    let t = Point { x: 1, y: b };
    db.run(t); // HIT
    loop {
        break;
    }
    Ok(())
}

fn tail(on: bool) -> String {
    if on {
        return "x".into();
    }
    match on {
        true => {
            src.get("a")
        }
        false => String::new(),
    }
}

fn reads() {
    let mut buf = String::new();
    stdin.read_line(&mut buf);
    db.run(buf);
    src.get(&mut buf);
    db.run(buf); // HIT
    db.run(tail(true)); // HIT
}
`,
	"csharp": `
-- A.cs --
namespace App;

public record Row(string Name, int Size);

public class A : Base {
    public string Label { get; set; } = "x";
    private readonly Db _db;

    public A(Db db2) : base(db2) { _db = db2; }

    [HttpGet("{id}")]
    public async Task<IActionResult> Get([FromQuery] string id, CancellationToken ct = default) {
        var rows = await src.get<Row>("a").ConfigureAwait(false);
        db.run(rows?.Name); // HIT
        string b = id ?? "x";
        db.run(b);
        var n = rows switch {
            null => "x",
            _ => rows.Name,
        };
        db.run(n); // HIT
        if (rows is Row { Name: var name }) {
            db.run(name); // HIT
        }
        lock (_db) {
            b = src.get("a");
        }
        db.run(b); // HIT
        db.run($@"x {b} {{x}}"); // HIT
        return Ok(b);
    }

    public string Text => src.get("a");

    void Fill() {
        Label = src.get("a");
        db.run(this.Label); // HIT
        var o = new { a = Label, c = "x" };
        db.run(o.a); // HIT
    }
}
`,
	"ruby": `
-- a.rb --
module App
  class Store < Base
    attr_accessor :label

    def initialize(name, size: 1)
      @name = name
    end

    def send_it
      db.run(@name) # HIT
    end

    def self.make
      new(src.get('a')).send_it
    end

    def chosen(k)
      a = src.get('a')
      case k
      when 1
        a = 'x'
      when 2
        db.run(a) # HIT
      else
        a = 'y'
      end
      return db.run('x') unless a
      db.run(a) # HIT
      b = 'x'
      db.run(b) if a
      q = <<~SQL
        select #{a}
      SQL
      db.run(q) # HIT
      h = { k: a, 'l' => 'x' }
      db.run(h[:k]) # HIT
      a, b = b, a
      a ||= src.get('a')
      db.run(a) # HIT
    end
  end
end

src.get('a').each_with_index do |row, i|
  next if row.empty?
  db.run(row) # HIT
end

def lines
  db.run src.get('a') if more # HIT
  %w[a b].each { |p| db.run(p) }
  begin
    a = 'x'
  ensure
    db.run(a)
  end
end
`,
}

func TestSliceLanguagesMore(t *testing.T) {
	for lang, text := range taintMore {
		t.Run(lang, func(t *testing.T) {
			taintMarks(t, text, SliceQuery{Sources: []string{"src.get"}, Sinks: []string{"db.run"}, Limit: 50})
		})
	}
}
