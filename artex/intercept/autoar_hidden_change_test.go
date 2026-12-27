package intercept

import (
	"encoding/json"
	"testing"
	"time"
)

func inBrowser(tool, params string) json.RawMessage {
	return json.RawMessage(`{"tool_name":"` + browserTools + tool + `","params":` + params + `}`)
}

// A script and a click do not say what they change, and keep the host all the same.
func TestHiddenChangeKeepsTheHost(t *testing.T) {
	taken := func(l *lineTest) bool {
		if err := l.change(2, lineApp); err != nil {
			l.refused(err, "intent #1")
			return false
		}
		return true
	}
	holding := func(t *testing.T) *lineTest {
		l := newLineTest(t)
		l.ok(l.change(1, lineApp))
		taken(l)
		return l
	}
	never := func(l *lineTest) {
		l.Helper()
		for range 9 {
			l.later(time.Minute)
			if taken(l) {
				l.Fatal("two changes at once")
			}
		}
	}
	twoMinutesLater := func(l *lineTest) {
		l.Helper()
		l.later(LeaseHandOver - time.Second)
		if taken(l) {
			l.Fatal("too early")
		}
		l.later(time.Second)
		if !taken(l) {
			l.Fatal("the host does not pass on")
		}
	}
	t.Run("a script", func(t *testing.T) {
		l := holding(t)
		l.ok(l.call(1, "python3 race.py", func() { never(l) }))
		twoMinutesLater(l)
	})
	t.Run("a script that began before its check got the host", func(t *testing.T) {
		l := newLineTest(t)
		l.ok(l.call(1, "python3 race.py", func() {
			l.ok(l.change(1, lineApp))
			taken(l)
			never(l)
		}))
		twoMinutesLater(l)
	})
	t.Run("a command tool", func(t *testing.T) {
		l := holding(t)
		l.ok(l.tool(1, "race_tool", json.RawMessage(`{"n":20}`), func() {
			l.ok(CheckStatefulTool(l.ctx(1), "race_tool", nil, "./race --count 20", ""))
			stop := StartStatefulHeartbeat(l.ctx(1))
			never(l)
			stop()
		}))
		twoMinutesLater(l)
	})
	t.Run("clicks", func(t *testing.T) {
		l := holding(t)
		for range 9 {
			l.later(LeaseHandOver - time.Second)
			l.ok(l.tool(1, "ExecuteExtraTool", inBrowser("click", `{"element":"Pay","ref":"e3"}`), nil))
			if taken(l) {
				t.Fatal("two changes at once")
			}
		}
		l.ok(l.tool(1, "ExecuteExtraTool", inBrowser("snapshot", `{}`), nil))
		twoMinutesLater(l)
	})
	t.Run("a script in the background", func(t *testing.T) {
		l := holding(t)
		l.ok(l.call(1, "python3 race.py > out.txt 2>&1 &", nil))
		never(l)
		l.g.ReleaseIntent(lineTask, 1)
		if !taken(l) {
			t.Fatal("the run ended")
		}
	})
	t.Run("one that Bash left running", func(t *testing.T) {
		l := holding(t)
		runs := true
		l.ok(l.call(1, "python3 race.py", func() { KeepStatefulHosts(l.ctx(1), func() bool { return runs }) }))
		never(l)
		runs = false
		if taken(l) {
			t.Fatal("its end was a moment ago")
		}
		twoMinutesLater(l)
	})
	t.Run("what only reads", func(t *testing.T) {
		l := holding(t)
		l.later(LeaseHandOver - time.Second)
		l.ok(l.call(1, "curl -s https://"+lineApp+"/items | jq . > items.json; python3 -c 'import json; print(len(json.load(open(\"items.json\"))))'", nil))
		l.later(time.Second)
		if !taken(l) {
			t.Fatal("a read keeps the host")
		}
	})
}

// The former holder is told before it clicks on, once.
func TestHiddenChangeOfAFormerHolder(t *testing.T) {
	for name, call := range map[string]func(l *lineTest) error{
		"a script": func(l *lineTest) error { return l.call(1, "python3 race.py", nil) },
		"a click":  func(l *lineTest) error { return l.tool(1, "ExecuteExtraTool", inBrowser("click", `{"ref":"e3"}`), nil) },
	} {
		t.Run(name, func(t *testing.T) {
			l := newLineTest(t)
			l.ok(l.change(1, lineApp))
			l.ok(call(l))
			l.refused(l.change(2, lineApp))
			l.later(LeaseHandOver)
			l.ok(l.change(2, lineApp))
			err := call(l)
			l.refused(err, "host "+lineApp+" passed to intent #2", "did not run", "call wait_for_lease first")
			if LeaseNews(err) != err.Error() {
				t.Errorf("a tool cannot show it: %q", LeaseNews(err))
			}
			l.ok(call(l))
			l.ok(l.read(1, lineApp)) // it knows
		})
	}
}

func TestWhatHidesAChange(t *testing.T) {
	hides := func(tool string, in json.RawMessage, rendered, method string) bool {
		action, err := classifyHTTPActionDetailed(tool, in, rendered, method)
		if err != nil {
			t.Fatal(err)
		}
		return hidesChange(tool, in, rendered, method, action)
	}
	for _, cmd := range []string{
		"python3 race.py", "python3 -u ./race.py https://app.example.com/items", "./race", "bash race.sh", "source steps.sh", "node race.js",
		"cd work && python3 race.py --count 20", "timeout 60 python3 race.py", "nohup ./race >/dev/null 2>&1 &", "cat urls | xargs -n1 ./send",
		"$TOOL https://app.example.com/", "nc app.example.com 80 < request.txt", "openssl s_client -connect app.example.com:443", "cat request.txt | bash", "env A=1 ./race",
		"exec 3<>/dev/tcp/app.example.com/80", "find . -name '*.req' -exec ./send {} \\;", "parallel ./send ::: 1 2 3", "nuclei -u https://app.example.com",
		"curl -K request.cfg", "curl -s -X \"$METHOD\" https://app.example.com/items", "O='-X POST -d a=1'; curl $O https://app.example.com/items",
		"curl -X POST \"$URL\" -d a=1", "sqlmap -r request.txt", "ffuf -request request.txt -w list.txt",
		"python3 -c 'import requests, sys; requests.request(sys.argv[1], sys.argv[2])' POST https://app.example.com", "python3 -c \"$CODE\"",
		"python3 - <<'E'\nfrom race import go\ngo()\nE", "python3 -m race", "node -e 'require(\"./race\").go()'", "node -e 'fetch(u, o)'", "perl -MLWP::Simple -e 'go()'",
		"go() { ./race; }; go", "bash -c 'python3 race.py'", "eval \"$(cat steps)\"", "echo $(python3 race.py)", "if true; then python3 race.py; fi", "( python3 race.py )", "a &&",
		"awk 'BEGIN { system(\"./race\") }'",
	} {
		if !hides("Bash", bash(cmd), "", "") {
			t.Errorf("%s: counts as a read", cmd)
		}
	}
	for _, cmd := range []string{
		"curl -s https://app.example.com/items", "curl -s \"$B/items\" -H \"Authorization: $T\" | jq '.[] | .id' | sort -u > ids.txt", "H=(-H 'Accept: a'); curl -s \"${H[@]}\" \"$URL\"",
		"curl -s -X POST https://app.example.com/items -d a=1", "curl -X OPTIONS -i https://app.example.com/", "wget -qO- https://app.example.com/ | grep -o 'src=.*' || true",
		"for i in 1 2 3; do curl -s https://app.example.com/items/$i; sleep 1; done", "ls -la; cat notes.md | head -5", "cd work && mkdir -p out && cp a.json out/",
		"get() { curl -s \"https://app.example.com/$1\"; }; get items", "python3 -c 'import json,sys; print(json.load(sys.stdin)[\"id\"])'", "python3 -m json.tool < a.json", "python3 --version",
		"python3 - <<'E'\nimport requests\nfor i in range(3):\n    r = requests.get(f'https://app.example.com/items/{i}', timeout=9)\n    print(i, r.status_code, len(r.text))\nE",
		"node -e 'console.log(JSON.parse(require(\"fs\").readFileSync(\"a.json\")).id)'", "perl -pe 's/a/b/' a.txt", "bash -c 'ls | wc -l'", "find . -name '*.js' -exec grep -l token {} +",
		"dig +short app.example.com", "nmap -sV app.example.com", "awk '{print $1}' a.txt", "source venv/bin/activate && pip install jwt", "env | sort", "openssl x509 -in a.pem -text", "git log | cat", "",
	} {
		if hides("Bash", bash(cmd), "", "") {
			t.Errorf("%s: counts as a change", cmd)
		}
	}
	code := func(s string) json.RawMessage {
		in, _ := json.Marshal(map[string]string{"code": s})
		return in
	}
	for _, py := range []string{
		"import subprocess\nsubprocess.run(['./race'])", "go()", "s.request(m, u)", "s.send(prepared)", "client.create_item(3)", "import socket", "from race import *", "exec(text)", "os.system('./race')",
		"from requests import post as p\np(u)", "getattr(requests, m)(u)", "Thread(target=race).start()", "import threading\nthreading.Thread(target=race).start()", "pool.map(race, ids)",
		"from concurrent.futures import ThreadPoolExecutor\nwith ThreadPoolExecutor(9) as ex:\n    list(ex.map(race, range(9)))", "print(f'{race()}')", "f = [race]; f[0](u)", "s.post(u, json=d)",
		"import urllib.request\nurllib.request.urlopen(urllib.request.Request(u, method=m))",
		"from urllib.request import Request, urlopen\nurlopen(Request(u, d))", "import urllib.request as r\nr.urlopen(r.Request(u, data=d))", "import urllib.request as r\nr.urlopen(u, d)",
		"from urllib.request import Request, urlopen\nq = Request(u, headers=h)\nq.data = d\nurlopen(q)", "from urllib.request import Request, urlopen\nurlopen(Request(u, **o))",
		"from urllib.request import Request, urlopen\nq = Request(u)\nq.get_method = lambda: m\nurlopen(q)", "from urllib.request import Request, urlopen\nmake = Request\nurlopen(make(u, d))",
		"from urllib.request import Request, urlopen\nurlopen(Request(u, method='PURGE'))", "import requests\ns.get(requests.Request(m, u))", "exec(compile(text, 'a', 'exec'))",
	} {
		if !hides("py_exec", code(py), "", "") {
			t.Errorf("%q: counts as a read", py)
		}
	}
	for _, py := range []string{
		"", "import requests\ns = requests.Session()\ns.headers.update({'X-A': 'post(1)'})\nr = s.get('https://app.example.com/items')\nprint(r.status_code, r.json()['id'])",
		"r = s.get(u); print(r.text[:200])  # race(it) later", "data = {k: len(v) for k, v in items.items()}\nprint(sorted(data, key=lambda k: -data[k]))",
		"import re, base64 as b\nfrom urllib.parse import (urlencode,\n    quote)\ndef show(x, *rest):\n    m = re.search(r'\\d+(a)', x)\n    return b.b64decode(quote(x)) if m and m.start() else None\nprint(show('a (b)'))",
		"import requests\nfrom concurrent.futures import ThreadPoolExecutor\ndef one(i):\n    return requests.get(f'https://app.example.com/{i}').status_code\nwith ThreadPoolExecutor(9) as ex:\n    print(list(ex.map(one, range(9))))",
		"\"\"\"\ngo() posts (later)\n\"\"\"\nwith open('a.txt') as f:\n    for line in f:\n        print(line.strip())",
		"import re\nnames = re.compile(r'id=\"(\\w+)\"')\nprint(names.findall(open('a.html').read()))", "from re import compile\nprint(compile('a(b)').findall(t))",
		"import urllib.request\nq = urllib.request.Request('https://app.example.com/items', headers={'Accept': 'a/b'})\nprint(urllib.request.urlopen(q, timeout=9).read())",
		"from urllib.request import Request, urlopen\nB = 'https://app.example.com'\nfor i in (1, 2):\n    with urlopen(Request(f\"{B}/items/{i}\", headers=h, method=\"GET\")) as r:\n        print(r.status)",
	} {
		if hides("py_exec", code(py), "", "") {
			t.Errorf("%q: counts as a change", py)
		}
	}
	for _, c := range []struct {
		tool, in, rendered, method string
		want                       bool
	}{
		{"ExecuteExtraTool", string(inBrowser("click", `{"ref":"e3"}`)), "", "", true},
		{"ExecuteExtraTool", string(inBrowser("type", `{"ref":"e3","text":"a"}`)), "", "", true},
		{"ExecuteExtraTool", string(inBrowser("evaluate", `{"function":"() => go()"}`)), "", "", true},
		{browserTools + "press_key", `{"key":"Enter"}`, "", "", true},
		{"ExecuteExtraTool", string(inBrowser("snapshot", `{}`)), "", "", false},
		{browserTools + "navigate", `{"url":"https://app.example.com/items"}`, "", "", false},
		{"record_fact", `{"facts":[{"summary":"curl -X POST -d a worked"}]}`, "", "", false},
		{"RawHTTP", `{"method":"POST","url":"https://app.example.com/items"}`, "", "", false},
		{"WebFetch", `{"url":"https://app.example.com/items"}`, "", "", false},
		{"Read", `{"file_path":"race.py"}`, "", "", false},
		{"shell_open", `{"command":"bash"}`, "", "", false},
		{"shell_open", `{"command":"python3 -i"}`, "", "", true},
		{"shell_send", `{"session_id":"s1","text":"python3 race.py"}`, "", "", true},
		{"shell_send", `{"session_id":"s1","text":"ls -la"}`, "", "", false},
		{"shell_send", `{"session_id":"s1","keys":["Enter"]}`, "", "", false},
		{"own", "", "./race --count 3", "", true},
		{"own", "", "curl -s https://app.example.com/items", "", false},
		{"own", "", "https://app.example.com/items", "POST", false},
		{"own", `{"n":3}`, "import json\nprint(json.dumps(args))", "", false},
		{"own", `{"n":3}`, "import subprocess", "", true},
		{"own", `{"n":3}`, "", "", false},
		{"AuthMatrix", `{"endpoints":["e1"]}`, "", "", false},
	} {
		if got := hides(c.tool, json.RawMessage(c.in), c.rendered, c.method); got != c.want {
			t.Errorf("%s %s%s: %v, want %v", c.tool, c.in, c.rendered, got, c.want)
		}
	}
	thread := "from threading import Thread\nt = Thread(target=one)\nt.start()"
	if !runsOn("py_exec", code(thread), "", "") || runsOn("py_exec", code(thread+"\nt.join()"), "", "") || runsOn("py_exec", code("m.start()"), "", "") {
		t.Error("the threads that a session of Python leaves running")
	}
}

// A command that nobody can read may change the host while it runs, and no longer.
func TestUnreadableCommandKeepsTheHostUntilItEnds(t *testing.T) {
	const cmd = "python3 race.py --out 'a.txt"
	l := newLineTest(t)
	l.ok(l.change(1, lineApp))
	l.ok(l.call(1, cmd, func() {
		for range 9 {
			l.later(time.Minute)
			l.refused(l.change(2, lineApp), "intent #1")
		}
	}))
	l.refused(l.change(2, lineApp), "intent #1")
	l.later(LeaseHandOver)
	l.ok(l.change(2, lineApp))
}

// A script that sends a method of its own is a change that the check for writes sees.
func TestRequestWithItsMethodIsSeen(t *testing.T) {
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		in, _ := json.Marshal(map[string]string{"code": "from urllib.request import Request, urlopen\nurlopen(Request('https://app.example.com/items', method='" + method + "'))"})
		if action, err := classifyHTTPActionDetailed("py_exec", in, "", ""); err != nil || !action.mutating {
			t.Errorf("%s counts as a read: %+v %v", method, action, err)
		}
	}
}
