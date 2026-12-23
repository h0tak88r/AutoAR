package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/perm"
	"github.com/Autumn-27/artex/traffic"
)

// row is an entry of a list, and its texts as somebody is shown them.
type row struct {
	id    string
	texts []string
}

// holds reports whether a search for word has to find r. What is hidden in a text is no
// part of it.
func (r row) holds(word string) bool {
	return slices.ContainsFunc(r.texts, func(text string) bool {
		return strings.Contains(strings.ReplaceAll(strings.ToLower(text), secretMask, "\x00"), strings.ToLower(word))
	})
}

// searchTest asks a server as a member and as an admin.
type searchTest struct {
	*testing.T
	*gateServer
	h    http.Handler
	send func(role, method, path, body string) (int, string)
}

func newSearchTest(t *testing.T) *searchTest {
	g, send := memberServer(t, "")
	return &searchTest{t, g, g.s.Handler(), send}
}

// in is t for a part of the test.
func (t *searchTest) in(part *testing.T) *searchTest {
	return &searchTest{part, t.gateServer, t.h, t.send}
}

func (t *searchTest) ask(role, method, path string, into any) http.Header {
	t.Helper()
	w := httptest.NewRecorder()
	t.h.ServeHTTP(w, signAs(httptest.NewRequest(method, path, nil), "alice", role, time.Now()))
	if err := json.Unmarshal(w.Body.Bytes(), into); w.Code != 200 || err != nil {
		t.Fatalf("%s %s %s: %d %v %.300s", role, method, path, w.Code, err, w.Body)
	}
	return w.Header()
}

type entry = map[string]any

// list reads all pages of path, four entries each. All of them must name the same total.
func (t *searchTest) list(role, path string, first int) (list []entry) {
	t.Helper()
	for page, sum := first, -1; ; page++ {
		var out map[string]json.RawMessage
		t.ask(role, "GET", fmt.Sprintf("%s&page=%d&offset=%d&size=4&limit=4", path, page, page*4), &out)
		var got []entry
		for _, name := range []string{"commands", "exchanges", "items", "assets"} {
			if got == nil {
				_ = json.Unmarshal(out[name], &got)
			}
		}
		total, err := strconv.Atoi(string(out["total"]))
		if list = append(list, got...); sum < 0 {
			sum = total
		}
		if err != nil || total != sum || len(got) < 4 && len(list) != sum || len(list) > sum {
			t.Fatalf("%s %s: page %d has %d entries of %d, before %d of %d", role, path, page, len(got), total, len(list)-len(got), sum)
		}
		if len(list) == sum {
			return list
		}
	}
}

func ids(list []entry) []string {
	out := []string{}
	for _, e := range list {
		out = append(out, fmt.Sprint(e["id"]))
	}
	return out
}

func texts(e entry, fields ...string) (out []string) {
	for _, f := range fields {
		if list, ok := e[f].([]any); ok {
			for _, v := range list {
				out = append(out, fmt.Sprint(v))
			}
		} else if e[f] != nil {
			out = append(out, fmt.Sprint(e[f]))
		}
	}
	return out
}

// check compares what find returns for words with what the rows of role show, in their
// order. least is the length of the shortest word a search takes.
func (t *searchTest) check(name, role string, least int, words []string, rows []row, find func(word string) []string) {
	t.Helper()
	nothing, something, wrong := 0, 0, 0
	for _, word := range words {
		if len(word) < least {
			continue
		}
		want := []string{}
		for _, r := range rows {
			if r.holds(word) {
				want = append(want, r.id)
			}
		}
		if len(want) == 0 {
			nothing++
		} else {
			something++
		}
		if got := find(word); !slices.Equal(got, want) {
			if wrong++; wrong < 5 {
				t.Errorf("%s: %s searches %q: %v, but sees it in %v", name, role, word, got, want)
			}
		}
	}
	if something == 0 || nothing == 0 && role == "member" {
		t.Errorf("%s: %s: %d words are found and %d are not: this proves nothing", name, role, something, nothing)
	}
}

// hiddenWords spell out secret in all the forms in which it is hidden: letter by letter, as
// parts of it, and with the text before or behind it.
func hiddenWords(user, secret string) (words []string) {
	seen := map[string]bool{}
	add := func(word string) {
		for _, w := range []string{word, strings.ToUpper(word), strings.ToLower(word)} {
			if w = strings.TrimSpace(w); w != "" && !seen[w] && !strings.Contains("[hidden]", strings.ToLower(w)) {
				seen[w], words = true, append(words, w)
			}
		}
	}
	for i, form := range secretForms(user, secret) {
		for n := 1; n <= len(form); n++ {
			add(form[:n])
			if i == 0 || strings.HasPrefix(form, base64.StdEncoding.EncodeToString([]byte(user))[:4]) {
				add("=" + form[:n])
				add(form[n:] + " and")
				add(form[max(0, n-3):n])
			}
		}
	}
	return append(words, "home", "nothing to see", "no text has this")
}

// some returns every nth word.
func some(words []string, n int) (out []string) {
	for i := 0; i < len(words); i += n {
		out = append(out, words[i])
	}
	return append(out, "home", "Hunter", "turtle")
}

// textsWith are texts with secret in them, and some that hold only parts of it.
func textsWith(user, secret string) []string {
	quoted, _ := json.Marshal(secret)
	return []string{
		"log in with pw=" + secret + " and go on",
		"curl 'https://shop.example/?pw=" + url.QueryEscape(secret) + "&next=home'",
		`{"password":` + string(quoted) + `,"next":"home"}`,
		"Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+secret)) + " and go on",
		"pw=" + secret + " and Hunter2 is a game, Hun is a name",
		"Hunter2 is a game, and Turtles are slow",
		"only its own spelling is hidden: " + strings.ToUpper(secret) + " and home",
		"nothing to see here",
		"the text [hidden] itself",
	}
}

// A member's search answers as if it ran on what the member is shown. On the stored text it
// spelled out the passwords letter by letter.
func TestMembersFindOnlyWhatTheyAreShown(t *testing.T) {
	s := newSearchTest(t)
	const user = "jane"
	secret := `Hunter2-&"Turtle` + strconv.FormatInt(time.Now().UnixNano()%1000, 10)
	task := s.newTask(t, db.TaskCreateOptions{})
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	for name, password := range map[string]string{user: secret, "short": "Zq7x"} { // a short one is hidden in the answers for its task
		if _, err := s.m.pg.UpsertTaskCredential(id, db.TaskCredentialInput{Domain: "shop.example", Username: name, Password: password}); err != nil {
			t.Fatal(err)
		}
	}
	hidden, stored := hiddenWords(user, secret), textsWith(user, secret)
	exec := func(query string, args ...any) (id int64) {
		t.Helper()
		if err := s.m.pg.QueryRow(query+" RETURNING id", args...).Scan(&id); err != nil {
			t.Fatal(err)
		}
		table := strings.Fields(query)[2]
		table, _, _ = strings.Cut(table, "(")
		t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM `+table+` WHERE id=$1`, id) })
		return id
	}
	both := func(name string, least int, words []string, rows func(role string) []row, find func(role, word string) []string) {
		t.Helper()
		s.check(name, "member", least, words, rows("member"), func(word string) []string { return find("member", word) })
		s.check(name, "admin", least, some(words, 7), rows("admin"), func(word string) []string { return find("admin", word) })
	}
	rowsOf := func(list []entry, fields ...string) (out []row) {
		for _, e := range list {
			out = append(out, row{fmt.Sprint(e["id"]), texts(e, fields...)})
		}
		return out
	}
	q := url.QueryEscape

	t.Run("commands", func(t *testing.T) {
		s := s.in(t)
		for i, text := range append(slices.Clone(stored), "the pin Zq7x and home", "a Zq7 here") {
			if _, err := task.Store.AppendActivity(db.Activity{Worker: "work#1", Kind: "tool_use", Tool: []string{"Bash", "http"}[i%2], ToolUseID: fmt.Sprint("u", i), Detail: text}); err != nil {
				t.Fatal(err)
			}
		}
		for _, scope := range []string{"", "task=" + fmt.Sprint(task.ExpID)} {
			words := append(slices.Clone(hidden), "Z", "Zq", "zq7", "Zq7x", "q7x", "Bash", "ht")
			rows := func(role string) []row {
				return rowsOf(s.list(role, "/api/commands?"+scope, 0), "tool", "command")
			}
			both("commands "+scope, 1, words, rows, func(role, word string) []string {
				list := s.list(role, "/api/commands?"+scope+"&q="+q(word), 0)
				var stats struct {
					Stats []struct {
						Tool  string
						Total int
					}
				}
				s.ask(role, "GET", "/api/commands/stats?"+scope+"&q="+q(word), &stats)
				want, got := map[string]int{}, map[string]int{}
				for _, e := range list {
					want[fmt.Sprint(e["tool"])]++
				}
				for _, tool := range stats.Stats {
					got[tool.Tool] = tool.Total
				}
				if fmt.Sprint(got) != fmt.Sprint(want) {
					t.Errorf("%s: the numbers for %q are %v, the list has %v", role, word, got, want)
				}
				return ids(list)
			})
			// The mask itself: a search for it says nothing about what it stands for.
			var literal []string
			for _, r := range rows("admin") {
				if r.texts[1] == "the text [hidden] itself" {
					literal = append(literal, r.id)
				}
			}
			if got := ids(s.list("member", "/api/commands?"+scope+"&q="+q("[hid"), 0)); !slices.Equal(got, literal) {
				t.Errorf("[hidden] is in %v, a member finds it in %v", literal, got)
			}
		}
	})

	t.Run("findings", func(t *testing.T) {
		s := s.in(t)
		var last int64
		for _, text := range stored {
			for _, column := range []string{"name", "vulnclass", "summary", "evidence", "report"} {
				last = exec(`INSERT INTO findings(severity,`+column+`) VALUES('high',$1)`, text)
				if column != "name" { // it is made from the others otherwise
					if _, err := s.m.pg.Exec(`UPDATE findings SET name='x' WHERE id=$1`, last); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
		const path = "/api/exploration/findings"
		rows := func(role string) (out []row) {
			for _, e := range s.list(role, path+"?", 1) {
				var full entry
				s.ask(role, "GET", path+"/"+fmt.Sprint(e["id"]), &full)
				out = append(out, row{fmt.Sprint(e["id"]), texts(full, "name", "vulnclass", "summary", "evidence", "report")})
			}
			return out
		}
		both("findings", 1, some(hidden, 3), rows, func(role, word string) []string {
			found := ids(s.list(role, path+"?q="+q(word), 1))
			var all, export []entry
			s.ask(role, "GET", path+"?q="+q(word), &all)
			s.ask(role, "GET", path+"/export?scope=filtered&format=json&q="+q(word), &export)
			var groups, tree struct {
				FindingTotal int `json:"finding_total"`
			}
			s.ask(role, "GET", path+"/groups?q="+q(word), &groups)
			s.ask(role, "GET", path+"/asset-tree?q="+q(word), &tree)
			if len(all) != len(found) || len(export) != len(found) || groups.FindingTotal != len(found) || tree.FindingTotal != len(found) {
				t.Errorf("%s: %q is in %d findings, %d in the plain list, %d in the export, %d in groups, %d in the tree", role, word, len(found), len(all), len(export), groups.FindingTotal, tree.FindingTotal)
			}
			return found
		})
	})

	t.Run("nodes", func(t *testing.T) {
		s := s.in(t)
		var last int64
		for i, text := range stored {
			for _, origin := range []string{"worker", text} {
				summary := text
				if origin == text {
					summary = "x"
				}
				id, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": summary, "n": i}, 1, "confirmed", origin, nil)
				if err != nil {
					t.Fatal(err)
				}
				last = id
			}
		}
		path := "/api/exploration/nodes?task=" + task.ID
		text := strings.NewReplacer(`\\`, `\`, `\"`, `"`) // words are looked for in the payload's texts, not in its JSON
		both("nodes", 1, some(hidden, 3), func(role string) (rows []row) {
			for _, e := range s.list(role, path, 1) {
				rows = append(rows, row{fmt.Sprint(e["id"]), []string{text.Replace(fmt.Sprint(e["payload"])), fmt.Sprint(e["origin"])}})
			}
			return rows
		}, func(role, word string) []string {
			return ids(s.list(role, path+"&q="+q(word), 1))
		})
		if got := ids(s.list("member", fmt.Sprintf("%s&q=%%23%d", path, last), 1)); !slices.Equal(got, []string{fmt.Sprint(last)}) {
			t.Errorf("node %d by its number: %v", last, got)
		}
	})

	t.Run("archives", func(t *testing.T) {
		s := s.in(t)
		for _, text := range stored {
			for _, column := range []string{"task_name", "task_description"} {
				created, err := s.m.pg.CreateTask("x", "x", nil, 0, 0)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = s.m.pg.DeleteTask(created.ID) })
				exec(`INSERT INTO task_archives(task_id,`+column+`) VALUES($1,$2)`, created.ID, text)
			}
		}
		both("archives", 1, some(hidden, 3), func(role string) []row {
			return rowsOf(s.list(role, "/api/task-archives?", 1), "task_id", "task_name", "task_description")
		}, func(role, word string) []string {
			return ids(s.list(role, "/api/task-archives?q="+q(word), 1))
		})
	})

	t.Run("assets", func(t *testing.T) {
		s := s.in(t)
		for i, text := range stored {
			for _, column := range []string{"page_title", "app_description", "technologies"} {
				value := any(text)
				if column == "technologies" {
					value = []string{"nginx", text}
				}
				exec(`INSERT INTO assets(type,bundle_id,`+column+`) VALUES('app',$1,$2)`, fmt.Sprintf("com.example.%s%d", column, i), value)
			}
		}
		columns := []string{"domain", "root_domain", "ip", "url", "page_title", "icp", "service_name", "app_name", "app_description", "technologies", "bound_domains"}
		var words []string
		for _, word := range some(hidden, 3) { // the search language has no quote inside a word, and is written with these
			if !strings.ContainsAny(word, `"%_\`) && !slices.Contains([]string{"and", "or", "not"}, strings.ToLower(word)) {
				words = append(words, word)
			}
		}
		const path = "/api/assets?type=app&dsl="
		rows := func(fields ...string) func(role string) []row {
			return func(role string) []row { return rowsOf(s.list(role, "/api/assets?type=app", 0), fields...) }
		}
		search := func(dsl string) func(role, word string) []string {
			return func(role, word string) []string {
				return ids(s.list(role, path+q(fmt.Sprintf(dsl, word)), 0))
			}
		}
		both("assets", 1, words, rows(columns...), search(`"%s"`))
		both("assets by title", 1, words, rows("page_title"), search(`title="%s"`))
		both("assets by technology", 1, words, rows("technologies"), search(`tech="%s"`))
		both("assets by title and more", 1, words, rows("page_title"), search(`(title="%s" OR title="no such title") AND title!="no such title"`))
		all := ids(s.list("member", "/api/assets?type=app", 0))
		for _, word := range words {
			for _, field := range []string{"title", "tech"} {
				with := ids(s.list("member", path+q(field+`="`+word+`"`), 0))
				without := ids(s.list("member", path+q(field+`!="`+word+`"`), 0))
				if len(with)+len(without) != len(all) || slices.ContainsFunc(with, func(id string) bool { return slices.Contains(without, id) }) {
					t.Errorf("%s %q: %d with it, %d without it, of %d", field, word, len(with), len(without), len(all))
				}
			}
		}
		// A wildcard stands for any letter: with it, a part of the password is found, too.
		for _, word := range []string{"pw=H_n", "pw=Hu%rtle", "=_unter2-", "_________unter2-"} {
			if admin, member := s.list("admin", path+q(`title="`+word+`"`), 0), s.list("member", path+q(`title="`+word+`"`), 0); len(admin) == 0 || len(member) >= len(admin) {
				t.Errorf("%s: an admin finds %d, a member %d", word, len(admin), len(member))
			}
		}
		if got := s.list("member", path+q(`title="H_nter2 is a%Tur"`), 0); len(got) != 1 {
			t.Errorf("a member finds %d titles with a wildcard, want the one that shows it", len(got))
		}
	})

	t.Run("mentions", func(t *testing.T) {
		s := s.in(t)
		want := map[string][]row{}
		for i, text := range stored {
			for _, r := range []struct{ kind, key, query string }{
				{"finding", "x y", `INSERT INTO findings(name,vulnclass,summary) VALUES(split_part($2,' ',1),split_part($2,' ',2),$1)`},
				{"company", fmt.Sprint("mention", i), `INSERT INTO companies(name,nkey) VALUES($1,$2)`},
				{"app", fmt.Sprint("com.example.mention", i), `INSERT INTO assets(type,page_title,bundle_id) VALUES('app',$1,$2)`},
			} {
				want[r.kind] = append(want[r.kind], row{fmt.Sprint(exec(r.query, text, r.key)), []string{text, r.key}})
			}
		}
		for kind, rows := range want {
			slices.Reverse(rows) // the newest first
			find := func(role, word string) (found []string) {
				for cursor := ""; ; {
					var page struct {
						Items []entry
						Next  string `json:"next_cursor"`
					}
					s.ask(role, "GET", "/api/chat/mentions?kind="+kind+"&q="+q(word)+"&cursor="+q(cursor), &page)
					for _, id := range ids(page.Items) {
						if slices.ContainsFunc(rows, func(r row) bool { return r.id == id }) {
							found = append(found, id)
						}
					}
					if cursor = page.Next; cursor == "" {
						return append([]string{}, found...)
					}
				}
			}
			both("mentions of a "+kind, 1, some(hidden, 3), func(role string) (shown []row) {
				for _, r := range rows {
					if role == "member" {
						r = row{r.id, []string{newTextMasker(secretForms(user, secret), nil).Replace(r.texts[0]), r.texts[1]}}
					}
					shown = append(shown, r)
				}
				return shown
			}, find)
		}
	})
}

// The same for the recorded traffic, and for its export and deletion.
func TestMembersFindOnlyTheTrafficTheyAreShown(t *testing.T) {
	s := newSearchTest(t)
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	s.m.traffic = tr
	const user = "jane"
	secret := `Hunter2-&"Turtle`
	task := s.newTask(t, db.TaskCreateOptions{})
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	for name, password := range map[string]string{user: secret, "host": "stage-7731"} {
		if _, err := s.m.pg.UpsertTaskCredential(id, db.TaskCredentialInput{Domain: "shop.example", Username: name, Password: password}); err != nil {
			t.Fatal(err)
		}
	}
	// Keys that an admin typed: an ordinary word is hidden only next to the name of a key.
	if code, body := s.send("admin", "POST", "/api/asset-intercept/rules", `{"kind":"exact_domain","pattern":"a.example.com","note":"The token is k3y-of-acme-1111. The password is trumpets."}`); code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM asset_intercept_rules WHERE pattern='a.example.com'`)
		_, _ = s.m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingTypedKeys)
	})
	record := func(e traffic.ExternalExchange) {
		t.Helper()
		if e.URL == "" {
			e.URL = "https://shop.example/x"
		}
		if e.Status = 200; e.Method == "" {
			e.Method = "POST"
		}
		if err := tr.RecordExternal(e); err != nil {
			t.Fatal(err)
		}
	}
	stored := append(textsWith(user, secret), "X-Token: "+"k3y-of"+"-acme-1111 and home", "password: trumpets and home", "the trumpets sound", "a k3y-of here")
	for _, text := range stored {
		record(traffic.ExternalExchange{RequestBody: text})
		record(traffic.ExternalExchange{ResponseBody: text})
		record(traffic.ExternalExchange{RequestHeaders: map[string]string{"X-Note": text}})
		record(traffic.ExternalExchange{URL: "https://shop.example/find/" + url.PathEscape(text) + "?x=1"})
		record(traffic.ExternalExchange{URL: "https://shop.example/find?q=" + url.QueryEscape(text)})
	}
	for _, host := range []string{"stage-7731.example.com", "stage-77.example.com", "old-stage.example.com", "7731.example.com"} {
		record(traffic.ExternalExchange{URL: "https://" + host + "/x"})
	}
	words := append(hiddenWords(user, secret), "k3y-of", "k3y-of-", "acme-1", "111 and", "token: k3y", "trumpets", "trump", "umpets and", "word: tru", "the trum", "1111")
	for n := range len("stage-7731") {
		words = append(words, "stage-7731"[:n+1], "stage-7731"[n:], "-7731.exa", "old-st")
	}
	q := url.QueryEscape
	for _, role := range []string{"member", "admin"} {
		words := words
		if role == "admin" {
			words = some(words, 9)
		}
		var metadata, text, host, path []row
		mask, err := s.s.membersMask(t.Context(), "")
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range s.list(role, "/api/traffic?sort=ts", 0) {
			id := fmt.Sprint(e["id"])
			var template string // the path is searched in a column that is on no page
			if err := tr.DB().QueryRow(`SELECT url_template FROM exchanges WHERE id=?`, id).Scan(&template); err != nil {
				t.Fatal(err)
			}
			if role == "member" {
				template = mask.value(template, "url_template").(string)
			}
			var full entry
			s.ask(role, "GET", "/api/traffic/exchange?id="+q(id), &full)
			metadata = append(metadata, row{id, append(texts(e, "host", "url", "method", "content_type", "status"), template)})
			text = append(text, row{id, append(texts(full, "req", "resp"), texts(e, "url")...)})
			host, path = append(host, row{id, texts(e, "host")}), append(path, row{id, []string{template}})
		}
		var everywhere []row // three letters and more are looked for in the texts, too
		for i, r := range metadata {
			everywhere = append(everywhere, row{r.id, slices.Concat(r.texts, text[i].texts)})
		}
		find := func(field string) func(word string) []string {
			return func(word string) []string {
				found := ids(s.list(role, "/api/traffic?"+field+"="+q(word), 0))
				var har struct {
					Log struct {
						Entries []any
						Matched int `json:"_totalMatched"`
					}
				}
				header := s.ask(role, "GET", "/api/traffic/export/har?"+field+"="+q(word), &har)
				if n := fmt.Sprint(len(found)); len(har.Log.Entries) != len(found) || header.Get("X-ARTEX-HAR-Matched") != n || header.Get("X-ARTEX-HAR-Exported") != n || header.Get("X-ARTEX-HAR-Truncated") != "false" || har.Log.Matched != 0 {
					t.Errorf("%s: %s=%q is in %s exchanges, the export has %d of %d, its headers %v", role, field, word, n, len(har.Log.Entries), har.Log.Matched, header)
				}
				return found
			}
		}
		short, long := words[:0:0], words[:0:0]
		for _, word := range words {
			if len(word) < 3 {
				short = append(short, word)
			} else {
				long = append(long, word)
			}
		}
		s.check("traffic", role, 1, append(short, "x", "zq"), metadata, find("q"))
		s.check("traffic", role, 3, long, everywhere, find("q"))
		s.check("traffic body", role, 3, long, text, find("body"))
		s.check("traffic path", role, 1, words, path, find("path"))
		s.check("traffic host", role, 1, append(words, "zzz"), host, find("host"))
	}

	// A member deletes the hosts in which they see the word, and is told their number.
	for _, c := range []struct {
		role, host string
		deleted    int
	}{{"member", "stage-773", 0}, {"member", "7731", 1}, {"member", "stage-77", 1}, {"member", "no such host", 0}, {"admin", "stage-773", 1}} {
		var out struct{ Deleted int }
		if s.ask(c.role, "DELETE", "/api/traffic?host="+q(c.host), &out); out.Deleted != c.deleted {
			t.Errorf("%s deletes %s: %d exchanges, want %d", c.role, c.host, out.Deleted, c.deleted)
		}
	}
}

// Where an entry stands in a list that has the order of a text tells what its hidden text is
// between: a member can add the others, and halve what is left with each.
func TestMembersSeeNoOrderOfWhatIsHidden(t *testing.T) {
	s := newSearchTest(t)
	task := s.newTask(t, db.TaskCreateOptions{})
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	const first, last = "Aaaa-1111", "Zzzz-9999"
	for _, password := range []string{first, last} {
		if _, err := s.m.pg.UpsertTaskCredential(id, db.TaskCredentialInput{Domain: "shop.example", Username: password[:4], Password: password}); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(s.m.dir, "tasks", "names")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i, text := range []string{first + " 1", "Mmmm 2", last + " 3", last + " 4", first + " 5"} {
		text = "pw=" + text
		if err := os.WriteFile(filepath.Join(dir, text), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		for _, query := range []string{
			`WITH c AS (INSERT INTO companies(name,nkey) VALUES($1,$1) RETURNING id),
				a AS (INSERT INTO assets(type,bundle_id,company_id) SELECT 'app',$1,id FROM c RETURNING id)
				INSERT INTO findings(severity,vulnclass,asset_ids) SELECT 'high',$1,jsonb_build_array(id) FROM a`,
			`INSERT INTO task_categories(name,nkey) VALUES($1,$1)`,
			`INSERT INTO skill_usage(skill,found,ts) VALUES($1,false,'2026-01-02')`,
			`INSERT INTO task_path_scope(task_id,path,access) SELECT id,$1,'read' FROM tasks WHERE id=` + task.ID,
			`INSERT INTO coverage_frontier(task_id,surface,risk_area) SELECT id,$1,'xss' FROM tasks WHERE id=` + task.ID,
			`INSERT INTO coverage_ledger(task_id,surface,risk_area,outcome) SELECT id,$1,'xss','needs_follow_up' FROM tasks WHERE id=` + task.ID,
			`INSERT INTO coverage_ledger(task_id,surface,risk_area,vector,outcome) SELECT id,'form','xss',$1,'needs_follow_up' FROM tasks WHERE id=` + task.ID,
		} {
			if _, err := s.m.pg.Exec(query, text); err != nil {
				t.Fatalf("%d: %s: %v", i, query, err)
			}
		}
	}
	t.Cleanup(func() {
		for _, query := range []string{`findings WHERE vulnclass`, `assets WHERE bundle_id`, `companies WHERE name`, `task_categories WHERE name`, `skill_usage WHERE skill`} {
			_, _ = s.m.pg.Exec(`DELETE FROM ` + query + ` LIKE 'pw=%'`)
		}
	})
	// read returns the texts of a list of path, as far as this test made them.
	read := func(role, path, list string) (out []string) {
		var answer any
		s.ask(role, "GET", path, &answer)
		name, field, inside := strings.Cut(list, ".")
		if doc, _ := answer.(entry); inside {
			answer = doc[name]
		} else {
			field = name
		}
		for _, e := range answer.([]any) {
			if in, ok := e.(entry); ok {
				e = in[field]
			}
			if text, _ := e.(string); strings.HasPrefix(text, "pw=") {
				out = append(out, text)
			}
		}
		return out
	}
	stored := []string{"pw=" + first + " 1", "pw=" + first + " 5", "pw=Mmmm 2", "pw=" + last + " 3", "pw=" + last + " 4"}
	shown := []string{"pw=Mmmm 2", "pw=[hidden] 1", "pw=[hidden] 3", "pw=[hidden] 4", "pw=[hidden] 5"}
	routes := maps.Clone(byText)
	routes["GET /api/tasks/{id}/coverage/frontier"] = []string{"top_uncovered.surface"}
	perms := s.s.apiRoutes().perms
	for route, lists := range routes {
		if perms[route] != perm.Authenticated {
			t.Errorf("%s: no such route for members", route)
			continue
		}
		path := strings.Replace(strings.TrimPrefix(route, "GET "), "{id}", task.ID, 1)
		if strings.HasSuffix(path, "/list") {
			path += "?path=tasks/names"
		}
		for _, list := range lists {
			if got := read("admin", path, list); !slices.Equal(got, stored) {
				t.Errorf("%s %s: an admin sees %q", route, list, got)
			}
			got := read("member", path, list)
			if len(got) == 0 || got[0] != shown[0] {
				t.Errorf("%s %s: a member sees %q", route, list, got)
			}
			if slices.Sort(got); !slices.Equal(got, slices.Sorted(slices.Values(shown))) {
				t.Errorf("%s %s: a member sees %q", route, list, got)
			}
		}
	}
	for role, want := range map[string]string{"admin": stored[0], "member": shown[0]} {
		if got := read(role, "/api/tasks/"+task.ID+"/coverage/frontier?limit=1", "top_uncovered.surface"); !slices.Equal(got, []string{want}) {
			t.Errorf("%s: the first cell is %q, want %q", role, got, want)
		}
	}

	// Among themselves they are in the order of what is shown.
	m := newTextMasker([]string{"Aaaa", "Zzzz"}, nil)
	for _, list := range []string{`[{"by":"Zzzz","id":1},{"by":"Aaaa","id":2},{"by":"M"},{"by":"C"}]`, `[{"by":"Aaaa","id":2},{"by":"M"},{"by":"C"},{"by":"Zzzz","id":1}]`} {
		if got := string(m.json([]byte(`{"n":9007199254740993,"in":`+list+`}`), "in.by", "no.such")); got != `{"in":[{"by":"M"},{"by":"C"},{"by":"[hidden]","id":1},{"by":"[hidden]","id":2}],"n":9007199254740993}` {
			t.Error(got)
		}
	}
}

// A mention is cut after 160 letters: of a password that stands there a member sees nothing.
func TestMentionsHidePasswordsBeforeTheCut(t *testing.T) {
	s := newSearchTest(t)
	const password = "Turtle-Lamp-4417"
	id, _ := strconv.ParseInt(s.newTask(t, db.TaskCreateOptions{}).ID, 10, 64)
	if _, err := s.m.pg.UpsertTaskCredential(id, db.TaskCredentialInput{Domain: "shop.example", Username: "jane", Password: password}); err != nil {
		t.Fatal(err)
	}
	name := "zzcut " + strings.Repeat("a", 148) + " " + password + " and more"
	var company int64
	if err := s.m.pg.QueryRow(`INSERT INTO companies(name,nkey) VALUES($1,'zzcut') RETURNING id`, name).Scan(&company); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM companies WHERE id=$1`, company) })
	for role, want := range map[string]string{"member": name[:155] + "[hidd", "admin": name[:160]} {
		var page db.ChatMentionPage
		if s.ask(role, "GET", "/api/chat/mentions?kind=company&q=zzcut", &page); len(page.Items) != 1 || page.Items[0].Label != want {
			t.Errorf("%s: %+v, want %q", role, page.Items, want)
		}
	}
}
