package traffic

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func hides(texts ...string) *db.Hidden {
	var pairs []string
	for _, text := range texts {
		pairs = append(pairs, text, db.HiddenMark)
	}
	return &db.Hidden{Texts: texts, Shown: func(_, text string) string { return strings.NewReplacer(pairs...).Replace(text) }}
}

// hostsWith returns the hosts of the exchanges that q finds.
func hostsWith(t *testing.T, tr *Traffic, q PageQuery) []string {
	t.Helper()
	q.RespMin, q.RespMax, q.Sort, q.Order = -1, -1, "ts", "asc"
	list, total, err := tr.Page(q, 0, 500)
	if err != nil || total != len(list) {
		t.Fatalf("%+v: %d of %d: %v", q, len(list), total, err)
	}
	hosts := []string{}
	for _, e := range list {
		hosts = append(hosts, e.Host)
	}
	slices.Sort(hosts)
	return hosts
}

// The text a member's search reads is the one the index was made from, however the
// exchange came into the store.
func TestMembersSearchEveryKindOfExchange(t *testing.T) {
	tr, dir := openTraffic(t)
	if !tr.fts {
		t.Skip("driver does not have FTS5 enabled")
	}
	const secret = "Passw0rd!"
	zipped := func(text string) []byte {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		_, _ = w.Write([]byte(text))
		_ = w.Close()
		return b.Bytes()
	}
	chunks := func(text string) (out string) { // chunks end inside of the words
		for ; len(text) > 5; text = text[5:] {
			out += "5\r\n" + text[:5] + "\r\n"
		}
		return out + fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(text), text)
	}
	wire := func(host, head string, body string) {
		if _, err := tr.RecordWireExchange(WireExchange{URL: "http://" + host + "/", RequestHead: []byte("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n"),
			ResponseHead: []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n" + head + "\r\n"), ResponseBody: []byte(body)}); err != nil {
			t.Fatal(err)
		}
	}
	for kind, record := range map[string]func(host, text string){
		"proxy":   func(host, text string) { tr.record(newFlow(host, "GET", "/", nil, []byte(text))) },
		"request": func(host, text string) { tr.record(newFlow(host, "POST", "/", []byte(text), nil)) },
		"gzip": func(host, text string) {
			f := newFlow(host, "GET", "/", nil, zipped(text))
			f.Response.Header.Set("Content-Encoding", "gzip")
			tr.record(f)
		},
		"large": func(host, text string) {
			tr.record(newFlow(host, "GET", "/", nil, []byte(strings.Repeat("large ", 60000)+text)))
		},
		"wire":    func(host, text string) { wire(host, "", text) },
		"chunked": func(host, text string) { wire(host, "Transfer-Encoding: chunked\r\n", chunks(text)) },
		"chunked and gzip": func(host, text string) {
			wire(host, "Transfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n", chunks(string(zipped(text))))
		},
		"har": func(host, text string) {
			har := HAR{Log: &HARLog{Version: "1.2"}}
			har.Log.Entries = []HAREntry{{StartedDateTime: "2026-05-01T10:00:00Z", Request: HARRequest{Method: "GET", URL: "https://" + host + "/", Headers: []HARHeader{}},
				Response: HARResponse{Status: 200, Headers: []HARHeader{{Name: "Content-Type", Value: "text/plain"}}, Content: HARContent{MimeType: "text/plain", Text: text}}}}
			raw, _ := json.Marshal(har)
			if res, err := tr.ImportHAR(raw, HARImportOptions{}); err != nil || res.Imported != 1 {
				t.Fatalf("%+v %v", res, err)
			}
		},
		"extension": func(host, text string) {
			if err := tr.RecordExternal(ExternalExchange{Method: "GET", URL: "https://" + host + "/", Status: 200, ResponseBody: text}); err != nil {
				t.Fatal(err)
			}
		},
		"files": func(host, text string) { // as the first versions stored them
			if err := os.MkdirAll(filepath.Join(dir, host), 0o755); err != nil {
				t.Fatal(err)
			}
			for name, content := range map[string]string{"request.http": "GET / HTTP/1.1\nHost: " + host + "\n", "response.http": "HTTP 200\n\n" + text} {
				if err := os.WriteFile(filepath.Join(dir, host, name), []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := tr.db.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?1,1,?1,'GET','/','http://'||?1||'/',200,'text/plain',0,1,?1)`, host); err != nil {
				t.Fatal(err)
			}
			if _, err := tr.db.Exec(`INSERT INTO ex_fts(rowid,content) SELECT rowid,? FROM exchanges WHERE id=?`, text, host); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(kind, func(t *testing.T) {
			only, both := "only.example.com", "both.example.com"
			for _, host := range []string{only, both} {
				if _, err := tr.DeleteHost(host); err != nil {
					t.Fatal(err)
				}
			}
			record(only, `{"password":"`+secret+`"} and more`)
			record(both, `{"password":"`+secret+`"} where Passw0 is shown and Rd! too`)
			for _, q := range []PageQuery{{Query: "passw0"}, {Body: "PASSW0"}, {Query: "Passw0 is"}, {Query: "rd!"}, {Body: "s shown"}} {
				if got := hostsWith(t, tr, q); !slices.Contains(got, both) {
					t.Fatalf("%+v finds %v", q, got)
				}
				q.Hidden = hides(secret)
				if got := hostsWith(t, tr, q); !slices.Equal(got, []string{both}) {
					t.Errorf("a member finds %v with %q, want %s", got, q.Query+q.Body, both)
				}
			}
			for _, word := range []string{"Passw0r", "ssw0", `:"passw0`, `0rd!"`, `!"} and`, secret} {
				for _, q := range []PageQuery{{Query: word}, {Body: word}} {
					if got := hostsWith(t, tr, q); !slices.Contains(got, only) {
						t.Fatalf("%+v finds %v", q, got)
					}
					q.Hidden = hides(secret)
					if got := hostsWith(t, tr, q); slices.Contains(got, only) {
						t.Errorf("a member finds the password with %q", word)
					}
				}
			}
		})
	}
}

// A search of a member reads only so much. Behind that it answers the same for every word:
// what differs would tell which words are part of a password.
func TestMembersSearchIsBounded(t *testing.T) {
	defer func(n int64) { searchedBytes = n }(searchedBytes)
	searchedBytes = 40 << 10
	tr, _ := openTraffic(t)
	if !tr.fts {
		t.Skip("driver does not have FTS5 enabled")
	}
	const secret = "green-door.k3y"
	n := 0
	record := func(count int, name string) {
		t.Helper()
		for range count {
			body := "a page with a yellow gre and k3y on it, " + strings.Repeat("and more text ", 100)
			e := ExternalExchange{Method: "GET", URL: fmt.Sprintf("https://%s%d.example.com/", name, n), Status: 200, ResponseBody: body}
			if n++; name != "plain" {
				e.RequestHeaders = map[string]string{"Authorization": "Bearer " + secret}
			}
			if err := tr.RecordExternal(e); err != nil {
				t.Fatal(err)
			}
		}
	}
	h := hides(secret, "another one")
	check := func(when string, plain, least, most int) {
		t.Helper()
		var first []string
		for _, word := range []string{"yellow", "gre", "GRE and", "yellow gre", "k3y", "k3y on", "a page"} {
			for _, q := range []PageQuery{{Query: word, Hidden: h}, {Body: word, Hidden: h}} {
				got := hostsWith(t, tr, q)
				if first == nil {
					first = got
				}
				if !slices.Equal(got, first) {
					t.Errorf("%s: %q finds %d exchanges, another word that is in all of them %d", when, word, len(got), len(first))
				}
			}
		}
		if with := len(first) - plain; with < least || with > most {
			t.Errorf("%s: %d exchanges with the key are searched, want %d to %d", when, with, least, most)
		}
		for _, word := range []string{"green", "bearer gr", "r.k3y", "een-doo"} {
			if got := hostsWith(t, tr, PageQuery{Query: word, Hidden: h}); len(got) > 0 {
				t.Errorf("%s: %q finds the key in %v", when, word, got)
			}
		}
		if got := hostsWith(t, tr, PageQuery{Query: "key0.ex", Hidden: h}); !slices.Equal(got, []string{"key0.example.com"}) {
			t.Errorf("%s: the oldest one by its address: %v", when, got)
		}
	}
	record(5, "key")
	check("a small store", 0, 5, 5)
	record(20, "key")
	record(10, "plain")
	check("a large store", 10, 8, 16)
	record(30, "key")
	record(10, "later")
	check("more traffic", 10, 8, 20)
	if got := hostsWith(t, tr, PageQuery{Query: "yellow", Hidden: h}); !slices.Contains(got, "plain25.example.com") || !slices.Contains(got, "later74.example.com") {
		t.Errorf("without a key, or new: %v", got)
	}
	if _, err := tr.DeleteHost("later"); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DeleteHost("key6"); err != nil {
		t.Fatal(err)
	}
	check("after a deletion", 10, 8, 16)
	h = hides("yellow")
	if got := hostsWith(t, tr, PageQuery{Query: "green-d", Hidden: h}); len(got) < 8 || len(got) > 16 {
		t.Errorf("another key: %d exchanges", len(got))
	}
}

// Which exchanges are behind searchedBytes is known without looking through all of them again.
func TestOldExchangesAreLookedThroughOnce(t *testing.T) {
	defer func(n int64) { searchedBytes = n }(searchedBytes)
	searchedBytes = 40 << 10 // 11 of these exchanges
	tr, _ := openTraffic(t)
	if !tr.fts {
		t.Skip("driver does not have FTS5 enabled")
	}
	exec := func(query string) {
		t.Helper()
		if _, err := tr.db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	record := func(count int, host, text string) {
		t.Helper()
		for range count {
			if err := tr.RecordExternal(ExternalExchange{Method: "GET", URL: "https://" + host + ".example.com/", Status: 200, ResponseBody: text + strings.Repeat(" and more text", 100)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	remove := func(host string) {
		t.Helper()
		if _, err := tr.DeleteHost(host); err != nil {
			t.Fatal(err)
		}
	}
	check := func(when string, want ...int64) {
		t.Helper()
		got := []int64{}
		if list, err := tr.tooOld([]string{"green-door"}); err != nil || json.Unmarshal([]byte(list), &got) != nil {
			t.Fatal(list, err)
		}
		if slices.Sort(got); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", when, got, want)
		}
	}
	upTo := func(first, last int64) (rows []int64) {
		for ; first <= last; first++ {
			rows = append(rows, first)
		}
		return rows
	}
	check("nothing recorded")
	record(10, "first", "green-door") // 1 to 10
	check("all of them are new")
	record(20, "second", "green-door") // 11 to 30
	check("the newest 11 are searched", upTo(1, 19)...)
	record(5, "second", "green-door") // 31 to 35
	check("a few new ones wait", upTo(1, 19)...)
	record(10, "second", "another text") // 36 to 45
	record(5, "late", "green-door")      // 46 to 50
	check("a part of them is searched", upTo(1, 29)...)
	exec(`DELETE FROM ex_fts WHERE rowid=36`)
	exec(`INSERT INTO ex_fts(rowid,content) VALUES(36,'green-door')`) // to see whether it is read again
	remove("first")
	record(10, "late", "green-door") // 51 to 60
	check("only the new ones are looked through, and the oldest were deleted", append(upTo(11, 35), upTo(46, 49)...)...)
	record(10, "late", "green-door") // 61 to 70
	exec(`INSERT INTO ex_fts_pending SELECT rowid,id,'green-door' FROM exchanges WHERE rowid=63`)
	exec(`DELETE FROM ex_fts WHERE rowid=63`)
	check("one is not in the index yet", append(upTo(11, 35), upTo(46, 49)...)...)
	exec(`INSERT INTO ex_fts(rowid,content) SELECT rowid,content FROM ex_fts_pending`)
	exec(`DELETE FROM ex_fts_pending`)
	check("now it is", append(upTo(11, 35), upTo(46, 59)...)...)
	remove("late")
	record(20, "third", "another text") // 46 to 65 again
	record(3, "third", "green-door")
	check("others have the numbers of the deleted, so all are looked through", upTo(11, 28)...)
}

func TestMembersSearchWithOddSecretsAndWords(t *testing.T) {
	tr, _ := openTraffic(t)
	if !tr.fts {
		t.Skip("driver does not have FTS5 enabled")
	}
	long := strings.Repeat("MIIEpAIBAAKCAQEA7", 200)
	secrets := []string{"密码", long, `quo"te's\`, "Kelvin-ſecret", "ÄÖÜ-geheim"}
	for i := range 300 {
		secrets = append(secrets, fmt.Sprintf("common-%d", i))
	}
	for i, secret := range secrets[:6] {
		if err := tr.RecordExternal(ExternalExchange{Method: "GET", URL: fmt.Sprintf("https://s%d.example.com/", i), Status: 200, ResponseBody: "the key " + secret + " ends"}); err != nil {
			t.Fatal(err)
		}
	}
	tr.record(newFlow("nul.example.com", "GET", "/", nil, []byte(strings.Repeat("the key ", 100)+"common-\x007 ends")))
	h := hides(secrets...)
	for word, admin := range map[string][]string{
		"密码 ends": {"s0.example.com"}, "key 密": {"s0.example.com"}, long[:40]: {"s1.example.com"}, long[:900]: {"s1.example.com"}, long: {"s1.example.com"}, "EA7 end": {"s1.example.com"},
		`quo"`: {"s2.example.com"}, `'s\ e`: {"s2.example.com"}, "\u212Aelvin": {"s3.example.com"}, "kelvin-S": {"s3.example.com"}, "äö": nil, "äöü": {"s4.example.com"},
		"ommo": {"nul.example.com", "s5.example.com"}, "common-0": {"s5.example.com"},
	} {
		if got := hostsWith(t, tr, PageQuery{Body: word}); admin != nil && !slices.Equal(got, admin) {
			t.Errorf("%.40q is in %v", word, got)
		}
		want := []string{}
		if word == "ommo" { // no key is in this one: common-NUL7
			want = append(want, "nul.example.com")
		}
		if got := hostsWith(t, tr, PageQuery{Body: word, Hidden: h}); admin != nil && !slices.Equal(got, want) {
			t.Errorf("a member finds %.40q in %v, want %v", word, got, want)
		}
	}
	all := hostsWith(t, tr, PageQuery{})
	for _, q := range []PageQuery{{Body: "äö"}, {Body: " x "}, {Query: "the key"}, {Body: "ENDS"}, {Query: " "}} { // too short, in all, nothing
		q.Hidden = h
		if got := hostsWith(t, tr, q); !slices.Equal(got, all) {
			t.Errorf("%+v: %d exchanges, want all %d", q.Query+q.Body, len(got), len(all))
		}
	}
	// The passwords could not be read: every text is hidden, so nothing is found.
	unknown := &db.Hidden{Shown: func(string, string) string { return db.HiddenMark }}
	for _, q := range []PageQuery{{Query: "the key"}, {Body: "ends"}, {Host: "s1"}, {Path: "/"}} {
		q.Hidden = unknown
		if got := hostsWith(t, tr, q); len(got) > 0 {
			t.Errorf("%+v finds %v", q, got)
		}
	}
}
