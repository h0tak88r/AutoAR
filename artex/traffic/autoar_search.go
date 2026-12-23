package traffic

import (
	"encoding/json"
	"math"
	"slices"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
)

// searchedBytes is how much captured text with something hidden in it a member searches,
// the newest first: such a text has to be read to tell what the member is shown of it, a
// key can stand in the headers of every request, and the store holds gigabytes. Of older
// exchanges only the metadata is searched, whatever the word: a word that finds them when
// others do not would not be part of a password.
var searchedBytes int64 = 64 << 20

// hiddenRows are the exchanges in which something hidden was found, as JSON lists.
type hiddenRows struct {
	sync.Mutex
	texts  []string // what is hidden
	newest int64    // the newest exchange that was looked through,
	id     string   // and its name
	all    string
	old    string // those behind searchedBytes
}

const (
	matching = `rowid IN (SELECT rowid FROM ex_fts WHERE ex_fts MATCH ?)`
	listed   = `rowid IN (SELECT value FROM json_each(?))`
)

// shownWhere is pageWhere for a member: it looks for their words in what they are shown.
func (t *Traffic) shownWhere(f PageQuery) (where string, args []any, err error) {
	h := f.Hidden
	if h == nil {
		where, args = t.pageWhere(f)
		return where, args, nil
	}
	for _, word := range []*string{&f.Host, &f.Path, &f.Query, &f.Body} { // as the database reads them
		*word, _, _ = strings.Cut(strings.ToValidUTF8(*word, "\uFFFD"), "\x00")
		*word = strings.TrimSpace(*word)
	}
	rest := f
	rest.Host, rest.Path, rest.Query, rest.Body = "", "", "", ""
	rest.MatchNone = f.MatchNone || len(h.Texts) == 0 && f.Host+f.Path+f.Query+f.Body != ""
	if where, args = t.pageWhere(rest); rest.MatchNone {
		return where, args, nil
	}
	and := func(cond string) string {
		if where == "" {
			return " WHERE " + cond
		}
		return where + " AND " + cond
	}
	for _, by := range []struct {
		word     string
		metadata PageQuery // the search in columns
		columns  string
		text     bool // it is also looked for in the captured text
	}{
		{f.Host, PageQuery{Host: f.Host}, "host", false},
		{f.Path, PageQuery{Path: f.Path}, "url_template", false},
		{f.Query, PageQuery{Query: f.Query}, "host,url,url_template,method,content_type,CAST(status AS TEXT) AS status", true},
		{f.Body, PageQuery{}, "", true},
	} {
		if by.word == "" {
			continue
		}
		var conds []string
		var with []any
		found := []int64{} // the exchanges that had to be read
		if by.columns != "" {
			by.metadata.RespMin, by.metadata.RespMax = -1, -1
			cond, condArgs := new(Traffic).pageWhere(by.metadata) // without the full-text index
			cond = strings.TrimPrefix(cond, " WHERE ")
			if len(h.Near(by.word)) == 0 {
				conds, with = append(conds, cond), append(with, condArgs...)
			} else if found, err = t.shownColumns(h, by.word, by.columns, and(cond), append(slices.Clone(args), condArgs...)); err != nil {
				return "", nil, err
			}
		}
		if by.text {
			_, match, ok := t.ftsFilter(by.word)
			if !ok && by.columns == "" {
				continue // too short for the index
			}
			if ok {
				old, err := t.tooOld(h.Texts)
				if err != nil {
					return "", nil, err
				}
				if near := touching(h, by.word); near != "" {
					more, err := t.shownTexts(h, by.word, and(matching+" AND NOT "+listed), append(slices.Clone(args), near, old))
					if err != nil {
						return "", nil, err
					}
					found, match = append(found, more...), match.(string)+" NOT ("+near+")"
				}
				conds, with = append(conds, matching+" AND NOT "+listed), append(with, match, old)
			}
		}
		list, _ := json.Marshal(found)
		where, args = and("("+strings.Join(append(conds, listed), " OR ")+")"), append(append(args, with...), string(list))
	}
	return where, args, nil
}

// touching returns the query for the exchanges in which word touches a hidden text, "" when
// it cannot.
func touching(h *db.Hidden, word string) string {
	var ways []string
	for _, text := range h.Texts {
		for _, way := range db.Touching(word, text) {
			ways = append(ways, ftsQuote(way))
		}
	}
	slices.Sort(ways)
	return strings.Join(slices.Compact(ways), " OR ")
}

// shownColumns returns the exchanges of where that hold word in what the member is shown of
// columns, as LIKE finds it.
func (t *Traffic) shownColumns(h *db.Hidden, word, columns, where string, args []any) (found []int64, err error) {
	rows, err := t.db.Query(`SELECT rowid,`+columns+` FROM exchanges`+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var id int64
	values, into := make([]string, len(names)), []any{&id}
	for i := range names[1:] {
		into = append(into, &values[i])
	}
	lower := func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			r += 'a' - 'A'
		}
		return r
	}
	word, found = strings.Map(lower, word), []int64{}
	for rows.Next() {
		if err := rows.Scan(into...); err != nil {
			return nil, err
		}
		for i, name := range names[1:] {
			if strings.Contains(strings.Map(lower, h.Shown(name, values[i])), word) {
				found = append(found, id)
				break
			}
		}
	}
	return found, rows.Err()
}

// shownTexts returns the exchanges of where that hold word in what the member is shown of
// their captured text, as the full-text index finds it.
func (t *Traffic) shownTexts(h *db.Hidden, word, where string, args []any) (found []int64, err error) {
	rows, err := t.db.Query(`SELECT e.*, COALESCE(b.req_head,''), b.req_body, COALESCE(b.resp_head,''), b.resp_body,
b.id IS NULL OR b.req_blob IS NOT NULL OR b.resp_blob IS NOT NULL
FROM (SELECT rowid AS row, id, path, url, content_type FROM exchanges`+where+`) e LEFT JOIN exchange_bodies b ON b.id=e.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	fold := func(r rune) rune {
		if r == 0 {
			return -1
		}
		return db.Fold(r)
	}
	word = strings.Map(fold, word)
	for rows.Next() {
		var row int64
		var id, path, url, format, reqHead, respHead string
		var reqBody, respBody []byte
		var inFiles bool
		if err := rows.Scan(&row, &id, &path, &url, &format, &reqHead, &reqBody, &respHead, &respBody, &inFiles); err != nil {
			return nil, err
		}
		if inFiles {
			if reqHead, reqBody, respHead, respBody, err = t.loadFullExchange(id, path); err != nil { // it was deleted
				continue
			}
		}
		text := h.Shown("url", url) + "\n" + h.Shown("req", indexedText(reqHead, reqBody, "")) + "\n" + h.Shown("resp", indexedText(respHead, respBody, format))
		if strings.Contains(strings.Map(fold, text), word) {
			found = append(found, row)
		}
	}
	return found, rows.Err()
}

// indexedText is one side of an exchange as the full-text index has it.
func indexedText(head string, body []byte, contentType string) string {
	header := rawHeadHeader([]byte(head))
	if contentType != "" {
		header.Set("Content-Type", contentType)
	}
	if strings.Contains(head, "\r\n") { // as it was on the wire
		body = wireBodyView(header, body)
	}
	return head + "\n" + wireIndexText(header.Get("Content-Type"), header, body)
}

// tooOld returns the exchanges with one of texts that are behind searchedBytes. It looks only
// through what is new and in the index, and lets that wait while it is little.
func (t *Traffic) tooOld(texts []string) (string, error) {
	c := &t.hiddenRows
	c.Lock()
	defer c.Unlock()
	var known bool // while this one is there, no other exchange got the number of a deleted one
	if err := t.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM exchanges WHERE rowid=? AND id=?)`, c.newest, c.id).Scan(&known); err != nil {
		return "", err
	}
	if !known || !slices.Equal(c.texts, texts) {
		c.texts, c.newest, c.id, c.all, c.old = texts, 0, "", "[]", "[]"
	}
	const size = `(COALESCE(req_len,0)+COALESCE(resp_len,0)+2048)`
	var newest, more int64
	var id, all, old string
	err := t.db.QueryRow(`SELECT COALESCE(max(rowid),0),COALESCE(id,''),COALESCE(sum(`+size+`),0) FROM exchanges
WHERE rowid>? AND rowid<(SELECT COALESCE(min(rowid),?) FROM ex_fts_pending)`, c.newest, math.MaxInt64).Scan(&newest, &id, &more)
	if err != nil || more <= searchedBytes/2 {
		return c.old, err
	}
	quoted := make([]string, len(texts))
	for i, text := range texts {
		if r := []rune(text); len(r) > 40 { // the middle is enough, and faster
			text = string(r[len(r)/2-20:][:40])
		}
		quoted[i] = ftsQuote(text)
	}
	if err := t.db.QueryRow(`SELECT json_group_array(rowid),json_group_array(rowid) FILTER (WHERE newer>?) FROM (
SELECT rowid,sum(`+size+`) OVER (ORDER BY rowid DESC) AS newer FROM exchanges WHERE rowid IN (SELECT rowid FROM ex_fts WHERE ex_fts MATCH ? AND rowid>?) OR `+listed+`)`,
		searchedBytes, strings.Join(quoted, " OR "), c.newest, c.all).Scan(&all, &old); err != nil {
		return "", err
	}
	c.newest, c.id, c.all, c.old = newest, id, all, old
	return old, nil
}

// DeleteShownHost is DeleteHost for a member: it deletes the hosts in which they see host.
func (t *Traffic) DeleteShownHost(host string, hidden *db.Hidden) (int64, error) {
	if hidden == nil {
		return t.DeleteHost(host)
	}
	where, args, err := t.shownWhere(PageQuery{Host: host, RespMin: -1, RespMax: -1, Hidden: hidden})
	if err != nil {
		return 0, err
	}
	rows, err := t.db.Query(`SELECT DISTINCT host FROM exchanges`+where, args...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var hosts []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return 0, err
		}
		hosts = append(hosts, h)
	}
	if err := rows.Err(); err != nil || len(hosts) == 0 {
		return 0, err
	}
	return t.DeleteHostsExact(hosts)
}
