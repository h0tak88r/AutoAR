package db

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Hidden is what the answers to a member leave out: the passwords of test accounts and the
// keys admins typed. A member's search must run on the text the member is shown: on the
// stored text, what it finds spells out a password letter by letter. Nil hides nothing.
type Hidden struct {
	// Texts are the passwords and keys in every form they are hidden in. There are none only
	// when they could not be read: then nothing can be found.
	Texts []string
	// Shown returns the text of a field of an answer as the member sees it, with HiddenMark
	// in place of what is hidden.
	Shown func(field, text string) string
}

// HiddenMark stands for a hidden text where a search compares: no word is part of it.
const HiddenMark = "\x01"

// Touching returns how a match of word can touch a hidden text: for each way in which the
// two overlap, word with the letters of hidden around it, at most twenty on a side. A match
// that touches none is also in the text that the member is shown.
func Touching(word, hidden string) (ways []string) {
	w, h := []rune(word), []rune(hidden)
	if len(w) > 1000 { // too long to compare: it can touch every one
		return []string{word}
	}
	for at := 1 - len(h); at < len(w); at++ { // where hidden begins in word
		from, to := max(at, 0), min(at+len(h), len(w))
		if from >= to || !slices.EqualFunc(w[from:to], h[from-at:to-at], alike) {
			continue
		}
		if to-from == len(h) || !utf8.ValidString(hidden) {
			return []string{word}
		}
		before, after := h[:from-at], h[to-at:]
		way := string(before[max(len(before)-20, 0):]) + word + string(after[:min(len(after), 20)])
		if !slices.Contains(ways, way) {
			ways = append(ways, way)
		}
	}
	return ways
}

// alike reports whether a search takes a and b for the same letter.
func alike(a, b rune) bool {
	return a == b || Fold(a) == Fold(b) || unicode.ToLower(a) == unicode.ToLower(b)
}

// Fold returns one letter for all that differ only in their case.
func Fold(r rune) rune {
	if r < utf8.RuneSelf { // the capital letter is the first of them
		if 'a' <= r && r <= 'z' {
			r -= 'a' - 'A'
		}
		return r
	}
	first := r
	for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
		first = min(first, next)
	}
	return first
}

// Near returns the hidden texts that a match of one of words can touch.
func (h *Hidden) Near(words ...string) []string {
	var near []string
	for _, text := range h.Texts {
		if slices.ContainsFunc(words, func(word string) bool { return len(Touching(word, text)) > 0 }) {
			near = append(near, text)
		}
	}
	return near
}

// ForMember returns d for a member: its searches find only what h leaves in the answers.
func (d *DB) ForMember(h *Hidden) *DB {
	if d == nil || h == nil {
		return d
	}
	return &DB{DB: d.DB, hidden: h}
}

// searched is a text that a search compares with a pattern: a field of the answer, or
// several with a space between them.
type searched struct {
	like   string
	fields []string
}

// each compares fields with like one by one.
func each(like string, fields ...string) (texts []searched) {
	for _, f := range fields {
		texts = append(texts, searched{like, []string{f}})
	}
	return texts
}

// likeWord returns the word that a pattern looks for. ok is false when wildcards are in it.
func likeWord(like string) (word string, ok bool) {
	var b strings.Builder
	like = strings.TrimPrefix(like, "%")
	for i := 0; i < len(like); i++ {
		switch like[i] {
		case '_':
			return "", false
		case '%':
			return b.String(), i == len(like)-1
		case '\\':
			if i++; i == len(like) {
				return "", false
			}
		}
		b.WriteByte(like[i])
	}
	return b.String(), true
}

const (
	maxNear   = 64      // to look for more hidden texts takes longer than to read the rows
	readRows  = 5000    // rows read at once,
	readBytes = 8 << 20 // and about how much text
)

// shownRows returns the rows that match in what the member is shown. from selects an id and
// then the fields of texts, in their order. exact is false when no match can touch a hidden
// text: then the stored text gives the same answer.
func (d *DB) shownRows(ctx context.Context, from string, args []any, texts ...searched) (ids []int64, exact bool, err error) {
	if d.hidden == nil {
		return nil, false, nil
	}
	var words, columns []string
	wild := false
	for _, t := range texts {
		word, ok := likeWord(t.like)
		words, wild = append(words, word), wild || !ok
		for range t.fields {
			columns = append(columns, "t"+strconv.Itoa(len(columns)))
		}
	}
	if !wild && strings.Join(words, "") == "" {
		return nil, false, nil
	}
	near := d.hidden.Texts
	if len(near) == 0 {
		return []int64{}, true, nil
	}
	if !wild { // a wildcard can stand for a part of any
		near = d.hidden.Near(words...)
	}
	if len(near) == 0 {
		return nil, false, nil
	}
	near = slices.DeleteFunc(slices.Clone(near), func(text string) bool { // the database holds no such text
		return !utf8.ValidString(text) || strings.Contains(text, "\x00")
	})

	from = "(" + from + ") q(id," + strings.Join(columns, ",") + ")"
	all := "concat_ws(E'\\n'," + strings.Join(columns, ",") + ")"
	find := slices.Clone(args)
	next := func(v any) string {
		find = append(find, v)
		return "$" + strconv.Itoa(len(find))
	}
	var match []string
	for rest := columns; len(match) < len(texts); {
		t := texts[len(match)]
		text := rest[0]
		if len(t.fields) > 1 {
			text = "concat_ws(' '," + strings.Join(rest[:len(t.fields)], ",") + ")"
		}
		match, rest = append(match, text+" ILIKE "+next(t.like)), rest[len(t.fields):]
	}
	holds := "TRUE" // one of near
	if len(near) <= maxNear {
		holds = "EXISTS(SELECT 1 FROM unnest(" + next(near) + "::text[]) h WHERE strpos(" + all + ",h)>0)"
	}
	if wild { // it can match around a hidden text, too
		match = append(match, holds)
	}
	type row struct {
		id    int64
		holds bool
		size  int
	}
	rows, err := queryListContext(ctx, d, func(rows *sql.Rows) (r row, err error) {
		err = rows.Scan(&r.id, &r.holds, &r.size)
		return r, err
	}, "SELECT id,"+holds+",octet_length("+all+") FROM "+from+" WHERE "+strings.Join(match, " OR "), find...)
	if err != nil {
		return nil, true, err
	}
	ids = []int64{}
	var read []int64
	size := 0
	for i, r := range rows {
		if r.holds {
			read, size = append(read, r.id), size+r.size
		} else {
			ids = append(ids, r.id)
		}
		if len(read) == readRows || size > readBytes || i == len(rows)-1 && len(read) > 0 {
			shown, err := d.shownAmong(ctx, read, "SELECT * FROM "+from, args, texts)
			if err != nil {
				return nil, true, err
			}
			ids, read, size = append(ids, shown...), nil, 0
		}
	}
	return ids, true, nil
}

// shownAmong reads the texts of rows and returns the rows that match in what the member is
// shown.
func (d *DB) shownAmong(ctx context.Context, rows []int64, from string, args []any, texts []searched) ([]int64, error) {
	var of []int64
	var shown, like []string
	_, err := queryListContext(ctx, d, func(rows *sql.Rows) (none struct{}, err error) {
		var id int64
		into := []any{&id}
		for _, t := range texts {
			for range t.fields {
				into = append(into, new(sql.NullString))
			}
		}
		if err := rows.Scan(into...); err != nil {
			return none, err
		}
		for _, t := range texts {
			var parts []string
			for i, field := range t.fields {
				if stored := into[1+i].(*sql.NullString); stored.Valid {
					parts = append(parts, d.hidden.Shown(field, stored.String))
				}
			}
			if into = into[len(t.fields):]; len(parts) > 0 {
				of, shown, like = append(of, id), append(shown, strings.ToValidUTF8(strings.Join(parts, " "), "\uFFFD")), append(like, t.like)
			}
		}
		return none, nil
	}, from+" WHERE id=ANY($"+strconv.Itoa(len(args)+1)+"::bigint[])", append(slices.Clone(args), rows)...)
	if err != nil {
		return nil, err
	}
	// The database compares, as in any search.
	return queryListContext(ctx, d, func(rows *sql.Rows) (id int64, err error) {
		err = rows.Scan(&id)
		return id, err
	}, `SELECT DISTINCT id FROM unnest($1::bigint[],$2::text[],$3::text[]) s(id,shown,pattern) WHERE shown ILIKE pattern`, of, shown, like)
}

// onlyShown narrows where, a search in the columns of texts, to the rows that match in what
// the member is shown. id is the column that where knows the rows of from by.
func (d *DB) onlyShown(where string, args []any, id, from string, fromArgs []any, texts ...searched) (string, []any, error) {
	ids, exact, err := d.shownRows(context.Background(), from, fromArgs, texts...)
	if err != nil || !exact {
		return where, args, err
	}
	args = append(args, ids)
	return where + fmt.Sprintf(" AND %s=ANY($%d::bigint[])", id, len(args)), args, nil
}

// commandFilter is the function of this name for d: a member's search finds only what they
// are shown.
func (d *DB) commandFilter(expID *int64, q string) (string, []any, int, error) {
	scope, scopeArgs, _ := commandFilter(expID, "")
	where, args, _ := commandFilter(expID, q)
	where, args, err := d.onlyShown(where, args, "u.id", `SELECT u.id,u.tool,u.detail FROM activity u `+scope, scopeArgs, each(likeContains(q), "tool", "command")...)
	return where, args, len(args) + 1, err
}

// shownFindings fills shownIDs of f with the findings in which a member sees its words.
func (d *DB) shownFindings(f FindingFilter) (FindingFilter, error) {
	var err error
	f.shownIDs, _, err = d.shownRows(context.Background(), `SELECT id,name,vulnclass,summary,evidence,report FROM findings`, nil,
		each(likeContains(strings.TrimSpace(f.Query)), "name", "vulnclass", "summary", "evidence", "report")...)
	if d.hidden != nil && f.VulnClass != "" && d.hidden.Shown("vulnclass", f.VulnClass) != f.VulnClass {
		f.shownIDs = []int64{}
	}
	return f, err
}

// shownNodes narrows where, a search for q in the nodes of an exploration.
func (s *ExplorationStore) shownNodes(where string, args []any, q string) (string, []any, error) {
	q = strings.TrimSpace(q)
	columns, texts := "origin", each(likeContains(q), "origin")
	for _, like := range likeContainsJSON(q) {
		columns, texts = columns+",payload::text", append(texts, searched{like, []string{"payload"}})
	}
	ids, exact, err := s.db.shownRows(context.Background(), `SELECT id,`+columns+` FROM exploration_nodes WHERE exploration_id=$1`, []any{s.expID}, texts...)
	if err != nil || !exact {
		return where, args, err
	}
	if id, err := strconv.ParseInt(strings.TrimPrefix(q, "#"), 10, 64); err == nil { // found by its number
		ids = append(ids, id)
	}
	args = append(args, ids)
	return where + fmt.Sprintf(" AND id=ANY($%d::bigint[])", len(args)), args, nil
}

// mentionTexts are what SearchChatMentionsPage compares with $3.
var mentionTexts = [3]struct{ kind, match, from string }{
	{"finding", `concat_ws(' ',name,vulnclass,summary) ILIKE $3`, `name,vulnclass,summary FROM findings`},
	{"company", `name ILIKE $3 OR nkey ILIKE $3`, `name,nkey FROM companies`},
	{"asset", `concat_ws(' ',domain,root_domain,ip,url,app_name,bundle_id,page_title,service_name,method) ILIKE $3`,
		`domain,root_domain,ip,url,app_name,bundle_id,page_title,service_name,method FROM assets`},
}

// shownMentions returns these comparisons, and args with what they need besides them: a
// member finds only what they are shown.
func (d *DB) shownMentions(ctx context.Context, kind, like string, args ...any) (match [3]string, _ []any, err error) {
	if kind != "" && kind != "finding" && kind != "company" {
		kind = "asset"
	}
	for i, t := range mentionTexts {
		if match[i] = t.match; kind != "" && kind != t.kind {
			continue
		}
		fields, _, _ := strings.Cut(t.from, " ")
		texts := []searched{{like, strings.Split(fields, ",")}}
		if t.kind == "company" {
			texts = each(like, texts[0].fields...)
		}
		ids, exact, err := d.shownRows(ctx, `SELECT id,`+t.from, nil, texts...)
		if err != nil {
			return match, nil, err
		}
		if exact {
			args = append(args, ids)
			match[i] = fmt.Sprintf("(%s) AND id=ANY($%d::bigint[])", t.match, len(args))
		}
	}
	return match, args, nil
}

// shownDSL replaces the comparisons of an asset search that can touch a hidden text by the
// assets in which a member sees what is searched for.
func (d *DB) shownDSL(node *astNode) (*astNode, error) {
	if d.hidden == nil || node == nil {
		return node, nil
	}
	if node.kind != "leaf" {
		out := &astNode{kind: node.kind}
		for _, child := range node.children {
			shown, err := d.shownDSL(child)
			if err != nil {
				return nil, err
			}
			out.children = append(out.children, shown)
		}
		return out, nil
	}
	field, like := strings.ToLower(node.expr.Field), likeContains(node.expr.Value)
	if node.expr.Op == "==" {
		like = likeEscaper.Replace(node.expr.Value)
	}
	columns, lists := fullTextCols, []string{"technologies", "bound_domains"}
	if column, ok := knownStringFields[field]; ok {
		columns, lists = []string{column}, nil
	} else if column, ok := knownArrayFields[field]; ok {
		columns, lists = nil, []string{column}
	} else if field != "" {
		return node, nil // a number
	}
	found := &astNode{kind: "ids", ids: []int64{}}
	search := func(from string, fields ...string) (exact bool, err error) {
		ids, exact, err := d.shownRows(context.Background(), from, nil, each(like, fields...)...)
		found.ids = append(found.ids, ids...)
		return exact, err
	}
	if columns != nil {
		if exact, err := search(`SELECT id,`+strings.Join(columns, ",")+` FROM assets`, columns...); err != nil || !exact {
			return node, err
		}
	}
	for _, column := range lists {
		if exact, err := search(`SELECT id,v FROM assets,unnest(`+column+`) v`, column); err != nil || !exact {
			return node, err
		}
	}
	switch node.expr.Op {
	case "=":
		return found, nil
	case "!=":
		found.kind = "other ids"
		return found, nil
	}
	return andNode([]*astNode{node, found}), nil
}

// shown returns the text of field as a member is shown it.
func (d *DB) shown(field, text string) string {
	if d.hidden == nil {
		return text
	}
	return strings.ReplaceAll(d.hidden.Shown(field, text), HiddenMark, "[hidden]")
}

// shownStart returns the first letters of what a member is shown of text.
func (d *DB) shownStart(field, text string, letters int) string {
	if d.hidden == nil {
		return text // the query has cut it
	}
	r := []rune(d.shown(field, text))
	return string(r[:min(len(r), letters)])
}

// shownCells hides in cells what a member is not shown, before they are put in the order of
// these texts and cut.
func (d *DB) shownCells(cells []FrontierCell) []FrontierCell {
	if d.hidden == nil {
		return cells
	}
	for i := range cells {
		c := &cells[i]
		for field, text := range map[string]*string{"risk_area": &c.RiskArea, "surface": &c.Surface, "vector": &c.Vector, "actor": &c.Actor} {
			*text = d.shown(field, *text)
		}
	}
	slices.SortFunc(cells, func(a, b FrontierCell) int { // of those that look the same now
		return cmp.Or(cmp.Compare(a.AssetID, b.AssetID), a.UpdatedAt.Compare(b.UpdatedAt))
	})
	return cells
}
