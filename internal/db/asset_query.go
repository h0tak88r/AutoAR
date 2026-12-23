package db

import (
	"cmp"
	"fmt"
	"maps"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// The search language of the Assets page, taken over from ARTEX (artex/db/asset_dsl.go):
//
//	field=value   holds the value       field==value  is the value     field!=value  does not hold it
//	status>=400   also > < <=, for the numbers status and port
//	word          looks everywhere in the list; "two words" in quotes
//
// joined with AND, OR and brackets. AND binds tighter. Capital letters make no difference.

const (
	assetSearchLen   = 4096
	assetSearchDepth = 32
	assetJoinMissing = "Write AND or OR before this, or put the words in quotes"
)

// assetFields are the fields of the language, with the other names a field has.
var assetFields = map[string]string{
	"domain": "domain", "root_domain": "root_domain", "ip": "ip", "url": "url",
	"title": "title", "page_title": "title", "tech": "tech", "technology": "tech",
	"status": "status", "status_code": "status", "port": "port", "service": "service",
	"cname": "cname", "record_type": "record_type", "method": "method", "path": "path", "param": "param",
	"app": "app", "app_name": "app", "bundle_id": "bundle_id", "platform": "platform", "program": "program",
	"source": "source", "live": "live",
}

// AssetSearchError is a search that cannot be read: what is wrong, and at which character.
type AssetSearchError struct {
	Message string
	At      int
}

func (e *AssetSearchError) Error() string { return e.Message }

// assetNode is one term of a search, or the terms that AND or OR joins.
type assetNode struct {
	join  string
	nodes []assetNode

	field  string // empty for a bare word
	op     string
	value  string // in small letters
	number int64  // the value, when it is a number; -1 when it is not
}

type assetParser struct {
	text  []rune
	at    int
	depth int
}

// parseAssetSearch reads q. A search without a term is nil.
func parseAssetSearch(q string) (*assetNode, error) {
	p := &assetParser{text: []rune(q)}
	if len(p.text) > assetSearchLen {
		return nil, p.fail(assetSearchLen, "The search is too long, %d characters are the most", assetSearchLen)
	}
	if i := slices.Index(p.text, 0); i >= 0 {
		return nil, p.fail(i, "This character cannot be searched for")
	}
	if p.skipSpace(); p.at == len(p.text) {
		return nil, nil
	}
	n, err := p.or()
	if err != nil {
		return nil, err
	}
	if p.at < len(p.text) {
		if p.text[p.at] == ')' {
			return nil, p.fail(p.at, "This bracket was never opened")
		}
		return nil, p.fail(p.at, assetJoinMissing)
	}
	return &n, nil
}

func (p *assetParser) fail(at int, format string, args ...any) error {
	return &AssetSearchError{Message: fmt.Sprintf(format, args...), At: at}
}

func (p *assetParser) skipSpace() {
	for p.at < len(p.text) && unicode.IsSpace(p.text[p.at]) {
		p.at++
	}
}

func (p *assetParser) or() (assetNode, error)  { return p.chain("OR", p.and) }
func (p *assetParser) and() (assetNode, error) { return p.chain("AND", p.term) }

// chain reads one or more parts with the word join between them.
func (p *assetParser) chain(join string, part func() (assetNode, error)) (assetNode, error) {
	n, err := part()
	nodes := []assetNode{n}
	for err == nil {
		p.skipSpace()
		if start := p.at; !strings.EqualFold(p.word(), join) {
			p.at = start
			break
		}
		n, err = part()
		nodes = append(nodes, n)
	}
	if err != nil || len(nodes) == 1 {
		return n, err
	}
	return assetNode{join: join, nodes: nodes}, nil
}

// word reads up to the next space or bracket.
func (p *assetParser) word() string {
	start := p.at
	for p.at < len(p.text) && !unicode.IsSpace(p.text[p.at]) && p.text[p.at] != '(' && p.text[p.at] != ')' {
		p.at++
	}
	return string(p.text[start:p.at])
}

// term reads a bracket, field=value or a bare word.
func (p *assetParser) term() (n assetNode, err error) {
	p.skipSpace()
	start := p.at
	if start == len(p.text) {
		return n, p.fail(start, "The search ends where a term is missing")
	}
	switch p.text[start] {
	case ')':
		return n, p.fail(start, "A term is missing before this bracket")
	case '(':
		if p.depth++; p.depth > assetSearchDepth {
			return n, p.fail(start, "Too many brackets inside each other, %d are the most", assetSearchDepth)
		}
		p.at++
		if n, err = p.or(); err != nil {
			return n, err
		}
		if p.skipSpace(); p.at == len(p.text) {
			return n, p.fail(start, "This bracket is not closed")
		}
		if p.text[p.at] != ')' {
			return n, p.fail(p.at, assetJoinMissing)
		}
		p.at++
		p.depth--
		return n, nil
	}

	for p.at < len(p.text) && (p.text[p.at] == '_' || p.text[p.at] < unicode.MaxASCII && (unicode.IsLetter(p.text[p.at]) || unicode.IsDigit(p.text[p.at]))) {
		p.at++
	}
	name := string(p.text[start:p.at])
	p.skipSpace()
	opAt := p.at
	n.op = p.operator()
	if n.op == "" {
		p.at = start
		if n.value, err = p.value(); err != nil {
			return n, err
		}
		if quoted := p.text[start] == '"'; !quoted && (strings.EqualFold(n.value, "and") || strings.EqualFold(n.value, "or")) {
			return n, p.fail(start, "A term is missing before %s", strings.ToUpper(n.value))
		} else if n.value == "" {
			return n, p.fail(start, "There is nothing between the quotes")
		}
		n.op = "="
	} else {
		if name == "" {
			return n, p.fail(start, "A field is missing before %s", n.op)
		}
		if n.field = assetFields[strings.ToLower(name)]; n.field == "" {
			return n, p.fail(start, "There is no field %s. To look for this text, put it in quotes", name)
		}
		p.skipSpace()
		valueAt := p.at
		if n.value, err = p.value(); err != nil {
			return n, err
		}
		if p.at == valueAt {
			return n, p.fail(valueAt, "A value is missing after %s%s", name, n.op)
		}
		number := n.field == "status" || n.field == "port"
		if _, err := strconv.ParseUint(n.value, 10, 31); number && err != nil {
			return n, p.fail(valueAt, "%s needs a number", name)
		}
		if n.op != "=" && n.op != "==" && n.op != "!=" && !number {
			return n, p.fail(opAt, "%s is only for status and port", n.op)
		}
		if n.field == "live" && !strings.EqualFold(n.value, "true") && !strings.EqualFold(n.value, "false") {
			return n, p.fail(valueAt, "%s is true or false", name)
		}
	}
	n.value = strings.ToLower(n.value)
	n.number = -1
	if i, err := strconv.ParseUint(n.value, 10, 31); err == nil {
		n.number = int64(i)
	}
	return n, nil
}

func (p *assetParser) operator() string {
	for _, op := range []string{"==", "!=", ">=", "<=", "=", ">", "<"} {
		if strings.HasPrefix(string(p.text[p.at:min(p.at+2, len(p.text))]), op) {
			p.at += len(op)
			return op
		}
	}
	return ""
}

// value reads a word or what stands between two quotes.
func (p *assetParser) value() (string, error) {
	if p.at == len(p.text) || p.text[p.at] != '"' {
		return p.word(), nil
	}
	start := p.at + 1
	end := slices.Index(p.text[start:], '"')
	if end < 0 {
		return "", p.fail(p.at, "This quote is not closed")
	}
	p.at = start + end + 1
	return string(p.text[start : start+end]), nil
}

// assetSpot is a place in the SQL of a list where a value is compared: {x} is a text or
// a number, [x] a text that lists its values with commas.
var assetSpot = regexp.MustCompile(`\{[^{}]*\}|\[[^\[\]]*\]`)

// assetWhere turns a search into a condition for one list. A value never goes into the SQL,
// only into args.
type assetWhere struct {
	list    assetList
	args    []any
	ignored []string // the fields that the list does not have
}

func (w *assetWhere) sql(n assetNode) string {
	parts := []string{}
	switch {
	case n.join != "":
		for _, child := range n.nodes {
			parts = append(parts, w.sql(child))
		}
		return "(" + strings.Join(parts, " "+n.join+" ") + ")"
	case n.field == "":
		if slices.Contains(w.list.words, "domain") && strings.ContainsAny(n.value, "/:*") {
			// https://www.example.com/login, www.example.com:8443 and *.example.com
			n.value = cmp.Or(NormalizeCatalogHost(n.value), n.value)
		}
		if ip := net.ParseIP(n.value); ip != nil && w.list.fields["ip"] != "" {
			return w.sql(assetNode{field: "ip", op: "==", value: ip.String()})
		}
		for _, n.field = range w.list.words {
			switch {
			case n.number < 0 && (n.field == "status" || n.field == "port"):
			case n.field == "ip" && (strings.Trim(n.value, "0123456789abcdef.:") != "" || !strings.ContainsAny(n.value, ".:")):
			default:
				parts = append(parts, w.sql(n))
			}
		}
		return "(" + strings.Join(parts, " OR ") + ")"
	}
	sql := cmp.Or(w.list.fields[n.field+" "+n.value], w.list.fields[n.field+n.op], w.list.fields[n.field])
	if sql == "" {
		if !slices.Contains(w.ignored, n.field) {
			w.ignored = append(w.ignored, n.field)
		}
		return "FALSE"
	}
	not := n.op == "!="
	if n.field == "live" {
		not = not != (n.value == "false")
	}
	sql = assetSpot.ReplaceAllStringFunc(sql, func(spot string) string { return w.compare(spot, n) })
	if not {
		// Also what has no value at all: it does not hold the value either.
		return "NOT COALESCE((" + sql + "), FALSE)"
	}
	return "(" + sql + ")"
}

func (w *assetWhere) compare(spot string, n assetNode) string {
	column := "(" + spot[1:len(spot)-1] + ")"
	exact := n.op == "==" || n.value == "" // title!="" is every row with a title
	switch n.field {
	case "service":
		ports := "0"
		for _, port := range slices.Sorted(maps.Keys(portServices)) { // one search, one text: see Key
			if name := portServices[port]; name == n.value || !exact && strings.Contains(name, n.value) {
				ports += "," + strconv.Itoa(port)
			}
		}
		return column + " IN (" + ports + ")"
	case "status", "port":
		op := n.op
		if op == "==" || op == "!=" {
			op = "="
		}
		w.args = append(w.args, n.number)
		return column + " " + op + " ?"
	}
	if n.value != strings.ToUpper(n.value) { // 404 and 10.1.2 need no small letters
		if strings.IndexFunc(n.value, func(r rune) bool { return r > unicode.MaxASCII }) < 0 {
			column += ` COLLATE "C"` // knows only the letters a to z, and is twice as fast
		}
		column = "LOWER(" + column + ")"
	}
	switch {
	case exact && spot[0] == '[':
		w.args = append(w.args, "%,"+likeEscape(n.value)+",%")
		return "',' || " + column + " || ',' LIKE ? ESCAPE '!'"
	case exact:
		w.args = append(w.args, n.value)
		return column + " = ?"
	}
	w.args = append(w.args, "%"+likeEscape(n.value)+"%")
	return column + " LIKE ? ESCAPE '!'"
}
