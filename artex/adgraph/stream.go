package adgraph

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// inputError says what is wrong with an export. It has a fixed text and numbers only: an
// export can hold passwords, so no error repeats a part of it.
type inputError string

func (e inputError) Error() string { return string(e) }

func faultf(format string, args ...any) error { return inputError(fmt.Sprintf(format, args...)) }

// input reads one export. It ends with ctx, at FileBytes, when a record goes on behind
// stop, and when weigh finds that too much is kept.
type input struct {
	ctx        context.Context
	r          io.Reader
	lim        Limits
	read, stop int64
	weigh      func(limit int64) error // nil for a part of an export
	weighed    int64                   // read when weigh was called last
}

func (in *input) Read(p []byte) (int, error) {
	if err := in.ctx.Err(); err != nil {
		return 0, err
	}
	if in.read > in.lim.FileBytes {
		return 0, faultf("it is larger than %d MiB", in.lim.FileBytes>>20)
	}
	if in.weigh != nil && in.read-in.weighed > in.lim.TextBytes/2 {
		in.weighed = in.read
		if err := in.weigh(in.lim.TextBytes); err != nil {
			return 0, err
		}
	}
	if in.stop > 0 && in.read >= in.stop {
		return 0, faultf("a record is larger than %d MiB", in.lim.RecordBytes>>20)
	}
	if in.stop > 0 && int64(len(p)) > in.stop-in.read {
		p = p[:in.stop-in.read]
	}
	if left := in.lim.FileBytes + 1 - in.read; int64(len(p)) > left {
		p = p[:left]
	}
	n, err := in.r.Read(p)
	in.read += int64(n)
	return n, err
}

// jsonReader hands out a JSON document piece by piece, each piece limited in size and depth.
type jsonReader struct {
	in  *input
	dec *json.Decoder
}

func newJSONReader(in *input, r io.Reader) *jsonReader {
	if r == nil {
		r = bytes.NewReader(nil)
	}
	dec := json.NewDecoder(r)
	dec.UseNumber()
	return &jsonReader{in: in, dec: dec}
}

func (j *jsonReader) next() { j.in.stop = j.dec.InputOffset() + j.in.lim.RecordBytes }

func (j *jsonReader) more() bool {
	j.next()
	return j.dec.More()
}

func (j *jsonReader) token() (json.Token, error) {
	j.next()
	tok, err := j.dec.Token()
	return tok, j.fault(err)
}

func isTruncatedJSONError(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	// Under Go 1.27+ (jsontext-backed encoding/json), truncated streams can
	// surface as *json.SyntaxError whose text reports unexpected EOF without
	// wrapping io.ErrUnexpectedEOF.
	var syn *json.SyntaxError
	if errors.As(err, &syn) {
		msg := strings.ToLower(syn.Error())
		if strings.Contains(msg, "unexpected eof") || strings.Contains(msg, "unexpected end of json input") {
			return true
		}
	}
	return false
}

func (j *jsonReader) fault(err error) error {
	var fixed inputError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &fixed):
		return fixed
	case j.in.ctx.Err() != nil:
		return j.in.ctx.Err()
	case isTruncatedJSONError(err):
		return inputError("it ends early")
	}
	return faultf("it is not valid JSON near byte %d", j.dec.InputOffset())
}

// record returns the next value as the export has it.
func (j *jsonReader) record() (json.RawMessage, error) {
	j.next()
	var raw json.RawMessage
	if err := j.dec.Decode(&raw); err != nil {
		return nil, j.fault(err)
	}
	if tooDeep(raw, j.in.lim.Depth) {
		return nil, faultf("a record is nested deeper than %d levels", j.in.lim.Depth)
	}
	return raw, nil
}

func tooDeep(raw []byte, limit int) bool {
	deep := false
	walkJSON(raw, func(_ byte, depth int) bool {
		deep = depth > limit
		return !deep
	})
	return deep
}

// walkJSON hands out each bracket and comma of a valid document that is not in a string,
// with the depth behind it, until each returns false.
func walkJSON(raw []byte, each func(c byte, depth int) bool) {
	depth, quoted := 0, false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case quoted:
			if c == '\\' {
				i++
			}
			quoted = c != '"'
			continue
		case c == '"':
			quoted = true
			continue
		case c == '{' || c == '[':
			depth++
		case c == '}' || c == ']':
			depth--
		case c != ',':
			continue
		}
		if !each(c, depth) {
			return
		}
	}
}

// skip leaves out the next value without keeping it.
func (j *jsonReader) skip() error {
	depth := 0
	for {
		tok, err := j.token()
		if err != nil {
			return err
		}
		switch tok {
		case json.Delim('{'), json.Delim('['):
			if depth++; depth > j.in.lim.Depth {
				return faultf("it is nested deeper than %d levels", j.in.lim.Depth)
			}
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth == 0 {
			return nil
		}
	}
}

// object walks the object that comes next. each has to take the value of its key, with
// record, object, array or skip. It reports false when another value comes, which is left out.
func (j *jsonReader) object(each func(key string) error) (bool, error) {
	return j.walk('{', func() error {
		tok, err := j.token()
		if err != nil {
			return err
		}
		return each(tok.(string)) // the decoder takes no other key
	})
}

// array walks the array that comes next. each has to take one element.
func (j *jsonReader) array(each func() error) (bool, error) { return j.walk('[', each) }

func (j *jsonReader) walk(open json.Delim, each func() error) (bool, error) {
	tok, err := j.token()
	if err != nil {
		return false, err
	}
	if tok != open {
		if _, other := tok.(json.Delim); other {
			return false, j.leave()
		}
		return false, nil
	}
	for j.more() {
		if err := j.in.ctx.Err(); err != nil {
			return true, err
		}
		if err := each(); err != nil {
			return true, err
		}
	}
	_, err = j.token()
	return true, err
}

// leave reads to the end of the array or object that was just opened.
func (j *jsonReader) leave() error {
	for j.more() {
		if err := j.skip(); err != nil {
			return err
		}
	}
	_, err := j.token()
	return err
}

// end fails when something other than blanks is behind the document.
func (j *jsonReader) end() error {
	j.next()
	_, err := j.dec.Token()
	if err == io.EOF {
		return nil
	}
	var fixed inputError
	if errors.As(err, &fixed) || j.in.ctx.Err() != nil {
		return j.fault(err)
	}
	return inputError("there is text behind the document")
}

// props are the fields of a record. Only a field that a parser asks for is decoded, so what
// it does not know, a password among it, goes no further.
type props map[string]json.RawMessage

// maxFields is far more than a record has, and maxTexts than an attribute of the directory
// can hold. Very many tiny values need a multiple of the memory that they have in the export.
const (
	maxFields = 10_000
	maxTexts  = 10_000
)

// readProps gives nothing for a value that is no object, or one with too many fields.
func readProps(raw json.RawMessage) props {
	var p props
	if len(raw) > 64<<10 && fields(raw) > maxFields || json.Unmarshal(raw, &p) != nil {
		return nil
	}
	return p
}

// fields counts the values of an object or a list, without those further inside.
func fields(raw []byte) int {
	n := 1
	walkJSON(raw, func(c byte, depth int) bool {
		if c == ',' && depth == 1 {
			n++
		}
		return true
	})
	return n
}

// text gives a string, or a number as it is written. It is empty for anything else.
func (p props) text(key string) string {
	raw := bytes.TrimSpace(p[key])
	if len(raw) == 0 {
		return ""
	}
	if raw[0] == '"' {
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return ""
		}
		return s
	}
	if c := raw[0]; c == '-' || c >= '0' && c <= '9' {
		return string(raw)
	}
	return ""
}

// truth gives a boolean. Old exports write it as a string.
func (p props) truth(key string) answer {
	switch strings.ToLower(strings.Trim(string(bytes.TrimSpace(p[key])), `"`)) {
	case "true":
		return yes
	case "false":
		return no
	}
	return unknown
}

// number gives an integer. Old exports write it as a string.
func (p props) number(key string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(p.text(key)))
	if err != nil {
		return 0, false // one that is too large comes with all bits set
	}
	return n, true
}

// texts gives the strings of a list, the first maxTexts of its values, or one string as a
// list. It is nil when the export does not have the field.
func (p props) texts(key string) []string {
	out, _ := p.list(key)
	return out
}

// list is texts, and tells whether these are all values: none was left out because there are too
// many, or because it is no text.
func (p props) list(key string) (out []string, whole bool) {
	raw := bytes.TrimSpace(p[key])
	if len(raw) == 0 {
		return nil, false
	}
	if raw[0] != '[' {
		if s := p.text(key); s != "" {
			return []string{s}, true
		}
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	_, _ = dec.Token()
	out, whole = []string{}, true
	for n := 0; n < maxTexts && dec.More(); n++ {
		var v json.RawMessage
		if dec.Decode(&v) != nil {
			return nil, false
		}
		if s := (props{"": v}).text(""); s != "" {
			out = append(out, s)
		} else if v[0] != '"' {
			whole = false
		}
	}
	return out, whole && !dec.More()
}

// has tells whether the export has the field, also when it is empty.
func (p props) has(key string) bool {
	raw := bytes.TrimSpace(p[key])
	return len(raw) > 0 && string(raw) != "null"
}

// filled tells whether a field has a value, without decoding it.
func (p props) filled(key string) bool {
	var b bytes.Buffer // without the blanks of a file that is printed with indentation
	_ = json.Compact(&b, p[key])
	switch b.String() {
	case "", "null", `""`, "[]", "{}", `[""]`, "[null]":
		return false
	}
	return true
}

// setFlag copies a boolean field to a flag, when the export has it.
func (p props) setFlag(o *Object, key string, f Flag) { o.answer(f, p.truth(key)) }

func (p props) setNumber(o *Object, key, number string) {
	if n, ok := p.number(key); ok {
		o.number(number, n)
	}
}
