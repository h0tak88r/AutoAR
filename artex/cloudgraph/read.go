package cloudgraph

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"
)

// Origin is what an export does not say about itself.
type Origin struct {
	Name    string // shown again
	Subject string // who or what it is about, such as the principal of a policy simulation
	Cluster string // the Kubernetes cluster
}

// Source is an export that was read.
type Source struct {
	Name    string   `json:"name"`
	Kinds   []string `json:"kinds,omitempty"` // what its records are
	Records int      `json:"records"`
	Skipped int      `json:"skipped,omitempty"` // records that are not known or have nothing to keep
	Partial bool     `json:"partial,omitempty"` // it says itself that there is more
	Hint    string   `json:"hint,omitempty"`
}

// record is one object of an export: an element of a list, or a document of its own.
type record struct {
	origin Origin
	list   string // key of the list; empty for a document, and for a list without a name
	doc    props  // what the document has next to the list
	own    props
	raw    json.RawMessage
	src    *Source
	kind   string // and the API group, see kubeKindOf
	group  string
	last   bool // no second try: the document has ended, so doc is complete
}

// shape tells the records of one kind from all others, by the key of their list and by the
// keys that they have. Names of files mean nothing.
type shape struct {
	kind string               // shown, such as "aws iam role"
	list string               // empty for a document of its own and for an element of a list without a name
	has  []string             // keys, as they are written; an element that is no object fits no shape
	when func(r *record) bool // what the keys do not tell; nil when they are enough

	read   func(c *Collector, r *record) bool // keeps what is needed; false when that is nothing
	refuse string                             // or why such an export cannot be used
}

func shapes() []shape {
	return slices.Concat(awsShapes(), gcpShapes(), azureShapes(), kubeShapes())
}

const (
	unknownExport = inputError("it is none of the known exports of AWS, Google Cloud, Azure or Kubernetes in JSON or YAML")
	hintNothing   = "nothing in it matters for permissions, or a limit left it out"
	hintBehind    = "it is large and says only behind its list what the list holds: export fewer objects at a time"
)

// Read adds one export. An error leaves what was read before it.
func (c *Collector) Read(ctx context.Context, o Origin, r io.Reader) (Source, error) {
	src := &Source{Name: clean(o.Name, maxLabel)}
	o.Subject, o.Cluster = strings.ToValidUTF8(o.Subject, ""), strings.ToValidUTF8(o.Cluster, "") // they become part of keys
	// A redirect in PowerShell writes UTF-16.
	in := &input{ctx: ctx, r: transform.NewReader(r, unicode.BOMOverride(transform.Nop)), lim: c.lim}
	br := bufio.NewReaderSize(in, 64<<10)
	first, err := firstByte(br)
	switch {
	case err == io.EOF:
		err = inputError("it is empty")
	case err != nil:
	case first == '{' || first == '[':
		err = c.readJSON(newJSONReader(in, br), o, src)
	default:
		err = c.readYAML(in, br, o, src)
	}
	if err == nil && src.Records == 0 && src.Skipped > 0 && src.Hint == "" {
		if len(src.Kinds) == 0 {
			err = unknownExport
		} else {
			src.Hint = hintNothing
		}
	}
	if src.Records > 0 {
		slices.Sort(src.Kinds)
		c.Sources = append(c.Sources, *src)
	}
	return *src, err
}

// firstByte skips blanks and gives the byte behind them, without taking it.
func firstByte(br *bufio.Reader) (byte, error) {
	for {
		b, err := br.ReadByte()
		if err != nil {
			return 0, err
		}
		if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
			return b, br.UnreadByte()
		}
	}
}

// readJSON reads one document or several, one behind the other or one on each line.
func (c *Collector) readJSON(j *jsonReader, o Origin, src *Source) error {
	for j.more() {
		if err := c.document(j, o, src); err != nil {
			return err
		}
	}
	return j.end()
}

// document reads a value of the top level. The records of a list are taken one by one, so
// that a large export does not have to fit in memory.
func (c *Collector) document(j *jsonReader, o Origin, src *Source) error {
	tok, err := j.token()
	if err != nil {
		return err
	}
	if tok == json.Delim('[') {
		return j.array(func(raw json.RawMessage) error {
			_, err := c.take(&record{origin: o, raw: raw, src: src}, true)
			return err
		})
	}
	if tok != json.Delim('{') {
		return unknownExport
	}
	doc, size, listed, null := props{}, int64(0), false, false
	var waiting []*record // until the document has said what its list holds
	var held int64        // by them, about
	for j.more() {
		tok, err := j.token()
		if err != nil {
			return err
		}
		key := tok.(string) // the decoder takes no other key
		if !c.lists[key] {
			raw, err := j.record()
			if err != nil {
				return err
			}
			if size += int64(len(key)+len(raw)) + overhead; size > c.lim.RecordBytes {
				return faultf("a record is larger than %d MiB", c.lim.RecordBytes>>20)
			}
			doc[key] = raw
			continue
		}
		if tok, err = j.token(); err != nil {
			return err
		}
		if tok != json.Delim('[') {
			null = null || tok == nil
			if err := j.leave(tok); err != nil {
				return err
			}
			continue
		}
		listed = true
		if err := j.array(func(raw json.RawMessage) error {
			r := &record{origin: o, list: key, doc: doc, raw: raw, src: src}
			last := held > c.lim.RecordBytes
			known, err := c.take(r, last)
			if err == nil && !known && !last {
				held += int64(len(raw)) + 4*overhead
				r.own = nil // it needs much more room than raw, and take can read it again
				waiting = append(waiting, r)
			} else if err == nil && !known {
				src.Hint = hintBehind
			}
			return err
		}); err != nil {
			return err
		}
	}
	if _, err := j.token(); err != nil {
		return err
	}
	src.Partial = src.Partial || doc.partial()
	if !listed {
		_, err := c.take(&record{origin: o, own: doc, raw: doc.object(), src: src}, !null) // null can stand for an empty list
		return err
	}
	for _, r := range waiting {
		if _, err := c.take(r, true); err != nil {
			return err
		}
	}
	return nil
}

// maxCommas bounds the values of one record, because each needs far more room in memory than
// the two bytes that it can have in an export.
const maxCommas = 1_000_000

// maxRecords bounds the records of one export. In a large one that is real each has far more
// than the hundred bytes that this leaves.
const maxRecords = 2_000_000

// take gives a record to the reader of its shape. One that no shape knows counts as skipped
// when this was the last try.
func (c *Collector) take(r *record, last bool) (known bool, err error) {
	if bytes.Count(r.raw, []byte(",")) > maxCommas {
		return false, faultf("a record has more than %d values", maxCommas)
	}
	if r.src.Records+r.src.Skipped >= maxRecords {
		return false, faultf("it has more than %d records", maxRecords)
	}
	if r.own == nil {
		r.own = readProps(r.raw)
	}
	r.last = last
	r.kind, r.group = kubeKindOf(r)
	for _, s := range c.shapes {
		if s.list != r.list || !r.own.all(s.has) || s.when != nil && !s.when(r) {
			continue
		}
		if s.refuse != "" {
			return true, inputError(s.refuse)
		}
		if !slices.Contains(r.src.Kinds, s.kind) {
			r.src.Kinds = append(r.src.Kinds, s.kind)
		}
		if s.read(c, r) {
			r.src.Records++
		} else {
			r.src.Skipped++
		}
		return true, nil
	}
	if last {
		r.src.Skipped++
	}
	return false, nil
}

// into decodes the fields that v names. What an export has of another type is left out:
// types with an UnmarshalJSON of their own must not return an error, it would end the
// decoding.
func (c *Collector) into(raw json.RawMessage, v any) {
	if json.Unmarshal(raw, v) != nil {
		c.leave(leftType)
	}
}

// inputError says what is wrong with an export. It has a fixed text and numbers only: an
// export can hold secrets, so no error repeats a part of it.
type inputError string

func (e inputError) Error() string { return string(e) }

func faultf(format string, args ...any) error { return inputError(fmt.Sprintf(format, args...)) }

// input reads one export. It ends with ctx, at FileBytes, and when a record goes on
// behind stop.
type input struct {
	ctx        context.Context
	r          io.Reader
	lim        Limits
	read, stop int64
	failed     error // of r
}

func (in *input) Read(p []byte) (int, error) {
	if err := in.ctx.Err(); err != nil {
		return 0, err
	}
	if in.read > in.lim.FileBytes {
		return 0, faultf("it is larger than %d MiB", in.lim.FileBytes>>20)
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
	// The decoder looks at a run of blanks again after each read, so short reads would take it
	// forever.
	n, err := 0, error(nil)
	for n < len(p) && err == nil && in.ctx.Err() == nil {
		var more int
		more, err = in.r.Read(p[n:])
		n += more
	}
	in.read += int64(n)
	if err != io.EOF {
		in.failed = err
	}
	return n, err
}

// jsonReader hands out JSON piece by piece, each piece limited in size and depth.
type jsonReader struct {
	in  *input
	dec *json.Decoder
}

func newJSONReader(in *input, r io.Reader) *jsonReader {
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
	if err := j.in.ctx.Err(); err != nil { // many small records fit in one read
		return nil, err
	}
	j.next()
	tok, err := j.dec.Token()
	return tok, j.fault(err)
}

// end makes sure that nothing follows.
func (j *jsonReader) end() error {
	switch _, err := j.dec.Token(); err {
	case io.EOF:
		return nil
	case nil:
		return faultf("it is not valid JSON near byte %d", j.dec.InputOffset())
	default:
		return j.fault(err)
	}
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
	case j.in.failed != nil:
		return j.in.failed
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		return inputError("it ends early")
	}
	return faultf("it is not valid JSON near byte %d", j.dec.InputOffset())
}

// record returns the next value as the export has it.
func (j *jsonReader) record() (json.RawMessage, error) {
	if err := j.in.ctx.Err(); err != nil {
		return nil, err
	}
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

// array hands out the elements of an array that was just opened.
func (j *jsonReader) array(each func(raw json.RawMessage) error) error {
	for j.more() {
		raw, err := j.record()
		if err != nil {
			return err
		}
		if err := each(raw); err != nil {
			return err
		}
	}
	_, err := j.token()
	return err
}

// leave reads to the end of the value that starts with tok.
func (j *jsonReader) leave(tok json.Token) error {
	for depth := 0; ; {
		switch tok {
		case json.Delim('{'), json.Delim('['):
			if depth++; depth > j.in.lim.Depth {
				return faultf("a record is nested deeper than %d levels", j.in.lim.Depth)
			}
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth == 0 {
			return nil
		}
		var err error
		if tok, err = j.token(); err != nil {
			return err
		}
	}
}

func tooDeep(raw []byte, limit int) bool {
	depth, quoted := 0, false
	for i := 0; i < len(raw); i++ {
		switch c := raw[i]; {
		case quoted:
			if c == '\\' {
				i++
			} else if c == '"' {
				quoted = false
			}
		case c == '"':
			quoted = true
		case c == '{' || c == '[':
			if depth++; depth > limit {
				return true
			}
		case c == '}' || c == ']':
			depth--
		}
	}
	return false
}

// props are the fields of an object, not decoded yet.
type props map[string]json.RawMessage

func readProps(raw json.RawMessage) props {
	var p props
	if json.Unmarshal(raw, &p) != nil {
		return nil
	}
	return p
}

func (p props) all(keys []string) bool {
	if p == nil {
		return false
	}
	for _, key := range keys {
		if _, ok := p[key]; !ok {
			return false
		}
	}
	return true
}

func (p props) text(key string) string {
	var w word
	_ = w.UnmarshalJSON(p[key])
	return string(w)
}

// object writes the fields as one object again.
func (p props) object() json.RawMessage {
	var raw bytes.Buffer
	enc := json.NewEncoder(&raw)
	enc.SetEscapeHTML(false)                      // else "<" takes six bytes
	_ = enc.Encode(map[string]json.RawMessage(p)) // every part of it was read as JSON
	return raw.Bytes()
}

// partial tells whether a document says that it is one page of several.
func (p props) partial() bool {
	for _, key := range []string{"NextToken", "nextToken", "Marker", "NextMarker", "nextPageToken", "nextLink", "@odata.nextLink"} {
		if p.text(key) != "" {
			return true
		}
	}
	meta := readProps(p["metadata"])
	remaining := meta.text("remainingItemCount")
	return p.text("IsTruncated") == "true" || meta.text("continue") != "" || remaining != "" && remaining != "0"
}

// word is a string, a number or a boolean as the export has it, and empty for all else.
type word string

func (w *word) UnmarshalJSON(raw []byte) error {
	*w = ""
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil
	}
	switch c := raw[0]; {
	case c == '"':
		var s string
		if json.Unmarshal(raw, &s) == nil {
			*w = word(s)
		}
	case c == '-' || c >= '0' && c <= '9' || c == 't' || c == 'f':
		*w = word(raw)
	}
	return nil
}

// words is a list of them, or one value that stands for a list.
type words []string

func (w *words) UnmarshalJSON(raw []byte) error {
	*w = nil
	list := []word{""}
	if raw = bytes.TrimSpace(raw); len(raw) > 0 && raw[0] == '[' {
		_ = json.Unmarshal(raw, &list)
	} else {
		_ = list[0].UnmarshalJSON(raw)
	}
	for _, one := range list {
		if one != "" {
			*w = append(*w, string(one))
		}
	}
	return nil
}

// names keeps the keys of a map and drops its values: environment variables, the data of a
// Secret.
type names []string

func (n *names) UnmarshalJSON(raw []byte) error {
	*n = slices.Sorted(maps.Keys(readProps(raw)))
	return nil
}
