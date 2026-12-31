package cloudgraph

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"io"
	"iter"
	"maps"
	"slices"
	"strings"
)

// entry names one record that is kept: its kind, such as an AWS identity, and its key within
// the kind, such as the ARN. The record is a projection of what an export says, of the type
// that belongs to the kind; all judgement comes later, in the graph. A field that the
// export does not have stays empty and means "unknown" where its comment says so. Secrets
// have no field. Kinds are part of the snapshot, so a name never changes its meaning.
type entry struct{ kind, key string }

// kindCaller is the identity that made an export, when an export says so, by provider and
// ARN, email address or object ID.
const kindCaller = "caller"

func compareEntries(a, b entry) int {
	return cmp.Or(cmp.Compare(a.kind, b.kind), cmp.Compare(a.key, b.key))
}

// Collector takes exports in any order and keeps what they say as plain records, already in
// the form of a snapshot. Graph computes everything else from these, so a later export can
// complete an earlier one, and one of the same object replaces it.
type Collector struct {
	Sources []Source

	lim     Limits
	shapes  []shape
	lists   map[string]bool // the keys of all lists in shapes
	entries map[entry]json.RawMessage
	kept    int64
	reread  int64           // bytes, see again
	left    map[string]int  // what was left out on purpose, by its reason
	full    map[string]bool // the limits that cut something
}

func NewCollector(lim Limits) *Collector {
	c := &Collector{
		lim: lim.withDefaults(), shapes: shapes(), lists: map[string]bool{},
		entries: map[entry]json.RawMessage{}, left: map[string]int{}, full: map[string]bool{},
	}
	for _, s := range c.shapes {
		if s.list != "" {
			c.lists[s.list] = true
		}
	}
	return c
}

const (
	fullObjects = "objects"
	fullKept    = "size of what is kept"
	fullEdges   = "edges"
	fullBlocked = "blocked steps"
	fullWork    = "comparisons of permissions"
)

// Reasons to leave something out. They are shown, so they have no part of an export.
const (
	leftName = "records without a usable name"
	leftType = "fields of an unexpected type"
	leftText = "records with a text of more than 64 KiB"
)

func (c *Collector) leave(reason string) { c.left[reason]++ }

// maxKey bounds the name of an entry. The longest ones are resource names of Google Cloud.
const maxKey = 2048

// join makes a key of several parts. There is none when a part has a blank, because split
// could not tell the parts any more.
func join(parts ...string) string {
	for _, part := range parts {
		if strings.Contains(part, " ") {
			return ""
		}
	}
	return strings.Join(parts, " ")
}

// split gives the n parts of a key.
func split(key string, n int) []string {
	parts := strings.SplitN(key, " ", n)
	return append(parts, make([]string, n-len(parts))...)
}

// put keeps a record. It reports false when there is no room, or no name to keep it under.
func (c *Collector) put(kind, key string, v any) bool {
	if key == "" || len(key) > maxKey {
		c.leave(leftName)
		return false
	}
	raw, err := json.Marshal(v)
	if err != nil {
		c.leave(leftType)
		return false
	}
	if longText(raw) {
		c.leave(leftText)
		return false
	}
	return c.store(entry{kind, key}, raw)
}

// maxText bounds each text of a record. Names and conditions are far shorter; the graph repeats
// them for each thing that they are about.
const maxText = 64 << 10

// longText tells whether a record has a text over the limit.
func longText(raw json.RawMessage) bool {
	from := -1 // where the text starts
	for i := 0; i < len(raw) && len(raw) > maxText; i++ {
		switch {
		case raw[i] == '\\':
			i++
		case raw[i] != '"':
		case from < 0:
			from = i
		case i-from-1 > maxText:
			return true
		default:
			from = -1
		}
	}
	return false
}

// overhead is about what a map or a list needs for an entry, next to its text.
const overhead = 64

// size is what an entry counts. Each object in it counts too: when Graph reads the entry, an
// empty one of two bytes becomes a struct of many fields.
func (e entry) size(raw json.RawMessage) int64 {
	return int64(len(e.kind)+len(e.key)+len(raw)) + overhead*int64(1+bytes.Count(raw, []byte("{")))
}

func (c *Collector) store(e entry, raw json.RawMessage) bool {
	old, ok := c.entries[e]
	if !ok && len(c.entries) >= c.lim.Objects {
		c.full[fullObjects] = true
		return false
	}
	grown := c.kept + e.size(raw)
	if ok {
		grown -= e.size(old)
	}
	if grown > c.lim.KeptBytes {
		c.full[fullKept] = true
		return false
	}
	c.entries[e], c.kept = raw, grown
	return true
}

// again tells whether an entry can be completed once more. It keeps an export that has the
// same object over and over from taking forever.
func (c *Collector) again(e entry) bool {
	if c.reread += int64(len(c.entries[e])); c.reread > maxAgain*c.lim.KeptBytes {
		c.leave(leftAgain)
		return false
	}
	return true
}

// get reads an entry again, to complete it. It reports false when there is none.
func (c *Collector) get(kind, key string, v any) bool {
	raw, ok := c.entries[entry{kind, key}]
	return ok && json.Unmarshal(raw, v) == nil
}

// load gives all entries of a kind.
func load[T any](c *Collector, kind string) map[string]T {
	out := map[string]T{}
	for e, raw := range c.entries {
		if e.kind == kind {
			var v T
			_ = json.Unmarshal(raw, &v) // what does not fit stays empty
			out[e.key] = v
		}
	}
	return out
}

// inOrder walks a map by its keys, so that the same exports always give the same graph.
func inOrder[T any](m map[string]T) iter.Seq2[string, T] {
	return func(yield func(string, T) bool) {
		for _, key := range slices.Sorted(maps.Keys(m)) {
			if !yield(key, m[key]) {
				return
			}
		}
	}
}

const snapshotSchema = "artex.cloud_snapshot.v1"

// Save writes what is kept, for Restore. The same exports give the same bytes.
func (c *Collector) Save(w io.Writer) error {
	bw := bufio.NewWriterSize(w, 64<<10)
	enc := json.NewEncoder(bw)
	put := func(before string, v any) error {
		if _, err := bw.WriteString(before); err != nil {
			return err
		}
		return enc.Encode(v)
	}
	if err := put(`{"schema":`, snapshotSchema); err != nil {
		return err
	}
	if err := put(`,"sources":`, slices.Concat([]Source{}, c.Sources)); err != nil {
		return err
	}
	if err := put(`,"left":`, c.left); err != nil {
		return err
	}
	if err := put(`,"full":`, c.full); err != nil {
		return err
	}
	between := `,"entries":[`
	for _, e := range slices.SortedFunc(maps.Keys(c.entries), compareEntries) {
		if err := put(between, []any{e.kind, e.key, c.entries[e]}); err != nil {
			return err
		}
		between = ","
	}
	if len(c.entries) == 0 {
		_, _ = bw.WriteString(between)
	}
	_, _ = bw.WriteString("]}\n")
	return bw.Flush()
}

const badSnapshot = inputError("the stored cloud data cannot be read: ingest the exports again with replace")

// Restore reads what Save wrote into an empty collector. The file lies where the task can
// change it, so it is limited like an export; what its records say is checked like theirs,
// when the graph is computed.
func (c *Collector) Restore(ctx context.Context, r io.Reader) error {
	lim := c.lim
	lim.FileBytes = 8 * c.lim.KeptBytes // Save writes some characters of a key as six
	lim.RecordBytes = c.lim.KeptBytes
	in := &input{ctx: ctx, r: r, lim: lim}
	j := newJSONReader(in, in)
	bad := func(err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return badSnapshot
	}
	if tok, err := j.token(); err != nil || tok != json.Delim('{') {
		return bad(err)
	}
	head := props{}
	for j.more() {
		key, err := j.token()
		if err != nil {
			return bad(err)
		}
		switch key {
		case "entries":
		case "schema", "sources", "left", "full":
			raw, err := j.record()
			if err != nil {
				return bad(err)
			}
			head[key.(string)] = raw
			continue
		default:
			return badSnapshot
		}
		if head.text("schema") != snapshotSchema {
			return badSnapshot
		}
		if tok, err := j.token(); err != nil || tok != json.Delim('[') {
			return bad(err)
		}
		if err := j.array(func(raw json.RawMessage) error {
			var row []json.RawMessage
			if json.Unmarshal(raw, &row) != nil || len(row) != 3 {
				return badSnapshot
			}
			var kind, key word
			_, _ = kind.UnmarshalJSON(row[0]), key.UnmarshalJSON(row[1])
			if kind == "" || key == "" || len(key) > maxKey || longText(row[2]) || !c.store(entry{string(kind), string(key)}, slices.Clone(row[2])) {
				return badSnapshot
			}
			return nil
		}); err != nil {
			return bad(err)
		}
	}
	if head.text("schema") != snapshotSchema || bytes.Count(head["sources"], []byte(",")) > maxCommas || json.Unmarshal(head["sources"], &c.Sources) != nil ||
		json.Unmarshal(head["left"], &c.left) != nil || json.Unmarshal(head["full"], &c.full) != nil || c.left == nil || c.full == nil {
		return badSnapshot
	}
	if _, err := j.token(); err != nil {
		return bad(err)
	}
	if err := j.end(); err != nil {
		return bad(err)
	}
	for limit, cut := range c.full {
		if !cut || !slices.Contains([]string{fullObjects, fullKept, fullEdges, fullBlocked, fullWork}, limit) {
			return badSnapshot
		}
	}
	for _, n := range c.left {
		if n < 0 {
			return badSnapshot
		}
	}
	// All of these are shown.
	for i := range c.Sources {
		s := &c.Sources[i]
		if s.Records < 0 || s.Skipped < 0 {
			return badSnapshot
		}
		s.Name, s.Hint = clean(s.Name, maxLabel), clean(s.Hint, 4*maxLabel)
		for k, kind := range s.Kinds {
			s.Kinds[k] = clean(kind, maxLabel)
		}
	}
	c.left = cleanKeys(c.left)
	return nil
}

func cleanKeys(m map[string]int) map[string]int {
	out := map[string]int{}
	for key, v := range inOrder(m) {
		out[clean(key, maxLabel)] = v
	}
	return out
}
