package adgraph

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"io"
	"maps"
	"slices"
	"strings"
)

// Source is an export that was read.
type Source struct {
	Name    string `json:"name"`
	Format  string `json:"format"`         // bloodhound, certipy, ldapdomaindump, nmap or netexec
	Kind    string `json:"kind,omitempty"` // what the records are, such as users
	Records int    `json:"records"`
	Skipped int    `json:"skipped,omitempty"` // records that could not be read
	Partial bool   `json:"partial,omitempty"` // reading ended with an error, and what came before it was kept
}

const maxSources = 1000 // that are listed

type relation struct {
	from, to int32
	rel      Rel
}

func compareRelations(a, b relation) int {
	return cmp.Or(cmp.Compare(a.rel, b.rel), cmp.Compare(a.to, b.to), cmp.Compare(a.from, b.from))
}

func compareBools(a, b bool) int {
	switch {
	case a == b:
		return 0
	case b:
		return -1
	}
	return 1
}

// Collector takes the exports of one directory, in any order, and keeps what they say as
// plain records. Graph computes everything else from these, so a later export can complete
// an earlier one.
type Collector struct {
	Sources []Source

	lim     Limits
	index   map[string]int32
	objects []*Object
	rels    []relation
	left    map[string]int  // what was left out on purpose, by its reason
	full    map[string]bool // the limits that cut something
}

func NewCollector(lim Limits) *Collector {
	return &Collector{lim: lim.withDefaults(), index: map[string]int32{}, left: map[string]int{}, full: map[string]bool{}}
}

const (
	fullObjects   = "objects"
	fullRelations = "relations"
	fullEdges     = "edges"
	fullWork      = "rights that are needed together"
)

var fullNames = []string{fullObjects, fullRelations, fullEdges, fullWork}

// Reasons to leave something out. They are shown, so they have no part of an export.
const (
	leftTierZero   = "rights that tier zero groups hold by design"
	leftRight      = "rights with a name that is not known"
	leftDeleted    = "deleted objects"
	leftBadID      = "references without a valid identifier"
	leftUnrelated  = "lines or hosts without a signing result"
	leftDescriptor = "security descriptors that could not be read"
	leftTrusts     = "accounts that only stand for a trust"
)

var leftNames = []string{leftTierZero, leftRight, leftDeleted, leftBadID, leftUnrelated, leftDescriptor, leftTrusts}

func (c *Collector) leave(reason string) { c.left[reason]++ }

func (c *Collector) at(id string) (int32, bool) {
	if i, ok := c.index[id]; ok {
		return i, true
	}
	if len(c.objects) >= c.lim.Objects {
		c.full[fullObjects] = true
		return 0, false
	}
	id = strings.Clone(id) // it can be a part of a long text
	i := int32(len(c.objects))
	c.index[id] = i
	c.objects = append(c.objects, &Object{ID: id})
	return i, true
}

// object returns the object with this ID, made when it is new. What it is given is lost when
// id is empty or there is no room. KindUnknown leaves a kind that is known.
func (c *Collector) object(id string, kind Kind) *Object {
	if id == "" {
		c.leave(leftBadID)
		return &Object{}
	}
	i, ok := c.at(id)
	if !ok {
		return &Object{}
	}
	o := c.objects[i]
	if kind != KindUnknown {
		o.Kind = kind
	}
	return o
}

// relate records what an export says about two objects, by their IDs. An object that no
// export has itself is kept without a kind.
func (c *Collector) relate(from string, rel Rel, to string) {
	if from == "" || to == "" {
		c.leave(leftBadID)
		return
	}
	if from == to {
		return
	}
	if rel.right() && tierZeroRoles[role(from)] && !otherDomain(from, to) {
		c.leave(leftTierZero)
		return
	}
	f, ok := c.at(from)
	if !ok {
		return
	}
	t, ok := c.at(to)
	if !ok {
		return
	}
	if c.full[fullRelations] {
		return
	}
	if len(c.rels) >= c.lim.Relations {
		if c.compact(); len(c.rels) >= c.lim.Relations*9/10 {
			c.full[fullRelations] = true
			return
		}
	}
	c.rels = append(c.rels, relation{from: f, to: t, rel: rel})
}

// otherDomain tells whether a tier zero group can be one of another forest, which has no
// right here by design. Most objects without a SID of their own do not show their domain in
// their ID: what a right on one of them is, the graph decides.
func otherDomain(from, to string) bool {
	x, y := domainOfSID(from), domainOfSID(to)
	if y == "" && strings.HasPrefix(to, domainSIDPrefix) {
		y = to // a domain itself
	}
	return x != "" && x != y
}

// weigh gives an error when the texts of all objects are larger than limit.
func (c *Collector) weigh(limit int64) error {
	var n int64
	for _, o := range c.objects {
		n += int64(len(o.ID) + len(o.Name) + len(o.Domain) + len(o.DN) + len(o.Account) + len(o.Host))
		for _, list := range o.Lists {
			for _, v := range list {
				n += int64(len(v)) + 16 // and its place in the list
			}
		}
	}
	if n > limit {
		return faultf("the exports have more than %d MiB of names", limit>>20)
	}
	return nil
}

// compact drops the relations that are there twice.
func (c *Collector) compact() {
	slices.SortFunc(c.rels, compareRelations)
	c.rels = slices.Compact(c.rels)
}

const unknownFormat = inputError("it is none of the known exports: BloodHound collector JSON, certipy find JSON, ldapdomaindump JSON, nmap XML, or NetExec text or CSV")

// Read adds one export; name is only shown again. An error leaves what was read before it.
func (c *Collector) Read(ctx context.Context, name string, r io.Reader) (Source, error) {
	return c.read(ctx, Source{Name: clean(name, maxName)}, r, false)
}

// ReadUnsigned adds a list of hosts, one on each line, that do not require SMB signing. The
// file does not say what it is, so the caller has to.
func (c *Collector) ReadUnsigned(ctx context.Context, name string, r io.Reader) (Source, error) {
	return c.read(ctx, Source{Name: clean(name, maxName)}, r, true)
}

func (c *Collector) read(ctx context.Context, src Source, r io.Reader, unsigned bool) (Source, error) {
	if err := c.weigh(c.lim.TextBytes); err != nil {
		return src, err
	}
	in := &input{ctx: ctx, r: r, lim: c.lim, weigh: c.weigh}
	br := bufio.NewReaderSize(in, 64<<10)
	head, err := br.Peek(3)
	if bytes.HasPrefix(head, []byte{0xef, 0xbb, 0xbf}) {
		_, _ = br.Discard(3)
	} else if bytes.HasPrefix(head, []byte{0xff, 0xfe}) || bytes.HasPrefix(head, []byte{0xfe, 0xff}) {
		return src, inputError("it is UTF-16: save it as UTF-8")
	} else if bytes.Equal(head, []byte("PK\x03")) {
		return src, inputError("it is a ZIP archive: unpack it, and read the files in it")
	} else if len(head) == 0 {
		if err != nil && err != io.EOF {
			return src, err
		}
		return src, inputError("it is empty")
	}
	switch first := firstByte(br); {
	case unsigned:
		err = c.readUnsignedList(br, &src)
	case first == '{' || first == '[' && listOfEntries(br):
		err = c.readJSON(newJSONReader(in, br), first, &src)
	case first == '<':
		err = c.readNmap(in, br, &src)
	default:
		err = c.readNetExec(br, &src)
	}
	if src.Partial = err != nil; src.Format != "" && len(c.Sources) < maxSources {
		c.Sources = append(c.Sources, src)
	}
	return src, err
}

// listOfEntries tells a JSON list from a line of NetExec, which can begin with "[*]".
func listOfEntries(br *bufio.Reader) bool {
	head, _ := br.Peek(br.Size())
	head = bytes.TrimLeft(head[1:], " \t\r\n")
	return len(head) == 0 || head[0] == '{' || head[0] == ']'
}

// firstByte skips blanks and gives the byte behind them, without taking it.
func firstByte(br *bufio.Reader) byte {
	for {
		b, err := br.ReadByte()
		if err != nil {
			return 0
		}
		if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
			_ = br.UnreadByte()
			return b
		}
	}
}

func (c *Collector) readJSON(j *jsonReader, first byte, src *Source) error {
	if first == '[' {
		return c.readLDAPDump(j, src)
	}
	bh := &bloodhound{c: c, src: src}
	ce := &certipy{c: c, src: src}
	_, err := j.object(func(key string) error {
		switch key {
		case "data":
			src.Format = "bloodhound"
			return bh.data(j)
		case "meta":
			src.Format = "bloodhound"
			return bh.meta(j)
		case "graph":
			return inputError("it is an OpenGraph file, which is not supported: use the JSON files of a collector")
		case certipyCAs, certipyTemplates, certipyPolicies:
			src.Format = "certipy"
			return ce.section(j, key)
		}
		return j.skip()
	})
	if src.Format == "certipy" {
		err = cmp.Or(err, ce.finish()) // what was read before an error is still good
	}
	switch {
	case err != nil:
		return err
	case src.Format == "":
		return unknownFormat
	case src.Format == "bloodhound":
		if err := bh.finish(); err != nil {
			return err
		}
	}
	return j.end()
}

const snapshotSchema = "artex.ad_snapshot.v1"

type snapshotObject struct {
	ID      string              `json:"id"`
	Kind    Kind                `json:"k,omitempty"`
	Name    string              `json:"n,omitempty"`
	Domain  string              `json:"d,omitempty"`
	DN      string              `json:"dn,omitempty"`
	Account string              `json:"a,omitempty"`
	Host    string              `json:"h,omitempty"`
	Known   Flag                `json:"f,omitempty"`
	Set     Flag                `json:"s,omitempty"`
	Numbers map[string]int      `json:"i,omitempty"`
	Lists   map[string][]string `json:"l,omitempty"`
}

// Save writes what was collected, for Restore. The same exports give the same bytes.
func (c *Collector) Save(w io.Writer) error {
	c.compact()
	bw := bufio.NewWriterSize(w, 64<<10)
	enc := json.NewEncoder(bw)
	enc.SetEscapeHTML(false)
	put := func(before string, v any) error {
		if _, err := bw.WriteString(before); err != nil {
			return err
		}
		return enc.Encode(v)
	}
	if err := put(`{"schema":`, snapshotSchema); err != nil {
		return err
	}
	if err := put(`,"sources":`, append([]Source{}, c.Sources...)); err != nil {
		return err
	}
	if err := put(`,"left":`, c.left); err != nil {
		return err
	}
	if err := put(`,"full":`, slices.Sorted(maps.Keys(c.full))); err != nil {
		return err
	}
	if err := put(`,"rels":`, relNames); err != nil {
		return err
	}
	between := `,"objects":[`
	for _, o := range c.objects {
		if err := put(between, snapshotObject(*o)); err != nil {
			return err
		}
		between = ","
	}
	if len(c.objects) == 0 {
		_, _ = bw.WriteString(between)
	}
	between = `],"relations":[`
	for _, r := range c.rels {
		if err := put(between, []int32{r.from, int32(r.rel), r.to}); err != nil {
			return err
		}
		between = ","
	}
	if len(c.rels) == 0 {
		_, _ = bw.WriteString(between)
	}
	_, _ = bw.WriteString("]}\n")
	return bw.Flush()
}

// sections are the keys of a snapshot, in the order in which Save writes them.
var sections = []string{"schema", "sources", "left", "full", "rels", "objects", "relations"}

const badSnapshot = inputError("the stored directory data cannot be read: ingest the exports again with replace")

// Restore reads what Save wrote into an empty collector. The file lies where the task can
// change it, so it is checked like an export.
func (c *Collector) Restore(ctx context.Context, r io.Reader) error {
	lim := c.lim
	lim.FileBytes *= 2
	lim.TextBytes *= 2 // what is read between two looks can be over the limit
	// Tiny values take a multiple of their text, and an object with full lists has about 4 MiB.
	lim.RecordBytes = min(lim.RecordBytes, 8<<20)
	in := &input{ctx: ctx, r: r, lim: lim, weigh: c.weigh}
	j := newJSONReader(in, bufio.NewReaderSize(in, 64<<10))
	var rels []Rel
	done := 0
	decode := func(v any) error {
		raw, err := j.record()
		if err != nil {
			return err
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if dec.Decode(v) != nil {
			return badSnapshot
		}
		return nil
	}
	rows := func(each func() error) error {
		if ok, err := j.array(each); err != nil || !ok {
			return cmp.Or(err, error(badSnapshot))
		}
		return nil
	}
	if _, err := j.object(func(key string) error {
		if done == len(sections) || key != sections[done] {
			return badSnapshot
		}
		done++
		switch key {
		case "schema":
			var schema string
			if err := decode(&schema); err != nil {
				return err
			}
			if schema != snapshotSchema {
				return badSnapshot
			}
			return nil
		case "sources":
			err := decode(&c.Sources)
			if len(c.Sources) > maxSources {
				return badSnapshot
			}
			for _, s := range c.Sources {
				if s != (Source{clean(s.Name, maxName), clean(s.Format, maxName), clean(s.Kind, maxName), max(s.Records, 0), max(s.Skipped, 0), s.Partial}) {
					return badSnapshot
				}
			}
			return err
		case "left":
			var left map[string]int
			err := decode(&left)
			for reason, n := range left {
				if !slices.Contains(leftNames, reason) || n < 0 {
					return badSnapshot
				}
				c.left[reason] = n
			}
			return err
		case "full":
			var full []string
			err := decode(&full)
			for _, f := range full {
				if !slices.Contains(fullNames, f) {
					return badSnapshot
				}
				c.full[f] = true
			}
			return err
		case "rels":
			var names []string
			err := decode(&names)
			for _, name := range names {
				i := slices.Index(relNames[:], name)
				if i < 0 {
					return badSnapshot
				}
				rels = append(rels, Rel(i))
			}
			return err
		case "objects":
			return rows(func() error {
				var o snapshotObject
				if err := decode(&o); err != nil {
					return err
				}
				return c.restoreObject(Object(o))
			})
		default:
			return rows(func() error {
				var row []int32
				if err := decode(&row); err != nil {
					return err
				}
				n := int32(len(c.objects))
				if len(row) != 3 || len(c.rels) >= c.lim.Relations ||
					row[0] < 0 || row[0] >= n || row[2] < 0 || row[2] >= n || row[1] < 0 || int(row[1]) >= len(rels) {
					return badSnapshot
				}
				c.rels = append(c.rels, relation{from: row[0], to: row[2], rel: rels[row[1]]})
				return nil
			})
		}
	}); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return badSnapshot
	}
	if done != len(sections) || j.end() != nil {
		return badSnapshot
	}
	return nil
}

func (c *Collector) restoreObject(o Object) error {
	if _, twice := c.index[o.ID]; twice || !validID(o.ID) || o.ID != clean(o.ID, maxDN+len(byTemplate)) || len(c.objects) >= c.lim.Objects ||
		o.Kind >= kindCount || o.Known >= flagEnd || o.Set&^o.Known != 0 || len(o.Numbers) > len(numberKeys) || len(o.Lists) > len(listKeys) {
		return badSnapshot
	}
	for key := range o.Numbers {
		if !slices.Contains(numberKeys, key) {
			return badSnapshot
		}
	}
	lists := o.Lists
	o.Lists = nil
	for key, values := range lists {
		if !slices.Contains(listKeys, key) || len(values) > maxList {
			return badSnapshot
		}
		o.list(key, values...)
	}
	o.Name, o.Domain, o.Account, o.Host = clean(o.Name, maxName), domainName(o.Domain), clean(o.Account, maxName), clean(o.Host, maxName)
	o.DN = clean(o.DN, maxDN)
	c.index[o.ID] = int32(len(c.objects))
	c.objects = append(c.objects, &o)
	return nil
}
