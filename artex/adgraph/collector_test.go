package adgraph

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

func TestObjectAndRelate(t *testing.T) {
	c := NewCollector(Limits{})
	c.object("S-1-5-21-1-2-3-1105", KindUser).Name = "ALICE@CORP.EXAMPLE"
	if o := c.object("S-1-5-21-1-2-3-1105", KindUnknown); o.Kind != KindUser || o.Name == "" {
		t.Error("a mention without a kind takes the kind away")
	}
	c.object("", KindUser).Name = "LOST"
	c.relate("", RelMember, "S-1-5-21-1-2-3-1105")
	c.relate("S-1-5-21-1-2-3-1105", RelMember, "")
	c.relate("S-1-5-21-1-2-3-1105", RelGenericAll, "S-1-5-21-1-2-3-1105")                // SELF
	c.relate("S-1-5-21-1-2-3-512", RelGenericAll, "S-1-5-21-1-2-3-1105")                 // by design
	c.relate(`NAME:CORP.EXAMPLE\DOMAIN ADMINS`, RelEnroll, "S-1-5-21-1-2-3-1105")        // by design
	c.relate("S-1-5-21-1-2-3-512", RelWriteDacl, "S-1-5-21-1-2-3")                       // by design
	c.relate("S-1-5-21-7-8-9-512", RelWriteDacl, "11111111-AAAA-4AAA-8AAA-111111111111") // its domain does not show, so it stays
	c.relate("S-1-5-21-7-8-9-512", RelGenericAll, "S-1-5-21-1-2-3-1105")                 // of another domain
	c.relate("S-1-5-21-7-8-9-512", RelWriteDacl, "S-1-5-21-1-2-3")
	c.relate("S-1-5-21-1-2-3-512", RelLocalAdmin, "S-1-5-21-1-2-3-1303")  // no permission
	c.relate("S-1-5-21-1-2-3-1106", RelGenericAll, "S-1-5-21-1-2-3-1105") // twice
	c.relate("S-1-5-21-1-2-3-1106", RelGenericAll, "S-1-5-21-1-2-3-1105")
	c.compact()
	want := []string{
		"S-1-5-21-1-2-3-1106 GenericAll S-1-5-21-1-2-3-1105",
		"S-1-5-21-1-2-3-512 LocalAdmin S-1-5-21-1-2-3-1303",
		"S-1-5-21-7-8-9-512 GenericAll S-1-5-21-1-2-3-1105",
		"S-1-5-21-7-8-9-512 WriteDacl 11111111-AAAA-4AAA-8AAA-111111111111",
		"S-1-5-21-7-8-9-512 WriteDacl S-1-5-21-1-2-3",
	}
	got := relations(c)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("the relations are %q", got)
	}
	if c.left[leftBadID] != 3 || c.left[leftTierZero] != 3 {
		t.Errorf("left out: %v", c.left)
	}
	if len(c.objects) != 7 {
		t.Errorf("there are %d objects", len(c.objects))
	}
	checkKept(t, c)
}

func TestCollectorLimits(t *testing.T) {
	c := NewCollector(Limits{Objects: 3, Relations: 20})
	for i := range 10 {
		c.object(fmt.Sprintf("S-1-5-21-1-2-3-%d", 1000+i), KindUser).Name = "X"
	}
	c.relate("S-1-5-21-1-2-3-1000", RelMember, "S-1-5-21-1-2-3-2000")
	c.relate("S-1-5-21-1-2-3-2000", RelMember, "S-1-5-21-1-2-3-1000")
	if len(c.objects) != 3 || len(c.rels) != 0 || !c.full[fullObjects] || c.full[fullRelations] {
		t.Errorf("%d objects, %d relations, cut: %v", len(c.objects), len(c.rels), c.full)
	}
	for range 100 { // the same one again and again takes no room
		c.relate("S-1-5-21-1-2-3-1000", RelMember, "S-1-5-21-1-2-3-1001")
	}
	if c.full[fullRelations] || len(c.rels) > 20 {
		t.Errorf("%d relations, cut: %v", len(c.rels), c.full)
	}
	for r := range relCount {
		c.relate("S-1-5-21-1-2-3-1000", r, "S-1-5-21-1-2-3-1002")
	}
	if !c.full[fullRelations] || len(c.rels) > 20 {
		t.Errorf("%d relations, cut: %v", len(c.rels), c.full)
	}
	checkKept(t, c)
	if g, err := c.Graph(context.Background()); err != nil || !slices.Equal(g.full, []string{fullObjects, fullRelations}) {
		t.Errorf("the graph says that this was cut: %v, %v", g.full, err)
	}
}

// What the objects keep has a limit of its own: many files below the size limit can hold far
// more than one.
func TestTextLimit(t *testing.T) {
	users := func(from, n int) string {
		var b strings.Builder
		for i := from; i < from+n; i++ {
			fmt.Fprintf(&b, `,{"ObjectIdentifier":"S-1-5-21-1-2-3-%d","Properties":{"name":"U%d@CORP.EXAMPLE","distinguishedname":"CN=%s,DC=CORP,DC=EXAMPLE"},"SPNTargets":[]}`,
				i, i, strings.Repeat("x", 900))
		}
		return `{"data":[` + b.String()[1:] + `],"meta":{"type":"users","count":1,"version":6,"methods":0}}`
	}
	read := func(c *Collector, text string) error {
		_, err := c.Read(context.Background(), "users.json", strings.NewReader(text))
		return err
	}
	const limit = 1 << 20
	c := NewCollector(Limits{TextBytes: limit})
	err := read(c, users(1000, 5000))
	if err == nil || err.Error() != "the exports have more than 1 MiB of names" {
		t.Fatalf("one large file: %v", err)
	}
	if n := len(c.objects); n < 500 || n > 2500 || !c.Sources[0].Partial {
		t.Errorf("%d objects are kept, source %+v", n, c.Sources[0])
	}
	if err := read(c, collectorEmpty); err == nil {
		t.Error("another file is read behind the limit")
	}
	var b strings.Builder
	if err := c.Save(&b); err != nil {
		t.Fatal(err)
	}
	again := NewCollector(Limits{TextBytes: limit})
	if err := again.Restore(context.Background(), strings.NewReader(b.String())); err != nil || len(again.objects) != len(c.objects) {
		t.Errorf("what was kept cannot be read again: %v", err)
	}

	c = NewCollector(Limits{TextBytes: limit})
	files := 0
	for ; files < 100; files++ { // each one is too small for a look while it is read
		if err = read(c, users(1000+100*files, 100)); err != nil {
			break
		}
	}
	if err == nil || files < 8 || files > 14 {
		t.Errorf("after %d small files: %v", files, err)
	}

	c = NewCollector(Limits{TextBytes: limit})
	o := c.object("S-1-5-21-1-2-3-1000", KindComputer)
	o.list(listAddresses, strings.Repeat("y", 1000), strings.Repeat("z", 1000))
	if c.weigh(2000) == nil || c.weigh(2100) != nil {
		t.Error("the entries of lists do not count")
	}
	o.Lists = nil
	for i := range maxList { // short ones take more room than their text
		o.list(listAddresses, fmt.Sprint(i))
	}
	if c.weigh(16*maxList) == nil {
		t.Error("the places of the entries do not count")
	}
}

const collectorEmpty = `{"data":[],"meta":{"type":"users","count":0,"version":6,"methods":0}}`

func collectorRead(lim Limits, text string) (Source, error) {
	return NewCollector(lim).Read(context.Background(), "users.json", strings.NewReader(text))
}

func TestRead(t *testing.T) {
	long := strings.Repeat(" ", 100<<10)
	for _, c := range []struct {
		name, text string
		lim        Limits
		wrong      string // a part of the error
	}{
		{name: "plain", text: collectorEmpty},
		{name: "with a byte order mark", text: "\xef\xbb\xbf" + collectorEmpty},
		{name: "blanks around it", text: long + collectorEmpty + long + "\r\n"},
		{name: "as large as the limit", text: collectorEmpty, lim: Limits{FileBytes: int64(len(collectorEmpty))}},
		{name: "one byte more", text: collectorEmpty + " ", lim: Limits{FileBytes: int64(len(collectorEmpty))}, wrong: "larger than"},
		{name: "blanks without an end", text: long + long, lim: Limits{FileBytes: 64 << 10}, wrong: "it is"},
		{name: "UTF-16, low byte first", text: "\xff\xfe{\x00}\x00", wrong: "UTF-16"},
		{name: "UTF-16, high byte first", text: "\xfe\xff\x00{\x00}", wrong: "UTF-16"},
		{name: "an archive", text: "PK\x03\x04\x14", wrong: "ZIP archive"},
		{name: "empty", text: "", wrong: "empty"},
		{name: "one byte", text: "{", wrong: "ends early"},
		{name: "cut", text: collectorEmpty[:len(collectorEmpty)-1], wrong: "ends early"},
		{name: "a second document behind it", text: collectorEmpty + "{}", wrong: "behind the document"},
		{name: "text behind it", text: collectorEmpty + marker, wrong: "behind the document"},
		{name: "a bracket behind it", text: collectorEmpty + "]", wrong: "behind the document"},
		{name: "text in it", text: `{"meta":{}, ` + marker + `}`, wrong: "not valid JSON near byte"},
		{name: "other JSON", text: `{"users":[]}`, wrong: "none of the known exports"},
		{name: "OpenGraph", text: `{"graph":{}}`, wrong: "OpenGraph"},
		{name: "other text", text: "hello", wrong: "none of the known exports"},
		{name: "an empty list", text: "[ \n]", wrong: "none of the known exports"},
		{name: "a list of numbers", text: "[1, 2]", wrong: "none of the known exports"},
		{name: "a bracket", text: "[", wrong: "ends early"},
	} {
		src, err := collectorRead(c.lim, c.text)
		switch {
		case c.wrong == "" && (err != nil || src.Format != "bloodhound"):
			t.Errorf("%s: %v, %+v", c.name, err, src)
		case c.wrong != "" && (err == nil || !strings.Contains(err.Error(), c.wrong)):
			t.Errorf("%s: the error is %v", c.name, err)
		case err != nil && strings.Contains(err.Error(), marker):
			t.Errorf("%s: the error repeats the export: %v", c.name, err)
		}
	}
	if _, err := collectorRead(Limits{}, "[] x"); err == nil {
		t.Error("text behind a list is not seen")
	}
	if _, err := NewCollector(Limits{}).ReadUnsigned(context.Background(), "x", strings.NewReader("")); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Errorf("an empty list of hosts: %v", err)
	}
}

func TestReadKeepsTheSource(t *testing.T) {
	c := collect(t, "a\x00b"+strings.Repeat("x", 300), collectorEmpty)
	if len(c.Sources) != 1 || c.Sources[0].Name != "a?b"+strings.Repeat("x", 253) || c.Sources[0].Format != "bloodhound" {
		t.Errorf("the sources are %+v", c.Sources)
	}
	if _, err := c.Read(context.Background(), "x", strings.NewReader(`{"x":1}`)); err == nil || len(c.Sources) != 1 {
		t.Errorf("a file of an unknown format is a source: %v", err)
	}
}

// What was read before an error stays, and the source says that something is missing.
func TestPartialSources(t *testing.T) {
	c := NewCollector(Limits{})
	const alice = `{"data":[{"ObjectIdentifier":"S-1-5-21-1-2-3-1105","Properties":{}},`
	src, err := c.Read(context.Background(), "users.json", strings.NewReader(`{"meta":{"type":"users","version":6},`+alice[1:]))
	if err == nil || !src.Partial || src.Records != 1 || !slices.Equal(c.Sources, []Source{src}) {
		t.Errorf("%+v, %v", src, err)
	}
	find(t, c, "S-1-5-21-1-2-3-1105")
	checkKept(t, c)
	if src, err := collectorRead(Limits{}, collectorEmpty); err != nil || src.Partial {
		t.Errorf("%+v, %v", src, err)
	}
	for range maxSources + 5 {
		if _, err := c.Read(context.Background(), "users.json", strings.NewReader(collectorEmpty)); err != nil {
			t.Fatal(err)
		}
	}
	if len(c.Sources) != maxSources {
		t.Errorf("%d sources", len(c.Sources))
	}
	checkKept(t, c)
}

func TestReadEndsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := NewCollector(Limits{})
	if _, err := c.Read(ctx, "x", strings.NewReader(collectorEmpty)); !errors.Is(err, context.Canceled) {
		t.Errorf("reading: %v", err)
	}
	if err := c.Restore(ctx, strings.NewReader(saved(t, c))); !errors.Is(err, context.Canceled) {
		t.Errorf("restoring: %v", err)
	}
	// Canceled in the middle of a file without an end.
	ctx, cancel = context.WithCancel(context.Background())
	n := 0
	endless := collectorReader(func(p []byte) (int, error) {
		if n++; n == 20 {
			cancel()
		}
		return copy(p, strings.Repeat("[1],", len(p)/4+1)), nil
	})
	if _, err := c.Read(ctx, "x", io.MultiReader(strings.NewReader(`{"other":[`), endless)); !errors.Is(err, context.Canceled) {
		t.Errorf("in the middle: %v", err)
	}
	broken := errors.New("disk")
	if _, err := c.Read(context.Background(), "x", iotest.ErrReader(broken)); err != broken {
		t.Errorf("a reader that fails: %v", err)
	}
}

type collectorReader func(p []byte) (int, error)

func (f collectorReader) Read(p []byte) (int, error) { return f(p) }

func collectorJSON(lim Limits, text string) *jsonReader {
	in := &input{ctx: context.Background(), r: strings.NewReader(text), lim: lim.withDefaults()}
	return newJSONReader(in, in)
}

func TestJSONReaderLimits(t *testing.T) {
	deep := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	big := `"` + strings.Repeat("x", 5000) + `"`
	record := func(j *jsonReader) error { _, err := j.record(); return err }
	skip := func(j *jsonReader) error { return j.skip() }
	each := func(read func(*jsonReader) error) func(*jsonReader) error {
		return func(j *jsonReader) error { _, err := j.array(func() error { return read(j) }); return err }
	}
	for _, c := range []struct {
		name  string
		read  func(*jsonReader) error
		text  string
		lim   Limits
		wrong string
	}{
		{"record of the allowed depth", record, deep(5), Limits{Depth: 5}, ""},
		{"record that is too deep", record, deep(6), Limits{Depth: 5}, "deeper than 5"},
		{"brackets in a string", record, `["[[[[[[\"[[[["]`, Limits{Depth: 5}, ""},
		{"skipped value of the allowed depth", skip, deep(5), Limits{Depth: 5}, ""},
		{"skipped value that is too deep", skip, deep(6), Limits{Depth: 5}, "deeper than 5"},
		{"skipped value without an end", skip, strings.Repeat("[", 1<<20), Limits{}, "deeper than 64"},
		{"record without an end", record, strings.Repeat("[", 1<<20), Limits{}, "not valid JSON"},
		{"large record", record, big, Limits{RecordBytes: 4096}, "a record is larger than"},
		{"record of the allowed size", record, big, Limits{RecordBytes: 6000}, ""},
		{"large skipped string", skip, big, Limits{RecordBytes: 4096}, "a record is larger than"},
		{"many records that are larger together", each(record), "[" + big + "," + big + "," + big + "]", Limits{RecordBytes: 6000}, ""},
		{"many skipped values that are larger together", each(skip), "[" + big + "," + big + "," + big + "]", Limits{RecordBytes: 6000}, ""},
		{"blanks without an end", each(record), "[" + strings.Repeat(" ", 5000), Limits{RecordBytes: 4096}, "a record is larger than"},
		{"file", each(record), "[" + big + "," + big + "]", Limits{FileBytes: 7000}, "it is larger than"},
		{"wrong bracket", each(record), "[1}", Limits{}, "not valid JSON"},
		{"cut", each(record), "[1,", Limits{}, "ends early"},
	} {
		err := c.read(collectorJSON(c.lim, c.text))
		if c.wrong == "" && err != nil || c.wrong != "" && (err == nil || !strings.Contains(err.Error(), c.wrong)) {
			t.Errorf("%s: the error is %v", c.name, err)
		}
	}
}

func TestJSONReaderWalks(t *testing.T) {
	var got []string
	j := collectorJSON(Limits{}, `{"a":[1,"x",{"y":[2]}],"b":{"c":3},"d":[4,[5]],"e":null,"f":{"g":[6]},"h":7} `)
	ok, err := j.object(func(key string) error {
		switch key {
		case "a":
			ok, err := j.array(func() error { raw, err := j.record(); got = append(got, "a="+string(raw)); return err })
			got = append(got, fmt.Sprint(ok))
			return err
		case "b", "d", "e": // d and e are no objects: they are left out
			ok, err := j.object(func(key string) error { got = append(got, key); return j.skip() })
			got = append(got, key+fmt.Sprint(ok))
			return err
		}
		got = append(got, key)
		return j.skip()
	})
	want := []string{"a=1", `a="x"`, `a={"y":[2]}`, "true", "c", "btrue", "dfalse", "efalse", "f", "h"}
	if !ok || err != nil || !slices.Equal(got, want) {
		t.Errorf("got %q, %v, %v", got, ok, err)
	}
	if err := j.end(); err != nil {
		t.Errorf("at the end: %v", err)
	}
	stop := errors.New("stop")
	if _, err := collectorJSON(Limits{}, `[1,2]`).array(func() error { return stop }); err != stop {
		t.Errorf("an error of the caller gives %v", err)
	}
}

func TestProps(t *testing.T) {
	p := readProps(json.RawMessage(`{"s":" x ","n":12,"neg":-1,"f":1.5,"ns":" 7 ","t":true,"ts":"True","fs":"FALSE","null":null,"o":{"a":1},
		"l":["a",2,null,{"b":1},""],"e":"","el":[],"els":[ "" ],"pretty":[
			""
		],"nested":{ },"nulls":[ null ],"word":"null","big":99999999999999999999}`))
	for _, c := range []struct {
		key    string
		text   string
		truth  answer
		number int
		isNum  bool
		texts  []string
		has    bool
		filled bool
	}{
		{key: "s", text: " x ", texts: []string{" x "}, has: true, filled: true},
		{key: "n", text: "12", number: 12, isNum: true, texts: []string{"12"}, has: true, filled: true},
		{key: "neg", text: "-1", number: -1, isNum: true, texts: []string{"-1"}, has: true, filled: true},
		{key: "f", text: "1.5", texts: []string{"1.5"}, has: true, filled: true},
		{key: "ns", text: " 7 ", number: 7, isNum: true, texts: []string{" 7 "}, has: true, filled: true},
		{key: "t", truth: yes, has: true, filled: true},
		{key: "ts", text: "True", truth: yes, texts: []string{"True"}, has: true, filled: true},
		{key: "fs", text: "FALSE", truth: no, texts: []string{"FALSE"}, has: true, filled: true},
		{key: "null"},
		{key: "missing"},
		{key: "o", has: true, filled: true},
		{key: "l", texts: []string{"a", "2"}, has: true, filled: true},
		{key: "e", has: true},
		{key: "el", texts: []string{}, has: true},
		{key: "els", texts: []string{}, has: true},
		{key: "pretty", texts: []string{}, has: true},
		{key: "nested", has: true},
		{key: "nulls", texts: []string{}, has: true},
		{key: "word", text: "null", texts: []string{"null"}, has: true, filled: true},
		{key: "big", text: "99999999999999999999", texts: []string{"99999999999999999999"}, has: true, filled: true},
	} {
		n, isNum := p.number(c.key)
		if p.text(c.key) != c.text || p.truth(c.key) != c.truth || isNum != c.isNum || isNum && n != c.number ||
			!reflect.DeepEqual(p.texts(c.key), c.texts) || p.has(c.key) != c.has || p.filled(c.key) != c.filled {
			t.Errorf("%s: %q %d %d,%v %q %v %v", c.key, p.text(c.key), p.truth(c.key), n, isNum, p.texts(c.key), p.has(c.key), p.filled(c.key))
		}
	}
	o := &Object{}
	p.setFlag(o, "t", FlagEnabled)
	p.setFlag(o, "fs", FlagDC)
	p.setFlag(o, "null", FlagLAPS)
	p.setNumber(o, "n", numQuota)
	p.setNumber(o, "s", numLockout)
	if o.is(FlagEnabled) != yes || o.is(FlagDC) != no || o.is(FlagLAPS) != unknown || !reflect.DeepEqual(o.Numbers, map[string]int{numQuota: 12}) {
		t.Errorf("the object is %+v", o)
	}
	for _, text := range []string{"", "null", "1", "[]", `"x"`, "{"} {
		if p := readProps(json.RawMessage(text)); len(p) != 0 || p.text("a") != "" || p.has("a") {
			t.Errorf("%q has fields", text)
		}
	}
}

// collectorFull has a value in every field that a snapshot keeps.
func collectorFull() *Collector {
	c := NewCollector(Limits{})
	c.Sources = []Source{{Name: "users.json", Format: "bloodhound", Kind: "users", Records: 2, Skipped: 1}, {Name: "x", Format: "nmap", Partial: true}}
	for f := Flag(1); f < flagEnd; f <<= 1 {
		on := c.object(fmt.Sprintf("S-1-5-21-1-2-3-%d", 2000+len(c.objects)), Kind(len(c.objects)%int(kindCount)))
		on.flag(f, true)
		on.flag(FlagEnabled, f == FlagEnabled)
	}
	o := c.object("11111111-AAAA-4AAA-8AAA-111111111111", KindTemplate)
	o.Name, o.Domain, o.DN, o.Account, o.Host = `WEB <&> "1"@CORP.EXAMPLE`, "CORP.EXAMPLE", "CN=WEB\u00c4\u2028", "web$", "WEB.CORP.EXAMPLE"
	o.DN = upper(o.DN, maxDN)
	for i, key := range numberKeys {
		o.number(key, i-1)
	}
	for _, key := range listKeys {
		o.list(key, key, "2")
	}
	for _, id := range []string{"CORP.EXAMPLE-S-1-1-0", `NAME:CORP.EXAMPLE\X`, "DN:CN=X", "HOST:X", "DOMAIN:X", `TEMPLATE:X\Y`, `CA:X\Y`, `POLICY:X\1.2`} {
		c.object(id, KindUnknown)
	}
	for r := range relCount {
		c.relate(c.objects[0].ID, r, c.objects[1].ID)
		c.relate(c.objects[2].ID, r, o.ID)
	}
	for i, name := range leftNames {
		c.left[name] = i + 1
	}
	for _, name := range fullNames {
		c.full[name] = true
	}
	return c
}

func TestSnapshotKeepsEverything(t *testing.T) {
	c := collectorFull()
	text := saved(t, c)
	again := NewCollector(Limits{})
	if err := again.Restore(context.Background(), iotest.OneByteReader(strings.NewReader(text))); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(again, c) {
		t.Errorf("the snapshot lost something:\n%+v\n%+v", again, c)
	}
	if saved(t, again) != text {
		t.Error("the second snapshot is another one")
	}
	empty := NewCollector(Limits{})
	checkKept(t, empty)
	if err := NewCollector(Limits{}).Restore(context.Background(), strings.NewReader(saved(t, empty)+" \n")); err != nil {
		t.Errorf("an empty snapshot: %v", err)
	}
	broken := errors.New("disk")
	if err := c.Save(collectorWriter{broken}); err != broken {
		t.Errorf("a writer that fails: %v", err)
	}
}

type collectorWriter struct{ err error }

func (w collectorWriter) Write([]byte) (int, error) { return 0, w.err }

// A snapshot of the time before a flag, a kind or a relation was added is still good.
func TestSnapshotOfAnOlderVersion(t *testing.T) {
	c := NewCollector(Limits{})
	older := `{"schema":"artex.ad_snapshot.v1","sources":[],"left":{},"full":[],"rels":["Contains","MemberOf"],
		"objects":[{"id":"S-1-5-21-1-2-3-1105","k":1},{"id":"S-1-5-21-1-2-3-512"}],"relations":[[0,1,1],[1,0,0]]}`
	if err := c.Restore(context.Background(), strings.NewReader(older)); err != nil {
		t.Fatal(err)
	}
	want := []string{"S-1-5-21-1-2-3-1105 MemberOf S-1-5-21-1-2-3-512", "S-1-5-21-1-2-3-512 Contains S-1-5-21-1-2-3-1105"}
	if got := relations(c); !slices.Equal(got, want) {
		t.Errorf("the relations are %q", got)
	}
}

func TestDamagedSnapshots(t *testing.T) {
	c := NewCollector(Limits{})
	c.Sources = []Source{{Name: "users.json", Format: "bloodhound", Records: 1}}
	o := c.object("S-1-5-21-1-2-3-1105", KindUser)
	o.Name = "ALICE@CORP.EXAMPLE"
	o.flag(FlagEnabled, true)
	o.number(numQuota, 5)
	o.list(listChain, "AA")
	c.relate(o.ID, RelGenericAll, "S-1-5-21-1-2-3-1106")
	c.leave(leftBadID)
	c.full[fullEdges] = true
	good := strings.ReplaceAll(saved(t, c), "\n", "")
	restore := func(text string, lim Limits) error {
		return NewCollector(lim).Restore(context.Background(), strings.NewReader(text))
	}
	if err := restore(good, Limits{}); err != nil {
		t.Fatalf("the good one is refused: %v", err)
	}
	for _, d := range []struct{ name, old, new string }{
		{"no document", good, ""},
		{"other JSON", good, "[]"},
		{"a value only", good, "5"},
		{"cut", `]}`, ""},
		{"text behind it", `]]}`, `]]}x`},
		{"twice", good, good + good},
		{"older schema", "ad_snapshot.v1", "ad_snapshot.v0"},
		{"newer schema", "ad_snapshot.v1", "ad_snapshot.v2"},
		{"schema of another type", `"artex.ad_snapshot.v1"`, "1"},
		{"schema not first", `"schema":"artex.ad_snapshot.v1",`, ""},
		{"unknown section", `"full":`, `"other":1,"full":`},
		{"section twice", `"full":`, `"left":{},"full":`},
		{"missing section", `"full":["edges"],`, ""},
		{"only the schema", good, `{"schema":"artex.ad_snapshot.v1"}`},
		{"objects of another type", `"relations":[[0,1,1]]`, `"relations":{}`},
		{"source with a control character", "users.json", `users\u0007.json`},
		{"source of another type", `"format":"bloodhound"`, `"format":1`},
		{"source with an unknown field", `"format"`, `"path"`},
		{"source with a negative number", `"records":1`, `"records":-1`},
		{"too many sources", `"records":1}`, `"records":1}` + strings.Repeat(`,{"name":"x","format":"nmap","records":1}`, maxSources)},
		{"unknown reason", leftBadID, "ignore this"},
		{"negative count", `identifier":1`, `identifier":-1`},
		{"unknown limit", `"full":["edges"]`, `"full":["other"]`},
		{"unknown relation", `"MemberOf"`, `"Other"`},
		{"object with an unknown field", `"n":"ALICE`, `"description":"x","n":"ALICE`},
		{"object without an ID", `"id":"S-1-5-21-1-2-3-1106"`, `"k":1`},
		{"object that is there twice", "1106", "1105"},
		{"object with a made up ID", "S-1-5-21-1-2-3-1106", networkID},
		{"object with a lower case ID", "S-1-5-21-1-2-3-1106", "s-1-5-21-1-2-3-1106"},
		{"object with a control character in the ID", "S-1-5-21-1-2-3-1106", `NAME:X\\A\u0007`},
		{"object with a long ID", "S-1-5-21-1-2-3-1106", byDN + strings.Repeat("X", 2000)},
		{"object of an unknown kind", `"k":1`, fmt.Sprintf(`"k":%d`, kindCount)},
		{"kind that does not fit", `"k":1`, `"k":256`},
		{"flag of a newer version", `"f":1`, fmt.Sprintf(`"f":%d`, uint64(flagEnd)+1)},
		{"flag that is set and not known", `"f":1`, `"f":2`},
		{"negative flag", `"f":1`, `"f":-1`},
		{"unknown number", numQuota, "password"},
		{"number that is a text", `"machine_account_quota":5`, `"machine_account_quota":"5"`},
		{"unknown list", `"chain"`, `"password"`},
		{"list with too many entries", `["AA"]`, `["AA"` + strings.Repeat(`,"AA"`, maxList) + `]`},
		{"relation to an object that does not exist", `[0,1,1]`, `[0,1,2]`},
		{"relation from an object that does not exist", `[0,1,1]`, `[-1,1,1]`},
		{"relation of an unknown kind", `[0,1,1]`, fmt.Sprintf(`[0,%d,1]`, relCount)},
		{"relation of a negative kind", `[0,1,1]`, `[0,-1,1]`},
		{"short relation", `[0,1,1]`, `[0,1]`},
		{"long relation", `[0,1,1]`, `[0,1,1,1]`},
		{"relation of another type", `[0,1,1]`, `"x"`},
		{"value that is too deep", `"left":{`, `"left":{"x":` + strings.Repeat("[", 100) + strings.Repeat("]", 100) + `,`},
	} {
		bad := strings.Replace(good, d.old, d.new, 1)
		if bad == good {
			t.Errorf("%s: the test changes nothing", d.name)
		}
		if err := restore(bad, Limits{}); err != badSnapshot {
			t.Errorf("%s: the error is %v", d.name, err)
		}
	}
	for _, lim := range []Limits{{Objects: 1}, {FileBytes: 100}, {RecordBytes: 100}} {
		if err := restore(good, lim); err != badSnapshot {
			t.Errorf("with the limits %+v the error is %v", lim, err)
		}
	}
	two := strings.Replace(good, `[0,1,1]`, `[0,1,1],[1,1,0]`, 1)
	if restore(two, Limits{Relations: 1}) != badSnapshot || restore(two, Limits{Relations: 2}) != nil {
		t.Error("the limit of the relations does not hold")
	}
}

// Very many empty values in one record of a snapshot need a multiple of its size in memory.
func TestSnapshotRecordLimit(t *testing.T) {
	read := func(size int) int64 {
		in := strings.NewReader(`{"schema":"artex.ad_snapshot.v1","sources":[{}` + strings.Repeat(",{}", size/3) + `]}`)
		if err := NewCollector(Limits{}).Restore(context.Background(), in); err != badSnapshot {
			t.Errorf("the error is %v", err)
		}
		return in.Size() - int64(in.Len())
	}
	if n := read(12 << 20); n > 9<<20 {
		t.Errorf("%d bytes of one record are read", n)
	}
	// The largest object that Save can write.
	c := NewCollector(Limits{})
	o := c.object("S-1-5-21-1-2-3-1105", KindComputer)
	for _, key := range listKeys {
		for i := range maxList {
			o.list(key, fmt.Sprintf("%03d", i)+strings.Repeat("\U00020000", maxDN-3))
		}
	}
	checkKept(t, c)
}

func FuzzRestore(f *testing.F) {
	c := collectorFull()
	f.Add([]byte(saved(f, c)))
	f.Add([]byte(saved(f, NewCollector(Limits{}))))
	f.Add([]byte(`{"schema":"artex.ad_snapshot.v1","sources":null,"left":null,"full":null,"rels":["Contains","MemberOf","Linked","Trust","GetChanges"],
		"objects":[{"id":"S-1-5-21-1-2-3","k":4,"n":"CORP.EXAMPLE"},{"id":"S-1-5-21-1-2-3-1105","k":1,"d":"CORP.EXAMPLE"},
		{"id":"11111111-AAAA-4AAA-8AAA-111111111111","k":7},{"id":"DOMAIN:X"}],"relations":[[0,0,1],[1,1,0],[2,2,0],[0,3,3],[1,4,0]]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		lim := Limits{Objects: 1000, Relations: 1000, Edges: 5000, Work: 100_000, RecordBytes: 1 << 20}
		c := NewCollector(lim)
		if err := c.Restore(context.Background(), strings.NewReader(string(data))); err != nil {
			if err != badSnapshot {
				t.Fatalf("the error is %v", err)
			}
			return
		}
		again, text := NewCollector(lim), saved(t, c)
		if err := again.Restore(context.Background(), strings.NewReader(text)); err != nil || saved(t, again) != text {
			t.Fatalf("what Save wrote is refused or changes: %v\n%s", err, text)
		}
		if _, err := c.Graph(context.Background()); err != nil {
			t.Fatal(err)
		}
		if saved(t, c) != text {
			t.Fatal("Graph changed the collector")
		}
	})
}

func TestJSONReaderNilReaderDoesNotPanic(t *testing.T) {
	j := newJSONReader(&input{ctx: context.Background(), lim: Limits{}.withDefaults()}, nil)
	_, err := j.token()
	if err == nil || err.Error() != "it ends early" {
		t.Fatalf("nil reader token error = %v, want %q", err, "it ends early")
	}
}
