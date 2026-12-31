package cloudgraph

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"unicode/utf16"
)

// coreKeep is the reader of all shapes in these tests.
func coreKeep(c *Collector, r *record) bool {
	var v struct{ Name word }
	c.into(r.raw, &v)
	return v.Name != "" && c.put("test", string(v.Name), v)
}

func coreCollector(lim Limits) *Collector {
	c := NewCollector(lim)
	kindOf := func(want string) func(r *record) bool {
		return func(r *record) bool { return r.own.text("kind") == want || r.doc.text("kind") == want+"List" }
	}
	c.shapes = []shape{
		{kind: "test role", list: "Roles", has: []string{"Name"}, read: coreKeep},
		{kind: "test pod", list: "items", has: []string{"Name"}, when: kindOf("Pod"), read: coreKeep},
		{kind: "test pod", has: []string{"Name"}, when: kindOf("Pod"), read: coreKeep},
		{kind: "test key file", has: []string{"users"}, refuse: "it holds credentials: export the objects instead"},
		{kind: "test user", has: []string{"Name", "UserId"}, read: coreKeep},
	}
	c.lists = map[string]bool{"Roles": true, "items": true}
	return c
}

// coreKeys gives the names of what was kept.
func coreKeys(c *Collector) string {
	var out []string
	for key := range inOrder(load[json.RawMessage](c, "test")) {
		out = append(out, key)
	}
	return strings.Join(out, " ")
}

func coreRead(c *Collector, data string) (Source, error) {
	return c.Read(context.Background(), Origin{Name: "f.json"}, strings.NewReader(data))
}

func coreUTF16(order binary.ByteOrder, s string) string {
	var b bytes.Buffer
	_ = binary.Write(&b, order, utf16.Encode([]rune("\ufeff"+s)))
	return b.String()
}

const coreUser = `{"Name":"u","UserId":"1"}`

func TestReadForms(t *testing.T) {
	for name, tc := range map[string]struct {
		data             string
		keys             string
		records, skipped int
	}{
		"document":                {coreUser, "u", 1, 0},
		"list":                    {`{"Roles":[{"Name":"a"},{"Name":"b"}]}`, "a b", 2, 0},
		"list without a name":     {`[` + coreUser + `,{"Name":"x"}]`, "u", 1, 1},
		"empty list":              {`{"Roles":[]}`, "", 0, 0},
		"empty array":             {`[]`, "", 0, 0},
		"NDJSON":                  {coreUser + "\n" + strings.ReplaceAll(coreUser, "u", "v") + "\r\n\n", "u v", 2, 0},
		"documents without space": {coreUser + `{"Roles":[{"Name":"a"}]}`, "a u", 2, 0},
		"list twice":              {`{"Roles":[{"Name":"a"}],"Roles":[{"Name":"b"}]}`, "a b", 2, 0},
		"two lists":               {`{"Roles":[{"Name":"a"}],"items":[{"Name":"b","kind":"Pod"}]}`, "a b", 2, 0},
		"the last field counts":   {`{"Name":"x","UserId":"1","Name":"u"}`, "u", 1, 0},
		"kind before the list":    {`{"kind":"PodList","items":[{"Name":"a"}]}`, "a", 1, 0},
		"kind behind the list":    {`{"items":[{"Name":"a"},{"Name":"b"}],"kind":"PodList"}`, "a b", 2, 0},
		"some never known":        {`{"items":[{"Name":"a"},{"Name":"b","kind":"Pod"},{},[],1,null,"x"],"kind":"List"}`, "b", 1, 6},
		"no list under its key":   {`{"items":{"a":[{"Name":"x"}],"b":{}},"Roles":null,"UserId":"1","Name":"u"}`, "u", 1, 0},
		"nothing to keep":         {`{"Roles":[{"Name":{}},{"Name":"a"}]}`, "a", 1, 1},
		"UTF-8 mark":              {"\ufeff" + coreUser, "u", 1, 0},
		"UTF-16 LE":               {coreUTF16(binary.LittleEndian, " "+strings.ReplaceAll(coreUser, `"u"`, `"\u00fc\ud83d\udea2"`)), "\u00fc\U0001f6a2", 1, 0},
		"UTF-16 BE":               {coreUTF16(binary.BigEndian, coreUser), "u", 1, 0},
		"UTF-16 YAML":             {coreUTF16(binary.LittleEndian, "Name: u\r\nUserId: 1\r\n"), "u", 1, 0},
		"YAML":                    {"Name: u\nUserId: 1\n---\n# nothing\n---\nitems:\n- Name: a\nkind: PodList\n", "a u", 2, 0},
		"YAML list":               {"- {Name: u, UserId: 1}\n- x\n", "u", 1, 1},
	} {
		t.Run(name, func(t *testing.T) {
			c := coreCollector(Limits{})
			src, err := coreRead(c, tc.data)
			if err != nil || coreKeys(c) != tc.keys || src.Records != tc.records || src.Skipped != tc.skipped {
				t.Errorf("%q, %+v, %v", coreKeys(c), src, err)
			}
			if len(c.Sources) != min(1, src.Records) || src.Records > 0 && !reflect.DeepEqual(c.Sources[0], src) {
				t.Errorf("sources: %+v", c.Sources)
			}
			checkKept(t, c)
		})
	}
}

// An error is a fixed text, and what was read before it stays.
func TestReadErrors(t *testing.T) {
	small := Limits{RecordBytes: 1 << 20, FileBytes: 3 << 20, YAMLBytes: 2 << 20, YAMLValues: 1000}
	long := strings.Repeat("x", 1<<20)
	for name, tc := range map[string]struct {
		data, want string
		altWant    string
		kept       string
	}{
		"empty":            {data: "", want: "it is empty"},
		"blank":            {data: " \r\n\t", want: "it is empty"},
		"unknown object":   {data: `{"` + marker + `":1}`, want: string(unknownExport)},
		"unknown elements": {data: `[{"a":"` + marker + `"}]`, want: string(unknownExport)},
		"scalar behind":    {data: coreUser + ` "` + marker + `"`, want: string(unknownExport), kept: "u"},
		"text":             {data: marker, want: string(unknownExport)},
		"table":            {data: "NAME: " + marker + "\n\tREADY: 1", want: "it is not valid JSON or YAML"},
		"unknown anchor":   {data: "a: *" + marker, want: "it is not valid JSON or YAML"},
		"garbage behind":   {data: coreUser + marker, want: "it is not valid JSON near byte 25", kept: "u"},
		"bracket behind":   {data: coreUser + "]", want: "it is not valid JSON near byte 25", kept: "u"},
		"wrong bracket":    {data: `{"Roles":[{"Name":"a"}}`, want: "it is not valid JSON near byte 22", kept: "a"},
		"no comma":         {data: `{"Roles":[{"Name":"a"} {"Name":"` + marker + `"}]}`, want: "it is not valid JSON near byte 23", kept: "a"},
		"key no string":    {data: `{1:2}`, want: "it is not valid JSON near byte 1"},
		// encoding/json Decoder.InputOffset() reports byte 5 on Go 1.25 and byte 4
		// on Go 1.26 (before vs after ':') when a string value fails on an invalid escape.
		"bad escape":     {data: `{"a":"\q` + marker + `"}`, want: "it is not valid JSON near byte 5", altWant: "it is not valid JSON near byte 4"},
		"cut":            {data: `{"Roles":[{"Name":"a"},{"Name":"` + marker, want: "it ends early", kept: "a"},
		"cut in a value": {data: `{"items":{"a":`, want: "it ends early"},
		"credentials":    {data: coreUser + `{"users":["` + marker + `"]}`, want: "it holds credentials: export the objects instead", kept: "u"},
		"large record":   {data: `{"Roles":[{"Name":"a"},{"Name":"` + long + `"}]}`, want: "a record is larger than 1 MiB", kept: "a"},
		"large document": {data: `{"a":"` + long[:1<<19] + `","b":"` + long[:1<<19] + `"}`, want: "a record is larger than 1 MiB"},
		"large file":     {data: strings.Repeat(" ", 3<<20) + coreUser, want: "it is larger than 3 MiB"},
		"large list":     {data: `{"Roles":[{"Name":"a"}` + strings.Repeat(`,{"Name":"a"}`, 1<<18) + `]}`, want: "it is larger than 3 MiB", kept: "a"},
		"large YAML":     {data: "a: " + long + long, want: "it is YAML of more than 2 MiB: export it as JSON"},
		"deep record":    {data: `{"Roles":[` + strings.Repeat("[", 65) + strings.Repeat("]", 65) + `]}`, want: "a record is nested deeper than 64 levels"},
		"deep field":     {data: `{"a":` + strings.Repeat(`{"a":`, 65) + "1" + strings.Repeat("}", 66), want: "a record is nested deeper than 64 levels"},
		"deep no list":   {data: `{"items":{"a":` + strings.Repeat("[", 1<<20), want: "a record is nested deeper than 64 levels"},
		"many values":    {data: `{"a":[1` + strings.Repeat(",1", 400_000) + `],"b":[1` + strings.Repeat(",1", 300_000) + `]}`, want: "a record is larger than 1 MiB"},
	} {
		t.Run(name, func(t *testing.T) {
			c := coreCollector(small)
			_, err := coreRead(c, tc.data)
			matched := err != nil && (err.Error() == tc.want || (tc.altWant != "" && err.Error() == tc.altWant))
			if !matched || coreKeys(c) != tc.kept {
				t.Errorf("%v; kept %q", err, coreKeys(c))
			}
			checkKept(t, c)
		})
	}
	if _, err := coreRead(coreCollector(Limits{}), `[[1`+strings.Repeat(",1", maxCommas+1)+`]]`); err == nil || err.Error() != "a record has more than 1000000 values" {
		t.Errorf("many values: %v", err)
	}
	// 64 levels are fine, and brackets in a text are none.
	for _, data := range []string{
		`{"Roles":[{"Name":"a","b":` + strings.Repeat("[", 63) + strings.Repeat("]", 63) + `}]}`,
		`{"Roles":[{"Name":"a","b":"\"\\` + strings.Repeat("[", 99) + `"}]}`,
	} {
		if _, err := coreRead(coreCollector(Limits{}), data); err != nil {
			t.Error(err)
		}
	}
}

func TestReadPartial(t *testing.T) {
	for more, want := range map[string]bool{
		`"NextToken":"x"`: true, `"nextToken":"x"`: true, `"Marker":"x"`: true, `"NextMarker":"x"`: true, `"nextPageToken":"x"`: true,
		`"nextLink":"x"`: true, `"@odata.nextLink":"x"`: true, `"IsTruncated":true`: true, `"metadata":{"continue":"x"}`: true,
		`"metadata":{"remainingItemCount":3}`: true, `"metadata":{"continue":"","remainingItemCount":0}`: false,
		`"IsTruncated":false,"nextToken":null,"Marker":"","metadata":1`: false,
	} {
		for _, data := range []string{`{"Roles":[{"Name":"a"}],` + more + `}`, `{` + more + `,"Roles":[{"Name":"a"}]}` + coreUser} {
			if src, err := coreRead(coreCollector(Limits{}), data); err != nil || src.Partial != want {
				t.Errorf("%s: %+v, %v", data, src, err)
			}
		}
	}
}

// A source says why nothing of it was kept, or why something is missing.
func TestReadHints(t *testing.T) {
	c := coreCollector(Limits{})
	for data, want := range map[string]Source{
		`{"Roles":[{"Name":{}},{"Name":[1]}]}`: {Kinds: []string{"test role"}, Skipped: 2, Hint: hintNothing},
		`{"Roles":null}`:                       {}, // an empty list, as some tools write it
		`{"Roles":null,"other":1}`:             {},
		`{"Roles":[]}`:                         {},
	} {
		if src, err := coreRead(c, data); err != nil || len(c.Sources) != 0 {
			t.Errorf("%s: %+v, %v", data, src, err)
		} else if want.Name = "f.json"; !reflect.DeepEqual(src, want) {
			t.Errorf("%s: %+v", data, src)
		}
	}

	// What the list holds stands behind it, and more elements came before than can wait.
	c = coreCollector(Limits{RecordBytes: 4096})
	long := `{"items":[{"Name":"a0"}`
	for i := range 999 {
		long += fmt.Sprintf(`,{"Name":"a%d"}`, i+1)
	}
	src, err := coreRead(c, long+`],"kind":"PodList"}`)
	if err != nil || src.Hint != hintBehind || src.Records == 0 || src.Skipped == 0 || src.Records+src.Skipped != 1000 {
		t.Errorf("%+v, %v", src, err)
	}
	if src, err := coreRead(c, `{"kind":"PodList",`+long[1:]+`]}`); err != nil || src.Hint != "" || src.Records != 1000 {
		t.Errorf("%+v, %v", src, err)
	}
}

// A shape can wait for the end of the document, when the rest of it decides.
func TestReadLast(t *testing.T) {
	var seen []string
	c := coreCollector(Limits{})
	c.shapes = []shape{{kind: "test role", list: "Roles", has: []string{"Name"}, when: func(r *record) bool { return r.last }, read: func(_ *Collector, r *record) bool {
		seen = append(seen, fmt.Sprint(r.own.text("Name"), r.doc.partial()))
		return true
	}}}
	src, err := coreRead(c, `{"Roles":[{"Name":"a"},{"Name":"b"}],"NextToken":"x"}`)
	if err != nil || src.Records != 2 || !src.Partial || fmt.Sprint(seen) != "[atrue btrue]" {
		t.Errorf("%+v, %v, %v", src, err, seen)
	}
}

// What the caller says about an export becomes part of names and keys.
func TestReadOrigin(t *testing.T) {
	c := coreCollector(Limits{})
	c.shapes = []shape{{kind: "test user", has: []string{"Name"}, read: func(c *Collector, r *record) bool {
		return c.put("test", r.origin.Subject+"/"+r.origin.Cluster, r.origin)
	}}}
	src, err := c.Read(context.Background(), Origin{Name: "a\xff\n\u202eb", Subject: "s\xffs", Cluster: "\xc3k"}, strings.NewReader(coreUser))
	if err != nil || src.Name != "a b" || coreKeys(c) != "ss/k" {
		t.Errorf("%+v, %v, %q", src, err, coreKeys(c))
	}
	checkKept(t, c)
}

// When the file itself cannot be read, the caller gets to know why.
func TestReadFault(t *testing.T) {
	fault := errors.New("input/output error")
	for _, data := range []string{"", `{"Roles":[{"Name":"a"},`, `{"items":{"a":`, coreUser, "a: b"} {
		c := coreCollector(Limits{})
		_, err := c.Read(context.Background(), Origin{}, io.MultiReader(strings.NewReader(data), iotest.ErrReader(fault)))
		if !errors.Is(err, fault) {
			t.Errorf("%q: %v", data, err)
		}
	}
}

func TestReadContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, data := range []string{coreUser, "a: b"} {
		if _, err := coreCollector(Limits{}).Read(ctx, Origin{}, strings.NewReader(data)); err != context.Canceled {
			t.Errorf("before the start: %v", err)
		}
	}
	for _, data := range []string{`{"Roles":[{"Name":"a"}`, `{"items":{"a":[1`, `{"b":[1`, "a: b\n"} {
		ctx, cancel := context.WithCancel(context.Background())
		f := &coreFlood{head: data, next: func(int) string { return "," + `"x"` }, size: 1 << 40, at: func(n int64) {
			if n > 1<<20 {
				cancel()
			}
		}}
		if strings.HasPrefix(data, "a:") {
			f.next = func(int) string { return "a: b\n" }
		}
		if _, err := coreCollector(Limits{}).Read(ctx, Origin{}, f); err != context.Canceled {
			t.Errorf("%s: %v", data, err)
		}
		cancel()
	}
}

// coreFlood is a large input that needs no memory itself.
type coreFlood struct {
	head string
	next func(i int) string
	size int64
	at   func(n int64) // called with what was read so far

	n    int64
	i    int
	rest string
}

func (f *coreFlood) Read(p []byte) (int, error) {
	f.at(f.n)
	if f.n == 0 {
		f.rest = f.head
	}
	n := 0
	for n < len(p) {
		if f.rest == "" {
			if f.n+int64(n) >= f.size {
				break
			}
			f.i++
			f.rest = f.next(f.i)
		}
		k := copy(p[n:], f.rest)
		n, f.rest = n+k, f.rest[k:]
	}
	if n == 0 {
		return 0, io.EOF
	}
	f.n += int64(n)
	return n, nil
}

// What the reader holds depends on the size of a record and not on the size of the export.
func TestReadMemory(t *testing.T) {
	always := func(s string) func(int) string { return func(int) string { return s } }
	for name, f := range map[string]*coreFlood{
		"never known":        {head: `{"items":[{}`, next: always(",{}")},
		"never known fields": {head: `{"items":[{}`, next: always(`,{"a":1,"b":2,"c":3,"d":4}`)},
		"many fields":        {head: `{"a":1`, next: func(i int) string { return fmt.Sprintf(`,"%x":1`, i) }},
		"one field":          {head: `{"a":1`, next: always(`,"a":1`)},
		"nested no list":     {head: `{"items":{"a":1`, next: always(`,"a":{"a":[`)},
		"wide no list":       {head: `{"items":{"a":1`, next: always(`,"a":{"a":[]}`)},
		"long text":          {head: `{"a":"`, next: always("xxxxxxxx")},
		"documents":          {next: always(coreUser + "\n")},
		"blanks":             {next: always("        ")},
		"list":               {head: `{"Roles":[{"Name":"a"}`, next: always(`,{"Name":"a"}`)},
	} {
		t.Run(name, func(t *testing.T) {
			const record = 128 << 10
			var before, most runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			var peak uint64
			next := int64(0)
			f.size = 10 * record
			f.at = func(n int64) {
				if n < next {
					return
				}
				next = n + record
				runtime.GC()
				runtime.ReadMemStats(&most)
				peak = max(peak, most.HeapAlloc)
			}
			_, err := coreCollector(Limits{RecordBytes: record}).Read(context.Background(), Origin{}, f)
			if grown := int64(peak) - int64(before.HeapAlloc); grown > 8*record {
				t.Errorf("holds %d KiB (%v)", grown>>10, err)
			}
		})
	}
}

func TestLenientTypes(t *testing.T) {
	var v struct {
		W   []word
		L   []words
		N   []names
		Int int
		End string
	}
	c := NewCollector(Limits{})
	c.into(json.RawMessage(`{"W":["a",1.50,-2,true,false,null,{},[1]," b "],"L":["a",["a",1,null,"",{},["x"],"b"],null,{},7,[]],
		"N":[{"b":"`+marker+`","a":{}},null,[1],"x"],"Int":"x","End":"seen"}`), &v)
	if want := []word{"a", "1.50", "-2", "true", "false", "", "", "", " b "}; !slices.Equal(v.W, want) {
		t.Errorf("word: %q", v.W)
	}
	if got := fmt.Sprintf("%q", v.L); got != `[["a"] ["a" "1" "b"] [] [] ["7"] []]` {
		t.Errorf("words: %s", got)
	}
	if got := fmt.Sprintf("%q", v.N); got != `[["a" "b"] [] [] []]` {
		t.Errorf("names: %s", got)
	}
	if v.Int != 0 || v.End != "seen" || c.left[leftType] != 1 {
		t.Errorf("a wrong type stops the rest: %+v, %v", v, c.left)
	}
}

// coreShapeFaults checks what no reader can check for itself.
func coreShapeFaults(all []shape) []string {
	var out []string
	lists := map[string]bool{}
	for _, s := range all {
		lists[s.list] = s.list != ""
	}
	inside := []string{"bindings", "rules", "subjects", "secrets", "imagePullSecrets", "webhooks", "auditConfigs", "includedPermissions",
		"permissions", "Statement", "Tags", "Versions", "owners", "members"} // lists of single objects
	for i, s := range all {
		fault := func(text string) { out = append(out, fmt.Sprintf("%d %s %s: %s", i, s.kind, s.list, text)) }
		if (s.read == nil) == (s.refuse == "") {
			fault("needs one of read and refuse")
		}
		if s.kind == "" {
			fault("has no kind")
		}
		if len(s.has) == 0 && s.when == nil {
			fault("fits everything")
		}
		if slices.Contains(inside, s.list) {
			fault("takes a list of a single object for an export")
		}
		if s.list == "" && slices.ContainsFunc(s.has, func(key string) bool { return lists[key] }) {
			fault("needs a key that is read as a list")
		}
		if text := s.refuse; clean(text, 4*maxLabel) != text || strings.HasSuffix(text, ".") || strings.Contains(text, ". ") {
			fault("refuses with more than one plain sentence")
		}
	}
	return out
}

func TestShapes(t *testing.T) {
	for _, fault := range coreShapeFaults(shapes()) {
		t.Error(fault)
	}
	if faults := coreShapeFaults(coreCollector(Limits{}).shapes); faults != nil {
		t.Error(faults)
	}
	has := []string{"a"}
	for _, bad := range []shape{
		{kind: "x", has: has}, {kind: "x", has: has, read: coreKeep, refuse: "no"}, {has: has, read: coreKeep}, {kind: "x", read: coreKeep},
		{kind: "x", list: "rules", has: has, read: coreKeep}, {kind: "x", has: []string{"b", "Roles"}, read: coreKeep},
		{kind: "x", has: has, refuse: "a."}, {kind: "x", has: has, refuse: "a. b"}, {kind: "x", has: has, refuse: "a\n"},
	} {
		if faults := coreShapeFaults([]shape{{kind: "r", list: "Roles", has: has, read: coreKeep}, bad}); len(faults) != 1 {
			t.Errorf("%+v: %q", bad, faults)
		}
	}
}

func FuzzRead(f *testing.F) {
	for _, seed := range []string{
		coreUser, `{"Roles":[{"Name":"a"}],"NextToken":"x"}`, `{"items":[{"Name":"a"}],"kind":"PodList"}`, `{"items":{"a":[1]},"Name":"u","UserId":1}`,
		`[{"Name":"\ud800","UserId":null}]`, coreUser + "\n" + coreUser, "\ufeff" + coreUser, coreUTF16(binary.LittleEndian, coreUser),
		"Name: u\nUserId: 1\n---\nkind: PodList\nitems: [&a {Name: a}, *a, {<<: *a, b: yes}]\n", "a: &a [*a]", "x: !!int '{'\n? [a]\n: |\n  b\n", "%YAML 1.1\n---\n- ~",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		c := coreCollector(Limits{RecordBytes: 1 << 16, FileBytes: 1 << 18, YAMLBytes: 1 << 16, YAMLValues: 5000, Depth: 20})
		src, err := c.Read(context.Background(), Origin{Name: string(data)}, bytes.NewReader(data))
		var fixed inputError
		if err != nil && !errors.As(err, &fixed) {
			t.Errorf("not a fixed text: %v", err)
		}
		if src.Records < len(c.entries) || len(src.Name) > maxLabel {
			t.Errorf("%+v for %d entries", src, len(c.entries))
		}
		coreCheckAgain(t, c)
	})
}

// coreCheckAgain fails when the snapshot does not give the same data back.
func coreCheckAgain(t *testing.T, c *Collector) {
	t.Helper()
	text := saved(t, c)
	again := NewCollector(c.lim)
	if err := again.Restore(context.Background(), strings.NewReader(text)); err != nil {
		t.Fatalf("%v: %.300q", err, text)
	}
	if saved(t, again) != text || again.kept != c.kept {
		t.Errorf("another snapshot: %.300q", text)
	}
}
