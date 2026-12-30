package cloudgraph

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestJoinSplit(t *testing.T) {
	for _, parts := range [][]string{{"a"}, {"a", "b", "c"}, {"", "b", ""}, {"a", "", "c/d:e"}} {
		if got := split(join(parts...), len(parts)); !slices.Equal(got, parts) {
			t.Errorf("%q: %q", parts, got)
		}
	}
	if join("a", "b c") != "" {
		t.Error("a part with a blank cannot be told from two parts")
	}
	if got := split("a", 3); !slices.Equal(got, []string{"a", "", ""}) {
		t.Errorf("%q", got)
	}
	if got := split("a b c", 2); !slices.Equal(got, []string{"a", "b c"}) {
		t.Errorf("%q", got)
	}
}

func TestPutGet(t *testing.T) {
	c := NewCollector(Limits{})
	if c.put("k", "", 1) || c.put("k", strings.Repeat("x", maxKey+1), 1) || c.put("k", "f", func() {}) {
		t.Error("kept without a name or a value")
	}
	if !maps.Equal(c.left, map[string]int{leftName: 2, leftType: 1}) {
		t.Errorf("left: %v", c.left)
	}
	if !c.put("k", "b", []int{1}) || !c.put("k", "a", []int{2}) || !c.put("k", "b", []int{3}) || !c.put("other", "b", "x") {
		t.Error("not kept")
	}
	if got := load[[]int](c, "k"); !reflect.DeepEqual(got, map[string][]int{"a": {2}, "b": {3}}) {
		t.Errorf("%v", got)
	}
	if got := load[int](c, "other"); !maps.Equal(got, map[string]int{"b": 0}) {
		t.Errorf("what does not fit stays empty: %v", got)
	}
	var v []int
	if !c.get("k", "b", &v) || v[0] != 3 || c.get("k", "c", &v) || c.get("other", "b", &v) {
		t.Errorf("get: %v", v)
	}
	for key := range inOrder(map[string]int{"b": 1, "a": 2}) {
		if key != "a" {
			t.Error("not in order")
		}
		break
	}
}

// The size counts the same whatever way an entry took.
func TestStoreSize(t *testing.T) {
	sum := func(c *Collector) (n int64) {
		for e, raw := range c.entries {
			n += e.size(raw)
		}
		return n
	}
	c := NewCollector(Limits{Objects: 3, KeptBytes: 2000})
	for _, text := range []string{"abc", strings.Repeat("x", 500), "", "ab"} {
		if !c.put("k", "a", text) || c.kept != sum(c) {
			t.Errorf("%d bytes: %d, not %d", len(text), c.kept, sum(c))
		}
	}
	before := c.kept
	if c.put("k", "b", strings.Repeat("x", 2000)) || c.put("k", "a", strings.Repeat("x", 2000)) || c.kept != before {
		t.Error("more than there is room for")
	}
	if kept[string](t, c, "k", "a") != "ab" {
		t.Error("the old entry is gone")
	}
	// An empty object is small in an export and large in the graph.
	if c.put("k", "b", make([]struct{}, 100)) {
		t.Error("objects count nothing")
	}
	if !c.full[fullKept] || c.full[fullObjects] {
		t.Errorf("full: %v", c.full)
	}
	if !c.put("k", "b", 1) || !c.put("k", "c", 1) || c.put("k", "d", 1) || !c.full[fullObjects] {
		t.Error("the number of entries has no limit")
	}
	if !c.put("k", "c", 2) {
		t.Error("an entry cannot be replaced when all room is used")
	}
	if c.kept != sum(c) {
		t.Errorf("%d, not %d", c.kept, sum(c))
	}
	checkKept(t, c)
}

func coreFilled(t testing.TB) *Collector {
	c := NewCollector(Limits{})
	c.Sources = []Source{{Name: "a <b>.json", Kinds: []string{"k", "l"}, Records: 3, Skipped: 1, Partial: true, Hint: "h"}, {Name: "b", Records: 1}}
	c.leave(leftName)
	c.leave(leftName)
	c.full[fullKept] = true
	for _, key := range []string{"b", "a", "<&>\u2028\x01", `"\`, strings.Repeat("\x01", maxKey)} {
		c.put("k", key, map[string]any{"z": key, "a": []any{1, nil, "{"}})
		c.put("j", key, nil)
	}
	return c
}

func TestSaveRestore(t *testing.T) {
	c := coreFilled(t)
	text := saved(t, c)
	if !json.Valid([]byte(text)) {
		t.Fatalf("not JSON: %s", text)
	}
	again := NewCollector(Limits{})
	if err := again.Restore(context.Background(), strings.NewReader(text)); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(again.Sources, c.Sources) || !reflect.DeepEqual(again.entries, c.entries) || again.kept != c.kept ||
		!maps.Equal(again.left, c.left) || !maps.Equal(again.full, c.full) {
		t.Error("not the same")
	}
	coreCheckAgain(t, NewCollector(Limits{}))

	// All room is used and every key takes most when it is written.
	c = NewCollector(Limits{KeptBytes: 1 << 20})
	for i := 0; c.put("k", fmt.Sprintf("%s%d", strings.Repeat("\x01", maxKey-9), i), 0); i++ {
	}
	coreCheckAgain(t, c)

	for n := range len(text) / 97 {
		if err := c.Save(&coreFullDisk{left: 97 * n}); err != io.ErrShortWrite {
			t.Fatalf("a full disk after %d bytes: %v", 97*n, err)
		}
	}
}

type coreFullDisk struct{ left int }

func (w *coreFullDisk) Write(p []byte) (int, error) {
	if w.left -= len(p); w.left < 0 {
		return 0, io.ErrShortWrite
	}
	return len(p), nil
}

const coreSnapshot = `{"schema":"artex.cloud_snapshot.v1","sources":[{"name":"n","records":1}],"left":{},"full":{},"entries":[["k","a",{"x":1}],["k","b",2]]}`

func TestRestoreDamaged(t *testing.T) {
	restore := func(lim Limits, text string) (*Collector, error) {
		c := NewCollector(lim)
		return c, c.Restore(context.Background(), strings.NewReader(text))
	}
	if c, err := restore(Limits{}, coreSnapshot); err != nil || len(c.entries) != 2 {
		t.Fatal(err)
	}
	for i := range len(coreSnapshot) {
		if _, err := restore(Limits{}, coreSnapshot[:i]); err != badSnapshot {
			t.Errorf("cut after %d bytes: %v", i, err)
		}
	}
	for _, tc := range []struct{ old, new string }{
		{"cloud_snapshot.v1", "cloud_snapshot.v2"}, {`"schema":"artex.cloud_snapshot.v1",`, ""}, {`"artex.cloud_snapshot.v1"`, "1"},
		{`"sources":[{"name":"n","records":1}],`, ""}, {`"left":{},`, ""}, {`"full":{},`, ""},
		{`"left":{}`, `"left":null`}, {`"full":{}`, `"full":null`}, {`"left":{}`, `"left":[]`}, {`"left":{}`, `"left":{"a":"b"}`}, {`"full":{}`, `"full":{"a":1}`},
		{`"left":{}`, `"left":{"a":-1}`}, {`"full":{}`, `"full":{"nothing was cut":true}`}, {`"full":{}`, `"full":{"edges":false}`}, {`"records":1`, `"records":-1`}, {`"records":1`, `"records":1,"skipped":-1`},
		{`"records":1`, `"records":"1"`}, {`[{"name":"n","records":1}]`, `{}`},
		{`"entries":[`, `"entries":{"a":[`}, {`"entries":[["k","a",{"x":1}],["k","b",2]]`, `"entries":null`},
		{`["k","b",2]`, `["k","b"]`}, {`["k","b",2]`, `["k","b",2,3]`}, {`["k","b",2]`, `{"k":"b"}`}, {`["k","b",2]`, `null`},
		{`["k","b",2]`, `["","b",2]`}, {`["k","b",2]`, `["k","",2]`}, {`["k","b",2]`, `["k",{},2]`}, {`["k","b",2]`, `["k","` + strings.Repeat("b", maxKey+1) + `",2]`},
		{`["k","b",2]`, `["k","b",` + strings.Repeat("[", 80) + strings.Repeat("]", 80) + `]`},
		{`"full":{}`, `"full":{},"more":1`}, {`]]}`, `]]}{}`}, {`]]}`, `]]]`}, {`{"schema"`, `[{"schema"`}, {coreSnapshot, "null"}, {coreSnapshot, marker},
		{`{"schema":"artex.cloud_snapshot.v1",`, `{"entries":[["k","a",1]],"schema":"artex.cloud_snapshot.v1",`},
	} {
		text := strings.Replace(coreSnapshot, tc.old, tc.new, 1)
		if text == coreSnapshot {
			t.Fatalf("%s is not there", tc.old)
		}
		if _, err := restore(Limits{}, text); err != badSnapshot {
			t.Errorf("%.80s: %v", tc.new, err)
		}
	}
	for name, lim := range map[string]Limits{"objects": {Objects: 1}, "size": {KeptBytes: 100}} {
		if _, err := restore(lim, coreSnapshot); err != badSnapshot {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := restore(Limits{}, strings.Replace(coreSnapshot, `{"name":"n","records":1}`, `{}`+strings.Repeat(",{}", maxCommas+1), 1)); err != badSnapshot {
		t.Errorf("many sources: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := NewCollector(Limits{}).Restore(ctx, strings.NewReader(coreSnapshot)); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled: %v", err)
	}
	// What is shown is as clean as if it came from an export.
	c, err := restore(Limits{}, `{"schema":"artex.cloud_snapshot.v1","sources":[{"name":"a\nb","kinds":["\u001bk"],"hint":"h\r"}],"left":{"l\u0000":1},"full":{"objects":true,"size of what is kept":true,"edges":true,"blocked steps":true,"comparisons of permissions":true},"entries":[]}`)
	want := []Source{{Name: "a b", Kinds: []string{"k"}, Hint: "h"}}
	if err != nil || !reflect.DeepEqual(c.Sources, want) || c.left["l"] != 1 || len(c.full) != 5 {
		t.Errorf("%q, %v", fmt.Sprint(c.Sources, c.left, c.full), err)
	}
}

func FuzzRestore(f *testing.F) {
	f.Add([]byte(coreSnapshot))
	f.Add([]byte(saved(f, coreFilled(f))))
	f.Add([]byte(`{"schema":"artex.cloud_snapshot.v1","sources":null,"left":{"a":1},"full":{"edges":true},"entries":[["k",1,"\ud800<"]],"entries":[]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		c := NewCollector(Limits{})
		if err := c.Restore(context.Background(), strings.NewReader(string(data))); err != nil {
			if err != badSnapshot {
				t.Errorf("not a fixed text: %v", err)
			}
			return
		}
		if _, err := c.Graph(context.Background()); err != nil {
			t.Error(err)
		}
		again := NewCollector(Limits{})
		text := saved(t, c)
		if err := again.Restore(context.Background(), strings.NewReader(text)); err != nil || saved(t, again) != text {
			t.Errorf("another snapshot (%v): %.300q", err, text)
		}
	})
}
