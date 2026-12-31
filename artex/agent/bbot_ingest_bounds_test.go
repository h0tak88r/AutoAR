package agent

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"testing"
)

func bbotLine(t *testing.T, ev map[string]any) string {
	t.Helper()
	b, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n"
}

// output.json is written by the target and by third parties. A line that never
// ends used to be read into memory until the file did.
func TestParseBbotSkipsAnOversizedLine(t *testing.T) {
	t.Parallel()
	huge := `{"type":"FINDING","scope_distance":0,"host":"a.example","data":"` +
		strings.Repeat("A", maxBbotLineBytes+1024) + `"}` + "\n"
	small := bbotLine(t, map[string]any{"type": "DNS_NAME", "scope_distance": 0, "host": "b.example"})

	in, err := parseBbotJSONL(strings.NewReader(huge + small))
	if err != nil {
		t.Fatal(err)
	}
	if in.Oversized != 1 {
		t.Errorf("Oversized = %d, want 1", in.Oversized)
	}
	if len(in.InScope) != 1 || in.InScope[0].Host != "b.example" {
		t.Errorf("in-scope events = %+v, want only b.example", in.InScope)
	}
}

// The free text is a description, not a document: a file that carries a
// document in one must not hand the model a document.
func TestParseBbotBoundsTheFreeText(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", maxBbotQuotedBytes*2)
	line := bbotLine(t, map[string]any{
		"type": "FINDING", "scope_distance": 0, "host": "a.example", "data": long,
	})
	in, err := parseBbotJSONL(strings.NewReader(line))
	if err != nil {
		t.Fatal(err)
	}
	if len(in.InScope) != 1 {
		t.Fatalf("in-scope events = %d, want 1", len(in.InScope))
	}
	quoted := in.InScope[0].Quoted
	unquoted, err := strconv.Unquote(quoted)
	if err != nil {
		t.Fatalf("Quoted is not a Go string: %v", err)
	}
	if !strings.HasSuffix(unquoted, bbotTruncatedMarker) {
		t.Errorf("free text was not marked as truncated: %q", unquoted[len(unquoted)-40:])
	}
	if len(unquoted) > maxBbotQuotedBytes+len(bbotTruncatedMarker) {
		t.Errorf("free text kept %d bytes, want at most %d", len(unquoted), maxBbotQuotedBytes+len(bbotTruncatedMarker))
	}
	// A short description is untouched.
	short := bbotLine(t, map[string]any{"type": "FINDING", "scope_distance": 0, "host": "a.example", "data": "a short note"})
	in, err = parseBbotJSONL(strings.NewReader(short))
	if err != nil {
		t.Fatal(err)
	}
	if in.InScope[0].Quoted != strconv.Quote("a short note") {
		t.Errorf("short text = %s, want it unchanged", in.InScope[0].Quoted)
	}
}

// A file may not contribute an unbounded number of events.
func TestParseBbotCapsTheEventCount(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	for i := 0; i < maxBbotEvents+25; i++ {
		buf.WriteString(bbotLine(t, map[string]any{"type": "DNS_NAME", "scope_distance": 0, "host": "h" + strconv.Itoa(i) + ".example"}))
	}
	in, err := parseBbotJSONL(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if len(in.InScope) != maxBbotEvents {
		t.Errorf("kept %d events, want %d", len(in.InScope), maxBbotEvents)
	}
	if in.Dropped != 25 {
		t.Errorf("Dropped = %d, want 25", in.Dropped)
	}
}

// The ordinary file is unaffected.
func TestParseBbotOrdinaryFile(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	buf.WriteString(bbotLine(t, map[string]any{"type": "DNS_NAME", "scope_distance": 0, "host": "in.example"}))
	buf.WriteString(bbotLine(t, map[string]any{"type": "FINDING", "scope_distance": 2, "host": "out.example", "data": "note"}))
	buf.WriteString("not json\n")
	in, err := parseBbotJSONL(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if len(in.InScope) != 1 || len(in.Intel) != 1 || in.Skipped != 1 || in.Oversized != 0 || in.Dropped != 0 {
		t.Fatalf("ingest = %+v, want 1 in scope, 1 intel, 1 skipped", in)
	}
}

// The tool path is the one a run reaches: readBbotJSONL must enforce the same
// bounds as the parser it wraps.
func TestReadBbotJSONLBoundsTheFile(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	for i := 0; i < maxBbotEvents+7; i++ {
		buf.WriteString(bbotLine(t, map[string]any{"type": "DNS_NAME", "scope_distance": 0, "host": "h" + strconv.Itoa(i) + ".example"}))
	}
	buf.WriteString(`{"type":"FINDING","scope_distance":0,"host":"a.example","data":"` + strings.Repeat("A", maxBbotLineBytes+1) + `"}` + "\n")
	res, err := readBbotJSONL(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.InScope) != maxBbotEvents || res.Dropped != 7 {
		t.Fatalf("kept %d events, dropped %d; want %d and 7", len(res.InScope), res.Dropped, maxBbotEvents)
	}
	if res.Oversized != 1 {
		t.Fatalf("Oversized = %d, want 1", res.Oversized)
	}
}

// A line of exactly the limit is a line, with or without its newline.
func TestReadBbotLineAcceptsTheExactLimit(t *testing.T) {
	t.Parallel()
	exact := strings.Repeat("a", maxBbotLineBytes)
	for _, in := range []string{exact + "\n", exact} {
		line, oversize, err := readBbotLine(bufio.NewReader(strings.NewReader(in)))
		if oversize || (err != nil && err != io.EOF) {
			t.Fatalf("line of exactly the limit: oversize=%v err=%v", oversize, err)
		}
		// The returned line keeps its delimiter, which is not content.
		if got := len(strings.TrimRight(string(line), "\n")); got != maxBbotLineBytes {
			t.Fatalf("read %d bytes of content, want %d", got, maxBbotLineBytes)
		}
	}
	line, oversize, _ := readBbotLine(bufio.NewReader(strings.NewReader(strings.Repeat("a", maxBbotLineBytes+1) + "\n")))
	if !oversize || line != nil {
		t.Fatalf("line over the limit: oversize=%v len=%d", oversize, len(line))
	}
}

// A CRLF ends a line the same way a bare LF does: the terminator is not content.
func TestReadBbotLineAcceptsTheExactLimitWithCRLF(t *testing.T) {
	t.Parallel()
	exact := strings.Repeat("a", maxBbotLineBytes)
	for _, in := range []string{exact + "\r\n", exact + "\n"} {
		line, oversize, err := readBbotLine(bufio.NewReader(strings.NewReader(in)))
		if oversize || (err != nil && err != io.EOF) {
			t.Fatalf("line of exactly the limit: oversize=%v err=%v", oversize, err)
		}
		if got := len(strings.TrimRight(string(line), "\r\n")); got != maxBbotLineBytes {
			t.Fatalf("read %d bytes of content, want %d", got, maxBbotLineBytes)
		}
	}
	if _, oversize, _ := readBbotLine(bufio.NewReader(strings.NewReader(exact + "a\r\n"))); !oversize {
		t.Fatal("a line one byte over the limit with CRLF was accepted")
	}
}
