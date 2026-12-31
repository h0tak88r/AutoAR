package traffic

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// sseStream records the events on one event-stream exchange, through the hooks
// of the recorder, and returns its id.
func sseStream(t *testing.T, host string, events ...*mproxy.SSEEvent) (*Traffic, string) {
	t.Helper()
	tr, _ := openTraffic(t)
	return tr, addSSE(t, tr, host, events...)
}

func addSSE(t *testing.T, tr *Traffic, host string, events ...*mproxy.SSEEvent) string {
	t.Helper()
	u := &url.URL{Scheme: "https", Host: host, Path: "/events"}
	f := &mproxy.Flow{
		Request:  &mproxy.Request{Method: "POST", URL: u, Proto: "HTTP/1.1", Header: http.Header{}, Body: []byte(`{"ask":1}`)},
		Response: &mproxy.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream; charset=utf-8"}}},
		SSE:      &mproxy.SSEData{Events: events},
	}
	for _, e := range events {
		e.Raw, e.Time = "data: "+e.Data, time.Now()
	}
	s := tr.proxy.Addons[0].(*sink)
	s.SSEStart(f)
	s.SSEMessage(f)
	s.SSEEnd(f)
	var id string
	if err := tr.DB().QueryRow(`SELECT id FROM exchanges WHERE host=? ORDER BY rowid DESC`, u.Hostname()).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func transcript(t *testing.T, tr *Traffic, id string) (c2s, s2c string, ok bool) {
	t.Helper()
	c, s, ok, err := tr.StreamTranscript(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return string(c), string(s), ok
}

func TestStreamTranscriptKeepsTheSidesApart(t *testing.T) {
	t.Parallel()
	tr, s, f := unitStream(t, "sides.test")
	long := strings.Repeat("0123456789", 1024) // spilled, the row keeps a preview
	addWS(f, true, websocket.TextMessage, []byte("ask \xc3\xa9"))
	addWS(f, false, websocket.TextMessage, []byte("line one\nline two"))
	addWS(f, true, websocket.BinaryMessage, []byte(`{"a":1}`)) // text all the same
	addWS(f, false, websocket.TextMessage, []byte(long))
	addWS(f, false, websocket.TextMessage, []byte("nul\x00"))
	addWS(f, false, websocket.TextMessage, []byte("bad\xff"))
	addWS(f, false, websocket.BinaryMessage, bytes.Repeat([]byte{0xab}, 5000))
	s.WebSocketMessage(f)
	s.WebSocketEnd(f)
	c2s, s2c, ok := transcript(t, tr, onlyExchange(t, tr))
	if want := "#1 bytes=6\nask \xc3\xa9\n#3 bytes=7\n{\"a\":1}\n"; !ok || c2s != want {
		t.Errorf("sent side = %q (%v), want %q", c2s, ok, want)
	}
	want := fmt.Sprintf("#2 bytes=17\nline one\nline two\n#4 bytes=%d\n%s\n#5 bytes=12\nhex:6e756c00\n#6 bytes=12\nhex:626164ff\n#7 bytes=%d\nhex:%s\n",
		len(long), long, len("hex:")+10000, strings.Repeat("ab", 5000))
	if s2c != want {
		t.Errorf("received side = %d bytes %.80q, want %d", len(s2c), s2c, len(want))
	}
}

// The agent quotes what traffic_messages shows, so a binary message looks there as it
// does in the evidence.
func TestToolPreviewOfBinaryMessages(t *testing.T) {
	t.Parallel()
	for payload, want := range map[string]string{
		`{"owner":"mallory"}`:                `{"owner":"mallory"}`,
		"x" + strings.Repeat("\u00e9", 1000): "x" + strings.Repeat("\u00e9", toolStreamPreview/2-1),
		"nul\x00":                            "hex:6e756c00",
		"bad\xff":                            "hex:626164ff",
	} {
		m := StreamMessage{Type: "binary", Payload: base64.StdEncoding.EncodeToString([]byte(payload)), Encoding: "base64"}
		if got := streamToolPreview(m); got != want {
			t.Errorf("%.20q: preview %.40q, want %.40q", payload, got, want)
		}
	}
}

func TestStreamTranscriptOfEvents(t *testing.T) {
	t.Parallel()
	tr, id := sseStream(t, "events.test",
		&mproxy.SSEEvent{Event: "message", Data: "plain"},
		&mproxy.SSEEvent{Event: "account", Data: "named"},
		&mproxy.SSEEvent{Event: "a\x00b", Data: "odd name"},
		&mproxy.SSEEvent{Event: "a\nb", Data: "line event"})
	c2s, s2c, ok := transcript(t, tr, id)
	if want := "#1 bytes=5\nplain\n#2 bytes=5 account\nnamed\n#3 bytes=8 hex:610062\nodd name\n#4 bytes=10 hex:610a62\nline event\n"; !ok || c2s != "" || s2c != want {
		t.Fatalf("transcript = %q / %q (%v), want %q", c2s, s2c, ok, want)
	}
}

func TestStreamTranscriptWithoutMessages(t *testing.T) {
	t.Parallel()
	tr, _, _ := unitStream(t, "silent.test")
	if c2s, s2c, ok := transcript(t, tr, onlyExchange(t, tr)); ok || c2s != "" || s2c != "" {
		t.Fatalf("transcript of a silent stream = %q / %q (%v), want none", c2s, s2c, ok)
	}
}

// Past the limit a side keeps its newest messages, whole and in order, and the
// other side is not touched. The limit marker is no message.
func TestStreamTranscriptKeepsTheNewestMessages(t *testing.T) {
	t.Parallel()
	tr, s, f := unitStream(t, "long.test")
	chunk := strings.Repeat("x", maxStreamPayload-1)
	addWS(f, true, websocket.TextMessage, []byte("the only question"))
	// It would fit, but it would hide that messages after it are missing.
	addWS(f, false, websocket.TextMessage, []byte("early"))
	for range 5 {
		addWS(f, false, websocket.TextMessage, []byte(chunk))
	}
	addWS(f, false, websocket.TextMessage, []byte("last"))
	s.WebSocketMessage(f)
	id := onlyExchange(t, tr)
	if _, err := tr.DB().Exec(`INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,size,payload) VALUES(?,9,1,'meta',0,2,'{}')`, id); err != nil {
		t.Fatal(err)
	}
	c2s, s2c, _ := transcript(t, tr, id)
	want := fmt.Sprintf("#5 bytes=%d\n%s\n#6 bytes=%d\n%s\n#7 bytes=%d\n%s\n#8 bytes=4\nlast\n",
		len(chunk), chunk, len(chunk), chunk, len(chunk), chunk)
	if s2c != want {
		t.Errorf("received side = %d bytes starting %.10q, want %d from message 5 on", len(s2c), s2c, len(want))
	}
	if c2s != "#1 bytes=17\nthe only question\n" {
		t.Errorf("sent side = %q", c2s)
	}
}

func TestStreamTranscriptUsesTheWholeLimit(t *testing.T) {
	t.Parallel()
	tr, s, f := unitStream(t, "edge.test")
	// Four frames of exactly a quarter of the limit each: "#n bytes=<len>\n", payload, "\n".
	const payloadLen = maxStreamTranscript/4 - len("#1 bytes=1048558\n\n")
	for range 4 {
		addWS(f, false, websocket.TextMessage, bytes.Repeat([]byte("y"), payloadLen))
	}
	s.WebSocketMessage(f)
	if _, s2c, _ := transcript(t, tr, onlyExchange(t, tr)); len(s2c) != maxStreamTranscript || !strings.HasPrefix(s2c, fmt.Sprintf("#1 bytes=%d\n", payloadLen)) {
		t.Fatalf("received side = %d bytes, want all four messages in %d", len(s2c), maxStreamTranscript)
	}
}

// One message is cut at maxStreamPayload, which can be the middle of a
// character. The half character must not turn the text into hex.
func TestStreamTranscriptOfACutMessageStaysText(t *testing.T) {
	t.Parallel()
	for _, kind := range []int{websocket.TextMessage, websocket.BinaryMessage} {
		tr, s, f := unitStream(t, "cut.test")
		addWS(f, false, kind, []byte("a"+strings.Repeat("\xc3\xa9", maxStreamPayload/2)))
		s.WebSocketMessage(f)
		_, s2c, _ := transcript(t, tr, onlyExchange(t, tr))
		body := "a" + strings.Repeat("\xc3\xa9", maxStreamPayload/2-1)
		if want := fmt.Sprintf("#1 bytes=%d\n%s\n", len(body), body); s2c != want {
			t.Fatalf("cut message of kind %d = %d bytes %.20q, want %d bytes of text", kind, len(s2c), s2c, len(want))
		}
	}
}

// The preview of a spilled message is never shown as the message.
func TestStreamTranscriptRefusesALostOrDamagedMessage(t *testing.T) {
	t.Parallel()
	tr, s, f := unitStream(t, "lost.test")
	addWS(f, false, websocket.TextMessage, bytes.Repeat([]byte("z"), 10*1024))
	s.WebSocketMessage(f)
	id := onlyExchange(t, tr)
	blobs, err := filepath.Glob(filepath.Join(tr.dir, "_blobs", "sha256", "*", "*.bin"))
	if err != nil || len(blobs) != 1 {
		t.Fatalf("blobs = %v, %v, want one", blobs, err)
	}
	if err := os.WriteFile(blobs[0], []byte("zz"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := tr.StreamTranscript(context.Background(), id); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Fatalf("damaged message = %v, want an error", err)
	}
	if err := os.Remove(blobs[0]); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := tr.StreamTranscript(context.Background(), id); err == nil {
		t.Fatal("a lost message was replaced by its preview")
	}
}

// The evidence store reads the transcript while ReadEvidence holds the writer
// lock.
func TestStreamTranscriptInsideReadEvidence(t *testing.T) {
	t.Parallel()
	tr, id := directionStream(t, 2)
	done := make(chan error, 1)
	var got string
	go func() {
		done <- tr.ReadEvidence(context.Background(), []string{id}, func(e EvidenceExchange) error {
			_, s2c, _, err := tr.StreamTranscript(context.Background(), e.ID)
			got = string(s2c)
			return err
		})
	}()
	select {
	case err := <-done:
		if err != nil || got != "#2 bytes=2\na0\n#4 bytes=2\na1\n" {
			t.Fatalf("transcript = %q, %v", got, err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("StreamTranscript waits for the lock that ReadEvidence holds")
	}
}

func TestStreamTranscriptBinaryFits(t *testing.T) {
	t.Parallel()
	// The largest message as hex, with its number, must fit, or a stream that
	// ends in one would have an empty side.
	hexLen := len("hex:") + hex.EncodedLen(maxStreamPayload)
	if n := len(fmt.Sprintf("#10000 bytes=%d\n\n", hexLen)) + hexLen; n > maxStreamTranscript {
		t.Fatalf("one message can take %d bytes of %d", n, maxStreamTranscript)
	}
}

// A truncated message keeps every recorded byte except an incomplete
// trailing UTF-8 sequence, which the size limit may have cut in two. Binary
// payloads are shown as hex and are never trimmed.
func TestStreamTranscriptOfTruncatedMessages(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		payload []byte
		want    string
	}{
		{"empty", []byte{}, "#1 bytes=0\n\n"},
		{"valid ascii", []byte("helloZ"), "#1 bytes=6\nhelloZ\n"},
		{"complete multi-byte", []byte("ok\xc3\xa9"), "#1 bytes=4\nok\xc3\xa9\n"},
		{"binary tail", []byte{0x00, 0x01, 0x02, 0x03}, "#1 bytes=12\nhex:00010203\n"},
		{"incomplete two-byte sequence", []byte("ok\xc3"), "#1 bytes=2\nok\n"},
		{"incomplete three-byte sequence", []byte("ok\xe2\x82"), "#1 bytes=2\nok\n"},
		{"incomplete four-byte sequence", []byte("ok\xf0\x9f\x98"), "#1 bytes=2\nok\n"},
		{"only an incomplete sequence", []byte("\xc3"), "#1 bytes=0\n\n"},
		{"binary with a lead byte tail", []byte{0x00, 0xc3}, "#1 bytes=8\nhex:00c3\n"},
		{"invalid tail byte", []byte("bad\xff"), "#1 bytes=12\nhex:626164ff\n"},
		{"stray continuation byte", []byte("ok\x80"), "#1 bytes=10\nhex:6f6b80\n"},
		{"surrogate prefix", []byte("ok\xed\xa0"), "#1 bytes=12\nhex:6f6beda0\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, _, _ := unitStream(t, "truncated.test")
			id := onlyExchange(t, tr)
			if _, err := tr.DB().Exec(`INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,size,payload,truncated) VALUES(?,1,1,'s2c',1,?,?,1)`, id, len(tc.payload), tc.payload); err != nil {
				t.Fatal(err)
			}
			if _, s2c, ok := transcript(t, tr, id); !ok || s2c != tc.want {
				t.Errorf("transcript = %q (%v), want %q", s2c, ok, tc.want)
			}
		})
	}
}
