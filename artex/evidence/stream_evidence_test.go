package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

const (
	wsRespHead  = "HTTP/1.1 101 Switching Protocols\n"
	sseRespHead = "HTTP 200\nContent-Type: text/event-stream\n"
)

type streamFrame struct {
	direction string
	kind      int
	event     string
	payload   string
	blob      string
}

// seedStream writes a stream exchange as the recorder leaves it: no response
// body, resp_len 0 while it is open and the received bytes once it has ended.
func seedStream(t *testing.T, s *Store, taskID int64, id, contentType, respHead, reqBody string, ended bool, frames ...streamFrame) {
	t.Helper()
	task, status := "", 200
	if taskID > 0 {
		task = fmt.Sprint(taskID)
	}
	if contentType == "websocket" {
		status = 101
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.Traffic.DB().Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id) VALUES(?,1700000000,'fixture.local','GET','/live','https://fixture.local/live',?,?,?,0,'',?)`,
		id, status, contentType, len(reqBody), task)
	exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body,resp_blob) VALUES(?,'GET /live HTTP/1.1',?,?,NULL,NULL)`, id, []byte(reqBody), respHead)
	addFrames(t, s, id, 1, frames...)
	if ended {
		sent, received := len(reqBody), 0
		for _, f := range frames {
			switch f.direction {
			case "c2s":
				sent += len(f.payload)
			case "s2c":
				received += len(f.payload)
			}
		}
		exec(`UPDATE exchanges SET req_len=?, resp_len=? WHERE id=?`, sent, received, id)
	}
}

func addFrames(t *testing.T, s *Store, id string, seq int, frames ...streamFrame) {
	t.Helper()
	for i, f := range frames {
		var blob any
		if f.blob != "" {
			blob = f.blob
		}
		if _, err := s.Traffic.DB().Exec(`INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,event,size,payload,payload_blob) VALUES(?,?,1700000000,?,?,?,?,?,?)`,
			id, seq+i, f.direction, f.kind, f.event, len(f.payload), []byte(f.payload), blob); err != nil {
			t.Fatal(err)
		}
	}
}

func bodyOf(t *testing.T, s *Store, snap db.TrafficEvidenceSnapshot, side string) string {
	t.Helper()
	f, _, err := s.OpenBody(snap, side)
	if err != nil {
		t.Fatalf("open %s: %v", side, err)
	}
	defer f.Close()
	raw, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// captureStore is a store without PostgreSQL: prepare and OpenBody need none.
func captureStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	tr, err := traffic.Open(filepath.Join(dir, "traffic"), ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	return New(nil, tr, filepath.Join(dir, "evidence"))
}

func prepareOne(t *testing.T, s *Store, id string) (db.TrafficEvidenceSnapshot, error) {
	t.Helper()
	out, err := s.prepare(context.Background(), 0, []db.TrafficRef{{TrafficID: id, Role: "proof"}}, true)
	if err != nil {
		return db.TrafficEvidenceSnapshot{}, err
	}
	if len(out) != 1 {
		t.Fatalf("prepared %d snapshots, want 1", len(out))
	}
	return out[0].Snapshot, nil
}

// A stream that has ended has a recorded length and no stored body. Its
// messages are the body of the snapshot.
func TestFinishedStreamsBindWithTheirMessages(t *testing.T) {
	s, in, dir := evidenceFixture(t)
	s.Traffic.Close()
	tr, proxyURL := startRewriteProxy(t, filepath.Join(dir, "live"))
	s.Traffic = tr
	firstRead := make(chan struct{})
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: ready\n\n")
		w.(http.Flusher).Flush()
		// The proxy reports no end for a stream that it reads in one go.
		<-firstRead
		_, _ = io.WriteString(w, "event: account\ndata: {\"iban\":\"local-1\"}\n\n")
	}))
	t.Cleanup(target.Close)
	pu, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	resp, err := client.Post(target.URL+"/events", "application/json", strings.NewReader(`{"ask":1}`))
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.ReadFull(resp.Body, make([]byte, len("data: ready\n\n")))
	close(firstRead)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	var sse string
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if err := tr.DB().QueryRow(`SELECT id FROM exchanges WHERE resp_len>0`).Scan(&sse); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("the stream was not recorded: %v", err)
		}
	}
	if _, err := tr.DB().Exec(`UPDATE exchanges SET task_id=?`, in.TaskID); err != nil {
		t.Fatal(err)
	}
	seedStream(t, s, in.TaskID, "ws", "websocket", wsRespHead, "", true,
		streamFrame{direction: "c2s", kind: 1, payload: `{"id":7}`}, streamFrame{direction: "s2c", kind: 1, payload: `{"owner":"bob"}`})

	rec, err := s.Record(context.Background(), in, []db.TrafficRef{{TrafficID: sse, Role: "proof"}, {TrafficID: "ws", Role: "verification"}})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []struct{ req, resp string }{
		{`{"ask":1}`, "#1 bytes=5\nready\n#2 bytes=18 account\n{\"iban\":\"local-1\"}\n"},
		{"#1 bytes=8\n{\"id\":7}\n", "#2 bytes=15\n{\"owner\":\"bob\"}\n"},
	} {
		snap := rec.Traffic.Bindings[i].Snapshot
		if got := bodyOf(t, s, snap, "response"); got != want.resp || snap.RespLen != int64(len(want.resp)) {
			t.Errorf("binding %d response = %q (%d bytes), want %q", i, got, snap.RespLen, want.resp)
		}
		if got := bodyOf(t, s, snap, "request"); got != want.req || snap.ReqLen != int64(len(want.req)) {
			t.Errorf("binding %d request = %q (%d bytes), want %q", i, got, snap.ReqLen, want.req)
		}
	}
}

// An open stream is bound with the messages it has so far. Bound again, it
// gives the same snapshot until a message arrives and a new one afterwards,
// and the first snapshot stays as it was.
func TestOpenStreamBindsWhatItHoldsSoFar(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := context.Background()
	seedStream(t, s, in.TaskID, "open", "websocket", wsRespHead, "", false, streamFrame{direction: "s2c", kind: 1, payload: "first"})
	refs := []db.TrafficRef{{TrafficID: "open", Role: "proof"}}
	rec, err := s.Record(ctx, in, refs)
	if err != nil {
		t.Fatal(err)
	}
	same, err := s.Bind(ctx, rec.FindingID, refs)
	if err != nil || len(same.Bindings) != 1 {
		t.Fatalf("bound again without a new message: %+v, %v, want one binding", same, err)
	}
	addFrames(t, s, "open", 2, streamFrame{direction: "s2c", kind: 1, payload: "second"})
	grown, err := s.Bind(ctx, rec.FindingID, refs)
	if err != nil || len(grown.Bindings) != 2 {
		t.Fatalf("bound again after a message: %+v, %v, want two bindings", grown, err)
	}
	for i, want := range []string{"#1 bytes=5\nfirst\n", "#1 bytes=5\nfirst\n#2 bytes=6\nsecond\n"} {
		if got := bodyOf(t, s, grown.Bindings[i].Snapshot, "response"); got != want {
			t.Errorf("binding %d = %q, want %q", i, got, want)
		}
	}
}

// The recorded response head is kept as it is, whatever it declares: the
// messages were read as text from the wire.
func TestStreamSnapshotKeepsTheRecordedHead(t *testing.T) {
	t.Parallel()
	s := captureStore(t)
	head := sseRespHead + "Content-Encoding: none\n"
	seedStream(t, s, 0, "sse", "text/event-stream", head, "", true, streamFrame{direction: "s2c", event: "message", payload: "plain text"})
	snap, err := prepareOne(t, s, "sse")
	if err != nil {
		t.Fatal(err)
	}
	if got := bodyOf(t, s, snap, "response"); got != "#1 bytes=10\nplain text\n" || snap.RespHead != head {
		t.Fatalf("response %q with head %q", got, snap.RespHead)
	}
}

func TestStreamWithALostMessageBlobIsNotBound(t *testing.T) {
	t.Parallel()
	s := captureStore(t)
	sum := sha256.Sum256([]byte("whole message"))
	hash := hex.EncodeToString(sum[:])
	seedStream(t, s, 0, "ws", "websocket", wsRespHead, "", true, streamFrame{direction: "s2c", kind: 1, payload: "whole", blob: hash})
	seedStream(t, s, 0, "open", "websocket", wsRespHead, "", false, streamFrame{direction: "s2c", kind: 1, payload: "whole", blob: hash})
	for _, id := range []string{"ws", "open"} {
		if snap, err := prepareOne(t, s, id); err == nil {
			t.Fatalf("stream %q whose message is lost was bound with %d bytes", id, snap.RespLen)
		}
	}
	path := filepath.Join(filepath.Dir(s.Dir), "traffic", "_blobs", "sha256", hash[:2], hash+".bin")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("whole message"), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := prepareOne(t, s, "ws")
	if err != nil {
		t.Fatal(err)
	}
	if got := bodyOf(t, s, snap, "response"); got != "#1 bytes=13\nwhole message\n" {
		t.Fatalf("response = %q, want the whole message", got)
	}
}

// Exchanges without messages keep their snapshots, so a finding bound before
// and bound again holds one binding. The ids are those of the code before
// messages were part of snapshots.
func TestSnapshotsWithoutMessagesAreUnchanged(t *testing.T) {
	t.Parallel()
	s := captureStore(t)
	seedExchange(t, s, 0, "http", []byte("ordinary body"), false)
	if _, err := s.Traffic.DB().Exec(`UPDATE exchanges SET ts=1700000000 WHERE id='http'`); err != nil {
		t.Fatal(err)
	}
	// Opened, nothing received yet; and an event stream that was recorded as a
	// plain response, with its body.
	seedStream(t, s, 0, "silent", "websocket", wsRespHead, "", false)
	seedStream(t, s, 0, "whole", "text/event-stream", sseRespHead, `{"ask":1}`, false)
	if _, err := s.Traffic.DB().Exec(`UPDATE exchange_bodies SET resp_body=? WHERE id='whole'`, []byte("data: x\n\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Traffic.DB().Exec(`UPDATE exchanges SET resp_len=9 WHERE id='whole'`); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{
		"http":   "7a93180c5443cbd0ea9eb9f2a018b4bc8c631f6fd32300429495c120612901b1",
		"silent": "873508adb842e4e8d397988ba91fc4ffa5337b00fd3bd6b6842f6d28f04047e5",
		"whole":  "bfef57a8dfca60608db79bc7abc4bcd2500c1f7dd9a22747293c5a26902d4b41",
	} {
		snap, err := prepareOne(t, s, id)
		if err != nil {
			t.Fatal(err)
		}
		if snap.ID != want {
			t.Errorf("%s: snapshot id %s, want %s", id, snap.ID, want)
		}
	}
	// A stream whose messages are gone has a length and no body: refused.
	seedStream(t, s, 0, "lost", "websocket", wsRespHead, "", false)
	if _, err := s.Traffic.DB().Exec(`UPDATE exchanges SET resp_len=5 WHERE id='lost'`); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareOne(t, s, "lost"); err == nil || !strings.Contains(err.Error(), "incomplete body") {
		t.Fatalf("stream without its messages = %v, want the incomplete body error", err)
	}
}
