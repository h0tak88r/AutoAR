package traffic

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func readTrafficArchive(t *testing.T, dir string) (string, ArchiveSnapshot) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "traffic.json"))
	if err != nil {
		t.Fatal(err)
	}
	var snapshot ArchiveSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatal(err)
	}
	return string(raw), snapshot
}

// Archiving a task exports the traffic of its hosts and then deletes it from the
// live store. The recorded messages of a WebSocket or SSE exchange must come
// back with the exchange, large payloads and the limit marker included.
func TestArchiveRoundTripKeepsStreamMessages(t *testing.T) {
	const host = "stream.example.com"
	tr, _ := openTraffic(t)
	tr.record(newFlow(host, "GET", "/events", nil, nil, withRespType("text/event-stream")))
	id := onlyExchangeID(t, tr)
	big := strings.Repeat("B", maxStreamInline+1) // goes to the blob store
	st := &streamState{id: id}
	tr.persistStream(st, []streamRow{
		{ts: 1, direction: "s2c", event: "delta", eventID: "e1", retry: 3, size: 5, payload: []byte("hello"), ctype: "text/plain"},
		{ts: 2, direction: "s2c", size: len(big), payload: []byte(big), truncated: true, ctype: "text/plain"},
		{ts: 3, direction: "c2s", kind: 2, size: 3, payload: []byte{0xff, 0x00, 0xfe}},
		{ts: 4, direction: "c2s", kind: 1, size: 0},
		// A server can send names that are not UTF-8.
		{ts: 5, direction: "s2c", event: "a\xffb", eventID: "\xfe\x01", size: 1, payload: []byte("x"), ctype: "text/plain"},
	})
	if _, err := tr.DB().Exec(`INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,size,payload) VALUES(?,99,5,'meta',0,2,?)`, id, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	dump := func() []string {
		t.Helper()
		rows, err := tr.DB().Query(`SELECT json_array(seq,ts,direction,kind,typeof(event),hex(event),typeof(event_id),hex(event_id),retry,size,typeof(payload),hex(payload),payload_blob,truncated,
 EXISTS(SELECT 1 FROM blob_refs r WHERE r.hash=payload_blob AND r.exchange_id=m.exchange_id)) FROM stream_messages m WHERE exchange_id=? ORDER BY seq`, id)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var row string
			if err := rows.Scan(&row); err != nil {
				t.Fatal(err)
			}
			out = append(out, row)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	rowsBefore := dump()
	if len(rowsBefore) != 6 {
		t.Fatalf("recorded %d rows, want 6", len(rowsBefore))
	}
	_, before, ok, err := tr.StreamTranscript(context.Background(), id)
	if err != nil || !ok {
		t.Fatalf("transcript before archiving: ok=%v err=%v", ok, err)
	}

	dir := filepath.Join(t.TempDir(), "traffic")
	if n, err := tr.ExportHosts([]string{host}, dir); err != nil || n != 1 {
		t.Fatalf("ExportHosts = %d, %v", n, err)
	}
	raw, snapshot := readTrafficArchive(t, dir)
	if snapshot.Version != archiveVersionV3 {
		t.Fatalf("version = %d, want %d", snapshot.Version, archiveVersionV3)
	}
	stage, err := tr.StageDeleteHostsExactForArchive([]string{host}, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := stage.Commit(); err != nil {
		t.Fatal(err)
	}
	if left := dump(); len(left) != 0 {
		t.Fatalf("archiving left %d messages behind", len(left))
	}
	// The second import finds the exchange and must not add its messages again.
	for i, want := range []int64{1, 0} {
		if n, err := tr.ImportArchive(dir); err != nil || n != want {
			t.Fatalf("import %d = %d, %v; want %d", i+1, n, err, want)
		}
	}

	if got := dump(); !reflect.DeepEqual(got, rowsBefore) {
		t.Fatalf("rows after restore:\n%.600q\nwant:\n%.600q", got, rowsBefore)
	}
	_, after, ok, err := tr.StreamTranscript(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || string(after) != string(before) {
		t.Fatalf("transcript after restore has %d bytes (found: %v), want the %d recorded", len(after), ok, len(before))
	}
	again := filepath.Join(t.TempDir(), "traffic")
	if _, err := tr.ExportHosts([]string{host}, again); err != nil {
		t.Fatal(err)
	}
	if second, _ := readTrafficArchive(t, again); second != raw {
		t.Fatal("exporting the restored exchange gives another traffic.json")
	}
}

// Without stream messages the archive stays at version 2, which older builds read.
func TestArchiveWithoutStreamMessagesStaysVersion2(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.record(newFlow("plain.example.com", "GET", "/", nil, nil))
	dir := filepath.Join(t.TempDir(), "traffic")
	if _, err := tr.ExportHosts([]string{"plain.example.com"}, dir); err != nil {
		t.Fatal(err)
	}
	raw, snapshot := readTrafficArchive(t, dir)
	if snapshot.Version != archiveVersionV2 || strings.Contains(raw, "stream_messages") {
		t.Fatalf("version = %d, want %d without stream_messages: %s", snapshot.Version, archiveVersionV2, raw)
	}
}

// A lost blob of one stream message must not keep a task from being archived.
// The message goes into the archive marked as truncated, a text with its preview
// and a binary message empty.
func TestArchiveKeepsPreviewOfLostStreamPayload(t *testing.T) {
	for name, damage := range map[string]func(string) error{
		"missing": os.Remove,
		"damaged": func(path string) error { return os.WriteFile(path, nil, 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			const host = "stream.example.com"
			tr, _ := openTraffic(t)
			tr.record(newFlow(host, "GET", "/events", nil, nil, withRespType("text/event-stream")))
			id := onlyExchangeID(t, tr)
			lost, kept := strings.Repeat("L", maxStreamInline+1), strings.Repeat("K", maxStreamInline+1)
			binary := bytes.Repeat([]byte{0xff, 0x00}, maxStreamInline)
			tr.persistStream(&streamState{id: id}, []streamRow{
				{ts: 1, direction: "s2c", size: len(lost), payload: []byte(lost), ctype: "text/plain"},
				{ts: 2, direction: "s2c", size: len(kept), payload: []byte(kept), ctype: "text/plain"},
				{ts: 3, direction: "s2c", kind: wsBinary, size: len(binary), payload: binary, ctype: "application/octet-stream"},
			})
			for _, ts := range []int{1, 3} {
				var hash string
				if err := tr.DB().QueryRow(`SELECT payload_blob FROM stream_messages WHERE exchange_id=? AND ts=?`, id, ts).Scan(&hash); err != nil {
					t.Fatal(err)
				}
				path, err := tr.blobPath(hash)
				if err != nil {
					t.Fatal(err)
				}
				if err := damage(path); err != nil {
					t.Fatal(err)
				}
			}

			dir := filepath.Join(t.TempDir(), "traffic")
			if n, err := tr.ExportHosts([]string{host}, dir); err != nil || n != 1 {
				t.Fatalf("ExportHosts = %d, %v", n, err)
			}
			restored, _ := openTraffic(t)
			if n, err := restored.ImportArchive(dir); err != nil || n != 1 {
				t.Fatalf("ImportArchive = %d, %v", n, err)
			}
			for ts, want := range map[int]struct{ blob, truncated, preview bool }{
				1: {false, true, true}, 2: {true, false, true}, 3: {false, true, false},
			} {
				var blob, truncated, preview bool
				if err := restored.DB().QueryRow(`SELECT payload_blob IS NOT NULL,truncated,length(payload)>0 FROM stream_messages WHERE exchange_id=? AND ts=?`, id, ts).Scan(&blob, &truncated, &preview); err != nil {
					t.Fatal(err)
				}
				if blob != want.blob || truncated != want.truncated || preview != want.preview {
					t.Errorf("message %d: blob=%v truncated=%v preview=%v, want %+v", ts, blob, truncated, preview, want)
				}
			}
		})
	}
}

// A damaged local file under the hash of an archived payload is replaced by the
// checked copy from the archive.
func TestImportArchiveReplacesDamagedBlob(t *testing.T) {
	const host = "stream.example.com"
	tr, _ := openTraffic(t)
	tr.record(newFlow(host, "GET", "/events", nil, nil, withRespType("text/event-stream")))
	id := onlyExchangeID(t, tr)
	payload := strings.Repeat("P", maxStreamInline+1)
	tr.persistStream(&streamState{id: id}, []streamRow{
		{ts: 1, direction: "s2c", size: len(payload), payload: []byte(payload), ctype: "text/plain"},
	})
	dir := filepath.Join(t.TempDir(), "traffic")
	if n, err := tr.ExportHosts([]string{host}, dir); err != nil || n != 1 {
		t.Fatalf("ExportHosts = %d, %v", n, err)
	}
	_, snapshot := readTrafficArchive(t, dir)
	if len(snapshot.Blobs) != 1 {
		t.Fatalf("archived blobs = %v, want one", snapshot.Blobs)
	}
	hash := snapshot.Blobs[0]

	for name, local := range map[string]string{
		"same length": strings.Repeat("X", len(payload)),
		"empty":       "",
		"intact":      payload,
	} {
		t.Run(name, func(t *testing.T) {
			restored, _ := openTraffic(t)
			path := filepath.Join(restored.dir, "_blobs", "sha256", hash[:2], hash+".bin")
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(local), 0o600); err != nil {
				t.Fatal(err)
			}
			old := time.Unix(1_000_000_000, 0)
			if err := os.Chtimes(path, old, old); err != nil {
				t.Fatal(err)
			}
			if n, err := restored.ImportArchive(dir); err != nil || n != 1 {
				t.Fatalf("ImportArchive = %d, %v", n, err)
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != payload {
				t.Fatalf("blob after the import: %d bytes, %v, want the archived payload", len(got), err)
			}
			// Any write changes the old time, also one with the same bytes.
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if kept := info.ModTime().Equal(old); kept != (local == payload) {
				t.Errorf("local file kept = %v, want %v", kept, local == payload)
			}
		})
	}
}

// A message that refers to a blob the archive does not list would leave a
// transcript that nobody can read. The import refuses the whole archive before it
// writes anything, and a complete archive can still be imported afterwards.
func TestImportArchiveRefusesUnlistedStreamBlob(t *testing.T) {
	src, _ := openTraffic(t)
	// The exchange with the broken message is the last one, so an import that
	// checks too late has already written the first one and its blob.
	hosts := []string{"first.example.com", "last.example.com"}
	first, last := strings.Repeat("F", maxStreamInline+1), strings.Repeat("L", maxStreamInline+1)
	for i, payload := range []string{first, last} {
		src.record(newFlow(hosts[i], "GET", "/events", nil, nil, withRespType("text/event-stream")))
		var id string
		if err := src.DB().QueryRow(`SELECT id FROM exchanges WHERE host=?`, hosts[i]).Scan(&id); err != nil {
			t.Fatal(err)
		}
		if _, err := src.DB().Exec(`UPDATE exchanges SET ts=? WHERE id=?`, i+1, id); err != nil {
			t.Fatal(err)
		}
		src.persistStream(&streamState{id: id}, []streamRow{
			{ts: 1, direction: "s2c", size: 5, payload: []byte("hello"), ctype: "text/plain"},
			{ts: 2, direction: "s2c", size: len(payload), payload: []byte(payload), ctype: "text/plain"},
		})
	}
	good := filepath.Join(t.TempDir(), "traffic")
	if n, err := src.ExportHosts(hosts, good); err != nil || n != 2 {
		t.Fatalf("ExportHosts = %d, %v", n, err)
	}
	firstHash, lastHash := archiveTestHash([]byte(first)), archiveTestHash([]byte(last))

	refer := func(hash string) func(*ArchiveSnapshot) {
		return func(s *ArchiveSnapshot) { s.Exchanges[1].StreamMessages[1].PayloadBlob = hash }
	}
	unlist := func(s *ArchiveSnapshot) { s.Blobs = []string{firstHash} }
	for _, tc := range []struct {
		name   string
		breaks func(*ArchiveSnapshot)
		local  func(*testing.T, *Traffic)
		want   string // "" means the error about the unlisted blob
	}{
		{name: "blob missing from the list", breaks: unlist},
		{name: "empty list", breaks: func(s *ArchiveSnapshot) { s.Blobs = nil }},
		{name: "unknown hash", breaks: refer(archiveTestHash([]byte("other")))},
		{name: "short hash", breaks: refer(lastHash[:10])},
		{name: "upper case hash", breaks: refer(strings.ToUpper(lastHash))},
		{name: "path", breaks: refer("../../" + lastHash)},
		{name: "listed path", want: "invalid archived traffic blob", breaks: func(s *ArchiveSnapshot) {
			refer("../../x")(s)
			s.Blobs = append(s.Blobs, "../../x")
		}},
		{name: "blob only in the local store", breaks: unlist, local: func(t *testing.T, tr *Traffic) {
			if stored := tr.spillAt([]byte(last), "text/plain", maxStreamInline); stored.hash != lastHash {
				t.Fatalf("local blob = %q, want %q", stored.hash, lastHash)
			}
		}},
		{name: "damaged local copy of a listed blob", breaks: unlist, local: func(t *testing.T, tr *Traffic) {
			stored := tr.spillAt([]byte(first), "text/plain", maxStreamInline)
			if stored.hash != firstHash {
				t.Fatalf("local blob = %q, want %q", stored.hash, firstHash)
			}
			path, err := tr.blobPath(firstHash)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("damaged"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "exchange already in the local store", breaks: unlist, local: func(t *testing.T, tr *Traffic) {
			dir := filepath.Join(t.TempDir(), "traffic")
			if _, err := src.ExportHosts(hosts[1:], dir); err != nil {
				t.Fatal(err)
			}
			if n, err := tr.ImportArchive(dir); err != nil || n != 1 {
				t.Fatalf("ImportArchive = %d, %v", n, err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, store := openTraffic(t)
			tr.spillAt([]byte(strings.Repeat("U", maxStreamInline+1)), "text/plain", maxStreamInline)
			if tc.local != nil {
				tc.local(t, tr)
			}
			state := func() []string {
				t.Helper()
				files, err := filepath.Glob(filepath.Join(store, "_blobs", "sha256", "*", "*"))
				if err != nil {
					t.Fatal(err)
				}
				for i, name := range files {
					data, err := os.ReadFile(name)
					if err != nil {
						t.Fatal(err)
					}
					files[i] += " " + archiveTestHash(data)
				}
				for _, table := range []string{"exchanges", "exchange_bodies", "stream_messages", "blob_refs"} {
					var n int
					if err := tr.DB().QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil {
						t.Fatal(err)
					}
					files = append(files, fmt.Sprint(table, " ", n))
				}
				return files
			}
			before := state()

			broken := filepath.Join(t.TempDir(), "traffic")
			if err := os.CopyFS(broken, os.DirFS(good)); err != nil {
				t.Fatal(err)
			}
			_, snapshot := readTrafficArchive(t, broken)
			tc.breaks(&snapshot)
			if err := os.WriteFile(filepath.Join(broken, "traffic.json"), []byte(mustJSON(t, snapshot)), 0o600); err != nil {
				t.Fatal(err)
			}
			want := tc.want
			if want == "" {
				want = "which the archive does not list"
			}
			if n, err := tr.ImportArchive(broken); n != 0 || err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("importing the broken archive = %d, %v, want 0 and an error with %q", n, err, want)
			}
			if after := state(); !reflect.DeepEqual(after, before) {
				t.Errorf("store after the refused import:\n%q\nwant:\n%q", after, before)
			}

			if _, err := tr.ImportArchive(good); err != nil {
				t.Fatalf("importing the complete archive: %v", err)
			}
			for i, payload := range []string{first, last} {
				_, s2c, ok, err := tr.StreamTranscript(context.Background(), snapshot.Exchanges[i].ID)
				if err != nil || !ok || !strings.Contains(string(s2c), payload) {
					t.Errorf("transcript of %s: %d bytes, found=%v, %v", hosts[i], len(s2c), ok, err)
				}
			}
		})
	}
}

// Every blob that an exported message refers to is in the blob list, so the
// import never refuses an archive that ExportHosts wrote.
func TestExportedStreamBlobsAreAlwaysListed(t *testing.T) {
	const host = "stream.example.com"
	tr, _ := openTraffic(t)
	body := strings.Repeat("S", maxInlineBody+1)
	tr.record(newFlow(host, "GET", "/events", nil, []byte(body), withRespType("text/event-stream")))
	id := onlyExchangeID(t, tr)
	twice, lost := strings.Repeat("T", maxStreamInline+1), strings.Repeat("L", maxStreamInline+1)
	var rows []streamRow
	for i, payload := range []string{
		"inline",
		strings.Repeat("C", maxStreamPayload+1), // cut at the recording limit
		twice, twice,
		body, // one blob for the message and the response body
		lost, lost,
	} {
		rows = append(rows, streamRow{ts: int64(i + 1), direction: "s2c", size: len(payload), payload: []byte(payload), ctype: "text/plain"})
	}
	tr.persistStream(&streamState{id: id}, rows)
	path, err := tr.blobPath(archiveTestHash([]byte(lost)))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	dir := filepath.Join(t.TempDir(), "traffic")
	if n, err := tr.ExportHosts([]string{host}, dir); err != nil || n != 1 {
		t.Fatalf("ExportHosts = %d, %v", n, err)
	}
	_, snapshot := readTrafficArchive(t, dir)
	var refers []bool
	for _, m := range snapshot.Exchanges[0].StreamMessages {
		refers = append(refers, m.PayloadBlob != "")
	}
	if want := []bool{false, true, true, true, true, false, false}; !reflect.DeepEqual(refers, want) || len(snapshot.Blobs) != 3 {
		t.Fatalf("messages with a blob = %v and %d blobs, want %v and 3", refers, len(snapshot.Blobs), want)
	}
	restored, _ := openTraffic(t)
	if n, err := restored.ImportArchive(dir); err != nil || n != 1 {
		t.Fatalf("ImportArchive = %d, %v", n, err)
	}
	if _, s2c, ok, err := restored.StreamTranscript(context.Background(), id); err != nil || !ok || len(s2c) == 0 {
		t.Fatalf("transcript after the import: %d bytes, found=%v, %v", len(s2c), ok, err)
	}
}
