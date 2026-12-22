package traffic

import "testing"

// A stream still open when retention deletes its exchange must not write rows
// or blob references for the deleted id.
func TestPersistStreamDropsDeletedExchange(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.record(newFlow("stream.example.com", "GET", "/", nil, []byte("ok"), withRespType("text/plain")))
	id := onlyExchangeID(t, tr)
	st := &streamState{id: id}
	row := streamRow{ts: 1, direction: "s2c", kind: 1, size: 5, payload: []byte("hello"), ctype: "text/plain"}
	tr.persistStream(st, []streamRow{row})
	var n int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM stream_messages WHERE exchange_id=?`, id).Scan(&n); err != nil || n != 1 {
		t.Fatalf("stream rows = %d (%v), want 1", n, err)
	}
	if _, err := tr.DeleteHost("stream.example.com"); err != nil {
		t.Fatal(err)
	}
	tr.persistStream(st, []streamRow{row})
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM stream_messages WHERE exchange_id=?`, id).Scan(&n); err != nil || n != 0 {
		t.Fatalf("stream rows after deletion = %d (%v), want 0", n, err)
	}
}
