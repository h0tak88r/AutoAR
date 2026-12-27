package traffic

import "testing"

func TestDeleteClearsPendingFTS(t *testing.T) {
	t.Run("delete all", func(t *testing.T) {
		tr, _ := openTraffic(t)
		if tr.ftsq == nil {
			t.Skip("no full-text index in this build")
		}
		// Keep newly recorded entries in ex_fts_pending as a backlog.
		tr.ftsq.close()
		tr.record(newFlow("delete-all.example", "GET", "/secret", nil, []byte("DELETED_ALL_MARKER_4242")))
		if _, _, err := tr.DeleteAll(); err != nil {
			t.Fatal(err)
		}
		var pending int
		if err := tr.db.QueryRow(`SELECT count(*) FROM ex_fts_pending`).Scan(&pending); err != nil {
			t.Fatal(err)
		}
		if pending != 0 {
			t.Fatalf("ex_fts_pending rows after DeleteAll = %d, want 0", pending)
		}
	})

	t.Run("delete host", func(t *testing.T) {
		tr, _ := openTraffic(t)
		if tr.ftsq == nil {
			t.Skip("no full-text index in this build")
		}
		tr.ftsq.close()
		tr.record(newFlow("drop.example", "GET", "/secret", nil, []byte("HOST_DROP_MARKER_999")))
		tr.record(newFlow("keep.example", "GET", "/ok", nil, []byte("HOST_KEEP_MARKER_111")))
		if _, err := tr.DeleteHost("drop.example"); err != nil {
			t.Fatal(err)
		}
		var dropped, kept int
		if err := tr.db.QueryRow(`SELECT count(*) FROM ex_fts_pending WHERE content LIKE '%HOST_DROP_MARKER_999%'`).Scan(&dropped); err != nil {
			t.Fatal(err)
		}
		if err := tr.db.QueryRow(`SELECT count(*) FROM ex_fts_pending WHERE content LIKE '%HOST_KEEP_MARKER_111%'`).Scan(&kept); err != nil {
			t.Fatal(err)
		}
		if dropped != 0 || kept != 1 {
			t.Fatalf("pending dropped=%d kept=%d, want 0 and 1", dropped, kept)
		}
	})
}
