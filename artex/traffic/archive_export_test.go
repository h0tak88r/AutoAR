package traffic

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestExportHostsSingleConnection(t *testing.T) {
	tr, root := openTraffic(t)
	tr.db.SetMaxOpenConns(1)
	// A nested query while the outer cursor is open would wait forever.
	timer := time.AfterFunc(10*time.Second, func() { tr.db.Close() })
	defer timer.Stop()
	if err := os.Mkdir(filepath.Join(root, "legacy"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "legacy", "request.http"), []byte("legacy request"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`
INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES
  ('z',1,'a.example','GET','/','/',200,'text/plain',0,0,'legacy'),
  ('a',1,'b.example','GET','/','/',200,'text/plain',0,0,'legacy'),
  ('b',0,'b.example','GET','/','/',200,'text/plain',0,0,''),
  ('missing',0,'other.example','GET','/','/',200,'text/plain',0,0,'');
INSERT INTO exchange_bodies(id,req_head) VALUES ('a','indexed request'), ('b','');
INSERT INTO exchange_rewrites(exchange_id,seq,phase,rule_id,outcome) VALUES
  ('z',0,'request',7,'applied'), ('z',1,'request',NULL,'applied'), ('z',2,'request',2,'applied');`); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if n, err := tr.ExportHosts([]string{"a.example", "b.example"}, dir); err != nil || n != 3 {
		t.Fatalf("ExportHosts = (%d, %v), want (3, nil)", n, err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "traffic.json"))
	if err != nil {
		t.Fatal(err)
	}
	var snapshot ArchiveSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatal(err)
	}
	got := snapshot.Exchanges
	if len(got) != 3 || got[0].ID != "b" || got[1].ID != "a" || got[2].ID != "z" {
		t.Fatalf("expected exchanges ordered by ts then id, got %+v", got)
	}
	if got[0].ReqHead != "" || got[1].ReqHead != "indexed request" || got[2].ReqHead != "legacy request" {
		t.Fatalf("unexpected body selection: %+v", got)
	}
	if !got[2].Rewritten || !slices.Equal(got[2].RewriteRuleIDs, []int64{2, 7}) {
		t.Fatalf("unexpected applied rules: %+v", got[2])
	}
	if n, err := tr.ExportHosts([]string{"other.example"}, t.TempDir()); n != 0 || !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing body: ExportHosts = (%d, %v), want (0, sql.ErrNoRows)", n, err)
	}
}

func TestExportHostsSplitsLegacyHTTPBodies(t *testing.T) {
	for _, tc := range []struct {
		name         string
		requestHead  string
		requestBody  []byte
		responseHead string
		responseBody []byte
		blankLine    string
	}{
		{
			name:         "CRLF head",
			requestHead:  "POST /upload HTTP/1.1\r\nHost: legacy.example\r\n",
			requestBody:  []byte("request body"),
			responseHead: "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n",
			responseBody: []byte("response body"),
			blankLine:    "\r\n",
		},
		{
			name:         "LF head",
			requestHead:  "POST /upload HTTP/1.1\nHost: legacy.example\n",
			requestBody:  []byte("request body"),
			responseHead: "HTTP/1.1 200 OK\nContent-Type: text/plain\n",
			responseBody: []byte("response body"),
			blankLine:    "\n",
		},
		{
			name:         "LF head with multipart body",
			requestHead:  "POST /upload HTTP/1.1\nHost: legacy.example\nContent-Type: multipart/form-data; boundary=part\n",
			requestBody:  []byte("--part\r\nContent-Disposition: form-data; name=field\r\n\r\nvalue\r\n--part--\r\n"),
			responseHead: "HTTP/1.1 200 OK\nContent-Type: multipart/mixed; boundary=part\n",
			responseBody: []byte("--part\r\nContent-Type: text/plain\r\n\r\nresponse body\r\n--part--\r\n"),
			blankLine:    "\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src, root := openTraffic(t)
			legacyDir := filepath.Join(root, "legacy")
			if err := os.Mkdir(legacyDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(legacyDir, "request.http"), append([]byte(tc.requestHead+tc.blankLine), tc.requestBody...), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(legacyDir, "response.http"), append([]byte(tc.responseHead+tc.blankLine), tc.responseBody...), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := src.db.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES('legacy',1,'legacy.example','POST','/upload','https://legacy.example/upload',200,'text/plain',?,?, 'legacy')`, len(tc.requestBody), len(tc.responseBody)); err != nil {
				t.Fatal(err)
			}

			archiveDir := t.TempDir()
			if n, err := src.ExportHosts([]string{"legacy.example"}, archiveDir); err != nil || n != 1 {
				t.Fatalf("ExportHosts = (%d, %v), want (1, nil)", n, err)
			}
			dst, _ := openTraffic(t)
			if n, err := dst.ImportArchive(archiveDir); err != nil || n != 1 {
				t.Fatalf("ImportArchive = (%d, %v), want (1, nil)", n, err)
			}
			var gotReqHead, gotRespHead string
			var gotReqBody, gotRespBody []byte
			if err := dst.db.QueryRow(`SELECT req_head,req_body,resp_head,resp_body FROM exchange_bodies WHERE id='legacy'`).
				Scan(&gotReqHead, &gotReqBody, &gotRespHead, &gotRespBody); err != nil {
				t.Fatal(err)
			}
			if gotReqHead != tc.requestHead || !slices.Equal(gotReqBody, tc.requestBody) ||
				gotRespHead != tc.responseHead || !slices.Equal(gotRespBody, tc.responseBody) {
				t.Errorf("imported legacy HTTP = req head %q body %q; resp head %q body %q", gotReqHead, gotReqBody, gotRespHead, gotRespBody)
			}
			gotReq, gotResp, err := dst.Get("legacy")
			if err != nil {
				t.Fatal(err)
			}
			wantReq := tc.requestHead + "\n" + string(tc.requestBody)
			wantResp := tc.responseHead + "\n" + string(tc.responseBody)
			if gotReq != wantReq || gotResp != wantResp {
				t.Fatalf("Get = req %q, resp %q; want req %q, resp %q", gotReq, gotResp, wantReq, wantResp)
			}
		})
	}
}

func BenchmarkExportHosts(b *testing.B) {
	for _, bodySize := range []int{128, 16 << 10} {
		b.Run(fmt.Sprintf("%dB", bodySize), func(b *testing.B) {
			tr, err := Open(b.TempDir(), "127.0.0.1:0")
			if err != nil {
				b.Fatal(err)
			}
			defer tr.Close()
			const count = 512
			hosts := []string{"a.example", "b.example"}
			if _, err := tr.db.Exec(`WITH RECURSIVE seq(i) AS (
  VALUES(1) UNION ALL SELECT i+1 FROM seq WHERE i<?
)
INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
SELECT 'ex-'||i, i/8, CASE i%2 WHEN 0 THEN ? ELSE ? END, 'GET','/','/',200,'text/plain',0,?,''
FROM seq`, count, hosts[0], hosts[1], bodySize); err != nil {
				b.Fatal(err)
			}
			if _, err := tr.db.Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,resp_body)
SELECT id, 'GET / HTTP/1.1', 'HTTP/1.1 200 OK', zeroblob(resp_len) FROM exchanges`); err != nil {
				b.Fatal(err)
			}
			if _, err := tr.db.Exec(`INSERT INTO exchange_rewrites(exchange_id,seq,phase,rule_id,outcome)
SELECT id,0,'request',7,'applied' FROM exchanges WHERE rowid%4=0`); err != nil {
				b.Fatal(err)
			}
			dir := b.TempDir()
			b.ReportAllocs()
			for b.Loop() {
				if n, err := tr.ExportHosts(hosts, dir); err != nil || n != count {
					b.Fatalf("ExportHosts = (%d, %v), want (%d, nil)", n, err, count)
				}
			}
		})
	}
}

func TestSplitLegacyArchiveHTTPWithoutBlankLine(t *testing.T) {
	for _, raw := range []string{"", "legacy request", "GET / HTTP/1.1\nHost: legacy.example\n"} {
		head, body := splitLegacyArchiveHTTP([]byte(raw))
		if head != raw || body != nil {
			t.Errorf("splitLegacyArchiveHTTP(%q) = (%q, %q), want (%q, nil)", raw, head, body, raw)
		}
	}
}
