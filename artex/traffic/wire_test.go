package traffic

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecordWireExchangeStoresRawExchangeAndObserver(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	var observed []Observed
	tr.SetObserver(func(o Observed) { observed = append(observed, o) })

	reqHead := "POST /api/items/7?x=1 HTTP/1.1\r\nHost: app.example:8080\r\nContent-Length: 4\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nX-Case: Keep\r\n\r\n"
	respHead := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Dup: a\r\nx-dup: b\r\nContent-Length: 2\r\n\r\n"
	id, err := tr.RecordWireExchange(WireExchange{
		TaskID:       "42",
		Method:       "POST",
		URL:          "http://app.example:8080/api/items/7?x=1",
		RequestHead:  []byte(reqHead),
		RequestBody:  []byte("data"),
		ResponseHead: []byte(respHead),
		ResponseBody: []byte("ok"),
		DurationMS:   17,
	})
	if err != nil {
		t.Fatal(err)
	}
	if id == "" {
		t.Fatal("empty exchange id")
	}
	var taskID, method, host, urlTemplate, gotReqHead, gotRespHead string
	var status, duration int
	if err := tr.DB().QueryRow(`SELECT task_id, method, host, url_template, status, duration_ms FROM exchanges WHERE id=?`, id).
		Scan(&taskID, &method, &host, &urlTemplate, &status, &duration); err != nil {
		t.Fatal(err)
	}
	if taskID != "42" || method != "POST" || host != "app.example" || urlTemplate != "/api/items/{id}" || status != 200 || duration != 17 {
		t.Fatalf("row = task=%q method=%q host=%q template=%q status=%d duration=%d", taskID, method, host, urlTemplate, status, duration)
	}
	if err := tr.DB().QueryRow(`SELECT req_head, resp_head FROM exchange_bodies WHERE id=?`, id).Scan(&gotReqHead, &gotRespHead); err != nil {
		t.Fatal(err)
	}
	if gotReqHead != reqHead || gotRespHead != respHead {
		t.Fatalf("raw heads changed:\nreq=%q\nresp=%q", gotReqHead, gotRespHead)
	}
	if len(observed) != 1 || observed[0].ID != id || observed[0].TaskID != "42" || observed[0].Status != 200 || string(observed[0].RespBody) != "ok" {
		t.Fatalf("observer = %+v", observed)
	}
	if req, resp, err := tr.Get(id); err != nil || !strings.Contains(req, "Content-Length: 4") || !strings.Contains(req, "Content-Length: 5") || !strings.Contains(resp, "X-Dup: a") || !strings.Contains(resp, "x-dup: b") {
		t.Fatalf("Get raw exchange: req=%q resp=%q err=%v", req, resp, err)
	}
}

func TestRecordWireExchangeStoresAmbiguousFraming(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	head := "POST /ambiguous HTTP/1.1\r\nHost: app.example\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n"
	id, err := tr.RecordWireExchange(WireExchange{
		TaskID:       "9",
		URL:          "http://app.example/ambiguous",
		RequestHead:  []byte(head),
		RequestBody:  []byte("abc"),
		ResponseHead: []byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := tr.Get(id); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.RecordWireExchange(WireExchange{URL: "not a url"}); err == nil {
		t.Fatal("invalid URL accepted")
	}
}

func TestRecordWireExchangeRefusesBlobFailure(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	// Make the blob parent path a regular file so creating the blob directory fails.
	blobRoot := strings.TrimSuffix(tr.dir, "/") + "/_blobs"
	if err := os.RemoveAll(blobRoot); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blobRoot, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := strings.Repeat("x", maxInlineBody+1)
	head := "POST /big HTTP/1.1\r\nHost: app.example\r\nContent-Length: 1\r\n\r\n"
	if _, err := tr.RecordWireExchange(WireExchange{
		TaskID: "5", URL: "http://app.example/big", RequestHead: []byte(head), RequestBody: []byte(body),
		ResponseHead: []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
	}); err == nil {
		t.Fatal("blob spill failure was hidden")
	}
}

func TestGetWireExchangeDoesNotInsertExtraNewline(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	reqHead := "GET /raw HTTP/1.1\r\nHost: app.example\r\n\r\n"
	respHead := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n"
	id, err := tr.RecordWireExchange(WireExchange{
		TaskID: "5", Method: "GET", URL: "http://app.example/raw",
		RequestHead: []byte(reqHead), ResponseHead: []byte(respHead), ResponseBody: []byte("ok"),
	})
	if err != nil {
		t.Fatal(err)
	}
	req, resp, err := tr.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	if req != reqHead {
		t.Fatalf("request reconstruction = %q, want %q", req, reqHead)
	}
	if !strings.HasSuffix(resp, "\r\n\r\nok") || strings.Contains(resp, "\r\n\r\n\nok") {
		t.Fatalf("response reconstruction = %q", resp)
	}
}

func TestSpillReplacesPartialExistingBlob(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	body := bytes.Repeat([]byte("z"), maxInlineBody+256)
	sum := sha256.Sum256(body)
	h := hex.EncodeToString(sum[:])
	blobDir := filepath.Join(tr.dir, "_blobs", "sha256", h[:2])
	if err := os.MkdirAll(blobDir, 0o700); err != nil {
		t.Fatal(err)
	}
	blobPath := filepath.Join(blobDir, h+".bin")
	if err := os.WriteFile(blobPath, body[:len(body)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	id, err := tr.RecordWireExchange(WireExchange{
		TaskID: "5", Method: "POST", URL: "http://app.example/big",
		RequestHead:  []byte("POST /big HTTP/1.1\r\nHost: app.example\r\n\r\n"),
		RequestBody:  body,
		ResponseHead: []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(blobPath)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("blob after retry len=%d want=%d err=%v", len(got), len(body), err)
	}
	entries, _ := os.ReadDir(blobDir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") {
			t.Fatalf("temporary blob left behind: %s", e.Name())
		}
	}
	var reqBlob string
	if err := tr.DB().QueryRow(`SELECT req_blob FROM exchange_bodies WHERE id=?`, id).Scan(&reqBlob); err != nil || reqBlob != h {
		t.Fatalf("blob reference = %q err=%v want %s", reqBlob, err, h)
	}
}

func TestIncompleteWireExchangeDoesNotSatisfyTaskCoverage(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	partial, err := tr.RecordWireExchange(WireExchange{
		TaskID: "9", Method: "GET", URL: "http://app.example/partial",
		RequestHead:  []byte("GET /partial HTTP/1.1\r\nHost: app.example\r\n\r\n"),
		ResponseHead: []byte("HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n"),
		ResponseBody: []byte("short"),
		Incomplete:   true,
		Error:        "response truncated",
	})
	if err != nil {
		t.Fatal(err)
	}
	var incomplete int
	var wireErr string
	if err := tr.DB().QueryRow(`SELECT incomplete, wire_error FROM exchanges WHERE id=?`, partial).Scan(&incomplete, &wireErr); err != nil {
		t.Fatal(err)
	}
	if incomplete != 1 || wireErr != "response truncated" {
		t.Fatalf("stored incomplete=%d error=%q", incomplete, wireErr)
	}
	if ok, err := tr.ExchangeExistsForTask(context.Background(), 9, partial); err != nil || ok {
		t.Fatalf("incomplete exchange satisfied coverage: ok=%v err=%v", ok, err)
	}
	var storedTaskID string
	if err := tr.DB().QueryRow("SELECT task_id FROM exchanges WHERE id=?", partial).Scan(&storedTaskID); err != nil || storedTaskID != "" {
		t.Fatalf("incomplete diagnostic task_id=%q err=%v, want unowned", storedTaskID, err)
	}
	if _, _, err := tr.Get(partial); err != nil {
		t.Fatalf("incomplete diagnostic no longer inspectable: %v", err)
	}
	complete, err := tr.RecordWireExchange(WireExchange{
		TaskID: "9", Method: "GET", URL: "http://app.example/complete",
		RequestHead:  []byte("GET /complete HTTP/1.1\r\nHost: app.example\r\n\r\n"),
		ResponseHead: []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n"),
		ResponseBody: []byte("ok"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := tr.ExchangeExistsForTask(context.Background(), 9, complete); err != nil || !ok {
		t.Fatalf("complete exchange rejected: ok=%v err=%v", ok, err)
	}
}

func TestRecordWireExchangeDechunksBeforeDecodingAndObserver(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	var observed []Observed
	tr.SetObserver(func(o Observed) { observed = append(observed, o) })
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte("chunked gzip payload"))
	_ = zw.Close()
	chunked := []byte(fmt.Sprintf("%x\r\n", gz.Len()))
	chunked = append(chunked, gz.Bytes()...)
	chunked = append(chunked, []byte("\r\n0\r\n\r\n")...)
	respHead := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n"
	id, err := tr.RecordWireExchange(WireExchange{
		TaskID: "5", Method: "GET", URL: "http://app.example/chunked",
		RequestHead:  []byte("GET /chunked HTTP/1.1\r\nHost: app.example\r\n\r\n"),
		ResponseHead: []byte(respHead),
		ResponseBody: chunked,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(observed) != 1 || string(observed[0].RespBody) != "chunked gzip payload" {
		t.Fatalf("observer bodies = %+v", observed)
	}
	header := rawHeadHeader([]byte(respHead))
	view := wireBodyView(header, chunked)
	if got := wireIndexText("text/plain", header, view); got != "chunked gzip payload" {
		t.Fatalf("index text = %q", got)
	}
	_, rawResp, err := tr.Get(id)
	if err != nil || !strings.Contains(rawResp, fmt.Sprintf("%x\r\n", gz.Len())) {
		t.Fatalf("raw exchange did not preserve chunk framing: %q err=%v", rawResp, err)
	}
}
