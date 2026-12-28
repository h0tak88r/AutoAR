package traffic

import (
	"bytes"
	"compress/gzip"
	"testing"
)

func TestIdentityResponseBodyMultiLineContentEncoding(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte("decoded-payload"))
	_ = zw.Close()

	stacked := []HARHeader{
		{Name: "Content-Encoding", Value: "gzip"},
		{Name: "Content-Encoding", Value: "br"},
	}
	if _, err := identityResponseBody(bytes.NewReader(buf.Bytes()), contentEncodingHeader(stacked)); err == nil {
		t.Fatal("expected stacked Content-Encoding lines to be rejected")
	}

	unknownSecond := []HARHeader{
		{Name: "Content-Encoding", Value: "gzip"},
		{Name: "Content-Encoding", Value: "zstd"},
	}
	if _, err := identityResponseBody(bytes.NewReader(buf.Bytes()), contentEncodingHeader(unknownSecond)); err == nil {
		t.Fatal("expected gzip + zstd Content-Encoding lines to be rejected")
	}

	identityThenGzip := []HARHeader{
		{Name: "Content-Encoding", Value: "identity"},
		{Name: "Content-Encoding", Value: "gzip"},
	}
	got, err := identityResponseBody(bytes.NewReader(buf.Bytes()), contentEncodingHeader(identityThenGzip))
	if err != nil || string(got) != "decoded-payload" {
		t.Fatalf("identity + gzip got %q err=%v, want decoded-payload", got, err)
	}

	noneOnly := []HARHeader{{Name: "Content-Encoding", Value: "none"}}
	plain, err := identityResponseBody(bytes.NewReader([]byte("plain")), contentEncodingHeader(noneOnly))
	if err != nil || string(plain) != "plain" {
		t.Fatalf("none encoding got %q err=%v, want plain", plain, err)
	}

	ans := NewAccessAnswer(200, stacked, buf.Bytes(), true)
	if ans.Whole {
		t.Fatal("NewAccessAnswer should mark stacked Content-Encoding lines incomplete")
	}
	ansOK := NewAccessAnswer(200, identityThenGzip, buf.Bytes(), true)
	if !ansOK.Whole || string(ansOK.Body) != "decoded-payload" {
		t.Fatalf("NewAccessAnswer identity+gzip got whole=%v body=%q", ansOK.Whole, ansOK.Body)
	}
}
