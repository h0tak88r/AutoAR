package traffic

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestClipUTF8(t *testing.T) {
	const notice = "\n... [truncated, "
	tests := []struct {
		name string
		s    string
		max  int
	}{
		{name: "two-byte rune", s: "abcé", max: 4},
		{name: "three-byte rune", s: "abc漢", max: 4},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := clip(tt.s, tt.max)
			if !utf8.ValidString(got) {
				t.Fatalf("clip returned invalid UTF-8: %q", got)
			}
			cut := strings.Index(got, notice)
			if cut < 0 {
				t.Fatalf("clip result missing truncation notice: %q", got)
			}
			if cut > tt.max {
				t.Fatalf("clipped prefix is %d bytes, want at most %d", cut, tt.max)
			}
		})
	}

	const short = "café"
	if got := clip(short, len(short)); got != short {
		t.Fatalf("clip changed an in-limit string: got %q, want %q", got, short)
	}
}

func TestClipRawUTF8KeepsBlobPointer(t *testing.T) {
	const pointer = "\n…[truncated] @blob sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef (len=42)"
	got := clipRaw("abc漢tail"+pointer, 4)
	if !utf8.ValidString(got) {
		t.Fatalf("clipRaw returned invalid UTF-8: %q", got)
	}
	if !strings.Contains(got, "[preview truncated; read the full body with traffic_blob]") {
		t.Fatalf("clipRaw result missing preview truncation notice: %q", got)
	}
	if !strings.HasSuffix(got, pointer) {
		t.Fatalf("clipRaw did not preserve blob pointer: %q", got)
	}
}

func TestClipRawUTF8WithoutBlobPointer(t *testing.T) {
	got := clipRaw("abcé", 4)
	if !utf8.ValidString(got) {
		t.Fatalf("clipRaw returned invalid UTF-8: %q", got)
	}
}

func TestClipRawReplacesInteriorInvalidUTF8WithoutTruncation(t *testing.T) {
	got := clipRaw("abc\xffdef", 100)
	if !utf8.ValidString(got) {
		t.Fatalf("clipRaw returned invalid UTF-8: %q", got)
	}
	if want := "abc\uFFFDdef"; got != want {
		t.Fatalf("clipRaw = %q, want %q", got, want)
	}
}

func TestClipRawReplacesInteriorInvalidUTF8WithinBudget(t *testing.T) {
	const budget = 100
	got := clipRaw(strings.Repeat("a", 40)+"\xff"+strings.Repeat("b", 80), budget)
	if !utf8.ValidString(got) {
		t.Fatalf("clipRaw returned invalid UTF-8: %q", got)
	}
	cut := strings.Index(got, "\n... [truncated,")
	if cut < 0 {
		t.Fatalf("clipRaw result missing truncation notice: %q", got)
	}
	if cut > budget {
		t.Fatalf("clipped content is %d bytes, want at most %d", cut, budget)
	}
}

func TestInvalidUTF8BlobBytesPointerAndHashUnchanged(t *testing.T) {
	body := append([]byte("prefix"), 0xff)
	body = append(body, bytes.Repeat([]byte("a"), maxInlineBody)...)
	wantSum := sha256.Sum256(body)
	wantHash := hex.EncodeToString(wantSum[:])

	tr, _ := openTraffic(t)
	tr.record(newFlow("invalid.example", "GET", "/raw", nil, body, withRespType("text/plain")))

	var gotHash string
	if err := tr.DB().QueryRow(`SELECT resp_blob FROM exchange_bodies`).Scan(&gotHash); err != nil {
		t.Fatal(err)
	}
	if gotHash != wantHash {
		t.Fatalf("blob hash = %q, want SHA-256 of raw bytes %q", gotHash, wantHash)
	}

	gotBody, total, err := tr.BlobRange(gotHash, 0, int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	if total != int64(len(body)) || !bytes.Equal(gotBody, body) {
		t.Fatalf("stored blob changed: got total=%d len=%d, want total=%d with identical bytes", total, len(gotBody), len(body))
	}

	_, resp, err := tr.Get(onlyExchangeID(t, tr))
	if err != nil {
		t.Fatal(err)
	}
	wantPointer := "@blob sha256:" + wantHash
	if !strings.Contains(resp, wantPointer) {
		t.Fatalf("raw response missing unchanged blob pointer %q", wantPointer)
	}
	preview := clipRaw(resp, 4000)
	if !utf8.ValidString(preview) {
		t.Fatalf("display preview returned invalid UTF-8: %q", preview)
	}
	if !strings.Contains(preview, wantPointer) {
		t.Fatalf("display preview missing unchanged blob pointer %q", wantPointer)
	}
}
