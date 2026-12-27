package server

import (
	"strings"
	"testing"
)

// A report and the page of a finding show what the server said, also when it was sent
// compressed. The parts of a long body belong to the unpacked text.
func TestEvidencePreviewUnpacks(t *testing.T) {
	const text = `{"id": 7, "roles": ["admin"]}`
	long := strings.Repeat("a line of the answer ü\n", 900)
	for name, tc := range map[string]struct {
		head string
		raw  []byte
		want string
	}{
		"gzip":              {"HTTP/1.1 200 OK\nContent-Type: application/json\nContent-Encoding: gzip\n", gzipBody(t, []byte(text)), text},
		"brotli":            {"HTTP/1.1 200 OK\ncontent-encoding: br\n", brotliBody(t, []byte(text)), text},
		"long":              {"HTTP/1.1 200 OK\nContent-Encoding: gzip\n", gzipBody(t, []byte(long)), long},
		"not compressed":    {"HTTP/1.1 200 OK\nContent-Type: application/json\n", []byte(text), text},
		"only says it is":   {"HTTP/1.1 200 OK\nContent-Encoding: gzip\n", []byte(text), text},
		"chunks of a probe": {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: identity\r\n", []byte("5\r\nhello\r\n0\r\n\r\n"), "hello"},
	} {
		store, snap := decodeSnapshot(t, tc.head, tc.raw)
		var got strings.Builder
		for at := int64(0); ; {
			part, err := readEvidencePreview(store, nil, snap, "response", at, 8192)
			if err != nil || part.Binary || part.Total != int64(len(tc.want)) {
				t.Fatalf("%s at %d: %v %+v", name, at, err, part)
			}
			got.WriteString(part.Content)
			if !part.Truncated {
				break
			}
			if at = part.NextOffset; at == 0 {
				t.Fatalf("%s: no progress", name)
			}
		}
		if got.String() != tc.want {
			t.Errorf("%s reads %.80q", name, got.String())
		}
	}

	// Half a compressed body is not shown as if it were all of it.
	raw := gzipBody(t, []byte(long))
	store, snap := decodeSnapshot(t, "HTTP/1.1 200 OK\nContent-Encoding: gzip\n", raw[:len(raw)/2])
	if part, err := readEvidencePreview(store, nil, snap, "response", 0, 8192); err != nil || !part.Binary || part.Total != int64(len(raw)/2) {
		t.Errorf("a cut body: %v %+v", err, part)
	}
}
