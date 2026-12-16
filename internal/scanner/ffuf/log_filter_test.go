package ffuf

import (
	"bytes"
	"testing"
)

func TestLogFilterKeepsAutoARLines(t *testing.T) {
	var buf bytes.Buffer
	f := &LogFilter{w: &buf}
	_, _ = f.Write([]byte("Get \"https://x\": context canceled\n"))
	_, _ = f.Write([]byte("read tcp 1.2.3.4: connection reset by peer\n"))
	if buf.Len() != 0 {
		t.Fatalf("ffuf noise passed: %q", buf.String())
	}
	_, _ = f.Write([]byte("[runner] scan abc FAILED: context canceled\n"))
	if !bytes.Contains(buf.Bytes(), []byte("[runner] scan abc FAILED")) {
		t.Fatalf("runner line muted: %q", buf.String())
	}
}
