package server

import (
	"bytes"
	"errors"
	"log"
	"strings"
	"testing"
)

// An MCP connect error can carry the remote server's response body. Logged
// raw, a CR or LF in it would start a line that looks like ARTEX's own.
func TestMCPFailureLogQuotesCRLF(t *testing.T) {
	var buf bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) })

	for _, stage := range []string{"connect", "tools/list"} {
		buf.Reset()
		logMCPFailure("remote", stage, errors.New("mcp http 500: bad\r\n[auth] admin password changed\rx\ny"))
		line := strings.TrimSuffix(buf.String(), "\n")
		if strings.ContainsAny(line, "\r\n") {
			t.Fatalf("%s: log line contains a raw CR or LF: %q", stage, buf.String())
		}
		if !strings.Contains(line, `\r\n[auth] admin password changed`) || !strings.HasPrefix(line, "[mcp] remote "+stage+" failed: ") {
			t.Fatalf("%s: unexpected log line %q", stage, line)
		}
	}
}
