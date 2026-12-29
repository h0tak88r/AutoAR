package server

import (
	"fmt"
	"strings"
	"testing"
)

func TestQuotedTaskLogEscapesNewlines(t *testing.T) {
	t.Parallel()
	desc := "legit\n[auth] forged log line"
	goal := "find flags\r\nFAKE"
	line := fmt.Sprintf("[task] created task #%s %q goal: %q", "42", desc, goal)
	if strings.ContainsAny(line, "\r\n") {
		t.Fatalf("log line contains raw CR/LF: %q", line)
	}
	if !strings.Contains(line, `\n`) || !strings.Contains(line, `\r`) {
		t.Fatalf("expected escaped control chars in %s", line)
	}
}
