package huntengine

import (
	"strings"
	"testing"
)

func TestMark(t *testing.T) {
	a, b := Config{secret: []byte(strings.Repeat("a", 40))}, Config{secret: []byte(strings.Repeat("b", 40))}
	mark := a.Mark("passwords", "fixture")
	if mark != a.Mark("passwords", "fixture") || strings.Contains(mark, "fixture") {
		t.Errorf("mark = %q", mark)
	}
	for what, other := range map[string]string{
		"another text": a.Mark("passwords", "fixture2"), "another place": a.Mark("tokens", "fixture"), "another secret": b.Mark("passwords", "fixture"),
		"the border between place and text": a.Mark("password", "sfixture"),
	} {
		if other == mark {
			t.Errorf("%s has the same mark", what)
		}
	}
}
