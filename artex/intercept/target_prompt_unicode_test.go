package intercept

import (
	"strings"
	"testing"
)

// Lowercasing U+023A grows it from 2 to 3 bytes, and U+212A shrinks from 3 to 1.
func TestQueryParameterLocationNonASCIIBeforeHost(t *testing.T) {
	target := TargetRequest{Host: "x.io", Kind: TargetDomain}
	for _, filler := range []string{"\u023a", "\u212a"} {
		command := "curl -d " + strings.Repeat(filler, 8) + " http://a.test/?next=http://X.IO"
		if got := queryParameterLocation(command, target); got != "next" {
			t.Errorf("filler %q: parameter = %q, want %q", filler, got, "next")
		}
	}
	command := "curl -d " + strings.Repeat("\u023a", 8) + " http://x.io"
	if got := queryParameterLocation(command, target); got != "" {
		t.Errorf("parameter = %q, want none", got)
	}
}

// strings.ToLower maps U+0130 to "i", so this host must still match.
func TestQueryParameterLocationDottedCapitalI(t *testing.T) {
	target := TargetRequest{Host: "i.test", Kind: TargetDomain}
	command := "curl 'http://i.test/' 'http://a.test/?next=http://\u0130.test'"
	if got := queryParameterLocation(command, target); got != "next" {
		t.Errorf("parameter = %q, want %q", got, "next")
	}
}
