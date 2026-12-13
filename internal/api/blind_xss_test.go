package api

import (
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func TestOriginAllowed(t *testing.T) {
	tests := []struct {
		name   string
		origin string
		allow  []string
		deny   []string
		want   bool
	}{
		{"empty lists allow all", "https://example.com", nil, nil, true},
		{"deny match blocks", "https://evil.com", nil, []string{"evil.com"}, false},
		{"deny no match allows", "https://example.com", nil, []string{"evil.com"}, true},
		{"allow match passes", "https://target.com", []string{"target.com"}, nil, true},
		{"allow no match blocks", "https://other.com", []string{"target.com"}, nil, false},
		{"deny overrides allow", "https://evil.com", []string{"evil.com"}, []string{"evil.com"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := originAllowed(tt.origin, tt.allow, tt.deny)
			if got != tt.want {
				t.Errorf("originAllowed(%q, %v, %v) = %v, want %v", tt.origin, tt.allow, tt.deny, got, tt.want)
			}
		})
	}
}

func TestBuildCollectorJS(t *testing.T) {
	p := &db.BlindXSSPayload{
		CollectDOM:        true,
		CollectScreenshot: false,
		CollectCookies:    true,
		CollectStorage:    true,
	}
	js := buildCollectorJS("abc123", "https://asm.example.com/bxss/c", p)
	if js == "" {
		t.Fatal("empty JS")
	}
	for _, want := range []string{"abc123", "https://asm.example.com/bxss/c", "document.cookie", "localStorage", "outerHTML"} {
		if !contains(js, want) {
			t.Errorf("collector JS missing %q", want)
		}
	}
	if contains(js, "html2canvas") {
		t.Error("html2canvas should not be in JS when screenshot is disabled")
	}
}

func TestBuildCollectorJS_Screenshot(t *testing.T) {
	p := &db.BlindXSSPayload{CollectScreenshot: true}
	js := buildCollectorJS("x", "https://cb.test/bxss/c", p)
	if !contains(js, "html2canvas") {
		t.Error("expected html2canvas when screenshot enabled")
	}
}

func TestBuildCollectorJS_CustomJS(t *testing.T) {
	p := &db.BlindXSSPayload{CustomJS: "return document.title"}
	js := buildCollectorJS("x", "https://cb.test/bxss/c", p)
	if !contains(js, "document.title") {
		t.Error("expected custom JS in output")
	}
}

func TestTruncate(t *testing.T) {
	if truncate("hello", 10) != "hello" {
		t.Error("short string should not be truncated")
	}
	if truncate("hello world", 5) != "hello..." {
		t.Errorf("got %q", truncate("hello world", 5))
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(s) > 0 && containsStr(s, sub))
}

func containsStr(s, sub string) bool {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
