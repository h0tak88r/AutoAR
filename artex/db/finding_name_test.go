package db

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestResolveFindingName(t *testing.T) {
	t.Parallel()
	t.Run("explicit name trimmed and single-lined", func(t *testing.T) {
		got := ResolveFindingName("  Intent redirection\nin   LoginActivity  ", "longer summary", "intent_redirection")
		if got != "Intent redirection in LoginActivity" {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("blank name derives from first non-empty summary line", func(t *testing.T) {
		got := ResolveFindingName("   \n\t ", "\n\nIntent redirection in oversecured.ovaa.activities.LoginActivity\nSecond line details", "intent_redirection")
		if got != "Intent redirection in oversecured.ovaa.activities.LoginActivity" {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("overlong summary is cleanly bounded", func(t *testing.T) {
		longSummary := strings.Repeat("word ", 40) + "tail"
		got := ResolveFindingName("", longSummary, "intent_redirection")
		if utf8.RuneCountInString(got) > MaxDerivedFindingNameRunes {
			t.Fatalf("derived name length %d > %d: %q", utf8.RuneCountInString(got), MaxDerivedFindingNameRunes, got)
		}
		if !strings.HasSuffix(got, "...") {
			t.Fatalf("expected ellipsis suffix on truncated name, got %q", got)
		}
	})

	t.Run("empty name and summary falls back to vulnclass", func(t *testing.T) {
		got := ResolveFindingName("", "  ", "exported_component")
		if got != "exported_component" {
			t.Fatalf("got %q, want exported_component", got)
		}
	})

	t.Run("all empty returns empty", func(t *testing.T) {
		if got := ResolveFindingName("", "", ""); got != "" {
			t.Fatalf("got %q, want empty", got)
		}
	})
}
