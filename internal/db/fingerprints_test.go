package db

import "testing"

// fpSafe must make httpx titles/headers safe for a Postgres text column:
// trimmed, valid UTF-8, no NUL — the bytes that caused SQLSTATE 22021.
func TestFpSafe(t *testing.T) {
	cases := map[string]string{
		"clean":         "clean",
		"  trimmed  ":   "trimmed",
		"bad\x8ebyte":   "badbyte", // 0x8e: lone invalid UTF-8 byte dropped
		"\xa0nbsp":      "nbsp",    // 0xa0: Latin-1 NBSP dropped
		"ok\x82\x8emix": "okmix",   // consecutive invalid bytes collapse
		"nul\x00here":   "nulhere", // NUL (valid UTF-8, rejected by PG) stripped
		"café":          "café",    // multi-byte UTF-8 preserved
	}
	for in, want := range cases {
		if got := fpSafe(in); got != want {
			t.Errorf("fpSafe(%q) = %q, want %q", in, got, want)
		}
	}
}
