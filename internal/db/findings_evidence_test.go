package db

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestClipTextNeverSplitsACharacter(t *testing.T) {
	for _, tc := range []struct {
		in   string
		n    int
		want string
	}{
		{"hello", 10, "hello"},
		{"hello", 3, "hel"},
		{"aé", 2, "a"},  // é is 2 bytes: cutting at 2 would keep half of it
		{"aé", 3, "aé"}, // fits exactly
		{"日本語", 4, "日"}, // 3 bytes each
		{"日本語", 2, ""},
		{"a\U0001F600b", 4, "a"}, // 4-byte character
		{"", 0, ""},
	} {
		got := clipText(tc.in, tc.n)
		if got != tc.want || !utf8.ValidString(got) || len(got) > tc.n && len(tc.in) > tc.n {
			t.Errorf("clipText(%q, %d) = %q, want %q", tc.in, tc.n, got, tc.want)
		}
	}
}

// Evidence over the cap whose cut lands inside a character must still be
// stored. Postgres rejected the whole INSERT for it ("invalid byte sequence
// for encoding UTF8"), so the finding was lost; SQLite stored the broken bytes.
func TestFindingEvidenceOverCapSQLite(t *testing.T) {
	huntStoreSQLite(t)
	findingEvidenceOverCapContract(t)
}

func TestFindingEvidenceOverCapPostgres(t *testing.T) {
	huntStorePostgres(t)
	findingEvidenceOverCapContract(t)
}

func findingEvidenceOverCapContract(t *testing.T) {
	t.Helper()
	ev := "a" + strings.Repeat("é", MaxFindingEvidence) // the cap lands mid-character
	f := &Finding{Title: "evidence over the cap", Host: "cap.example.com", Evidence: ev}
	if err := CreateFinding(f); err != nil {
		t.Fatalf("CreateFinding refused oversized multi-byte evidence: %v", err)
	}
	t.Cleanup(func() {
		if c, _, err := findingDB(); err == nil {
			_ = c.exec(`DELETE FROM findings WHERE id = ?`, f.ID)
		}
	})
	check := func(step string) {
		t.Helper()
		got, err := GetFinding(f.ID)
		if err != nil {
			t.Fatalf("%s: GetFinding: %v", step, err)
		}
		if n := len(got.Evidence); n == 0 || n > MaxFindingEvidence || n < MaxFindingEvidence-4 {
			t.Errorf("%s: stored %d bytes, want just under the %d cap", step, n, MaxFindingEvidence)
		}
		if !utf8.ValidString(got.Evidence) {
			t.Errorf("%s: stored evidence is not valid UTF-8", step)
		}
	}
	check("create")
	ev2 := "bb" + strings.Repeat("日", MaxFindingEvidence)
	if err := UpdateFindingFields(f.ID, FindingEdit{Evidence: &ev2}); err != nil {
		t.Fatalf("UpdateFindingFields refused oversized multi-byte evidence: %v", err)
	}
	check("update")
}
