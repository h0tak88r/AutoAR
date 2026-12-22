package server

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

func TestRecoverHostDeleteStagesRejectsUnknownArchiveID(t *testing.T) {
	skipWithoutDSN(t)

	dir := t.TempDir()
	m, err := NewManager(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if m.pg == nil {
		_ = m.Close()
		db.SkipNoPG(t)
	}
	if m.traffic == nil {
		_ = m.Close()
		t.Fatal("expected manager traffic store to be initialized")
	}

	if err := m.traffic.RecordExternal(traffic.ExternalExchange{
		Method:       "GET",
		URL:          "https://victim.example/keep",
		Status:       200,
		ResponseBody: "still-here",
	}); err != nil {
		_ = m.Close()
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}

	// Plant a recovery journal referencing a non-existent archive_id and task_id.
	// Startup recovery must not treat unknown IDs as a committed archive.
	stageDir := filepath.Join(dir, "traffic", "_delete_staging", "hosts-forged")
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	journal := `{"version":1,"archive_id":999999,"task_id":999999,"hosts":["victim.example"],"moves":[]}`
	if err := os.WriteFile(filepath.Join(stageDir, "journal.json"), []byte(journal), 0o600); err != nil {
		t.Fatal(err)
	}

	m2, err := NewManager(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("NewManager after unknown archive staging journal: %v", err)
	}
	defer func() { _ = m2.Close() }()

	items, err := m2.traffic.Search("victim.example", 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Fatalf("expected victim.example exchange to remain intact, got %d items", len(items))
	}
}
