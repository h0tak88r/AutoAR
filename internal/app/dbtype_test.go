package app

import (
	"os"
	"strings"
	"testing"
	"time"
)

// A .env from the days of SQLite stops the server with a sentence that says what to set.
func TestServerStopsWithoutItsDatabase(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("DB_TYPE", "")
	if err := os.WriteFile(".env", []byte("DB_TYPE=sqlite\nDB_HOST=./bughunt.db\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DB_HOST", "")
	stopped := make(chan error, 1)
	go func() { stopped <- StartAPI() }()
	select {
	case err := <-stopped:
		if err == nil || !strings.Contains(err.Error(), "DB_TYPE=postgresql") {
			t.Fatalf("stopped with %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the server runs without a database")
	}
}
