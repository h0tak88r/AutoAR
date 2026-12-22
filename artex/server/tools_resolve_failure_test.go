package server

import (
	"context"
	"database/sql"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// When the tools table cannot be read, Auto's nil base list must come back as
// an empty list: Norma reads nil as "install my own unconfined default tools".
func TestToolResolveCatalogFailureReturnsEmptyList(t *testing.T) {
	sqlDB, err := sql.Open("pgx", "postgres://127.0.0.1:1/unused?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	_ = sqlDB.Close() // every query now fails without touching the network
	oldBinding, oldCapture := agent.FindingTrafficBindingEnabled(), agent.TrafficCaptureEnabled()
	t.Cleanup(func() {
		agent.SetToolResolve(nil)
		agent.SetFindingTrafficBindingEnabled(oldBinding)
		agent.SetTrafficCaptureEnabled(oldCapture)
	})
	wireTools(&db.DB{DB: sqlDB}, nil)

	got := agent.ToolResolve()(context.Background(), "auto", nil)
	if got == nil || len(got) != 0 {
		t.Fatalf("catalogue failure returned %#v, want an empty non-nil list", got)
	}
}
