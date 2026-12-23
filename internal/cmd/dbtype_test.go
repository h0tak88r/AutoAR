package cmd

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// No command goes on without the database that its results belong in.
func TestCommandStopsWithoutItsDatabase(t *testing.T) {
	t.Chdir(t.TempDir())
	ran := 0
	probe := &cobra.Command{Use: "probe", Run: func(*cobra.Command, []string) { ran++ }}
	rootCmd.AddCommand(probe)
	rootCmd.SetArgs([]string{"probe"})
	t.Cleanup(func() { rootCmd.RemoveCommand(probe); rootCmd.SetArgs(nil) })

	t.Setenv("DB_TYPE", "sqlite")
	if err := rootCmd.Execute(); err == nil || !strings.Contains(err.Error(), "DB_TYPE=postgresql") || ran != 0 {
		t.Fatalf("ran %d times, %v", ran, err)
	}
	for _, ok := range []string{"", "postgres", "postgresql"} {
		t.Setenv("DB_TYPE", ok)
		if err := rootCmd.Execute(); err != nil {
			t.Fatalf("DB_TYPE=%q: %v", ok, err)
		}
	}
	if ran != 3 {
		t.Fatalf("ran %d times, want 3", ran)
	}
}
