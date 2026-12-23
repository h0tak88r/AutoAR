package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// People know a task of the engine as a hunt: the reports they download say so too.
func TestReportsSayHunt(t *testing.T) {
	finding := &db.DBFinding{ID: 1, Name: "Open door", TaskDescription: "Tickets and settings"}
	for name, text := range map[string]string{
		"report without a name": Markdown(Input{}),
		"findings":              FindingsMarkdown([]*db.DBFinding{finding}, time.Now()),
		"one finding":           SingleFindingMarkdown(finding, time.Now()),
		"table":                 string(FindingsCSV([]*db.DBFinding{finding})),
	} {
		if !strings.Contains(text, "Hunt") && !strings.Contains(text, "hunt") || strings.Contains(text, "Task") || strings.Contains(text, "task") {
			t.Errorf("%s: %s", name, text)
		}
	}
}
