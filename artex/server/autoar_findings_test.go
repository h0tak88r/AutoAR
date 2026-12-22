package server

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A finding of a hunt that is archived stays, and the answer says what to do.
func TestFindingOfAnArchivedHuntIsNotDeleted(t *testing.T) {
	g := newGateServer(t)
	hunt := taskRef(t, g.newTask(t, db.TaskCreateOptions{})).TaskID
	id, err := g.m.pg.AddFinding(hunt, 0, "idor", "another account's order", "high", "", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.m.pg.SetPaused(hunt, true); err != nil {
		t.Fatal(err)
	}
	if _, err := g.m.pg.QueueTaskArchive(hunt); err != nil {
		t.Fatal(err)
	}
	code, body := g.do(t, "DELETE", fmt.Sprintf("/api/exploration/findings/%d", id), "")
	if said, _ := body["error"].(string); code != 409 || !strings.Contains(said, "Restore the hunt first") {
		t.Errorf("answer = %d %v, want 409 and what to do", code, body)
	}
	if f, err := g.m.pg.GetFinding(id); err != nil || f == nil {
		t.Errorf("the finding is gone: %v", err)
	}
}
