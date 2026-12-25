package server

import (
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// The accounts the operator gave a task are the ones the recording proxy keeps
// from being locked.
func TestPredefinedLoginsAreGuarded(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	task, err := m.CreateTask("login guard", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = m.pg.DeleteTask(id) })
	for name, source := range map[string]string{"alice": "user", "probe": "agent"} {
		if _, err := m.pg.UpsertTaskCredential(id, db.TaskCredentialInput{Domain: "a.test", Username: name, Password: "pw-" + name, Source: source}); err != nil {
			t.Fatal(err)
		}
	}
	list, err := taskLogins(m.pg)(id)
	if err != nil || len(list) != 2 {
		t.Fatalf("%v, %v", list, err)
	}
	for _, l := range list {
		if l.Predefined != (l.Username == "alice") || l.Password != "pw-"+l.Username {
			t.Errorf("%s: predefined=%v, or another password", l.Username, l.Predefined)
		}
	}
	if m.traffic == nil {
		t.Fatal("the manager has no traffic store")
	}
	for name, held := range map[string]bool{"alice": true, "probe": false} {
		login := traffic.WireExchange{TaskID: task.ID, URL: "https://a.test/login?user=" + name + "&password=guess", RequestHead: []byte("GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")}
		release, err := m.traffic.CheckWireLogins([]traffic.WireExchange{login}, 3)
		if release != nil {
			release()
		}
		if (err != nil) != held {
			t.Errorf("three guesses for %s: %v", name, err)
		}
	}
}
