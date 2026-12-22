package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/scopeguard"
)

// What a hunt leaves in its home does not reach another hunt, and a hunt finds its
// own files again after a restart, under whatever group it gets then.
func TestRunHomes(t *testing.T) {
	f := newExecRootFixture(t)
	t.Cleanup(func() { runHomes = "" })
	one, two := scopeguard.Owner{TaskID: 1}, scopeguard.Owner{TaskID: 2}
	run := func(o scopeguard.Owner, gid uint32, cmd string) (string, error) {
		p := f.priv
		p.NetGID, p.Home = gid, runHome(o, gid)
		c := exec.Command("sh", "-c", cmd)
		c.Dir = "/"
		applyExecCredential(c, p)
		out, err := c.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	const left = "/.config/tool/rc"
	if out, err := run(one, 20000, "mkdir -p ~/.config/tool && echo mine > ~"+left+" && cat ~"+left); err != nil || out != "mine" {
		t.Fatalf("the first hunt's own home: %q, %v", out, err)
	}
	if out, err := run(two, 20001, "cat ~"+left); err == nil {
		t.Errorf("the second hunt finds the file in its home: %q", out)
	}
	home := filepath.Join(f.data, runHomesDir, one.ID())
	if out, err := run(two, 20001, "cat "+home+left); err == nil {
		t.Errorf("the second hunt reads the first one's home: %q", out)
	}
	if out, err := run(two, 20001, "echo x > "+home+"/.bashrc"); err == nil {
		t.Errorf("the second hunt writes to the first one's home: %q", out)
	}

	// After a restart the groups are handed out anew.
	if err := prepareRunHomes(f.data); err != nil {
		t.Fatal(err)
	}
	if out, err := run(two, 20000, "cat "+home+left); err == nil {
		t.Errorf("a hunt with the group of an earlier one reads its home: %q", out)
	}
	if out, err := run(one, 20001, "echo more >> ~"+left+" && cat ~"+left); err != nil || out != "mine\nmore" {
		t.Errorf("the first hunt after a restart: %q, %v", out, err)
	}
	removeRunHome(one)
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Errorf("the home of a deleted hunt: %v", err)
	}
}
