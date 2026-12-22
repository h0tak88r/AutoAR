package server

import (
	"io/fs"
	"log"
	"os"
	"path/filepath"

	"github.com/Autumn-27/artex/scopeguard"
)

// Under the scope guard every hunt and every chat has a home directory of its own.
// Shells, Python, curl, git and others run or read what they find at home, so in a
// shared one a hunt could leave code that runs in another hunt, with that hunt's
// scope. All agent processes have the same uid; the group of the slot tells them
// apart. So the home belongs to root and to that group.

const runHomesDir = "exec-homes"

// runHomes is the directory of these homes, set by prepareRunHomes.
var runHomes string

// prepareRunHomes closes the homes of earlier runs: the group a home has still may
// belong to another hunt from now on. runHome opens them again one by one.
func prepareRunHomes(dataDir string) error {
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return err
	}
	dir := filepath.Join(abs, runHomesDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	homes, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, h := range homes {
		if err := os.Chmod(filepath.Join(dir, h.Name()), 0o700); err != nil {
			return err
		}
		if err := os.Lchown(filepath.Join(dir, h.Name()), 0, 0); err != nil {
			return err
		}
	}
	runHomes = dir
	return nil
}

// runHome is the home of the processes of o, which run with the group gid. ""
// stands for the home all executor processes share.
func runHome(o scopeguard.Owner, gid uint32) string {
	if runHomes == "" {
		return ""
	}
	home := filepath.Join(runHomes, o.ID())
	err := os.Mkdir(home, 0o700)
	if err == nil || os.IsExist(err) {
		if err = os.Lchown(home, 0, int(gid)); err == nil {
			err = os.Chmod(home, 0o770|fs.ModeSetgid)
		}
	}
	if err != nil {
		log.Printf("[exec] no home of its own for %s: %v", o.ID(), err)
		return ""
	}
	return home
}

func removeRunHome(o scopeguard.Owner) {
	if runHomes == "" {
		return
	}
	if err := os.RemoveAll(filepath.Join(runHomes, o.ID())); err != nil {
		log.Printf("[exec] remove the home of %s: %v", o.ID(), err)
	}
}
