package server

import (
	"log"
	"os"
	"path/filepath"
	"sync/atomic"

	"github.com/Autumn-27/artex/scopeguard"
)

// Every hunt and every chat has a home directory of its own. Shells, Python,
// curl, git and others run or read what they find at home, so in a shared one a
// hunt could leave code that runs in another hunt, with that hunt's scope. The
// temp directory of its processes is in it, for the same reason: they cannot
// write to /tmp (closeSharedTemp).

const (
	runHomesDir = "exec-homes"
	homeTmpDir  = "tmp"
)

// runHomes is the directory of these homes, set by prepareRunOwners.
var runHomes string

// runHome is the home of the processes of o. "" stands for the home of the
// executor, which they cannot open.
func runHome(o scopeguard.Owner) string {
	if runHomes == "" {
		return ""
	}
	home := filepath.Join(runHomes, o.ID())
	if err := makeRunHome(home, o); err != nil {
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

// sourceHunt is the func(conversation) (task, error) that names the hunt whose
// finding a chat tests again, 0 for any other chat.
var sourceHunt atomic.Value

// sourceGID is the group of that hunt's folders: a retest works with the files
// the finding names.
func sourceGID(o scopeguard.Owner) uint32 {
	f, _ := sourceHunt.Load().(func(int64) (int64, error))
	if f == nil || o.ConversationID <= 0 {
		return 0
	}
	id, err := f(o.ConversationID)
	if err != nil {
		log.Printf("[exec] the hunt chat %d belongs to: %v", o.ConversationID, err)
	}
	gid, _ := scopeguard.Owner{TaskID: id}.UID()
	return gid
}
