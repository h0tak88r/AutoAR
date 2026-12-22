//go:build !unix

package server

import (
	"os"
	"path/filepath"
)

// LockDownPrivateDataDirs creates the private data directories if missing;
// POSIX mode enforcement is Unix-only, as for LockDownKeyDir.
func LockDownPrivateDataDirs(dataDir string) error {
	if dataDir == "" {
		return nil
	}
	for _, name := range privateDataDirs {
		if err := os.MkdirAll(filepath.Join(dataDir, name), 0o700); err != nil {
			return err
		}
	}
	return nil
}
