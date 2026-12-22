//go:build !unix

package traffic

import (
	"os"
	"path/filepath"
)

func prepareIndex(dir string) error {
	return os.MkdirAll(filepath.Join(dir, "_index"), 0o700)
}
