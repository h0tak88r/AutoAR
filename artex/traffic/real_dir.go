package traffic

import (
	"fmt"
	"os"
)

// OpenRealDir opens parent/name as a root, provided name is a directory and not
// a symlink, and the directory opened is the one checked.
func OpenRealDir(parent *os.Root, name string) (*os.Root, error) {
	return openRealDir(parent, name, name)
}

// openRealDir opens parent/name as a root, provided name is a directory and not
// a symlink, and the directory opened is the one checked.
func openRealDir(parent *os.Root, name, shown string) (*os.Root, error) {
	return openCheckedRoot(parent.Lstat, parent.OpenRoot, name, shown)
}

// openDataDir opens dir as a root, provided dir is a directory and not a symlink
// (os.OpenRoot follows one), and the directory opened is the one checked.
func openDataDir(dir string) (*os.Root, error) {
	return openCheckedRoot(os.Lstat, os.OpenRoot, dir, dir)
}

func openCheckedRoot(lstat func(string) (os.FileInfo, error), open func(string) (*os.Root, error), name, shown string) (*os.Root, error) {
	want, err := lstat(name)
	if err != nil {
		return nil, err
	}
	if !want.IsDir() {
		return nil, fmt.Errorf("%s is not a directory (%s)", shown, want.Mode().Type())
	}
	root, err := open(name)
	if err != nil {
		return nil, err
	}
	got, err := root.Stat(".")
	if err != nil {
		root.Close()
		return nil, err
	}
	if !os.SameFile(want, got) {
		root.Close()
		return nil, fmt.Errorf("%s changed while it was opened", shown)
	}
	return root, nil
}
