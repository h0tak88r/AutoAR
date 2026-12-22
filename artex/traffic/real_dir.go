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
	want, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !want.IsDir() {
		return nil, fmt.Errorf("%s is not a directory (%s)", shown, want.Mode().Type())
	}
	sub, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	got, err := sub.Stat(".")
	if err != nil {
		sub.Close()
		return nil, err
	}
	if !os.SameFile(want, got) {
		sub.Close()
		return nil, fmt.Errorf("%s changed while it was opened", shown)
	}
	return sub, nil
}

// openDataDir opens dir as a root, provided dir is a directory and not a symlink
// (os.OpenRoot follows one), and the directory opened is the one checked.
func openDataDir(dir string) (*os.Root, error) {
	want, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !want.IsDir() {
		return nil, fmt.Errorf("%s is not a directory (%s)", dir, want.Mode().Type())
	}
	root, err := os.OpenRoot(dir)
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
		return nil, fmt.Errorf("%s changed while it was opened", dir)
	}
	return root, nil
}
