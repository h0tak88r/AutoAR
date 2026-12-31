package intercept

import "testing"

// A pip call that takes a path, a requirements file by its path or a git URL asks a
// person first, however its options are written.
func TestInstallFromATargetAsksWithAnyOptions(t *testing.T) {
	i := New(targetTestDB(t))
	asks := func(cmd string) bool {
		t.Helper()
		d, ok := i.Match("Bash", commandCall(t, map[string]string{"command": cmd}))
		return ok && d.Action != "allow"
	}
	for _, cmd := range []string{
		"pip install ./sdk",
		"pip install -q ./sdk",
		"pip install -qq ./sdk",
		"pip install -vvv ./sdk",
		"pip install -Ue ./sdk",
		"pip install -qr ./requirements.txt",
		"pip install --no-cache ./sdk",
		"pip install --default-timeout=100 ./sdk",
		"pip install --upgrade \\\n  ./sdk",
		"pip install $PWD/../sdk",
		"pip install -q git+https://git.example.com/sdk",
		"pip install -qq git+https://git.example.com/sdk",
		"pip install -Uq git+https://git.example.com/sdk",
		"pip install --no-cache git+https://git.example.com/sdk",
		"pip install sdk@git+https://git.example.com/sdk",
	} {
		if !asks(cmd) {
			t.Errorf("runs without asking: %q", cmd)
		}
	}
	for _, cmd := range []string{"pip install -qq requests", "pip install requests~=2.31"} {
		if asks(cmd) {
			t.Errorf("asks about a package of the default index: %q", cmd)
		}
	}
}
