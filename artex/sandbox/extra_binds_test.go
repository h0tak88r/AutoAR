package sandbox

import (
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// testPolicy allowlists each root and marks it identity-mounted into the runner,
// so EvalSymlinks runs against the real path in tests. refusedHostRoots is seeded
// with the static set; callers may append more.
func testPolicy(roots ...string) extraBindPolicy {
	p := extraBindPolicy{
		allowRootsInRunner: map[string]string{},
		refusedHostRoots:   append([]string(nil), staticRefusedHostRoots...),
	}
	for _, r := range roots {
		c := filepath.Clean(r)
		p.allowRoots = append(p.allowRoots, c)
		p.allowRootsInRunner[c] = c
	}
	return p
}

// skipIfUnderRefused keeps the filesystem-backed tests honest on hosts whose temp
// dir lives under a refused root (e.g. TMPDIR in /run): there the refused-root gate
// fires before the check we mean to exercise.
func skipIfUnderRefused(t *testing.T, p string) {
	t.Helper()
	if r, ok := pathOverlaps(filepath.Clean(p), staticRefusedHostRoots); ok {
		t.Skipf("temp dir %q overlaps refused root %s; skipping", p, r)
	}
}

func TestNormalizeExtraBindRejections(t *testing.T) {
	// Every entry here must be refused before any filesystem access (steps 1-9),
	// so the policy's allowlist only needs to cover the well-formed hosts.
	pol := testPolicy("/srv")
	cases := []struct {
		name  string
		entry string
	}{
		{"one field", "/a"},
		{"too many fields", "/a:/b:ro:extra"},
		{"relative host", "rel:/mnt/extra/kb"},
		{"relative container", "/srv/x:rel"},
		{"root host", "/:/mnt/extra/kb"},
		{"root container", "/srv/x:/"},
		{"unknown mode", "/srv/x:/mnt/extra/kb:badmode"},
		{"empty mode", "/srv/x:/mnt/extra/kb:"},
		{"writable rw refused", "/srv/x:/mnt/extra/kb:rw"},
		// The container target must sit strictly under /mnt/extra: /mnt/extra itself,
		// /workspace and every path under /workspace, and every other path (the exec
		// wrap, the read-only rootfs, the tmpfs the worker owns) are refused.
		{"container /mnt/extra exact", "/srv/x:/mnt/extra"},
		{"container /workspace exact", "/srv/x:/workspace"},
		{"container under /workspace", "/srv/x:/workspace/kb"},
		{"container /usr/local/bin", "/srv/x:/usr/local/bin"},
		{"container under /usr/local/bin", "/srv/x:/usr/local/bin/artex-exec-wrap"},
		{"container /etc", "/srv/x:/etc"},
		{"container /bin", "/srv/x:/bin"},
		{"container /sbin", "/srv/x:/sbin"},
		{"container /usr/bin", "/srv/x:/usr/bin"},
		{"container /lib", "/srv/x:/lib"},
		{"container pycache", "/srv/x:/usr/local/lib/artex-pycache"},
		{"container /tmp", "/srv/x:/tmp"},
		{"container /home/exec", "/srv/x:/home/exec"},
		{"container outside dedicated prefix", "/srv/x:/opt/kb"},
		{"socket by name", "/srv/app.sock:/mnt/extra/kb"},
		{"socket by name .socket", "/srv/app.socket:/mnt/extra/kb"},
		{"socket by name uppercase", "/srv/app.SOCK:/mnt/extra/kb"},
		{"outside allowlist", "/other/kb:/mnt/extra/kb"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec, reason := normalizeExtraBind(tc.entry, pol)
			if reason == "" {
				t.Fatalf("%q: want refused, got spec %q with no reason", tc.entry, spec)
			}
			if spec != "" {
				t.Fatalf("%q: refused entry returned non-empty spec %q", tc.entry, spec)
			}
		})
	}
}

func TestNormalizeExtraBindDefaultDeny(t *testing.T) {
	// A well-formed, otherwise-safe entry is refused when no root is allowlisted.
	spec, reason := normalizeExtraBind("/srv/kb:/mnt/extra/kb", testPolicy())
	if reason == "" || spec != "" {
		t.Fatalf("empty allowlist must refuse: got spec %q reason %q", spec, reason)
	}
}

func TestNormalizeExtraBindRootNotMounted(t *testing.T) {
	// Root is allowlisted but not identity-mounted into the runner => refused.
	pol := extraBindPolicy{
		allowRoots:         []string{"/srv/kb"},
		allowRootsInRunner: map[string]string{},
		refusedHostRoots:   append([]string(nil), staticRefusedHostRoots...),
	}
	spec, reason := normalizeExtraBind("/srv/kb/docs:/mnt/extra/kb", pol)
	if reason == "" || spec != "" {
		t.Fatalf("un-mounted root must refuse: got spec %q reason %q", spec, reason)
	}
}

func TestPathOverlapsRefusedRoots(t *testing.T) {
	refused := []string{
		"/proc", "/proc/1/mem",
		"/sys", "/sys/kernel",
		"/dev", "/dev/sda",
		"/run", "/run/foo",
		"/var/run", "/var/run/foo",
		"/var/lib/docker", "/var/lib/docker/volumes",
		"/etc", "/etc/shadow",
		"/root", "/root/.ssh",
		// Ancestors of a refused root must also be refused.
		"/var", "/var/lib",
	}
	for _, p := range refused {
		if _, ok := pathOverlaps(p, staticRefusedHostRoots); !ok {
			t.Errorf("%q: want refused, got allowed", p)
		}
	}
	// Resemble the refused roots but do not overlap them (no prefix/substring bug).
	allowed := []string{
		"/srv/kb", "/home/host/kb", "/opt/data",
		"/devices", "/system", "/variant",
		"/var/log", "/var/lib/docker-helper",
	}
	for _, p := range allowed {
		if r, ok := pathOverlaps(p, staticRefusedHostRoots); ok {
			t.Errorf("%q: want allowed, got refused: %s", p, r)
		}
	}
}

func TestSocketByName(t *testing.T) {
	sockets := []string{
		"/opt/app.sock", "/opt/app.SOCK", "/srv/docker.socket",
		"/srv/x.SOCKET", "/a/b.Sock", "/var/run/docker.sock",
	}
	for _, p := range sockets {
		if !socketByName(p) {
			t.Errorf("%q: want socket, got not", p)
		}
	}
	notSockets := []string{
		"/srv/kb", "/x/socket", "/x/mysock", "/x/data.socketx", "/x/sock",
	}
	for _, p := range notSockets {
		if socketByName(p) {
			t.Errorf("%q: want not-socket, got socket", p)
		}
	}
}

func TestUnsafeFileModeReason(t *testing.T) {
	unsafe := []os.FileMode{
		os.ModeSymlink,
		os.ModeSocket,
		os.ModeDevice,
		os.ModeDevice | os.ModeCharDevice,
		os.ModeNamedPipe,
	}
	for _, m := range unsafe {
		if unsafeFileModeReason(m) == "" {
			t.Errorf("mode %v: want unsafe, got safe", m)
		}
	}
	safe := []os.FileMode{0, os.ModeDir, os.ModeDir | 0o755}
	for _, m := range safe {
		if r := unsafeFileModeReason(m); r != "" {
			t.Errorf("mode %v: want safe, got unsafe: %s", m, r)
		}
	}
}

func TestExtraBindRealDirAllowed(t *testing.T) {
	root := t.TempDir()
	skipIfUnderRefused(t, root)
	kb := filepath.Join(root, "kb")
	if err := os.Mkdir(kb, 0o755); err != nil {
		t.Fatal(err)
	}
	realKB, err := filepath.EvalSymlinks(kb)
	if err != nil {
		t.Fatal(err)
	}
	spec, reason := normalizeExtraBind(kb+":/mnt/extra/kb", testPolicy(root))
	if reason != "" {
		t.Fatalf("a real dir under the root must be allowed, got refused: %s", reason)
	}
	if want := realKB + ":/mnt/extra/kb:ro"; spec != want {
		t.Fatalf("got spec %q, want %q (resolved, read-only)", spec, want)
	}
}

func TestExtraBindRealSocketRefused(t *testing.T) {
	root := t.TempDir()
	skipIfUnderRefused(t, root)
	// Not a *.sock name and under the allowlisted root, so only the mode check
	// (post-resolution) can reject it.
	sock := filepath.Join(root, "app.unixsock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("cannot create unix socket: %v", err)
	}
	defer ln.Close()
	spec, reason := normalizeExtraBind(sock+":/mnt/extra/x", testPolicy(root))
	if reason == "" || spec != "" {
		t.Fatalf("a real unix socket must be refused, got spec %q reason %q", spec, reason)
	}
}

func TestExtraBindSymlinkWithinRootAllowed(t *testing.T) {
	root := t.TempDir()
	skipIfUnderRefused(t, root)
	target := filepath.Join(root, "real")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
	realTarget, err := filepath.EvalSymlinks(link)
	if err != nil {
		t.Fatal(err)
	}
	spec, reason := normalizeExtraBind(link+":/mnt/extra/x", testPolicy(root))
	if reason != "" {
		t.Fatalf("an in-root symlink must be allowed (resolved), got refused: %s", reason)
	}
	if want := realTarget + ":/mnt/extra/x:ro"; spec != want {
		t.Fatalf("got spec %q, want %q (symlink resolved to its target)", spec, want)
	}
}

func TestExtraBindSymlinkEscapesRootRefused(t *testing.T) {
	base := t.TempDir()
	skipIfUnderRefused(t, base)
	root := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{root, outside} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	escape := filepath.Join(root, "escape")
	if err := os.Symlink(outside, escape); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
	spec, reason := normalizeExtraBind(escape+":/mnt/extra/x", testPolicy(root))
	if reason == "" || spec != "" {
		t.Fatalf("a symlink leaving the allowlisted root must be refused, got spec %q reason %q", spec, reason)
	}
}

func TestExtraBindSymlinkIntoRefusedRootRefused(t *testing.T) {
	root := t.TempDir()
	skipIfUnderRefused(t, root)
	// Pretend ARTEX keys live under the root; add them to the refused set.
	keys := filepath.Join(root, "keys")
	if err := os.Mkdir(keys, 0o755); err != nil {
		t.Fatal(err)
	}
	realKeys, err := filepath.EvalSymlinks(keys)
	if err != nil {
		t.Fatal(err)
	}
	pol := testPolicy(root)
	pol.refusedHostRoots = append(pol.refusedHostRoots, realKeys)
	link := filepath.Join(root, "klink")
	if err := os.Symlink(keys, link); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
	spec, reason := normalizeExtraBind(link+":/mnt/extra/x", pol)
	if reason == "" || spec != "" {
		t.Fatalf("a bind resolving into a refused dir must be refused, got spec %q reason %q", spec, reason)
	}
}

func TestFilterExtraBindsMix(t *testing.T) {
	root := t.TempDir()
	skipIfUnderRefused(t, root)
	kb := filepath.Join(root, "kb")
	if err := os.Mkdir(kb, 0o755); err != nil {
		t.Fatal(err)
	}
	realKB, err := filepath.EvalSymlinks(kb)
	if err != nil {
		t.Fatal(err)
	}
	raw := kb + ":/mnt/extra/kb, bogus, /var/run/docker.sock:/mnt/extra/d, /etc:/mnt/extra/etc, /other/x:/mnt/extra/y, " + kb + ":/workspace/kb"
	got := filterExtraBinds(splitBindEntries(raw), testPolicy(root))
	want := []string{realKB + ":/mnt/extra/kb:ro"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v (only the allowed real dir survives)", got, want)
	}
}

func TestFilterExtraBindsEmptyUnset(t *testing.T) {
	if got := filterExtraBinds(splitBindEntries(""), testPolicy("/srv")); got != nil {
		t.Fatalf("empty value must yield nil, got %#v", got)
	}
	if got := filterExtraBinds(splitBindEntries("   "), testPolicy("/srv")); got != nil {
		t.Fatalf("whitespace-only value must yield nil, got %#v", got)
	}
}

// A second entry that targets a container path an earlier one already claimed is
// dropped: both would reach HostConfig.Binds and Docker rejects the duplicate
// destination, failing the whole worker create. A trailing slash and an explicit :ro
// on the duplicate still dedup, since the key is the cleaned destination.
func TestFilterExtraBindsDuplicateContainerTarget(t *testing.T) {
	root := t.TempDir()
	skipIfUnderRefused(t, root)
	a := filepath.Join(root, "a")
	b := filepath.Join(root, "b")
	for _, d := range []string{a, b} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	realA, err := filepath.EvalSymlinks(a)
	if err != nil {
		t.Fatal(err)
	}
	realB, err := filepath.EvalSymlinks(b)
	if err != nil {
		t.Fatal(err)
	}
	// b is valid on its own, so its drop below is attributable to dedup, not to some
	// unrelated rejection.
	if got, want := filterExtraBinds(splitBindEntries(b+":/mnt/extra/kb"), testPolicy(root)), []string{realB + ":/mnt/extra/kb:ro"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("entry b alone: got %#v, want %#v", got, want)
	}
	// The duplicate is written with a trailing slash and an explicit :ro to also cover
	// the 3-field parse and the Clean normalization behind the dedup key.
	raw := a + ":/mnt/extra/kb, " + b + ":/mnt/extra/kb/:ro"
	got := filterExtraBinds(splitBindEntries(raw), testPolicy(root))
	want := []string{realA + ":/mnt/extra/kb:ro"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v (only the first entry for the target survives)", got, want)
	}
}

// A directory source passes the top-level mode check, so a socket nested inside it is
// caught only by the descendant walk (a read-only bind would not stop connect() on it).
func TestExtraBindDirWithNestedSocketRefused(t *testing.T) {
	root := t.TempDir()
	skipIfUnderRefused(t, root)
	kb := filepath.Join(root, "kb")
	if err := os.Mkdir(kb, 0o755); err != nil {
		t.Fatal(err)
	}
	// A plain name (not *.sock) directly inside the exported dir: neither the name nor
	// the top-level mode check sees it, only the walk.
	sock := filepath.Join(kb, "control")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("cannot create unix socket: %v", err)
	}
	defer ln.Close()
	spec, reason := normalizeExtraBind(kb+":/mnt/extra/kb", testPolicy(root))
	if reason == "" || spec != "" {
		t.Fatalf("a directory containing a unix socket must be refused, got spec %q reason %q", spec, reason)
	}
	if !strings.Contains(reason, "socket/device/named pipe") {
		t.Fatalf("want the descendant-walk reason, got %q", reason)
	}
}

// A directory of ordinary files and subdirs still mounts: the descendant walk must not
// over-reject.
func TestExtraBindDirWithRegularFilesAllowed(t *testing.T) {
	root := t.TempDir()
	skipIfUnderRefused(t, root)
	kb := filepath.Join(root, "kb")
	if err := os.MkdirAll(filepath.Join(kb, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(kb, "sub", "notes.md"), []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	realKB, err := filepath.EvalSymlinks(kb)
	if err != nil {
		t.Fatal(err)
	}
	spec, reason := normalizeExtraBind(kb+":/mnt/extra/kb", testPolicy(root))
	if reason != "" {
		t.Fatalf("a directory of regular files must be allowed, got refused: %s", reason)
	}
	if want := realKB + ":/mnt/extra/kb:ro"; spec != want {
		t.Fatalf("got spec %q, want %q", spec, want)
	}
}

// A symlink resolving to a path that contains ':' must be refused: the input host
// field cannot carry a ':', but EvalSymlinks can produce one, and it would break the
// HOST:CONTAINER:ro spec Docker parses.
func TestExtraBindResolvedColonRefused(t *testing.T) {
	root := t.TempDir()
	skipIfUnderRefused(t, root)
	target := filepath.Join(root, "release:2026")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Skipf("cannot create ':'-named dir (filesystem may forbid it): %v", err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
	spec, reason := normalizeExtraBind(link+":/mnt/extra/kb", testPolicy(root))
	if reason == "" || spec != "" {
		t.Fatalf("a resolved source containing ':' must be refused, got spec %q reason %q", spec, reason)
	}
	if !strings.Contains(reason, "contains ':'") {
		t.Fatalf("want the ':' reason, got %q", reason)
	}
}

// The fail-closed arm of the directory walk: a subtree the runner cannot read is
// treated as unsafe, so the whole bind is refused rather than mounted blind.
func TestExtraBindDirUnreadableSubtreeRefused(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permissions, so the walk can read the subtree")
	}
	root := t.TempDir()
	skipIfUnderRefused(t, root)
	kb := filepath.Join(root, "kb")
	secret := filepath.Join(kb, "secret")
	if err := os.MkdirAll(secret, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secret, "f"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Unreadable subtree holding only a regular file, so the sole possible refusal is
	// the walk's error arm, not an unsafe-inode hit.
	if err := os.Chmod(secret, 0o000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(secret, 0o755) // let t.TempDir cleanup remove it
	spec, reason := normalizeExtraBind(kb+":/mnt/extra/kb", testPolicy(root))
	if reason == "" || spec != "" {
		t.Fatalf("an unreadable subtree must be refused (fail closed), got spec %q reason %q", spec, reason)
	}
	if !strings.Contains(reason, "cannot be fully examined") {
		t.Fatalf("want the fail-closed walk reason, got %q", reason)
	}
}

// WalkDir does not follow symlinks, so an in-tree symlink -- even one pointing at a
// host socket path -- neither trips the walk nor is dereferenced: the directory still
// mounts.
func TestExtraBindDirWithInternalSymlinkAllowed(t *testing.T) {
	root := t.TempDir()
	skipIfUnderRefused(t, root)
	kb := filepath.Join(root, "kb")
	if err := os.Mkdir(kb, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/var/run/docker.sock", filepath.Join(kb, "abs")); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
	if err := os.Symlink("sub/thing", filepath.Join(kb, "rel")); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
	realKB, err := filepath.EvalSymlinks(kb)
	if err != nil {
		t.Fatal(err)
	}
	spec, reason := normalizeExtraBind(kb+":/mnt/extra/kb", testPolicy(root))
	if reason != "" {
		t.Fatalf("in-tree symlinks must not block the mount, got refused: %s", reason)
	}
	if want := realKB + ":/mnt/extra/kb:ro"; spec != want {
		t.Fatalf("got spec %q, want %q", spec, want)
	}
}
