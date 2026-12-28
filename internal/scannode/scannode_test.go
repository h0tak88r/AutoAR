package scannode

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func archive(t *testing.T, headers ...*tar.Header) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for _, h := range headers {
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write(bytes.Repeat([]byte("x"), int(h.Size))); err != nil {
				t.Fatal(err)
			}
		}
	}
	tw.Close()
	gz.Close()
	return &b
}

func TestFilesGoThereAndBack(t *testing.T) {
	from, to := t.TempDir(), t.TempDir()
	write(t, filepath.Join(from, "example.com", "urls", "all.txt"), "one\ntwo\n")
	write(t, filepath.Join(from, "example.com", "big.bin"), strings.Repeat("x", 3<<20))
	write(t, filepath.Join(from, "targets.txt"), "example.com\n")
	if err := os.Symlink("/etc/passwd", filepath.Join(from, "example.com", "link")); err != nil {
		t.Fatal(err)
	}

	var b bytes.Buffer
	err := Pack(&b, map[string]string{
		"results/example.com": filepath.Join(from, "example.com"),
		"results/missing":     filepath.Join(from, "missing"),
		TargetsName:           filepath.Join(from, "targets.txt"),
	}, func(name string, _ fs.FileInfo) bool { return !strings.HasSuffix(name, ".bin") })
	if err != nil {
		t.Fatal(err)
	}
	names, skipped, err := Unpack(&b, map[string]string{InResults: filepath.Join(to, "r"), InTemp: filepath.Join(to, "t")},
		func(name string) bool { return true })
	if err != nil || len(skipped) != 0 || len(names) != 2 {
		t.Fatalf("names %v, skipped %v, %v", names, skipped, err)
	}
	for name, want := range map[string]string{"r/example.com/urls/all.txt": "one\ntwo\n", "t/targets.txt": "example.com\n"} {
		if got, err := os.ReadFile(filepath.Join(to, name)); err != nil || string(got) != want {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
}

// What a node sends lands in the folder it is meant for, or nowhere.
func TestNoFileLandsOutsideItsFolder(t *testing.T) {
	file := func(name string) *tar.Header {
		return &tar.Header{Typeflag: tar.TypeReg, Name: name, Size: 3, Mode: 0o644}
	}
	for what, h := range map[string]*tar.Header{
		"up":           file("results/../../escaped"),
		"up inside":    file("results/a/../../../escaped"),
		"absolute":     file("/escaped"),
		"other folder": file("etc/escaped"),
		"no folder":    file("escaped"),
		"the folder":   file("results"),
		"symlink":      {Typeflag: tar.TypeSymlink, Name: "results/link", Linkname: "/etc"},
		"hard link":    {Typeflag: tar.TypeLink, Name: "results/link", Linkname: "/etc/passwd"},
		"device":       {Typeflag: tar.TypeChar, Name: "results/null"},
	} {
		base := t.TempDir()
		_, _, err := Unpack(archive(t, h), map[string]string{InResults: filepath.Join(base, "in", "results")}, nil)
		if err == nil {
			t.Errorf("%s: %q was accepted", what, h.Name)
		}
		if _, err := os.Lstat(filepath.Join(base, "escaped")); err == nil {
			t.Errorf("%s: a file left its folder", what)
		}
	}

	// A link that is there already does not lead out either.
	base, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Unpack(archive(t, file("results/link/escaped")), map[string]string{InResults: base}, nil); err == nil {
		t.Error("a file was written through a link that leads out")
	}
	if left, _ := os.ReadDir(outside); len(left) != 0 {
		t.Errorf("%v lies outside", left)
	}
}

func TestFilesAreLeftOutAndCounted(t *testing.T) {
	dir := t.TempDir()
	b := archive(t, &tar.Header{Typeflag: tar.TypeReg, Name: "results/a", Size: 3, Mode: 0o644},
		&tar.Header{Typeflag: tar.TypeReg, Name: "results/b", Size: 3, Mode: 0o644})
	names, skipped, err := Unpack(b, map[string]string{InResults: dir}, func(n string) bool { return n == "results/b" })
	if err != nil || strings.Join(names, " ") != "results/b" || strings.Join(skipped, " ") != "results/a" {
		t.Fatalf("names %v, skipped %v, %v", names, skipped, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "a")); err == nil {
		t.Error("a file that was turned down was written")
	}

	var huge bytes.Buffer
	gz := gzip.NewWriter(&huge)
	if err := tar.NewWriter(gz).WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "results/huge", Size: maxUnpackBytes + 1, Mode: 0o644}); err != nil {
		t.Fatal(err)
	}
	gz.Close()
	if _, _, err := Unpack(&huge, map[string]string{InResults: dir}, nil); err == nil || !strings.Contains(err.Error(), "more files") {
		t.Errorf("a file over the limit: %v", err)
	}
}

// Messages arrive whole beside whatever else is printed.
func TestFramesBetweenOtherOutput(t *testing.T) {
	r, w := io.Pipe()
	fw := NewFrameWriter(w)
	go func() {
		io.WriteString(w, "a banner\nhalf a li")
		fw.Send(Frame{T: FrameLog, Text: "with a\nline break", Level: "info"})
		var files sync.Mutex
		fw.SendFiles(FilesList, &files, func(to io.Writer) error {
			_, err := to.Write(bytes.Repeat([]byte("f"), 2*FileChunk+5))
			return err
		})
		io.WriteString(w, "more")
		fw.Send(Frame{T: FrameEnd, Level: EndOK})
		w.Close()
	}()
	var kinds []string
	size := 0
	end, err := ReadFrames(r, func(f Frame) error {
		if len(kinds) == 0 || kinds[len(kinds)-1] != f.T {
			kinds = append(kinds, f.T)
		}
		size += len(f.Data)
		if f.T == FrameLog && f.Text != "with a\nline break" {
			t.Errorf("text %q", f.Text)
		}
		return nil
	})
	if err != nil || end.Level != EndOK || strings.Join(kinds, " ") != "log file fileend" || size != 2*FileChunk+5 {
		t.Fatalf("end %+v, %v, kinds %v, %d bytes", end, err, kinds, size)
	}
}

// An output that just stops is never a scan that ended well.
func TestAnOutputThatStopsIsAnError(t *testing.T) {
	var b bytes.Buffer
	NewFrameWriter(&b).Send(Frame{T: FrameLog, Text: "x"})
	if _, err := ReadFrames(&b, func(Frame) error { return nil }); !errors.Is(err, ErrNoEnd) {
		t.Errorf("got %v", err)
	}
	want := errors.New("no room")
	NewFrameWriter(&b).Send(Frame{T: FrameLog, Text: "x"})
	if _, err := ReadFrames(&b, func(Frame) error { return want }); !errors.Is(err, want) {
		t.Errorf("got %v", err)
	}
}

func TestTheWorkerNoticesThatAutoARIsGone(t *testing.T) {
	saved := silence
	silence = 80_000_000 // 80 ms
	defer func() { silence = saved }()
	for name, hangUp := range map[string]bool{"closed": true, "silent": false} {
		r, w := io.Pipe()
		go io.WriteString(w, `{"Kind":"scan","ScanID":"s1"}`+"\n")
		l, job, _, err := Accept(r, io.Discard)
		if err != nil || job.ScanID != "s1" {
			t.Fatal(job, err)
		}
		l.Listen()
		if hangUp {
			w.Close()
		}
		<-l.Gone() // the test's own time limit is the check
		if err := l.Ask("scope", "example.com", nil); err == nil {
			t.Errorf("%s: a question was answered", name)
		}
	}
}

func TestImageNames(t *testing.T) {
	for name, ok := range map[string]bool{
		"ghcr.io/h0tak88r/autoar:v7.22.0": true, "registry.example.com:5000/a/b@sha256:0123": true,
		"": false, "-v": false, "a b": false, "a;id": false, "$(id)": false, "a\nb": false, "a'b": false,
	} {
		if imageName.MatchString(name) != ok {
			t.Errorf("%q: want %v", name, ok)
		}
	}
}

func TestTheReasonAWorkerGives(t *testing.T) {
	for text, want := range map[string]string{
		"docker: Error response from daemon: no space left on device.\n\nRun 'docker run --help' for more information\n": "Error response from daemon: no space left on device.",
		"x\npanic: out of range\n\ngoroutine 1 [running]:\nmain.main()\n":                                                "panic: out of range",
		"": "",
	} {
		var tl tail
		tl.Write([]byte(text))
		if got := tl.why(); got != want {
			t.Errorf("%q: %q", text, got)
		}
	}
}
