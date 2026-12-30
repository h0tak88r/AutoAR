package gitobj

import (
	"bytes"
	"cmp"
	"compress/zlib"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// store writes a git directory by hand.
type store struct {
	t   testing.TB
	top string // the directory that is opened
	dir string // of the repository in it
}

func newStore(t testing.TB) *store {
	return newStoreAt(t, t.TempDir(), ".git")
}

func newStoreAt(t testing.TB, top, dir string) *store {
	s := &store{t, top, dir}
	s.write("HEAD", "ref: refs/heads/main\n")
	s.mkdir("objects/pack")
	s.mkdir("refs/heads")
	return s
}

func (s *store) path(name string) string { return filepath.Join(s.top, s.dir, name) }

func (s *store) mkdir(name string) {
	s.t.Helper()
	if err := os.MkdirAll(s.path(name), 0o755); err != nil {
		s.t.Fatal(err)
	}
}

func (s *store) write(name, content string) {
	s.t.Helper()
	s.mkdir(path.Dir(name))
	if err := os.WriteFile(s.path(name), []byte(content), 0o644); err != nil {
		s.t.Fatal(err)
	}
}

func (s *store) tryOpenCloser(lim Limits) (*Repo, func(), error) {
	s.t.Helper()
	root, err := os.OpenRoot(s.top)
	if err != nil {
		s.t.Fatal(err)
	}
	r, err := Open(root, lim)
	if err != nil {
		root.Close()
		return nil, nil, err
	}
	return r, func() {
		r.Close()
		root.Close()
	}, nil
}

func (s *store) tryOpen(lim Limits) (*Repo, error) {
	s.t.Helper()
	r, closeRepo, err := s.tryOpenCloser(lim)
	if err == nil {
		s.t.Cleanup(closeRepo)
	}
	return r, err
}

func (s *store) open(lim Limits) *Repo {
	s.t.Helper()
	r, err := s.tryOpen(lim)
	if err != nil {
		s.t.Fatal(err)
	}
	return r
}

func (s *store) openCloser(lim Limits) (*Repo, func()) {
	s.t.Helper()
	r, closeRepo, err := s.tryOpenCloser(lim)
	if err != nil {
		s.t.Fatal(err)
	}
	return r, closeRepo
}

func hashOf(k kind, data []byte) ID {
	return sha1.Sum(append(fmt.Appendf(nil, "%s %d\x00", k, len(data)), data...))
}

var deflater = zlib.NewWriter(nil) // making one is slow

func deflate(data []byte) []byte {
	var b bytes.Buffer
	deflater.Reset(&b)
	deflater.Write(data)
	deflater.Close()
	return b.Bytes()
}

func loosePath(id ID) string { return "objects/" + id.String()[:2] + "/" + id.String()[2:] }

func (s *store) loose(k kind, data string) ID {
	id := hashOf(k, []byte(data))
	s.write(loosePath(id), string(deflate(fmt.Appendf(nil, "%s %d\x00%s", k, len(data), data))))
	return id
}

func (s *store) blob(data string) ID { return s.loose(kindBlob, data) }

func treeText(entries ...File) string {
	var b strings.Builder
	for _, e := range entries {
		fmt.Fprintf(&b, "%o %s\x00%s", e.Mode, e.Path, e.ID[:])
	}
	return b.String()
}

func (s *store) tree(entries ...File) ID { return s.loose(kindTree, treeText(entries...)) }

func commitText(tree ID, date int64, parents ...ID) string {
	text := fmt.Sprintf("tree %s\n", tree)
	for _, p := range parents {
		text += fmt.Sprintf("parent %s\n", p)
	}
	return text + fmt.Sprintf("author A <a@example.test> 1 +0000\ncommitter B > C <b@example.test> %d +0100\n\nmessage\n\ncommitter X <x@example.test> 5 +0000\n", date)
}

func (s *store) commit(tree ID, date int64, parents ...ID) ID {
	return s.loose(kindCommit, commitText(tree, date, parents...))
}

func (s *store) tag(target ID, k kind) ID {
	return s.loose(kindTag, fmt.Sprintf("object %s\ntype %s\ntag v1\ntagger A <a@example.test> 1 +0000\n\nmessage\n", target, k))
}

// packWriter writes a pack and its index.
type packWriter struct {
	data []byte
	ids  []ID
	offs map[ID]int64
	text map[ID][]byte
	kind map[ID]kind
}

func newPack() *packWriter {
	return &packWriter{make([]byte, 12), nil, map[ID]int64{}, map[ID][]byte{}, map[ID]kind{}}
}

// raw adds an entry: a header that says size, what comes before the content, and the content.
func (p *packWriter) raw(id ID, k kind, size int, before, compressed []byte) {
	p.ids = append(p.ids, id)
	p.offs[id] = int64(len(p.data))
	b := byte(k)<<4 | byte(size&15)
	for size >>= 4; size > 0; size >>= 7 {
		p.data = append(p.data, b|0x80)
		b = byte(size & 0x7f)
	}
	p.data = append(append(append(p.data, b), before...), compressed...)
}

func (p *packWriter) add(k kind, data string) ID {
	id := hashOf(k, []byte(data))
	p.text[id], p.kind[id] = []byte(data), k
	p.raw(id, k, len(data), nil, deflate([]byte(data)))
	return id
}

// delta adds data as a delta against base, by its id or by its distance.
func (p *packWriter) delta(base ID, data string, byID bool) ID {
	id := hashOf(p.kind[base], []byte(data))
	d := makeDelta(p.text[base], []byte(data))
	p.text[id], p.kind[id] = []byte(data), p.kind[base]
	if byID {
		p.raw(id, refDelta, len(d), base[:], deflate(d))
	} else {
		p.raw(id, ofsDelta, len(d), distance(int64(len(p.data))-p.offs[base]), deflate(d))
	}
	return id
}

func distance(n int64) []byte {
	b := []byte{byte(n & 0x7f)}
	for n >>= 7; n > 0; n >>= 7 {
		n--
		b = append([]byte{0x80 | byte(n&0x7f)}, b...)
	}
	return b
}

// makeDelta copies the common start and end and brings the rest itself.
func makeDelta(base, data []byte) []byte {
	head := 0
	for head < len(base) && head < len(data) && base[head] == data[head] {
		head++
	}
	tail := 0
	for tail < len(base)-head && tail < len(data)-head && base[len(base)-1-tail] == data[len(data)-1-tail] {
		tail++
	}
	d := binary.AppendUvarint(binary.AppendUvarint(nil, uint64(len(base))), uint64(len(data)))
	d = appendCopy(d, 0, head)
	for part := range slices.Chunk(data[head:len(data)-tail], 127) {
		d = append(append(d, byte(len(part))), part...)
	}
	return appendCopy(d, len(base)-tail, tail)
}

func appendCopy(d []byte, off, size int) []byte {
	for size > 0 {
		n := min(size, 1<<16)
		op := len(d)
		d = append(d, 0x80)
		for i, b := range []byte{byte(off), byte(off >> 8), byte(off >> 16), byte(off >> 24), byte(n), byte(n >> 8)} {
			if b != 0 {
				d[op] |= 1 << i
				d = append(d, b)
			}
		}
		off, size = off+n, size-n
	}
	return d
}

// files gives the pack and its index. With far, every offset is in the 8 byte table.
func (p *packWriter) files(far bool) (pack, idx []byte) {
	pack = slices.Clone(p.data)
	copy(pack, "PACK\x00\x00\x00\x02")
	binary.BigEndian.PutUint32(pack[8:], uint32(len(p.ids)))
	sum := sha1.Sum(pack)
	pack = append(pack, sum[:]...)

	ids := slices.SortedFunc(slices.Values(p.ids), func(a, b ID) int { return bytes.Compare(a[:], b[:]) })
	idx = []byte("\xfftOc\x00\x00\x00\x02")
	for b := range 256 {
		n, _ := slices.BinarySearchFunc(ids, b+1, func(id ID, b int) int { return cmp.Compare(int(id[0]), b) })
		idx = binary.BigEndian.AppendUint32(idx, uint32(n))
	}
	for _, id := range ids {
		idx = append(idx, id[:]...)
	}
	idx = append(idx, make([]byte, 4*len(ids))...)
	var large []byte
	for i, id := range ids {
		if far {
			idx = binary.BigEndian.AppendUint32(idx, 1<<31|uint32(i))
			large = binary.BigEndian.AppendUint64(large, uint64(p.offs[id]))
		} else {
			idx = binary.BigEndian.AppendUint32(idx, uint32(p.offs[id]))
		}
	}
	idx = append(append(idx, large...), sum[:]...)
	end := sha1.Sum(idx)
	return pack, append(idx, end[:]...)
}

func (s *store) pack(name string, p *packWriter, far bool) {
	pack, idx := p.files(far)
	s.write("objects/pack/"+name+".pack", string(pack))
	s.write("objects/pack/"+name+".idx", string(idx))
}

func wantErr(t *testing.T, err, want error, text string) {
	t.Helper()
	if !errors.Is(err, want) || !strings.Contains(err.Error(), text) {
		t.Fatalf("error %v, want %v with %q", err, want, text)
	}
}

func resolve(t testing.TB, r *Repo, rev string) Commit {
	t.Helper()
	c, err := r.Resolve(rev)
	if err != nil {
		t.Fatalf("Resolve(%q): %v", rev, err)
	}
	return c
}

func numbered(from, to int) string {
	var b strings.Builder
	for i := from; i < to; i++ {
		fmt.Fprintf(&b, "line %d of a file\n", i)
	}
	return b.String()
}
