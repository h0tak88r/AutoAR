package gitobj

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestReadPackedObjects(t *testing.T) {
	texts := []string{numbered(0, 3000), numbered(5, 3000), numbered(5, 2990) + "end", "", "short", strings.Repeat("ab", 100_000)}
	for _, far := range []bool{false, true} {
		for _, byID := range []bool{false, true} {
			t.Run(fmt.Sprintf("far=%v byID=%v", far, byID), func(t *testing.T) {
				s := newStore(t)
				p := newPack()
				ids := []ID{p.add(kindBlob, texts[0])}
				for i, text := range texts[1:] {
					ids = append(ids, p.delta(ids[i], text, byID))
				}
				s.pack("p", p, far)
				r := s.open(Limits{})
				for round := range 3 { // the later ones use the cache
					for i, id := range ids {
						got, err := r.Blob(id, 0)
						if err != nil || string(got) != texts[i] {
							t.Fatalf("round %d: object %d: %d bytes, %v", round, i, len(got), err)
						}
						clear(got) // what the caller does with it must not reach the cache
					}
				}
				if len(r.bases) != len(texts)-1 {
					t.Errorf("%d bases in the cache", len(r.bases))
				}
			})
		}
	}
}

func TestSeveralPacks(t *testing.T) {
	s := newStore(t)
	var ids []ID
	for i := range 4 {
		p := newPack()
		ids = append(ids, p.add(kindBlob, fmt.Sprint(i)), p.add(kindBlob, fmt.Sprint("x", i)))
		s.pack(fmt.Sprint("p", i), p, false)
	}
	r := s.open(Limits{})
	for _, i := range []int{0, 7, 2, 5, 0, 1, 6, 4, 3, 7} {
		if got, err := r.Blob(ids[i], 0); err != nil || hashOf(kindBlob, got) != ids[i] {
			t.Fatalf("%d: %q, %v", i, got, err)
		}
	}
}

func TestBlobLimit(t *testing.T) {
	s := newStore(t)
	p := newPack()
	base := p.add(kindBlob, numbered(0, 100))
	delta := p.delta(base, numbered(0, 120), false)
	whole := p.add(kindBlob, numbered(1, 90))
	s.pack("p", p, false)
	alone := s.blob(numbered(7, 100))
	r := s.open(Limits{MaxObject: 2500})
	for round := range 2 {
		for _, c := range []struct {
			id   ID
			text string
		}{{base, numbered(0, 100)}, {delta, numbered(0, 120)}, {whole, numbered(1, 90)}, {alone, numbered(7, 100)}} {
			size := int64(len(c.text))
			if got, err := r.Blob(c.id, size); err != nil || string(got) != c.text {
				t.Fatalf("round %d: %d bytes, %v", round, len(got), err)
			}
			_, err := r.Blob(c.id, size-1)
			wantErr(t, err, ErrTooLarge, fmt.Sprintf("has %d bytes, the limit is %d", size, size-1))
		}
	}
	small := s.open(Limits{MaxObject: 100})
	for _, id := range []ID{base, delta, alone} {
		_, err := small.Blob(id, 1<<40)
		wantErr(t, err, ErrTooLarge, "limit is 100")
	}
}

func TestBudget(t *testing.T) {
	s := newStore(t)
	id := s.blob(strings.Repeat("x", 1000))
	r := s.open(Limits{MaxTotal: 2500})
	for range 2 {
		if _, err := r.Blob(id, 0); err != nil {
			t.Fatal(err)
		}
	}
	_, err := r.Blob(id, 0)
	wantErr(t, err, ErrBudget, "2500 bytes")

	// The result of a delta counts too.
	p := newPack()
	base := p.add(kindBlob, strings.Repeat("y", 1000))
	delta := p.delta(base, strings.Repeat("y", 1001), false)
	s.pack("p", p, false)
	_, err = s.open(Limits{MaxTotal: 1500}).Blob(delta, 0)
	wantErr(t, err, ErrBudget, "1500 bytes")

	oneCommit(s)
	_, err = s.tryOpen(Limits{Deadline: time.Now().Add(-time.Second)})
	wantErr(t, err, ErrBudget, "out of time")
	r = s.open(Limits{Deadline: time.Now().Add(time.Hour)})
	resolve(t, r, "main")
	r.lim.Deadline = time.Now().Add(-time.Second)
	_, err = r.Resolve("main")
	wantErr(t, err, ErrBudget, "out of time")
}

func TestDeltaChainLength(t *testing.T) {
	for _, byID := range []bool{false, true} {
		s := newStore(t)
		p := newPack()
		last := p.add(kindBlob, "0")
		var ids []ID
		for i := range maxChain + 1 {
			last = p.delta(last, fmt.Sprint(i+1), byID)
			ids = append(ids, last)
		}
		s.pack("p", p, false)
		_, err := s.open(Limits{}).Blob(ids[maxChain], 0)
		wantErr(t, err, ErrCorrupt, "longer than 4096")
		if got, err := s.open(Limits{}).Blob(ids[maxChain-1], 0); err != nil || string(got) != "4096" {
			t.Fatalf("%q, %v", got, err)
		}
	}
}

func TestDeltaLoop(t *testing.T) {
	s := newStore(t)
	p := newPack()
	a, b := ID{1}, ID{2}
	d := deflate(makeDelta([]byte("x"), []byte("x")))
	p.raw(a, refDelta, 4, b[:], d)
	p.raw(b, refDelta, 4, a[:], d)
	s.pack("p", p, false)
	r := s.open(Limits{})
	_, err := r.Blob(a, 0)
	wantErr(t, err, ErrCorrupt, "loop")
	_, err = r.Resolve(a.String())
	wantErr(t, err, ErrCorrupt, "loop")
}

func TestCacheIsBounded(t *testing.T) {
	r := newStore(t).open(Limits{})
	add := func(off, size int) { r.remember(object{place: place{nil, int64(off)}, data: make([]byte, size)}) }
	for i := range 4 {
		add(i, maxBaseCache/4)
	}
	add(9, maxBaseCache/4+1) // too large to keep
	add(3, 1)                // there already
	if len(r.bases) != 4 || r.baseSize != maxBaseCache {
		t.Fatalf("%d bases, %d bytes", len(r.bases), r.baseSize)
	}
	if _, _, err := r.chain(place{nil, 0}); err != nil { // used, so 1 is now the oldest
		t.Fatal(err)
	}
	add(5, 1)
	if _, ok := r.bases[place{nil, 1}]; ok || len(r.bases) != 4 || r.recent.Len() != 4 || r.baseSize != maxBaseCache*3/4+1 {
		t.Fatalf("%d bases, %d bytes, the oldest is there: %v", len(r.bases), r.baseSize, ok)
	}
}

func TestApplyDelta(t *testing.T) {
	r := newStore(t).open(Limits{MaxObject: 1 << 20})
	base := []byte(strings.Repeat("0123456789", 7000))
	head := func(from, to int) []byte {
		return binary.AppendUvarint(binary.AppendUvarint(nil, uint64(from)), uint64(to))
	}
	n := len(base)
	for _, c := range []struct {
		name  string
		delta []byte
		want  string
		err   error
	}{
		{"insert and copy", append(head(n, 5), 2, 'a', 'b', 0x91, 3, 3), "ab345", nil},
		{"size 0 is 64 KiB", append(head(n, 1<<16), 0x80), string(base[:1<<16]), nil},
		{"last byte", append(head(n, 1), 0x97, 0x6f, 0x11, 0x01, 1), "9", nil},
		{"behind the base", append(head(n, 1), 0x97, 0x70, 0x11, 0x01, 1), "", ErrCorrupt},
		{"over the end of the base", append(head(n, 2), 0x97, 0x6f, 0x11, 0x01, 2), "", ErrCorrupt},
		{"far offset", append(head(n, 1), 0x9f, 0xff, 0xff, 0xff, 0xff, 1), "", ErrCorrupt},
		{"other base", append(head(n-1, 1), 0x90, 1), "", ErrCorrupt},
		{"reserved", append(head(n, 0), 0), "", ErrCorrupt},
		{"insert cut", append(head(n, 3), 3, 'a', 'b'), "", ErrCorrupt},
		{"copy cut", append(head(n, 3), 0x91, 1), "", ErrCorrupt},
		{"too long", append(head(n, 1), 2, 'a', 'b'), "", ErrCorrupt},
		{"too short", append(head(n, 3), 2, 'a', 'b'), "", ErrCorrupt},
		{"huge result", head(n, 1<<20+1), "", ErrTooLarge},
		{"no header", nil, "", ErrCorrupt},
		{"half a header", []byte{0x80}, "", ErrCorrupt},
		{"one size", []byte{1}, "", ErrCorrupt},
		{"overflow", append(bytes.Repeat([]byte{0xff}, 9), 1, 1), "", ErrCorrupt},
	} {
		got, err := r.applyDelta(base, c.delta)
		if !errors.Is(err, c.err) || string(got) != c.want {
			t.Errorf("%s: %d bytes, %v", c.name, len(got), err)
		}
	}
	// Each byte copies 64 KiB, but the result says it has one byte.
	many := append(head(n, 1), bytes.Repeat([]byte{0x80}, 1000)...)
	if size := allocated(func() { r.applyDelta(base, many) }); size > 1<<20 {
		t.Errorf("%d bytes allocated", size)
	}
}

func TestBrokenPacks(t *testing.T) {
	text := numbered(0, 50)
	id := hashOf(kindBlob, []byte(text))
	build := func(change func(p *packWriter)) func(*store) {
		return func(s *store) {
			p := newPack()
			change(p)
			s.pack("p", p, false)
		}
	}
	// damage writes a good pack with a delta and changes the bytes of its files.
	damage := func(change func(pack, idx []byte) ([]byte, []byte)) func(*store) {
		return func(s *store) {
			p := newPack()
			p.delta(p.add(kindBlob, numbered(0, 51)), text, true)
			pack, idx := change(p.files(false))
			s.write("objects/pack/p.pack", string(pack))
			s.write("objects/pack/p.idx", string(idx))
		}
	}
	put := func(b []byte, at int, v uint32) { binary.BigEndian.PutUint32(b[at:], v) }
	z := deflate([]byte(text))
	const names, offsets = 1032, 1032 + 2*24
	for _, c := range []struct {
		name string
		make func(*store)
		err  error
		text string
	}{
		{"good", damage(func(p, i []byte) ([]byte, []byte) { return p, i }), nil, ""},
		{"declared too small", build(func(p *packWriter) { p.raw(id, kindBlob, len(text)-1, nil, z) }), ErrCorrupt, "does not end"},
		{"declared too large", build(func(p *packWriter) { p.raw(id, kindBlob, len(text)+1, nil, z) }), ErrCorrupt, "EOF"},
		{"declared far too large", build(func(p *packWriter) { p.raw(id, kindBlob, 30<<20, nil, z) }), ErrCorrupt, "shorter than it says"},
		{"over the limit", build(func(p *packWriter) { p.raw(id, kindBlob, 33<<20, nil, z) }), ErrTooLarge, ""},
		{"size overflows", build(func(p *packWriter) {
			p.raw(id, kindBlob, 0, nil, nil)
			p.data[len(p.data)-1] |= 0x80
			p.data = append(append(p.data, bytes.Repeat([]byte{0xff}, 12)...), 1)
		}), ErrCorrupt, "bad object"},
		{"other content", build(func(p *packWriter) { p.raw(id, kindBlob, 5, nil, deflate([]byte("other"))) }), ErrCorrupt, "another content"},
		{"tree in place of a blob", build(func(p *packWriter) { p.raw(id, kindTree, len(text), nil, z) }), ErrCorrupt, "is a tree, not a blob"},
		{"kind 0", build(func(p *packWriter) { p.raw(id, 0, len(text), nil, z) }), ErrCorrupt, "bad object"},
		{"kind 5", build(func(p *packWriter) { p.raw(id, 5, len(text), nil, z) }), ErrCorrupt, "bad object"},
		{"not zlib", build(func(p *packWriter) { p.raw(id, kindBlob, len(text), nil, []byte(text)) }), ErrCorrupt, "zlib"},
		{"checksum of zlib", build(func(p *packWriter) {
			bad := bytes.Clone(z)
			bad[len(bad)-1] ^= 1
			p.raw(id, kindBlob, len(text), nil, bad)
		}), ErrCorrupt, "does not end"},
		{"base before the pack", build(func(p *packWriter) { p.raw(id, ofsDelta, 4, distance(13), z) }), ErrCorrupt, "bad object"},
		{"base in the header", build(func(p *packWriter) { p.raw(id, ofsDelta, 4, distance(1), z) }), ErrCorrupt, "bad object"},
		{"base is itself", build(func(p *packWriter) { p.raw(id, ofsDelta, 4, distance(0), z) }), ErrCorrupt, "bad object"},
		{"endless distance", build(func(p *packWriter) { p.raw(id, ofsDelta, 4, bytes.Repeat([]byte{0xff}, 60), z) }), ErrCorrupt, "bad object"},
		{"distance cut", build(func(p *packWriter) { p.raw(id, ofsDelta, 4, []byte{0x80}, nil) }), ErrCorrupt, "bad object"},
		{"base id cut", build(func(p *packWriter) {
			base := ID{1} // the bytes that are not there would be zero
			p.raw(base, kindBlob, 1, nil, deflate([]byte("x")))
			p.raw(id, refDelta, 4, base[:19], nil)
		}), ErrCorrupt, "bad object"},
		{"size cut", build(func(p *packWriter) {
			p.raw(id, kindBlob, 0, nil, nil)
			p.data[len(p.data)-1] |= 0x80
		}), ErrCorrupt, "bad object"},
		{"base not there", build(func(p *packWriter) { p.raw(id, refDelta, 4, make([]byte, 20), z) }), ErrCorrupt, "bad object"},
		{"delta outside its base", build(func(p *packWriter) {
			base := p.add(kindBlob, "abc")
			d := []byte{3, 4, 0x90, 4}
			p.raw(id, refDelta, len(d), base[:], deflate(d))
		}), ErrCorrupt, "does not fit its base"},
		{"pack cut", damage(func(p, i []byte) ([]byte, []byte) { return p[:len(p)-40], i }), ErrCorrupt, ""},
		{"pack almost empty", damage(func(p, i []byte) ([]byte, []byte) { return p[:12], i }), ErrCorrupt, "no object at"},
		{"pack empty", damage(func(p, i []byte) ([]byte, []byte) { return nil, i }), ErrCorrupt, "does not fit its index"},
		{"no pack signature", damage(func(p, i []byte) ([]byte, []byte) { p[0] = 'p'; return p, i }), ErrCorrupt, "does not fit its index"},
		{"pack version 4", damage(func(p, i []byte) ([]byte, []byte) { p[7] = 4; return p, i }), ErrCorrupt, "does not fit its index"},
		{"pack version 3", damage(func(p, i []byte) ([]byte, []byte) { p[7] = 3; return p, i }), nil, ""},
		{"other count", damage(func(p, i []byte) ([]byte, []byte) { p[11]++; return p, i }), ErrCorrupt, "does not fit its index"},
		{"offsets behind the pack", damage(func(p, i []byte) ([]byte, []byte) {
			put(i, offsets, uint32(len(p)-20))
			put(i, offsets+4, uint32(len(p)-20))
			return p, i
		}), ErrCorrupt, "no object at"},
		{"offsets in the header", damage(func(p, i []byte) ([]byte, []byte) {
			put(i, offsets, 11)
			put(i, offsets+4, 11)
			return p, i
		}), ErrCorrupt, "no object at 11"},
		{"8 byte offset without a table", damage(func(p, i []byte) ([]byte, []byte) {
			put(i, offsets, 1<<31)
			put(i, offsets+4, 1<<31)
			return p, i
		}), ErrCorrupt, "not in its table"},
		{"negative 8 byte offset", damage(func(p, i []byte) ([]byte, []byte) {
			put(i, offsets, 1<<31)
			put(i, offsets+4, 1<<31)
			return p, append(i, bytes.Repeat([]byte{0xff}, 8)...) // now the table begins with a checksum
		}), ErrCorrupt, "no object at"},
		{"index cut", damage(func(p, i []byte) ([]byte, []byte) { return p, i[:len(i)-1] }), ErrMissing, "shorter than its own table"},
		{"index without a table", damage(func(p, i []byte) ([]byte, []byte) { return p, i[:names-1] }), ErrMissing, "EOF"},
		{"index version 1", damage(func(p, i []byte) ([]byte, []byte) { return p, i[8:] }), ErrMissing, "version 2"},
		{"index version 3", damage(func(p, i []byte) ([]byte, []byte) { i[7] = 3; return p, i }), ErrMissing, "version 2"},
		{"fan-out says too much", damage(func(p, i []byte) ([]byte, []byte) { put(i, names-4, 1<<32-1); return p, i }), ErrMissing, "shorter than its own table"},
		{"fan-out not in order", damage(func(p, i []byte) ([]byte, []byte) { put(i, 8, 5); return p, i }), ErrMissing, "not in order"},
		{"fan-out moved", damage(func(p, i []byte) ([]byte, []byte) {
			for k := range 255 {
				put(i, 8+4*k, 0)
			}
			return p, i
		}), ErrCorrupt, "bad object"}, // the first one is found by luck, its base is not
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newStore(t)
			c.make(s)
			var got []byte
			var err error
			r := s.open(Limits{})
			if n := allocated(func() { got, err = r.Blob(id, 0) }); n > 1<<20 {
				t.Errorf("%d bytes allocated", n)
			}
			if c.err == nil {
				if err != nil || string(got) != text {
					t.Fatalf("%q, %v", got, err)
				}
				return
			}
			wantErr(t, err, c.err, c.text)
		})
	}
}

func TestBrokenLooseObjects(t *testing.T) {
	id := ID{0xab, 1}
	for _, c := range []struct {
		name string
		file []byte
		err  error
		text string
	}{
		{"empty", nil, ErrCorrupt, "EOF"},
		{"not zlib", []byte("blob 1\x00x"), ErrCorrupt, "zlib"},
		{"no zero byte", deflate([]byte("blob 1")), ErrCorrupt, "EOF"},
		{"long header", deflate([]byte(strings.Repeat("b", 100))), ErrCorrupt, "bad header"},
		{"unknown kind", deflate([]byte("blub 1\x00x")), ErrCorrupt, "bad header"},
		{"no kind", deflate([]byte(" 1\x00x")), ErrCorrupt, "bad header"},
		{"no size", deflate([]byte("blob\x00x")), ErrCorrupt, "bad header"},
		{"negative size", deflate([]byte("blob -1\x00x")), ErrCorrupt, "bad header"},
		{"size overflows", deflate([]byte("blob 9223372036854775807\x00x")), ErrCorrupt, "bad header"},
		{"over the limit", deflate([]byte("blob 33554433\x00x")), ErrTooLarge, "33554433"},
		{"far too short", deflate([]byte("blob 33554432\x00x")), ErrCorrupt, "shorter than it says"},
		{"too short", deflate([]byte("blob 2\x00x")), ErrCorrupt, "EOF"},
		{"too long", deflate([]byte("blob 2\x00xyz")), ErrCorrupt, "does not end"},
		{"zip bomb", deflate(append([]byte("blob 1\x00"), make([]byte, 8<<20)...)), ErrCorrupt, "does not end"},
		{"other content", deflate([]byte("blob 1\x00x")), ErrCorrupt, "another content"},
		{"cut", deflate([]byte("blob 1000\x00" + strings.Repeat("x", 1000)))[:15], ErrCorrupt, "EOF"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newStore(t)
			s.write(loosePath(id), string(c.file))
			r := s.open(Limits{})
			var err error
			if n := allocated(func() { _, err = r.Blob(id, 0) }); n > 1<<20 {
				t.Errorf("%d bytes allocated", n)
			}
			wantErr(t, err, c.err, c.text)
			wantErr(t, err, c.err, "object "+id.String())
		})
	}
	s := newStore(t)
	s.mkdir(loosePath(id))
	_, err := s.open(Limits{}).Blob(id, 0)
	wantErr(t, err, ErrCorrupt, "not a regular file")
	_, err = s.open(Limits{}).Blob(ID{1}, 0)
	wantErr(t, err, ErrMissing, "shallow or partial")
}

// A pack that is opened late can be gone by then.
func TestPackVanishes(t *testing.T) {
	s := newStore(t)
	p := newPack()
	id := p.add(kindBlob, "x")
	s.pack("p", p, false)
	r := s.open(Limits{})
	if err := os.Remove(s.path("objects/pack/p.pack")); err != nil {
		t.Skip(err)
	}
	if _, err := r.Blob(id, 0); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}
