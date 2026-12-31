package gitobj

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
)

// kind is the type of an object, with its number in a pack.
type kind byte

const (
	kindCommit kind = 1
	kindTree   kind = 2
	kindBlob   kind = 3
	kindTag    kind = 4
	ofsDelta   kind = 6 // the base is given by its distance in the pack
	refDelta   kind = 7 // the base is given by its id
)

var kindNames = [...]string{kindCommit: "commit", kindTree: "tree", kindBlob: "blob", kindTag: "tag"}

func (k kind) String() string { return kindNames[k] }

const (
	maxChain     = 4096     // deltas between an object and its base
	maxBaseCache = 32 << 20 // bytes of delta bases that are kept
	maxDeflate   = 1032     // deflate cannot shrink data more than this
	idxFanout    = 8        // offset of the fan-out table in an index
	idxNames     = idxFanout + 256*4
)

// pack is a pack file with its index of version 2: the ids in order, a checksum for
// each one, a 4 byte offset for each one, and the 8 byte offsets that did not fit.
type pack struct {
	name   string // without an extension
	idx    *os.File
	data   *os.File // nil until an object is read from it
	end    int64    // of the objects in the pack, where its checksum begins
	fanout [256]uint32
	count  int64 // objects
	large  int64 // 8 byte offsets
}

// place is where an object is in a pack.
type place struct {
	p   *pack
	off int64
}

// object is an object, or a delta, whose content may not be read yet.
type object struct {
	place
	kind kind
	size int64  // of the content
	from int64  // of the compressed content in the pack
	data []byte // of a base that is in the cache
}

func (p *pack) close() error {
	err := p.idx.Close()
	if p.data != nil {
		err = errors.Join(err, p.data.Close())
	}
	return err
}

func (r *Repo) openPack(name string) (*pack, error) {
	f, size, err := r.openFile(name + ".idx")
	if err != nil {
		return nil, err
	}
	p := &pack{name: name, idx: f}
	if err := p.readFanout(size); err != nil {
		f.Close()
		return nil, fmt.Errorf("%w: %s.idx: %v", ErrCorrupt, name, err)
	}
	return p, nil
}

func (p *pack) readFanout(size int64) error {
	var head [idxNames]byte
	if _, err := p.idx.ReadAt(head[:], 0); err != nil {
		return err
	}
	if string(head[:idxFanout]) != "\xfftOc\x00\x00\x00\x02" {
		return errors.New("not an index of version 2")
	}
	last := uint32(0)
	for i := range p.fanout {
		p.fanout[i] = binary.BigEndian.Uint32(head[idxFanout+4*i:])
		if p.fanout[i] < last {
			return errors.New("the fan-out table is not in order")
		}
		last = p.fanout[i]
	}
	p.count = int64(last)
	rest := size - idxNames - p.count*(20+4+4) - 2*20
	if rest < 0 {
		return errors.New("shorter than its own table says")
	}
	p.large = rest / 8
	return nil
}

func (p *pack) id(i int64) (id ID, err error) {
	_, err = p.idx.ReadAt(id[:], idxNames+20*i)
	return id, err
}

// search gives the first position in the index whose id is not below id.
func (p *pack) search(id ID) (int64, error) {
	lo, hi := int64(0), int64(p.fanout[id[0]])
	if id[0] > 0 {
		lo = int64(p.fanout[id[0]-1])
	}
	for lo < hi {
		mid := (lo + hi) / 2
		at, err := p.id(mid)
		if err != nil {
			return 0, err
		}
		if bytes.Compare(at[:], id[:]) < 0 {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo, nil
}

// find gives the offset of an object in the pack, 0 when it is not there.
func (p *pack) find(id ID) (int64, error) {
	i, err := p.search(id)
	if err != nil || i == p.count {
		return 0, err
	}
	if at, err := p.id(i); err != nil || at != id {
		return 0, err
	}
	var b [8]byte
	if _, err := p.idx.ReadAt(b[:4], idxNames+24*p.count+4*i); err != nil {
		return 0, err
	}
	off := int64(binary.BigEndian.Uint32(b[:4]))
	if j := off - 1<<31; j >= 0 {
		if j >= p.large {
			return 0, fmt.Errorf("%w: %s.idx: an offset is not in its table", ErrCorrupt, p.name)
		}
		if _, err := p.idx.ReadAt(b[:], idxNames+28*p.count+8*j); err != nil {
			return 0, err
		}
		off = int64(min(binary.BigEndian.Uint64(b[:]), math.MaxInt64))
	}
	return off, p.check(off)
}

// check refuses an offset that is not among the objects of the pack.
func (p *pack) check(off int64) error {
	if off < 12 || p.data != nil && off >= p.end {
		return fmt.Errorf("%w: %s.pack has no object at %d", ErrCorrupt, p.name, off)
	}
	return nil
}

// openData opens the pack itself.
func (r *Repo) openData(p *pack) error {
	if p.data != nil {
		return nil
	}
	f, size, err := r.openFile(p.name + ".pack")
	if err != nil {
		return err
	}
	var head [12]byte
	_, err = f.ReadAt(head[:], 0)
	version := binary.BigEndian.Uint32(head[4:])
	if err != nil || string(head[:4]) != "PACK" || version != 2 && version != 3 || int64(binary.BigEndian.Uint32(head[8:])) != p.count {
		f.Close()
		return fmt.Errorf("%w: %s.pack does not fit its index", ErrCorrupt, p.name)
	}
	p.data, p.end = f, size-20
	return nil
}

// find looks an object up in the packs. The place is empty when none has it.
func (r *Repo) find(id ID) (place, error) {
	for i, p := range r.packs {
		off, err := p.find(id)
		if err != nil {
			return place{}, err
		}
		if off == 0 {
			continue
		}
		copy(r.packs[1:i+1], r.packs[:i])
		r.packs[0] = p
		return place{p, off}, r.openData(p)
	}
	return place{}, nil
}

// header reads the header of an object in a pack, and the place of the base of a delta.
func (r *Repo) header(at place) (o object, base int64, err error) {
	p := at.p
	if err := p.check(at.off); err != nil {
		return o, 0, err
	}
	bad := func() (object, int64, error) {
		return object{}, 0, fmt.Errorf("%w: %s.pack: bad object at %d", ErrCorrupt, p.name, at.off)
	}
	var buf [48]byte
	n, err := p.data.ReadAt(buf[:min(int64(len(buf)), p.end-at.off)], at.off)
	if err != nil {
		return o, 0, err
	}
	head := buf[:n]
	// The first byte has the kind and four bits of the size, the next ones seven each.
	o = object{place: at, kind: kind(head[0] >> 4 & 7), size: int64(head[0] & 15)}
	i := 1
	for shift := 4; head[i-1]&0x80 != 0; shift += 7 {
		if i == n || shift > 50 {
			return bad()
		}
		o.size |= int64(head[i]&0x7f) << shift
		i++
	}
	switch o.kind {
	case kindCommit, kindTree, kindBlob, kindTag:
	case ofsDelta:
		back := int64(-1)
		for more := true; more; i++ {
			if i == n {
				return bad()
			}
			back = (back+1)<<7 | int64(head[i]&0x7f)
			more = head[i]&0x80 != 0
		}
		// The base comes earlier, so a chain of these ends. A distance that overflowed
		// is refused here, or leads to an object whose content does not fit.
		if base = at.off - back; back <= 0 || base < 12 {
			return bad()
		}
	case refDelta:
		if i+20 > n {
			return bad()
		}
		// A pack is complete in itself: the base is in the same one.
		if base, err = p.find(ID(head[i : i+20])); err != nil {
			return o, 0, err
		}
		if base == 0 {
			return bad()
		}
		i += 20
	default:
		return bad()
	}
	o.from = at.off + int64(i)
	return o, base, nil
}

// chain follows the deltas of an object to the one that is stored whole, or that is
// in the cache.
func (r *Repo) chain(at place) (base object, deltas []object, err error) {
	for len(deltas) <= maxChain {
		if e, ok := r.bases[at]; ok {
			r.recent.MoveToFront(e)
			return *e.Value.(*object), deltas, nil
		}
		o, next, err := r.header(at)
		if err != nil || o.kind < ofsDelta {
			return o, deltas, err
		}
		deltas = append(deltas, o)
		at.off = next
	}
	return base, nil, fmt.Errorf("%w: %s.pack: a chain of deltas is a loop, or longer than %d", ErrCorrupt, at.p.name, maxChain)
}

// remember keeps a delta base: the objects of a walk often share theirs.
func (r *Repo) remember(o object) {
	if _, ok := r.bases[o.place]; ok || len(o.data) > maxBaseCache/4 {
		return
	}
	r.bases[o.place] = r.recent.PushFront(&o)
	r.baseSize += len(o.data)
	for r.baseSize > maxBaseCache {
		e := r.recent.Back()
		old := r.recent.Remove(e).(*object)
		delete(r.bases, old.place)
		r.baseSize -= len(old.data)
	}
}

// unpack reads an object of a pack.
func (r *Repo) unpack(at place, limit int64) (kind, []byte, error) {
	base, deltas, err := r.chain(at)
	if err != nil {
		return 0, nil, err
	}
	if len(deltas) == 0 {
		if base.data != nil {
			if base.size > limit {
				return 0, nil, tooLarge(base.size, limit)
			}
			return base.kind, slices.Clone(base.data), nil
		}
		data, err := r.content(base, limit)
		return base.kind, data, err
	}
	// The outermost delta has the size of the result: look at it before the work.
	last, err := r.content(deltas[0], r.lim.MaxObject)
	if err != nil {
		return 0, nil, err
	}
	if _, size, _, err := deltaSizes(last); err != nil {
		return 0, nil, err
	} else if size > limit {
		return 0, nil, tooLarge(size, limit)
	}
	if base.data == nil {
		if base.data, err = r.content(base, r.lim.MaxObject); err != nil {
			return 0, nil, err
		}
	}
	for i := len(deltas) - 1; i >= 0; i-- {
		r.remember(base)
		delta := last
		if i > 0 {
			if delta, err = r.content(deltas[i], r.lim.MaxObject); err != nil {
				return 0, nil, err
			}
		}
		data, err := r.applyDelta(base.data, delta)
		if err != nil {
			return 0, nil, err
		}
		base = object{place: deltas[i].place, kind: base.kind, size: int64(len(data)), data: data}
	}
	return base.kind, base.data, nil
}

func tooLarge(size, limit int64) error {
	return fmt.Errorf("%w: an object has %d bytes, the limit is %d", ErrTooLarge, size, limit)
}

// content inflates an object or a delta of a pack.
func (r *Repo) content(o object, limit int64) ([]byte, error) {
	if err := r.zlib(o.p.data, o.from, o.p.end); err != nil {
		return nil, err
	}
	return r.inflate(o.size, o.p.end-o.from, limit)
}

// zlib puts the one zlib reader on a part of a file.
func (r *Repo) zlib(f io.ReaderAt, from, to int64) error {
	section := io.NewSectionReader(f, from, to-from)
	var err error
	if r.inflater == nil {
		r.buffer = bufio.NewReader(section)
		r.inflater, err = zlib.NewReader(r.buffer)
	} else {
		r.buffer.Reset(section)
		err = r.inflater.(zlib.Resetter).Reset(r.buffer, nil)
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	return nil
}

// inflate reads the content of the object that the zlib reader is on. packed is the
// most that its compressed form can have: a small file cannot ask for much memory.
func (r *Repo) inflate(size, packed, limit int64) ([]byte, error) {
	if size > limit {
		return nil, tooLarge(size, limit)
	}
	if size/maxDeflate > packed {
		return nil, fmt.Errorf("%w: an object is shorter than it says", ErrCorrupt)
	}
	if err := r.spend(size); err != nil {
		return nil, err
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(r.inflater, data); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	// Reading the end also compares the checksum.
	if _, err := io.ReadFull(r.inflater, make([]byte, 1)); err != io.EOF {
		return nil, fmt.Errorf("%w: an object does not end where it should", ErrCorrupt)
	}
	return data, nil
}

// deltaSizes reads the header of a delta: the size of its base and of its result.
func deltaSizes(delta []byte) (from, to int64, rest []byte, err error) {
	a, n := binary.Uvarint(delta)
	b, m := binary.Uvarint(delta[max(n, 0):])
	if n <= 0 || m <= 0 || a > math.MaxInt64 || b > math.MaxInt64 {
		return 0, 0, nil, fmt.Errorf("%w: bad header of a delta", ErrCorrupt)
	}
	return int64(a), int64(b), delta[n+m:], nil
}

var errDelta = fmt.Errorf("%w: a delta does not fit its base", ErrCorrupt)

// applyDelta builds an object from its base: a delta is a list of parts to copy from
// the base and of parts that it brings itself.
func (r *Repo) applyDelta(base, delta []byte) ([]byte, error) {
	from, to, delta, err := deltaSizes(delta)
	if err != nil {
		return nil, err
	}
	if from != int64(len(base)) {
		return nil, errDelta
	}
	if to > r.lim.MaxObject {
		return nil, tooLarge(to, r.lim.MaxObject)
	}
	if err := r.spend(to); err != nil {
		return nil, err
	}
	out := make([]byte, 0, to)
	for len(delta) > 0 {
		op := delta[0]
		delta = delta[1:]
		part := delta
		if op&0x80 == 0 {
			if op == 0 || int(op) > len(delta) {
				return nil, errDelta
			}
			part, delta = delta[:op], delta[op:]
		} else {
			// Seven bits say which bytes of the offset and of the size follow.
			var arg [7]byte
			for i := range arg {
				if op&(1<<i) != 0 {
					if len(delta) == 0 {
						return nil, errDelta
					}
					arg[i], delta = delta[0], delta[1:]
				}
			}
			off := int(binary.LittleEndian.Uint32(arg[:4]))
			size := int(arg[4]) | int(arg[5])<<8 | int(arg[6])<<16
			if size == 0 {
				size = 1 << 16
			}
			if size > len(base)-off {
				return nil, errDelta
			}
			part = base[off : off+size]
		}
		if len(part) > cap(out)-len(out) {
			return nil, errDelta
		}
		out = append(out, part...)
	}
	if int64(len(out)) != to {
		return nil, errDelta
	}
	return out, nil
}

// loose is an object that has a file of its own, with its header read.
type loose struct {
	f      *os.File
	packed int64 // size of the file
	kind   kind
	size   int64
}

func (r *Repo) openLoose(id ID) (o loose, err error) {
	name := id.String()
	o.f, o.packed, err = r.openFile(path.Join(r.common, "objects", name[:2], name[2:]))
	if errors.Is(err, fs.ErrNotExist) {
		return o, r.missing()
	}
	if err != nil {
		return o, err
	}
	if err = r.zlib(o.f, 0, o.packed); err == nil {
		o.kind, o.size, err = looseHeader(r.inflater)
	}
	if err != nil {
		o.f.Close()
	}
	return o, err
}

// looseHeader reads "blob 123" and the zero byte after it.
func looseHeader(z io.Reader) (kind, int64, error) {
	var head [32]byte
	n := 0
	for {
		if _, err := io.ReadFull(z, head[n:n+1]); err != nil {
			return 0, 0, fmt.Errorf("%w: %v", ErrCorrupt, err)
		}
		if head[n] == 0 {
			break
		}
		if n++; n == len(head) {
			return 0, 0, fmt.Errorf("%w: bad header", ErrCorrupt)
		}
	}
	name, size, _ := strings.Cut(string(head[:n]), " ")
	k := slices.Index(kindNames[:], name)
	length, err := strconv.ParseUint(size, 10, 62)
	if k <= 0 || err != nil {
		return 0, 0, fmt.Errorf("%w: bad header", ErrCorrupt)
	}
	return kind(k), int64(length), nil
}

// missing says why an object may not be there.
func (r *Repo) missing() error {
	switch {
	case r.badPack != nil:
		return fmt.Errorf("%w; a pack was left out: %v", ErrMissing, r.badPack)
	case r.alternates:
		return fmt.Errorf("%w; objects/info/alternates names another repository, which is not read", ErrMissing)
	}
	return ErrMissing
}

// kindOf tells the kind of an object without reading its content.
func (r *Repo) kindOf(id ID) (kind, error) {
	if err := r.spend(0); err != nil {
		return 0, err
	}
	at, err := r.find(id)
	if err != nil {
		return 0, err
	}
	if at.p != nil {
		base, _, err := r.chain(at)
		return base.kind, err
	}
	o, err := r.openLoose(id)
	if err != nil {
		return 0, fmt.Errorf("object %s: %w", id, err)
	}
	o.f.Close()
	return o.kind, nil
}

// read reads an object, which must be of the kind and must have the id.
func (r *Repo) read(id ID, want kind, limit int64) ([]byte, error) {
	at, err := r.find(id)
	if err != nil {
		return nil, err
	}
	var k kind
	var data []byte
	if at.p != nil {
		k, data, err = r.unpack(at, limit)
	} else {
		var o loose
		if o, err = r.openLoose(id); err == nil {
			k = o.kind
			data, err = r.inflate(o.size, o.packed, limit)
			o.f.Close()
		}
	}
	if err != nil {
		return nil, fmt.Errorf("object %s: %w", id, err)
	}
	if k != want {
		return nil, fmt.Errorf("%w: object %s is a %s, not a %s", ErrCorrupt, id, k, want)
	}
	h := sha1.New()
	fmt.Fprintf(h, "%s %d\x00", k, len(data))
	h.Write(data)
	if ID(h.Sum(nil)) != id {
		return nil, fmt.Errorf("%w: object %s has another content", ErrCorrupt, id)
	}
	return data, nil
}

// Blob reads the content of a file that has at most limit bytes. With 0 only
// Limits.MaxObject applies.
func (r *Repo) Blob(id ID, limit int64) ([]byte, error) {
	if limit <= 0 {
		limit = r.lim.MaxObject
	}
	return r.read(id, kindBlob, min(limit, r.lim.MaxObject))
}
