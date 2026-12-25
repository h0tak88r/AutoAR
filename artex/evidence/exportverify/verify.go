// Package exportverify checks a findings Markdown ZIP (the md-zip export)
// without a database, a running ARTEX instance or the network.
//
// It answers two separate questions for whoever received the file:
//
//   - Do the bundled traffic files agree with the binding record ARTEX wrote
//     next to them? This is internal consistency. Anyone able to rewrite the
//     archive can make it hold again.
//   - Are these the exact ZIP bytes the sender had? This needs a SHA-256 the
//     receiver obtained through a channel they trust. Without one the outcome
//     is "absent", never "matched".
//
// A pass covers the bindings present in the archive. It says nothing about a
// finding or binding that was left out, about whether the capture is authentic,
// or about the finding itself.
//
// The package imports only the standard library so the command built from it
// stays small. server/finding_evidence_verify_test.go holds it to the real
// export writer and to db.TrafficSnapshotID.
package exportverify

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"math"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Limits bound what the verifier reads. Exceeding one refuses the archive.
type Limits struct {
	MaxArchiveBytes  int64 // size of the ZIP file itself
	MaxEntries       int   // central-directory records, at most MaxEntriesCeiling
	MaxManifestBytes int64 // one manifest.json, uncompressed
	MaxExpandedBytes int64 // sum of all uncompressed entry sizes
}

// MaxEntriesCeiling keeps archives inside the classic ZIP format. ZIP64
// archives are refused, so more records than this cannot be expressed.
const MaxEntriesCeiling = 65534

// maxArchiveBytesCeiling is the largest file the classic ZIP format can describe.
const maxArchiveBytesCeiling = 1<<32 - 2

// dirBytesPerEntry is the central-directory budget per record: 46 fixed bytes
// plus a name. Export names are capped near 130 bytes per path segment.
const dirBytesPerEntry = 512

// maxJSONDepth matches the nesting limit in encoding/json.
const maxJSONDepth = 10000

// maxFailures caps the reasons kept, so a hostile archive cannot inflate the output.
const maxFailures = 100

func DefaultLimits() Limits {
	return Limits{
		MaxArchiveBytes:  1 << 30,
		MaxEntries:       20000,
		MaxManifestBytes: 4 << 20,
		MaxExpandedBytes: 4 << 30,
	}
}

func (l Limits) validate() error {
	switch {
	case l.MaxArchiveBytes <= 0 || l.MaxArchiveBytes > maxArchiveBytesCeiling:
		return fmt.Errorf("archive size limit must be between 1 and %d bytes", int64(maxArchiveBytesCeiling))
	case l.MaxEntries <= 0 || l.MaxEntries > MaxEntriesCeiling:
		return fmt.Errorf("entry limit must be between 1 and %d", MaxEntriesCeiling)
	case l.MaxManifestBytes <= 0:
		return errors.New("manifest size limit must be positive")
	case l.MaxExpandedBytes <= 0:
		return errors.New("expanded size limit must be positive")
	}
	return nil
}

// Pin is the outcome of comparing the archive with an independently supplied SHA-256.
type Pin string

const (
	PinMatched    Pin = "matched"
	PinMismatched Pin = "mismatched"
	PinAbsent     Pin = "absent"
)

// Outcome is the overall result.
type Outcome string

const (
	// OutcomePass: every binding present is consistent and the pin, if given, matched.
	OutcomePass Outcome = "pass"
	// OutcomeFail: a check failed or the pin did not match.
	OutcomeFail Outcome = "fail"
	// OutcomeNoBoundTraffic: a readable report-only export. Nothing failed, and
	// no traffic was checked because none is bound.
	OutcomeNoBoundTraffic Outcome = "no-bound-traffic"
	// OutcomeRefused: the input could not be evaluated (unreadable, not a
	// supported ZIP, or over a limit).
	OutcomeRefused Outcome = "refused"
)

// Failure is one reason a check failed. It carries identifiers, entry names
// and digests only, never header or body content.
type Failure struct {
	FindingID string `json:"finding_id,omitempty"`
	BindingID string `json:"binding_id,omitempty"`
	Entry     string `json:"entry,omitempty"`
	Check     string `json:"check"`
	Reason    string `json:"reason"`
}

func (f Failure) String() string {
	var b strings.Builder
	if f.FindingID != "" || f.BindingID != "" {
		fmt.Fprintf(&b, "finding %s binding %s ", f.FindingID, f.BindingID)
	}
	if f.Entry != "" {
		fmt.Fprintf(&b, "%s: ", f.Entry)
	}
	b.WriteString(f.Reason)
	return b.String()
}

// Result is what the verifier established.
type Result struct {
	Outcome      Outcome `json:"outcome"`
	Refusal      string  `json:"refusal,omitempty"`
	SHA256       string  `json:"sha256,omitempty"`
	ArchiveBytes int64   `json:"archive_bytes"`
	Pin          Pin     `json:"pin"`
	Entries      int     `json:"entries"`
	OtherEntries int     `json:"other_entries"`
	// BindingsChecked counts binding directories found. BindingsConsistent
	// counts those where every check held.
	BindingsChecked    int `json:"bindings_checked"`
	BindingsConsistent int `json:"bindings_consistent"`
	// IdentityNotRecomputed counts bindings whose snapshot carries fields this
	// version does not know, so the snapshot ID was compared but not recomputed.
	IdentityNotRecomputed int       `json:"identity_not_recomputed"`
	Failures              []Failure `json:"failures"`
	FailuresOmitted       int       `json:"failures_omitted,omitempty"`
}

func (r *Result) fail(f Failure) {
	if len(r.Failures) >= maxFailures {
		r.FailuresOmitted++
		return
	}
	r.Failures = append(r.Failures, f)
}

// ParsePin normalizes an expected SHA-256: 64 hex digits, optionally prefixed
// with "sha256:". An empty string means no pin.
func ParsePin(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if len(s) > 7 && strings.EqualFold(s[:7], "sha256:") {
		s = s[7:]
	}
	s = strings.ToLower(s)
	if !isSHA256Hex(s) {
		return "", errors.New("expected SHA-256 must be 64 hexadecimal digits")
	}
	return s, nil
}

func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// VerifyFile checks the archive at path. expected is the independently
// supplied SHA-256, or "" for none. The returned Result is always usable; a
// refusal is reported through Result.Outcome and Result.Refusal.
func VerifyFile(path, expected string, limits Limits) Result {
	res := Result{Outcome: OutcomeRefused, Pin: PinAbsent, Failures: []Failure{}}
	refuse := func(format string, args ...any) Result {
		res.Outcome = OutcomeRefused
		res.Refusal = fmt.Sprintf(format, args...)
		return res
	}
	if err := limits.validate(); err != nil {
		return refuse("%v", err)
	}
	pin, err := ParsePin(expected)
	if err != nil {
		return refuse("%v", err)
	}
	f, err := os.Open(path)
	if err != nil {
		return refuse("cannot open archive: %v", errors.Unwrap(err))
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return refuse("cannot stat archive: %v", err)
	}
	if !info.Mode().IsRegular() {
		return refuse("archive must be a regular file")
	}
	if info.Size() > limits.MaxArchiveBytes {
		return refuse("archive is %d bytes, over the %d byte limit", info.Size(), limits.MaxArchiveBytes)
	}

	// The digest covers the original bytes: Markdown, attachments and ZIP metadata.
	h := sha256.New()
	size, err := io.Copy(h, io.LimitReader(f, limits.MaxArchiveBytes+1))
	if err != nil {
		return refuse("cannot read archive: %v", err)
	}
	if size > limits.MaxArchiveBytes {
		return refuse("archive grew past the %d byte limit while it was read", limits.MaxArchiveBytes)
	}
	res.ArchiveBytes = size
	res.SHA256 = hex.EncodeToString(h.Sum(nil))
	if pin != "" {
		res.Pin = PinMismatched
		if pin == res.SHA256 {
			res.Pin = PinMatched
		}
	}

	if err = preflight(f, size, limits); err != nil {
		return refuse("%v", err)
	}
	zr, err := zip.NewReader(f, size)
	if err != nil {
		return refuse("not a readable ZIP archive: %v", err)
	}
	if len(zr.File) > limits.MaxEntries {
		return refuse("archive has %d entries, over the %d entry limit", len(zr.File), limits.MaxEntries)
	}
	res.Entries = len(zr.File)
	remaining := uint64(limits.MaxExpandedBytes)
	for _, e := range zr.File {
		if e.UncompressedSize64 > remaining {
			return refuse("entries expand past the %d byte limit", limits.MaxExpandedBytes)
		}
		remaining -= e.UncompressedSize64
	}

	checkEntries(zr.File, limits, &res)

	switch {
	case len(res.Failures) > 0 || res.Pin == PinMismatched:
		res.Outcome = OutcomeFail
	case res.BindingsChecked == 0:
		res.Outcome = OutcomeNoBoundTraffic
	default:
		res.Outcome = OutcomePass
	}
	return res
}

// preflight reads the end-of-central-directory record before archive/zip
// parses the directory, so the entry bound holds before any per-entry
// allocation. It accepts only what the export writer produces: one classic
// (non-ZIP64) archive with no data before the first entry or after the record.
func preflight(r io.ReaderAt, size int64, limits Limits) error {
	const eocdLen, sig, zip64Locator, zip64LocatorLen = 22, 0x06054b50, 0x07064b50, 20
	if size < eocdLen {
		return errors.New("not a ZIP archive: too short")
	}
	tail := make([]byte, min(size, eocdLen+65535))
	if n, err := r.ReadAt(tail, size-int64(len(tail))); err != nil && !(errors.Is(err, io.EOF) && n == len(tail)) {
		return fmt.Errorf("cannot read archive: %w", err)
	}
	at := -1
	for i := len(tail) - eocdLen; i >= 0; i-- {
		if binary.LittleEndian.Uint32(tail[i:]) == sig {
			at = i
			break
		}
	}
	if at < 0 {
		return errors.New("not a ZIP archive: no end-of-central-directory record")
	}
	rec := tail[at:]
	if int(binary.LittleEndian.Uint16(rec[20:]))+eocdLen != len(rec) {
		return errors.New("unsupported ZIP: bytes after the end-of-central-directory record")
	}
	records := binary.LittleEndian.Uint16(rec[10:])
	dirSize := binary.LittleEndian.Uint32(rec[12:])
	dirOffset := binary.LittleEndian.Uint32(rec[16:])
	hasLocator := at >= zip64LocatorLen && binary.LittleEndian.Uint32(tail[at-zip64LocatorLen:]) == zip64Locator
	if hasLocator || records == 0xffff || dirSize == 0xffffffff || dirOffset == 0xffffffff {
		return errors.New("unsupported ZIP: ZIP64 archives are outside the verifier's bounds")
	}
	if binary.LittleEndian.Uint16(rec[4:]) != 0 || binary.LittleEndian.Uint16(rec[6:]) != 0 ||
		binary.LittleEndian.Uint16(rec[8:]) != records {
		return errors.New("unsupported ZIP: multi-disk archive")
	}
	if int(records) > limits.MaxEntries {
		return fmt.Errorf("archive declares %d entries, over the %d entry limit", records, limits.MaxEntries)
	}
	eocdOffset := size - int64(len(rec))
	if int64(dirOffset)+int64(dirSize) != eocdOffset {
		return errors.New("unsupported ZIP: central directory does not end at the end-of-central-directory record")
	}
	if int64(dirSize) > int64(records)*dirBytesPerEntry {
		return fmt.Errorf("unsupported ZIP: central directory is larger than %d bytes per entry", dirBytesPerEntry)
	}
	return nil
}

var evidenceFiles = [...]string{"manifest.json", "request.http", "request.bin", "response.http", "response.bin"}

type group struct {
	dir, finding, binding string
	files                 map[string]*zip.File
	duplicate             bool
}

func checkEntries(files []*zip.File, limits Limits, res *Result) {
	seen := make(map[string]bool, len(files))
	groups := map[string]*group{}
	var order []*group
	for _, e := range files {
		name := strings.TrimSuffix(e.Name, "/")
		if reason := badName(e.Name); reason != "" {
			res.fail(Failure{Entry: quote(e.Name), Check: "entry-name", Reason: reason})
			continue
		}
		segs := strings.Split(name, "/")
		if seen[name] {
			f := Failure{Entry: quote(e.Name), Check: "duplicate-entry", Reason: "duplicate archive member; readers disagree on which copy counts"}
			if g := groups[strings.Join(segs[:len(segs)-1], "/")]; g != nil && isEvidencePath(segs) {
				f.FindingID, f.BindingID, f.Entry = g.finding, g.binding, segs[len(segs)-1]
				g.duplicate = true
			}
			res.fail(f)
			continue
		}
		seen[name] = true

		isDir := strings.HasSuffix(e.Name, "/")
		mode := e.Mode().Type()
		if (isDir && mode != fs.ModeDir) || (!isDir && !mode.IsRegular()) {
			res.fail(Failure{Entry: quote(e.Name), Check: "entry-type", Reason: "only regular files and directory records are allowed"})
			continue
		}

		inEvidence := false
		for _, s := range segs {
			inEvidence = inEvidence || s == "evidence"
		}
		switch {
		case isDir:
			// A directory record carries no data. The writer emits none, but
			// tools that repack an archive do.
			res.OtherEntries++
			if e.UncompressedSize64 != 0 {
				res.fail(Failure{Entry: quote(e.Name), Check: "entry-name", Reason: "directory entry carries data"})
			}
			continue
		case !inEvidence:
			// Markdown and anything else outside evidence/: read once so a
			// corrupt entry is reported, and otherwise left uninterpreted.
			res.OtherEntries++
			if _, err := drain(e, nil); err != nil {
				res.fail(Failure{Entry: quote(e.Name), Check: "zip-entry", Reason: readReason(err)})
			}
			continue
		case !isEvidencePath(segs):
			res.fail(Failure{Entry: quote(e.Name), Check: "evidence-layout",
				Reason: "unsupported evidence layout; expected evidence/<finding_id>/<binding_id>/ with manifest.json, request.http, request.bin, response.http, response.bin"})
			continue
		}
		n := len(segs)
		dir := strings.Join(segs[:n-1], "/")
		g := groups[dir]
		if g == nil {
			g = &group{dir: dir, finding: segs[n-3], binding: segs[n-2], files: map[string]*zip.File{}}
			groups[dir] = g
			order = append(order, g)
		}
		g.files[segs[n-1]] = e
	}
	for _, g := range order {
		res.BindingsChecked++
		before := len(res.Failures) + res.FailuresOmitted
		checkGroup(g, limits, res)
		if len(res.Failures)+res.FailuresOmitted == before && !g.duplicate {
			res.BindingsConsistent++
		}
	}
}

// isEvidencePath reports whether segs ends in evidence/<id>/<id>/<known file>.
// A directory prefix is allowed so grouped exports keep verifying.
func isEvidencePath(segs []string) bool {
	n := len(segs)
	if n < 4 || segs[n-4] != "evidence" || !isID(segs[n-3]) || !isID(segs[n-2]) {
		return false
	}
	for _, name := range evidenceFiles {
		if segs[n-1] == name {
			return true
		}
	}
	return false
}

// isID accepts the canonical decimal form of a positive int64, the only form
// the writer emits, so one ID cannot be spelled two ways.
func isID(s string) bool {
	n, err := strconv.ParseInt(s, 10, 64)
	return err == nil && n > 0 && strconv.FormatInt(n, 10) == s
}

func badName(name string) string {
	if !utf8.ValidString(name) {
		return "entry name is not valid UTF-8"
	}
	if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "\\") {
		return "entry name is empty, absolute or uses a backslash"
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return "entry name contains a control character"
		}
	}
	for _, s := range strings.Split(strings.TrimSuffix(name, "/"), "/") {
		if s == "" || s == "." || s == ".." {
			return "entry name has an empty, '.' or '..' path segment"
		}
	}
	return ""
}

// quote makes an entry name safe to print and bounded in length.
func quote(name string) string {
	if len(name) > 200 {
		name = strings.ToValidUTF8(name[:200], "") + "..."
	}
	return strconv.QuoteToASCII(name)
}

func readReason(err error) string {
	switch {
	case errors.Is(err, zip.ErrChecksum):
		return "ZIP CRC-32 does not match the entry data"
	case errors.Is(err, zip.ErrAlgorithm):
		return "unsupported ZIP compression method"
	}
	return "entry cannot be read: " + err.Error()
}

var errEntrySize = errors.New("entry exceeds its declared uncompressed size")

type entryReader struct {
	io.Closer
	limited *io.LimitedReader
}

func (r *entryReader) Read(p []byte) (int, error) {
	n, err := r.limited.Read(p)
	if r.limited.N == 0 {
		return 0, errEntrySize
	}
	return n, err
}

// openEntry bounds every decompressed read by the entry's share of the
// expanded budget. Each entry is opened at most once, and a manifest's
// share is also checked against MaxManifestBytes before it is opened.
// The extra byte lets archive/zip reach EOF and check the checksum at the
// exact limit, or reject excess output without draining the entry.
func openEntry(e *zip.File) (*entryReader, error) {
	rc, err := e.Open()
	if err != nil {
		return nil, err
	}
	limit := int64(min(e.UncompressedSize64+1, uint64(math.MaxInt64)))
	return &entryReader{Closer: rc, limited: &io.LimitedReader{R: rc, N: limit}}, nil
}

// drain reads an entry to its end, which also checks its CRC-32, and feeds the
// bytes to h when h is not nil.
func drain(e *zip.File, h hash.Hash) (int64, error) {
	rc, err := openEntry(e)
	if err != nil {
		return 0, err
	}
	defer rc.Close()
	var w io.Writer = io.Discard
	if h != nil {
		w = h
	}
	return io.Copy(w, rc)
}

func checkGroup(g *group, limits Limits, res *Result) {
	fail := func(file, check, format string, args ...any) {
		res.fail(Failure{FindingID: g.finding, BindingID: g.binding, Entry: file, Check: check, Reason: fmt.Sprintf(format, args...)})
	}
	complete := true
	for _, name := range evidenceFiles {
		if g.files[name] == nil {
			complete = false
			fail(name, "incomplete-binding", "missing from the binding directory %s", quote(g.dir))
		}
	}
	mf := g.files["manifest.json"]
	if mf == nil {
		return
	}
	if mf.UncompressedSize64 > uint64(limits.MaxManifestBytes) {
		fail("manifest.json", "manifest-size", "manifest is %d bytes, over the %d byte limit", mf.UncompressedSize64, limits.MaxManifestBytes)
		return
	}
	rc, err := openEntry(mf)
	if err != nil {
		fail("manifest.json", "zip-entry", "%s", readReason(err))
		return
	}
	raw, err := io.ReadAll(rc)
	rc.Close()
	if err != nil {
		fail("manifest.json", "zip-entry", "%s", readReason(err))
		return
	}
	m, err := parseManifest(raw)
	if err != nil {
		fail("manifest.json", "manifest-format", "%v", err)
		return
	}
	if m.ID != g.binding {
		fail("manifest.json", "binding-id", "manifest id %s does not match the binding directory", quote(m.ID))
	}
	if m.FindingID != g.finding {
		fail("manifest.json", "finding-id", "manifest finding_id %s does not match the finding directory", quote(m.FindingID))
	}
	if m.SnapshotID != m.Snapshot.ID {
		fail("manifest.json", "snapshot-id", "snapshot_id does not match the nested snapshot id")
	}
	if !m.SnapshotRecognized {
		res.IdentityNotRecomputed++
	} else if id := snapshotIdentity(m.Snapshot); id != m.Snapshot.ID {
		fail("manifest.json", "snapshot-identity", "snapshot id is not the identity of the recorded metadata (recomputed %s)", id)
	}
	if !complete {
		return
	}
	sides := []struct {
		name, head, hash string
		length           int64
	}{
		{"request", m.Snapshot.ReqHead, m.Snapshot.ReqHash, m.Snapshot.ReqLen},
		{"response", m.Snapshot.RespHead, m.Snapshot.RespHash, m.Snapshot.RespLen},
	}
	for _, s := range sides {
		bin := s.name + ".bin"
		h := sha256.New()
		if n, err := drain(g.files[bin], h); err != nil {
			fail(bin, "zip-entry", "%s", readReason(err))
		} else if n != s.length {
			fail(bin, "raw-body-length", "raw body is %d bytes, manifest records %d", n, s.length)
		} else if sum := hex.EncodeToString(h.Sum(nil)); sum != s.hash {
			fail(bin, "raw-body-sha256", "raw body SHA-256 %s does not match the manifest", sum)
		}
		checkRendered(g.files[s.name+".http"], s.name+".http", s.head, s.hash, s.length, fail)
	}
}

// checkRendered compares an exported .http attachment with what the writer
// renders: the stored header block with trailing line breaks trimmed, a blank
// line, then the raw body. It is an exported representation of the exchange,
// not a byte-exact wire capture.
func checkRendered(e *zip.File, file, head, wantHash string, wantLen int64, fail func(file, check, format string, args ...any)) {
	rc, err := openEntry(e)
	if err != nil {
		fail(file, "zip-entry", "%s", readReason(err))
		return
	}
	defer rc.Close()
	want := []byte(strings.TrimRight(head, "\r\n") + "\n\n")
	got := make([]byte, len(want))
	n, err := io.ReadFull(rc, got)
	headOK := err == nil && bytes.Equal(got, want)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		fail(file, "zip-entry", "%s", readReason(err))
		return
	}
	h := sha256.New()
	bodyLen, err := io.Copy(h, rc)
	if err != nil {
		fail(file, "zip-entry", "%s", readReason(err))
		return
	}
	switch {
	case !headOK:
		fail(file, "rendered-head", "rendered header block differs from the manifest (first %d of %d bytes read)", n, len(want))
	case bodyLen != wantLen:
		fail(file, "rendered-body-length", "rendered body is %d bytes, manifest records %d", bodyLen, wantLen)
	case hex.EncodeToString(h.Sum(nil)) != wantHash:
		fail(file, "rendered-body-sha256", "rendered body SHA-256 %s does not match the manifest", hex.EncodeToString(h.Sum(nil)))
	}
}

// snapshot mirrors db.TrafficEvidenceSnapshot field for field, in order, with
// the same JSON tags: the snapshot ID is a hash of this encoding.
type snapshot struct {
	ID              string    `json:"id"`
	SourceTrafficID string    `json:"source_traffic_id"`
	CapturedAt      int64     `json:"captured_at"`
	URL             string    `json:"url"`
	Method          string    `json:"method"`
	Status          int       `json:"status"`
	ContentType     string    `json:"content_type"`
	ReqHead         string    `json:"req_head,omitempty"`
	RespHead        string    `json:"resp_head,omitempty"`
	ReqHash         string    `json:"req_hash"`
	RespHash        string    `json:"resp_hash"`
	ReqLen          int64     `json:"req_len"`
	RespLen         int64     `json:"resp_len"`
	Rewritten       bool      `json:"rewritten,omitempty"`
	RewriteRuleIDs  []int64   `json:"rewrite_rule_ids,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}

var snapshotKeys = []string{"id", "source_traffic_id", "captured_at", "url", "method", "status", "content_type",
	"req_head", "resp_head", "req_hash", "resp_hash", "req_len", "resp_len", "rewritten", "rewrite_rule_ids", "created_at"}

var snapshotRequired = []string{"id", "req_hash", "resp_hash", "req_len", "resp_len"}

var manifestKeys = []string{"id", "finding_id", "snapshot_id", "role", "note", "position", "created_at", "snapshot"}

var manifestRequired = []string{"id", "finding_id", "snapshot_id", "snapshot"}

type manifest struct {
	ID, FindingID, SnapshotID string
	Snapshot                  snapshot
	// SnapshotRecognized is false when the snapshot has fields this version
	// does not know. Its identity may then cover them, so it is not recomputed.
	SnapshotRecognized bool
}

func parseManifest(raw []byte) (manifest, error) {
	var m manifest
	if err := rejectDuplicateKeys(raw); err != nil {
		return m, err
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil || top == nil {
		return m, errors.New("manifest is not a JSON object")
	}
	// Unknown binding fields are additive and tolerated. A known field spelled
	// in another case is not: encoding/json would still bind it.
	if _, err := classifyKeys(top, manifestKeys, manifestRequired, "manifest"); err != nil {
		return m, err
	}
	for _, f := range []struct {
		key string
		dst *string
	}{{"id", &m.ID}, {"finding_id", &m.FindingID}, {"snapshot_id", &m.SnapshotID}} {
		if json.Unmarshal(top[f.key], f.dst) != nil {
			return m, fmt.Errorf("manifest field %s must be a string", f.key)
		}
	}
	var snap map[string]json.RawMessage
	if err := json.Unmarshal(top["snapshot"], &snap); err != nil || snap == nil {
		return m, errors.New("manifest field snapshot must be an object")
	}
	unknown, err := classifyKeys(snap, snapshotKeys, snapshotRequired, "snapshot")
	if err != nil {
		return m, err
	}
	m.SnapshotRecognized = unknown == 0
	if err = json.Unmarshal(top["snapshot"], &m.Snapshot); err != nil {
		return m, errors.New("snapshot has a field of the wrong type")
	}
	s := m.Snapshot
	if !isSHA256Hex(s.ID) || !isSHA256Hex(m.SnapshotID) {
		return m, errors.New("snapshot id must be 64 lowercase hexadecimal digits")
	}
	if !isSHA256Hex(s.ReqHash) || !isSHA256Hex(s.RespHash) {
		return m, errors.New("snapshot body hashes must be 64 lowercase hexadecimal digits")
	}
	if s.ReqLen < 0 || s.RespLen < 0 {
		return m, errors.New("snapshot body lengths must not be negative")
	}
	return m, nil
}

func classifyKeys(obj map[string]json.RawMessage, known, required []string, what string) (unknown int, err error) {
	for key := range obj {
		exact := false
		for _, k := range known {
			if key == k {
				exact = true
			} else if strings.EqualFold(key, k) {
				return 0, fmt.Errorf("%s field %s is ambiguous; expected %s", what, quote(key), k)
			}
		}
		if !exact {
			unknown++
		}
	}
	for _, k := range required {
		if raw, ok := obj[k]; !ok || string(bytes.TrimSpace(raw)) == "null" {
			return 0, fmt.Errorf("%s is missing required field %s", what, k)
		}
	}
	return unknown, nil
}

// rejectDuplicateKeys refuses an object that names a key twice at any depth:
// JSON readers disagree on which value wins.
func rejectDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var walk func(int) error
	walk = func(depth int) error {
		if depth > maxJSONDepth {
			// At the boundary, a scalar is still allowed. Check for another
			// container before Token can reject it with a generic JSON error.
			next := bytes.TrimLeft(raw[dec.InputOffset():], " \t\r\n,:")
			if len(next) > 0 && (next[0] == '[' || next[0] == '{') {
				return fmt.Errorf("manifest exceeds the JSON nesting limit of %d", maxJSONDepth)
			}
		}
		tok, err := dec.Token()
		if err != nil {
			return errors.New("manifest is not valid JSON")
		}
		d, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		var seen map[string]bool
		if d == '{' {
			seen = make(map[string]bool)
		}
		for dec.More() {
			if d == '{' {
				kt, err := dec.Token()
				key, isKey := kt.(string)
				if err != nil || !isKey {
					return errors.New("manifest is not valid JSON")
				}
				if seen[key] {
					return fmt.Errorf("manifest repeats the key %s", quote(key))
				}
				seen[key] = true
			}
			if err := walk(depth + 1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return errors.New("manifest is not valid JSON")
		}
		return nil
	}
	if err := walk(1); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("manifest has data after the JSON object")
	}
	return nil
}

// snapshotIdentity follows db.TrafficSnapshotID: normalize the text fields,
// clear the ID, the creation time and the rewrite provenance, then hash the
// JSON encoding.
func snapshotIdentity(s snapshot) string {
	for _, f := range []*string{&s.SourceTrafficID, &s.URL, &s.Method, &s.ContentType, &s.ReqHead, &s.RespHead} {
		*f = strings.ToValidUTF8(strings.ReplaceAll(*f, "\x00", ""), "�")
	}
	s.ID = ""
	s.CreatedAt = time.Time{}
	s.Rewritten = false
	s.RewriteRuleIDs = nil
	raw, _ := json.Marshal(s)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// SnapshotIdentity recomputes the snapshot ID from the JSON of one snapshot
// object. recognized is false when the object carries unknown fields.
func SnapshotIdentity(snapshotJSON []byte) (id string, recognized bool, err error) {
	var obj map[string]json.RawMessage
	if err = json.Unmarshal(snapshotJSON, &obj); err != nil || obj == nil {
		return "", false, errors.New("snapshot must be a JSON object")
	}
	unknown, err := classifyKeys(obj, snapshotKeys, nil, "snapshot")
	if err != nil {
		return "", false, err
	}
	var s snapshot
	if err = json.Unmarshal(snapshotJSON, &s); err != nil {
		return "", false, errors.New("snapshot has a field of the wrong type")
	}
	return snapshotIdentity(s), unknown == 0, nil
}
