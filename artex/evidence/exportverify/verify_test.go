package exportverify

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The fixtures here lay entries out the way server/finding_traffic_export.go
// does, so each test can alter one thing and rebuild a valid ZIP. The writer
// itself is exercised in server/finding_evidence_verify_test.go.

// secret must never reach verifier output: it stands in for captured traffic.
const secret = "Authorization: Bearer synthetic-secret-token"

type fixtureBinding struct {
	finding, binding  int64
	reqHead, respHead string
	req, resp         []byte
}

type entry struct {
	name string
	data []byte
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (b fixtureBinding) snapshot() snapshot {
	s := snapshot{SourceTrafficID: fmt.Sprintf("t-%d", b.binding), CapturedAt: 1700000000, URL: "https://target.test/login?token=" + secret,
		Method: "POST", Status: 200, ContentType: "text/plain", ReqHead: b.reqHead, RespHead: b.respHead,
		ReqHash: sum(b.req), RespHash: sum(b.resp), ReqLen: int64(len(b.req)), RespLen: int64(len(b.resp)),
		CreatedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	s.ID = snapshotIdentity(s)
	return s
}

func (b fixtureBinding) manifest() map[string]any {
	s := b.snapshot()
	return map[string]any{"id": fmt.Sprint(b.binding), "finding_id": fmt.Sprint(b.finding), "snapshot_id": s.ID,
		"role": "proof", "note": "", "position": 0, "created_at": s.CreatedAt, "snapshot": s}
}

func (b fixtureBinding) entries(prefix string) []entry {
	raw, _ := json.Marshal(b.manifest())
	dir := fmt.Sprintf("%sevidence/%d/%d/", prefix, b.finding, b.binding)
	render := func(head string, body []byte) []byte {
		return append([]byte(strings.TrimRight(head, "\r\n")+"\n\n"), body...)
	}
	return []entry{
		{dir + "manifest.json", append(raw, '\n')},
		{dir + "request.http", render(b.reqHead, b.req)},
		{dir + "request.bin", b.req},
		{dir + "response.http", render(b.respHead, b.resp)},
		{dir + "response.bin", b.resp},
	}
}

func sample() []fixtureBinding {
	return []fixtureBinding{
		{7, 11, "POST /login HTTP/1.1\r\nHost: target.test\r\n" + secret + "\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
			[]byte("user=synthetic&pass=synthetic"), []byte("welcome \x00\xff binary")},
		{7, 12, "GET /empty HTTP/1.1\r\nHost: target.test", "HTTP/1.1 204 No Content", nil, nil},
	}
}

func bundle(bindings []fixtureBinding) []entry {
	out := []entry{{"high_Synthetic_finding_7.md", []byte("# Synthetic finding\n")}}
	for _, b := range bindings {
		out = append(out, b.entries("")...)
	}
	return out
}

func writeZip(t *testing.T, entries []entry) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		w, err := zw.Create(e.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return writeFile(t, buf.Bytes())
}

func writeFile(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "findings.zip")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func fileSum(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return sum(raw)
}

// ordinaryZipCheck is what a normal ZIP tool does: read every entry and its CRC.
func ordinaryZipCheck(t *testing.T, path string) {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	for _, e := range zr.File {
		rc, err := e.Open()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = io.Copy(io.Discard, rc); err != nil {
			t.Fatalf("ordinary ZIP check failed on %s: %v", e.Name, err)
		}
		rc.Close()
	}
}

func replace(entries []entry, suffix string, data []byte) []entry {
	out := append([]entry(nil), entries...)
	for i := range out {
		if strings.HasSuffix(out[i].name, suffix) {
			out[i].data = data
			return out
		}
	}
	panic("no entry " + suffix)
}

func requireFailure(t *testing.T, res Result, check, binding, entryName string) {
	t.Helper()
	if res.Outcome != OutcomeFail {
		t.Fatalf("outcome %s, want fail: %+v", res.Outcome, res)
	}
	for _, f := range res.Failures {
		if f.Check == check && f.BindingID == binding && f.Entry == entryName {
			return
		}
	}
	t.Fatalf("no %s failure for binding %q entry %q in %+v", check, binding, entryName, res.Failures)
}

func requireNoTraffic(t *testing.T, res Result) {
	t.Helper()
	raw, _ := json.Marshal(res)
	for _, leak := range []string{secret, "synthetic-secret", "user=synthetic", "welcome", "target.test"} {
		if bytes.Contains(raw, []byte(leak)) {
			t.Fatalf("result discloses traffic %q: %s", leak, raw)
		}
	}
}

func TestGenuineBundle(t *testing.T) {
	path := writeZip(t, bundle(sample()))
	digest := fileSum(t, path)

	res := VerifyFile(path, "", DefaultLimits())
	if res.Outcome != OutcomePass || res.Pin != PinAbsent || res.BindingsChecked != 2 || res.BindingsConsistent != 2 ||
		res.OtherEntries != 1 || res.SHA256 != digest || len(res.Failures) != 0 || res.IdentityNotRecomputed != 0 {
		t.Fatalf("%+v", res)
	}
	for _, pin := range []string{digest, strings.ToUpper(digest), "sha256:" + digest} {
		if res = VerifyFile(path, pin, DefaultLimits()); res.Outcome != OutcomePass || res.Pin != PinMatched {
			t.Fatalf("pin %q: %+v", pin, res)
		}
	}
}

func TestAlteredAttachmentPassesOrdinaryZipCheck(t *testing.T) {
	good := bundle(sample())
	cases := []struct {
		name, suffix, check, entry string
		data                       []byte
	}{
		{"raw request body", "11/request.bin", "raw-body-sha256", "request.bin", []byte("user=synthetic&pass=SYNTHETIC")},
		{"raw response body, new length", "11/response.bin", "raw-body-length", "response.bin", []byte("changed")},
		{"empty raw body filled", "12/response.bin", "raw-body-length", "response.bin", []byte("x")},
		{"rendered response body only", "11/response.http", "rendered-body-sha256", "response.http",
			[]byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\n\nwelcome \x00\xfe binary")},
		{"rendered request header only", "11/request.http", "rendered-head", "request.http",
			[]byte("POST /admin HTTP/1.1\r\nHost: target.test\n\nuser=synthetic&pass=synthetic")},
		{"rendered copy truncated", "12/request.http", "rendered-head", "request.http", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path := writeZip(t, replace(good, c.suffix, c.data))
			ordinaryZipCheck(t, path) // the rebuilt ZIP has valid CRCs
			res := VerifyFile(path, "", DefaultLimits())
			binding := strings.Split(c.suffix, "/")[0]
			requireFailure(t, res, c.check, binding, c.entry)
			if res.BindingsChecked != 2 || res.BindingsConsistent != 1 || len(res.Failures) != 1 {
				t.Fatalf("only binding %s should fail: %+v", binding, res)
			}
			requireNoTraffic(t, res)
		})
	}
}

func TestReplacementExportNeedsIndependentDigest(t *testing.T) {
	original := writeZip(t, bundle(sample()))
	trusted := fileSum(t, original)

	other := sample()
	other[0].resp = []byte("a different but self-consistent response")
	replacement := writeZip(t, bundle(other))
	if res := VerifyFile(replacement, "", DefaultLimits()); res.Outcome != OutcomePass || res.Pin != PinAbsent {
		t.Fatalf("a self-consistent replacement passes internal checks: %+v", res)
	}
	res := VerifyFile(replacement, trusted, DefaultLimits())
	if res.Outcome != OutcomeFail || res.Pin != PinMismatched || len(res.Failures) != 0 || res.BindingsConsistent != 2 {
		t.Fatalf("%+v", res)
	}

	markdownOnly := writeZip(t, replace(bundle(sample()), ".md", []byte("# Synthetic finding, reworded\n")))
	res = VerifyFile(markdownOnly, trusted, DefaultLimits())
	if res.Outcome != OutcomeFail || res.Pin != PinMismatched || len(res.Failures) != 0 {
		t.Fatalf("changing only Markdown must break the pin and nothing else: %+v", res)
	}
}

func TestStructuralProblems(t *testing.T) {
	good := bundle(sample())
	t.Run("binding stored under a different ID", func(t *testing.T) {
		moved := append([]entry(nil), good...)
		for i := range moved {
			moved[i].name = strings.Replace(moved[i].name, "evidence/7/11/", "evidence/7/99/", 1)
		}
		requireFailure(t, VerifyFile(writeZip(t, moved), "", DefaultLimits()), "binding-id", "99", "manifest.json")
	})
	t.Run("binding stored under a different finding", func(t *testing.T) {
		moved := append([]entry(nil), good...)
		for i := range moved {
			moved[i].name = strings.Replace(moved[i].name, "evidence/7/11/", "evidence/8/11/", 1)
		}
		requireFailure(t, VerifyFile(writeZip(t, moved), "", DefaultLimits()), "finding-id", "11", "manifest.json")
	})
	t.Run("missing attachment", func(t *testing.T) {
		var kept []entry
		for _, e := range good {
			if e.name != "evidence/7/12/response.bin" {
				kept = append(kept, e)
			}
		}
		requireFailure(t, VerifyFile(writeZip(t, kept), "", DefaultLimits()), "incomplete-binding", "12", "response.bin")
	})
	t.Run("missing manifest", func(t *testing.T) {
		var kept []entry
		for _, e := range good {
			if e.name != "evidence/7/12/manifest.json" {
				kept = append(kept, e)
			}
		}
		requireFailure(t, VerifyFile(writeZip(t, kept), "", DefaultLimits()), "incomplete-binding", "12", "manifest.json")
	})
	t.Run("duplicate member", func(t *testing.T) {
		dup := append(append([]entry(nil), good...), entry{"evidence/7/11/response.bin", []byte("second copy")})
		res := VerifyFile(writeZip(t, dup), "", DefaultLimits())
		requireFailure(t, res, "duplicate-entry", "11", "response.bin")
		if res.BindingsConsistent != 1 {
			t.Fatalf("the binding with a duplicate member is not consistent: %+v", res)
		}
	})
	for name, extra := range map[string]string{
		"unknown evidence file":   "evidence/7/11/notes.txt",
		"non-canonical ID":        "evidence/07/11/manifest.json",
		"evidence at wrong depth": "evidence/7/manifest.json",
	} {
		t.Run(name, func(t *testing.T) {
			res := VerifyFile(writeZip(t, append(append([]entry(nil), good...), entry{extra, []byte("{}")})), "", DefaultLimits())
			if res.Outcome != OutcomeFail || res.Failures[0].Check != "evidence-layout" {
				t.Fatalf("%+v", res)
			}
		})
	}
	for name, bad := range map[string]string{"parent segment": "../evil.md", "backslash": `evidence\7\11\x`, "absolute": "/abs.md", "control": "a\nb.md"} {
		t.Run("entry name "+name, func(t *testing.T) {
			res := VerifyFile(writeZip(t, append(append([]entry(nil), good...), entry{bad, nil})), "", DefaultLimits())
			if res.Outcome != OutcomeFail || res.Failures[0].Check != "entry-name" || strings.ContainsAny(res.Failures[0].Entry, "\n") {
				t.Fatalf("%+v", res)
			}
		})
	}
}

func manifestWith(t *testing.T, b fixtureBinding, edit func(top, snap map[string]any)) []byte {
	t.Helper()
	raw, _ := json.Marshal(b.manifest())
	var top map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&top); err != nil {
		t.Fatal(err)
	}
	edit(top, top["snapshot"].(map[string]any))
	out, _ := json.Marshal(top)
	return out
}

func TestManifestChecks(t *testing.T) {
	b := sample()[0]
	good := bundle(sample())
	verify := func(t *testing.T, manifest []byte) Result {
		return VerifyFile(writeZip(t, replace(good, "11/manifest.json", manifest)), "", DefaultLimits())
	}
	fails := map[string]struct {
		check string
		edit  func(top, snap map[string]any)
	}{
		"snapshot_id differs from nested id": {"snapshot-id", func(top, _ map[string]any) { top["snapshot_id"] = strings.Repeat("a", 64) }},
		"metadata changed under the same id": {"snapshot-identity", func(_, snap map[string]any) { snap["url"] = "https://target.test/other" }},
		"status changed under the same id":   {"snapshot-identity", func(_, snap map[string]any) { snap["status"] = 500 }},
		"missing body hash":                  {"manifest-format", func(_, snap map[string]any) { delete(snap, "resp_hash") }},
		"null snapshot":                      {"manifest-format", func(top, _ map[string]any) { top["snapshot"] = nil }},
		"uppercase hash":                     {"manifest-format", func(_, snap map[string]any) { snap["req_hash"] = strings.ToUpper(snap["req_hash"].(string)) }},
		"negative length":                    {"manifest-format", func(_, snap map[string]any) { snap["req_len"] = -1 }},
		"numeric binding id":                 {"manifest-format", func(top, _ map[string]any) { top["id"] = 11 }},
		"known key in another case":          {"manifest-format", func(_, snap map[string]any) { snap["Req_Hash"] = snap["req_hash"] }},
	}
	for name, c := range fails {
		t.Run(name, func(t *testing.T) {
			res := verify(t, manifestWith(t, b, c.edit))
			requireFailure(t, res, c.check, "11", "manifest.json")
			requireNoTraffic(t, res)
		})
	}
	t.Run("rewrite provenance is outside the identity", func(t *testing.T) {
		res := verify(t, manifestWith(t, b, func(_, snap map[string]any) {
			snap["rewritten"] = true
			snap["rewrite_rule_ids"] = []int{3, 5}
			snap["created_at"] = "2030-01-01T00:00:00Z"
		}))
		if res.Outcome != OutcomePass {
			t.Fatalf("%+v", res)
		}
	})
	t.Run("unknown binding field is tolerated", func(t *testing.T) {
		res := verify(t, manifestWith(t, b, func(top, _ map[string]any) { top["future_field"] = map[string]any{"a": 1} }))
		if res.Outcome != OutcomePass || res.IdentityNotRecomputed != 0 {
			t.Fatalf("%+v", res)
		}
	})
	t.Run("unknown snapshot field skips identity only", func(t *testing.T) {
		res := verify(t, manifestWith(t, b, func(_, snap map[string]any) { snap["future_field"] = "x" }))
		if res.Outcome != OutcomePass || res.IdentityNotRecomputed != 1 || res.BindingsConsistent != 2 {
			t.Fatalf("%+v", res)
		}
	})
	t.Run("duplicate key", func(t *testing.T) {
		raw := manifestWith(t, b, func(_, _ map[string]any) {})
		raw = append([]byte(`{"id":"99",`), raw[1:]...)
		requireFailure(t, verify(t, raw), "manifest-format", "11", "manifest.json")
	})
	t.Run("trailing data", func(t *testing.T) {
		raw := append(manifestWith(t, b, func(_, _ map[string]any) {}), []byte(` {"id":"99"}`)...)
		requireFailure(t, verify(t, raw), "manifest-format", "11", "manifest.json")
	})
	t.Run("oversized manifest is not read", func(t *testing.T) {
		limits := DefaultLimits()
		limits.MaxManifestBytes = 64
		res := VerifyFile(writeZip(t, good), "", limits)
		requireFailure(t, res, "manifest-size", "11", "manifest.json")
	})
}

func TestHeadNormalizationMatchesIdentity(t *testing.T) {
	// A NUL in a head is dropped before the ID is computed, as upstream does.
	s := sample()[0].snapshot()
	withNUL := s
	withNUL.ReqHead = strings.Replace(s.ReqHead, "Host", "Ho\x00st", 1)
	if snapshotIdentity(withNUL) != s.ID {
		t.Fatal("identity must be computed over normalized text")
	}
}

func TestReportOnlyExport(t *testing.T) {
	path := writeZip(t, []entry{{"low_Report_only_3.md", []byte("# No traffic bound\n")}})
	res := VerifyFile(path, fileSum(t, path), DefaultLimits())
	if res.Outcome != OutcomeNoBoundTraffic || res.Pin != PinMatched || res.BindingsChecked != 0 || res.OtherEntries != 1 {
		t.Fatalf("%+v", res)
	}
	if res = VerifyFile(path, strings.Repeat("0", 64), DefaultLimits()); res.Outcome != OutcomeFail || res.BindingsChecked != 0 {
		t.Fatalf("a wrong pin fails a report-only export too: %+v", res)
	}
}

func TestGroupedLayoutKeepsVerifying(t *testing.T) {
	entries := []entry{{"asset_app_1/high_Synthetic_finding_7.md", []byte("# Synthetic finding\n")}}
	entries = append(entries, sample()[0].entries("asset_app_1/")...)
	entries = append(entries, sample()[0].entries("asset_api_2/")...)
	res := VerifyFile(writeZip(t, entries), "", DefaultLimits())
	if res.Outcome != OutcomePass || res.BindingsChecked != 2 {
		t.Fatalf("%+v", res)
	}
}

func TestRefusals(t *testing.T) {
	good := writeZip(t, bundle(sample()))
	raw, _ := os.ReadFile(good)
	refused := func(t *testing.T, res Result, want string) {
		t.Helper()
		if res.Outcome != OutcomeRefused || !strings.Contains(res.Refusal, want) || res.BindingsChecked != 0 {
			t.Fatalf("want refusal containing %q: %+v", want, res)
		}
		requireNoTraffic(t, res)
	}
	limit := func(edit func(*Limits)) Limits {
		l := DefaultLimits()
		edit(&l)
		return l
	}
	t.Run("missing file", func(t *testing.T) {
		refused(t, VerifyFile(filepath.Join(t.TempDir(), "absent.zip"), "", DefaultLimits()), "cannot open")
	})
	t.Run("directory", func(t *testing.T) {
		refused(t, VerifyFile(t.TempDir(), "", DefaultLimits()), "regular file")
	})
	t.Run("not a zip", func(t *testing.T) {
		res := VerifyFile(writeFile(t, []byte(strings.Repeat(secret, 20))), "", DefaultLimits())
		refused(t, res, "not a ZIP archive")
		if res.SHA256 == "" {
			t.Fatal("the digest of an unreadable archive is still reported")
		}
	})
	t.Run("truncated", func(t *testing.T) {
		refused(t, VerifyFile(writeFile(t, raw[:len(raw)-30]), "", DefaultLimits()), "ZIP")
	})
	t.Run("trailing bytes", func(t *testing.T) {
		refused(t, VerifyFile(writeFile(t, append(append([]byte(nil), raw...), "extra"...)), "", DefaultLimits()), "ZIP")
	})
	t.Run("prepended bytes", func(t *testing.T) {
		refused(t, VerifyFile(writeFile(t, append([]byte("prefix"), raw...)), "", DefaultLimits()), "central directory")
	})
	t.Run("archive size limit", func(t *testing.T) {
		res := VerifyFile(good, "", limit(func(l *Limits) { l.MaxArchiveBytes = int64(len(raw)) - 1 }))
		refused(t, res, "byte limit")
		if res.SHA256 != "" {
			t.Fatal("an oversized archive is refused before it is read")
		}
	})
	t.Run("entry limit", func(t *testing.T) {
		refused(t, VerifyFile(good, "", limit(func(l *Limits) { l.MaxEntries = 10 })), "entry limit")
	})
	t.Run("expanded size limit", func(t *testing.T) {
		big := append(bundle(sample()), entry{"padding.md", make([]byte, 1<<20)})
		refused(t, VerifyFile(writeZip(t, big), "", limit(func(l *Limits) { l.MaxExpandedBytes = 1 << 19 })), "expand past")
	})
	t.Run("declared entry count lies", func(t *testing.T) {
		lied := append([]byte(nil), raw...)
		lied[len(lied)-12], lied[len(lied)-14] = 5, 5 // total and this-disk record counts
		refused(t, VerifyFile(writeFile(t, lied), "", DefaultLimits()), "ZIP")
	})
	t.Run("zip64 sentinel", func(t *testing.T) {
		z := append([]byte(nil), raw...)
		z[len(z)-12], z[len(z)-11], z[len(z)-14], z[len(z)-13] = 0xff, 0xff, 0xff, 0xff
		refused(t, VerifyFile(writeFile(t, z), "", DefaultLimits()), "ZIP64")
	})
	t.Run("bad pin", func(t *testing.T) {
		refused(t, VerifyFile(good, "not-a-digest", DefaultLimits()), "64 hexadecimal")
	})
	t.Run("bad limits", func(t *testing.T) {
		refused(t, VerifyFile(good, "", limit(func(l *Limits) { l.MaxEntries = MaxEntriesCeiling + 1 })), "entry limit must be")
	})
}

func TestCorruptEntryIsReported(t *testing.T) {
	// Stored (uncompressed) entries let one payload byte be flipped in place,
	// which leaves the CRC wrong: the case an ordinary ZIP check already covers.
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range bundle(sample()) {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: e.name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		w.Write(e.data)
	}
	zw.Close()
	raw := buf.Bytes()
	at := bytes.Index(raw, []byte("user=synthetic&pass=synthetic"))
	raw[at] ^= 0xff
	res := VerifyFile(writeFile(t, raw), "", DefaultLimits())
	if res.Outcome != OutcomeFail {
		t.Fatalf("%+v", res)
	}
	found := false
	for _, f := range res.Failures {
		found = found || f.Check == "zip-entry" && strings.Contains(f.Reason, "CRC-32")
	}
	if !found {
		t.Fatalf("%+v", res.Failures)
	}
	requireNoTraffic(t, res)
}

func TestEntryTypes(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
		mode fs.FileMode
		want Outcome
	}{
		{"regular file", "report.md", 0o644, OutcomeNoBoundTraffic},
		{"directory", "group/", fs.ModeDir | 0o755, OutcomeNoBoundTraffic},
		{"symlink", "attachment", fs.ModeSymlink | 0o777, OutcomeFail},
		{"symlink with directory name", "attachment/", fs.ModeSymlink | 0o777, OutcomeFail},
		{"named pipe", "attachment", fs.ModeNamedPipe | 0o600, OutcomeFail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			zw := zip.NewWriter(&buf)
			header := &zip.FileHeader{Name: tc.path}
			header.SetMode(tc.mode)
			if _, err := zw.CreateHeader(header); err != nil {
				t.Fatal(err)
			}
			if err := zw.Close(); err != nil {
				t.Fatal(err)
			}
			res := VerifyFile(writeFile(t, buf.Bytes()), "", DefaultLimits())
			if res.Outcome != tc.want {
				t.Fatalf("want %s: %+v", tc.want, res)
			}
			if tc.want == OutcomeFail {
				requireFailure(t, res, "entry-type", "", quote(tc.path))
			}
		})
	}
}

func TestEntryReaderStopsAtLimit(t *testing.T) {
	const budget = 4
	for _, tc := range []struct {
		name string
		data string
		want error
	}{
		{"empty", "", nil},
		{"exact limit", "abcd", nil},
		{"surplus", "abcdef", errEntrySize},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := strings.NewReader(tc.data)
			rc := &entryReader{limited: &io.LimitedReader{R: src, N: budget + 1}}
			if _, err := io.Copy(io.Discard, rc); err != tc.want {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
			if got, want := len(tc.data)-src.Len(), min(len(tc.data), budget+1); got != want {
				t.Fatalf("read %d bytes, want %d", got, want)
			}
		})
	}
}

func TestExactExpandedAndManifestLimits(t *testing.T) {
	entries := bundle(sample()[:1])
	limits := DefaultLimits()
	limits.MaxExpandedBytes = 0
	for _, e := range entries {
		limits.MaxExpandedBytes += int64(len(e.data))
		if strings.HasSuffix(e.name, "/manifest.json") {
			limits.MaxManifestBytes = int64(len(e.data))
		}
	}
	res := VerifyFile(writeZip(t, entries), "", limits)
	if res.Outcome != OutcomePass {
		t.Fatalf("entries at the exact limits should pass: %+v", res)
	}
}

func TestManifestNestingLimit(t *testing.T) {
	good := bundle(sample()[:1])
	raw := good[1].data
	for _, depth := range []int{maxJSONDepth, maxJSONDepth + 1} {
		t.Run(fmt.Sprint(depth), func(t *testing.T) {
			// The manifest's outer object counts as one level.
			n := depth - 1
			value := "{\"extension\":" + strings.Repeat("[", n) + "0" + strings.Repeat("]", n) + "," + string(raw[1:])
			entries := replace(good, "/manifest.json", []byte(value))
			res := VerifyFile(writeZip(t, entries), "", DefaultLimits())
			if depth == maxJSONDepth {
				if res.Outcome != OutcomePass {
					t.Fatalf("manifest at the exact depth limit should pass: %+v", res)
				}
				return
			}
			requireFailure(t, res, "manifest-format", "11", "manifest.json")
			if !strings.Contains(res.Failures[0].Reason, "JSON nesting limit") {
				t.Fatalf("expected nesting limit failure: %+v", res)
			}
		})
	}
}

func TestFailureListIsBounded(t *testing.T) {
	entries := bundle(nil)
	for i := 0; i < maxFailures+25; i++ {
		entries = append(entries, entry{fmt.Sprintf("evidence/1/%d/extra.txt", i+1), nil})
	}
	res := VerifyFile(writeZip(t, entries), "", DefaultLimits())
	if len(res.Failures) != maxFailures || res.FailuresOmitted != 25 || res.Outcome != OutcomeFail {
		t.Fatalf("%d kept, %d omitted, %s", len(res.Failures), res.FailuresOmitted, res.Outcome)
	}
}

type eofAtEndReaderAt struct {
	r *bytes.Reader
}

func (e *eofAtEndReaderAt) ReadAt(p []byte, off int64) (int, error) {
	n, err := e.r.ReadAt(p, off)
	if err == nil && off+int64(n) == e.r.Size() {
		return n, io.EOF
	}
	return n, err
}

type shortEOFReaderAt struct{}

func (shortEOFReaderAt) ReadAt(p []byte, _ int64) (int, error) {
	if len(p) > 0 {
		return len(p) - 1, io.EOF
	}
	return 0, io.EOF
}

func TestPreflightEOFHandling(t *testing.T) {
	path := writeZip(t, bundle(sample()[:1]))
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := preflight(&eofAtEndReaderAt{r: bytes.NewReader(raw)}, int64(len(raw)), DefaultLimits()); err != nil {
		t.Fatalf("preflight rejected full tail read returning io.EOF: %v", err)
	}
	err = preflight(shortEOFReaderAt{}, int64(len(raw)), DefaultLimits())
	if !errors.Is(err, io.EOF) {
		t.Fatalf("preflight short read error = %v, want wrapped io.EOF", err)
	}
}
