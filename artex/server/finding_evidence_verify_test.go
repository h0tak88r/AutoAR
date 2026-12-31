package server

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence/exportverify"
)

// These tests hold evidence/exportverify to the real export writer. They need
// no database: the staged bodies are written the way the evidence store lays
// them out, and the writer reads and hash-checks them as it does for a download.

func stageSyntheticBody(t *testing.T, stage string, body []byte) string {
	t.Helper()
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])
	dir := filepath.Join(stage, "blobs", hash[:2])
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, hash+".bin"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	return hash
}

func syntheticBinding(t *testing.T, stage string, findingID, bindingID int64, reqHead, respHead string, req, resp []byte) db.FindingTrafficBinding {
	t.Helper()
	snap := db.TrafficEvidenceSnapshot{
		SourceTrafficID: "synthetic-" + strconv.FormatInt(bindingID, 10), CapturedAt: 1700000000,
		URL: "https://target.test/login?next=<home>&a=1", Method: "POST", Status: 200, ContentType: "text/plain",
		ReqHead: reqHead, RespHead: respHead,
		ReqHash: stageSyntheticBody(t, stage, req), RespHash: stageSyntheticBody(t, stage, resp),
		ReqLen: int64(len(req)), RespLen: int64(len(resp)),
		CreatedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}.Normalize()
	snap.ID = db.TrafficSnapshotID(snap)
	return db.FindingTrafficBinding{ID: bindingID, FindingID: findingID, SnapshotID: snap.ID, Role: "proof",
		Note: "synthetic", Position: int(bindingID), CreatedAt: snap.CreatedAt, Snapshot: snap}
}

func syntheticExport(t *testing.T, mutate func(findings []*db.DBFinding)) string {
	t.Helper()
	stage := t.TempDir()
	withTraffic := &db.DBFinding{ID: 7, Severity: "high", Name: "Synthetic finding"}
	withTraffic.TrafficBindings = []db.FindingTrafficBinding{
		syntheticBinding(t, stage, 7, 11, "POST /login HTTP/1.1\r\nHost: target.test\r\nX-Synthetic: 1\r\n\r\n",
			"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n", []byte("user=synthetic"), []byte("welcome \x00\xff binary")),
		// Empty bodies, a head without a trailing line break and rewrite provenance.
		syntheticBinding(t, stage, 7, 12, "GET /empty HTTP/1.1\r\nHost: target.test", "", nil, nil),
	}
	withTraffic.TrafficBindings[1].Snapshot.Rewritten = true
	withTraffic.TrafficBindings[1].Snapshot.RewriteRuleIDs = []int64{3, 5}
	findings := []*db.DBFinding{withTraffic, {ID: 8, Severity: "low", Name: "Report only"}}
	if mutate != nil {
		mutate(findings)
	}
	path := filepath.Join(t.TempDir(), "findings.zip")
	if err := buildFindingsEvidenceZip(path, findings, stage, time.Now()); err != nil {
		t.Fatal(err)
	}
	return path
}

// rebuildExport copies every entry into a new, valid ZIP, replacing the data
// of the entry whose name ends in suffix.
func rebuildExport(t *testing.T, src, suffix string, data []byte) string {
	t.Helper()
	in, err := zip.OpenReader(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	dst := filepath.Join(t.TempDir(), "findings.zip")
	out, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(out)
	replaced := false
	for _, e := range in.File {
		w, err := zw.Create(e.Name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(e.Name, suffix) {
			replaced = true
			if _, err = w.Write(data); err != nil {
				t.Fatal(err)
			}
			continue
		}
		rc, err := e.Open()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = io.Copy(w, rc); err != nil {
			t.Fatal(err)
		}
		rc.Close()
	}
	if err = zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err = out.Close(); err != nil {
		t.Fatal(err)
	}
	if !replaced {
		t.Fatalf("no entry ends in %s", suffix)
	}
	// What an ordinary ZIP check sees: every entry reads back with a good CRC.
	check, err := zip.OpenReader(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer check.Close()
	for _, e := range check.File {
		rc, err := e.Open()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = io.Copy(io.Discard, rc); err != nil {
			t.Fatal(e.Name, err)
		}
		rc.Close()
	}
	return dst
}

func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func TestFindingsZipVerifiesOffline(t *testing.T) {
	t.Parallel()
	path := syntheticExport(t, nil)
	digest := fileSHA256(t, path)

	res := exportverify.VerifyFile(path, "", exportverify.DefaultLimits())
	// 2 Markdown reports + 3 PoC bundle files (poc/7/{poc.json,repro.py,repro.sh})
	// for the finding with bound traffic.
	if res.Outcome != exportverify.OutcomePass || res.Pin != exportverify.PinAbsent || res.BindingsChecked != 2 ||
		res.BindingsConsistent != 2 || res.IdentityNotRecomputed != 0 || res.OtherEntries != 5 || res.SHA256 != digest {
		t.Fatalf("writer-generated export: %+v", res)
	}
	if res = exportverify.VerifyFile(path, digest, exportverify.DefaultLimits()); res.Outcome != exportverify.OutcomePass || res.Pin != exportverify.PinMatched {
		t.Fatalf("matching pin: %+v", res)
	}

	for _, c := range []struct{ suffix, check, entry string }{
		{"/11/response.bin", "raw-body-sha256", "response.bin"},
		{"/11/request.http", "rendered-head", "request.http"},
		{"/12/response.http", "rendered-body-length", "response.http"},
	} {
		data := []byte("welcome \x00\xfe binary")
		if c.entry == "response.http" {
			data = []byte("\n\ninjected")
		}
		altered := rebuildExport(t, path, c.suffix, data)
		res = exportverify.VerifyFile(altered, "", exportverify.DefaultLimits())
		binding := strings.Split(c.suffix, "/")[1]
		if res.Outcome != exportverify.OutcomeFail || len(res.Failures) != 1 || res.Failures[0].Check != c.check ||
			res.Failures[0].BindingID != binding || res.Failures[0].FindingID != "7" || res.Failures[0].Entry != c.entry {
			t.Fatalf("altered %s: %+v", c.suffix, res)
		}
		if res = exportverify.VerifyFile(altered, digest, exportverify.DefaultLimits()); res.Pin != exportverify.PinMismatched {
			t.Fatalf("altered %s keeps the original pin: %+v", c.suffix, res)
		}
	}

	// A complete, self-consistent replacement passes on its own and only the
	// original digest tells it apart.
	replacement := syntheticExport(t, func(findings []*db.DBFinding) { findings[0].Name = "Synthetic finding, reworded" })
	if res = exportverify.VerifyFile(replacement, "", exportverify.DefaultLimits()); res.Outcome != exportverify.OutcomePass {
		t.Fatalf("replacement: %+v", res)
	}
	if res = exportverify.VerifyFile(replacement, digest, exportverify.DefaultLimits()); res.Outcome != exportverify.OutcomeFail ||
		res.Pin != exportverify.PinMismatched || len(res.Failures) != 0 {
		t.Fatalf("replacement against the original digest: %+v", res)
	}

	reportOnly := syntheticExport(t, func(findings []*db.DBFinding) { findings[0].TrafficBindings = nil })
	res = exportverify.VerifyFile(reportOnly, fileSHA256(t, reportOnly), exportverify.DefaultLimits())
	if res.Outcome != exportverify.OutcomeNoBoundTraffic || res.BindingsChecked != 0 || res.Pin != exportverify.PinMatched {
		t.Fatalf("report-only export: %+v", res)
	}
}

// The verifier links no database code, so it restates the snapshot identity.
// This fails when db.TrafficSnapshotID or the snapshot's fields move without it.
func TestExportVerifierSnapshotIdentityMatchesDB(t *testing.T) {
	t.Parallel()
	base := db.TrafficEvidenceSnapshot{SourceTrafficID: "t-1", CapturedAt: 1700000000, URL: "https://target.test/?q=<a>&b= ",
		Method: "GET", Status: 302, ContentType: "text/html", ReqHead: "GET / HTTP/1.1\r\nHost: target.test\r\n\r\n",
		RespHead: "HTTP/1.1 302 Found\r\nLocation: /next\r\n\r\n", ReqHash: strings.Repeat("a", 64), RespHash: strings.Repeat("b", 64),
		ReqLen: 0, RespLen: 12}
	rewritten := base
	rewritten.Rewritten, rewritten.RewriteRuleIDs, rewritten.CreatedAt = true, []int64{9}, time.Now()
	rewritten.ID = "ignored by the identity"
	noHeads := base
	noHeads.ReqHead, noHeads.RespHead, noHeads.Status = "", "", 0
	rawWire := base
	rawWire.RespHead = "HTTP/1.1 200 OK\r\nContent-Disposition: filename=\xd6\xd0\xce\xc4\x00.txt\r\n\r\n"
	rawWire.URL = "https://target.test/\xff"
	for name, snap := range map[string]db.TrafficEvidenceSnapshot{"base": base, "rewritten": rewritten, "no heads": noHeads, "raw wire bytes": rawWire} {
		// An export carries the stored, normalized form of the snapshot.
		raw, err := json.Marshal(snap.Normalize())
		if err != nil {
			t.Fatal(err)
		}
		got, recognized, err := exportverify.SnapshotIdentity(raw)
		if err != nil || !recognized || got != db.TrafficSnapshotID(snap) {
			t.Fatalf("%s: got %s recognized=%v err=%v, want %s", name, got, recognized, err, db.TrafficSnapshotID(snap))
		}
	}
	if db.TrafficSnapshotID(rewritten) != db.TrafficSnapshotID(base) {
		t.Fatal("rewrite provenance must stay outside the snapshot identity")
	}
	// Every field of the snapshot must be one the verifier knows; otherwise it
	// would stop recomputing identities for new exports without anyone noticing.
	typ := reflect.TypeOf(db.TrafficEvidenceSnapshot{})
	full := map[string]any{}
	for i := range typ.NumField() {
		key, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		full[key] = nil
	}
	raw, _ := json.Marshal(full)
	if _, recognized, _ := exportverify.SnapshotIdentity(raw); !recognized {
		t.Fatalf("db.TrafficEvidenceSnapshot has a field exportverify does not know: %s", raw)
	}
}
