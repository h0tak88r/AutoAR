package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func reportOnlyZip(t *testing.T) (path, digest string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("low_Report_only_3.md")
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("# No traffic bound\n"))
	if err = zw.Close(); err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(t.TempDir(), "findings.zip")
	if err = os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return path, hex.EncodeToString(sum[:])
}

func TestExitStatus(t *testing.T) {
	path, digest := reportOnlyZip(t)
	notZip := filepath.Join(t.TempDir(), "notes.zip")
	if err := os.WriteFile(notZip, []byte("not an archive, long enough to hold a record"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		args []string
		code int
		want string
	}{
		{"report-only export", []string{path}, 0, "result: no-bound-traffic"},
		{"report-only export, pin matched", []string{"-sha256", digest, path}, 0, "independent digest: matched"},
		{"report-only export, bindings required", []string{"-require-bindings", path}, 3, "bindings checked: 0"},
		{"pin omitted is explicit", []string{path}, 0, "independent digest: absent"},
		{"pin mismatch", []string{"-sha256", strings.Repeat("0", 64), path}, 1, "independent digest: MISMATCHED"},
		{"refused input", []string{notZip}, 1, "refused: not a ZIP archive"},
		{"missing file", []string{filepath.Join(t.TempDir(), "absent.zip")}, 1, "refused: cannot open archive"},
		{"over a limit", []string{"-max-archive-bytes", "10", path}, 1, "byte limit"},
		{"malformed pin", []string{"-sha256", "abc", path}, 2, ""},
		{"no archive", nil, 2, ""},
		{"unknown flag", []string{"-extract", path}, 2, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(c.args, &stdout, &stderr); code != c.code {
				t.Fatalf("exit %d, want %d\nstdout: %s\nstderr: %s", code, c.code, &stdout, &stderr)
			}
			if !strings.Contains(stdout.String(), c.want) {
				t.Fatalf("stdout lacks %q:\n%s", c.want, &stdout)
			}
			if c.code == 2 && (stdout.Len() != 0 || stderr.Len() == 0) {
				t.Fatalf("a usage error belongs on stderr\nstdout: %s\nstderr: %s", &stdout, &stderr)
			}
		})
	}
}

func TestJSONOutput(t *testing.T) {
	path, digest := reportOnlyZip(t)
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-json", "-sha256", digest, path}, &stdout, &stderr); code != 0 {
		t.Fatal(code, &stderr)
	}
	var got struct {
		Outcome, SHA256, Pin string
		BindingsChecked      *int `json:"bindings_checked"`
		Failures             []any
	}
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatal(err, &stdout)
	}
	if got.Outcome != "no-bound-traffic" || got.SHA256 != digest || got.Pin != "matched" || got.BindingsChecked == nil || *got.BindingsChecked != 0 || got.Failures == nil {
		t.Fatalf("%+v\n%s", got, &stdout)
	}
}
