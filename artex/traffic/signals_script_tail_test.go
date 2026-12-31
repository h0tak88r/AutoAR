package traffic

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
)

const mapDirective = "//# sourceMappingURL="

// script returns n bytes of JavaScript that end in end. The filler does not
// compress well when random is set, so a compressed body stays large.
func script(n int, random bool, end string) string {
	filler := strings.Repeat("function a(b){return b+1}\n", n/26+1)
	if random {
		filler = pseudoRandomText(n)
	}
	return filler[:n-len(end)-1] + "\n" + end
}

func encodeBody(t *testing.T, encoding, body string) string {
	t.Helper()
	var buf bytes.Buffer
	switch encoding {
	case "gzip":
		return gzipBytes(t, body)
	case "gzip-stored":
		w, err := gzip.NewWriterLevel(&buf, gzip.NoCompression)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	case "deflate":
		w := zlib.NewWriter(&buf)
		_, _ = w.Write([]byte(body))
		w.Close()
	case "br":
		w := brotli.NewWriterLevel(&buf, 1)
		_, _ = w.Write([]byte(body))
		w.Close()
	default:
		return body
	}
	return buf.String()
}

// sourceMapDetail records one response and returns the detail of the
// source-map lead of its host, "" without one.
func sourceMapDetail(t *testing.T, status int, path, contentType, encoding, body string) string {
	t.Helper()
	tr, _ := openTraffic(t)
	e := ExternalExchange{Method: "GET", URL: "https://bundle.example.test" + path, Status: status,
		ResponseHeaders: map[string]string{"Content-Type": contentType}, ResponseBody: encodeBody(t, encoding, body)}
	if encoding != "" {
		headerEnc := encoding
		if headerEnc == "gzip-stored" {
			headerEnc = "gzip"
		}
		e.ResponseHeaders["Content-Encoding"] = headerEnc
	}
	if err := tr.RecordExternal(e); err != nil {
		t.Fatal(err)
	}
	rep, err := tr.Signals(context.Background(), "bundle.example.test", 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range rep.Signals {
		if s.Kind == "sourcemap_exposed" {
			if s.Severity != "low" {
				t.Errorf("severity = %s, want low", s.Severity)
			}
			return strings.TrimPrefix(s.Detail, "sourceMappingURL reference: ")
		}
	}
	return ""
}

// Bundlers write the directive on the last line, so the first 128 KiB of a
// large script never hold it.
func TestSourceMapDirectiveAtTheEndOfALongScript(t *testing.T) {
	t.Parallel()
	const end = mapDirective + "app.3f9c.js.map\n"
	const size = 300 << 10
	early := mapDirective + "vendor.js.map\n"
	exact := end + strings.Repeat(";", signalJSTailBytes-len(end))
	for _, tc := range []struct {
		name, encoding, body, want string
	}{
		{"plain, in the blob store", "", script(size, false, end), "app.3f9c.js.map"},
		{"plain, inline", "", script(200<<10, false, end), "app.3f9c.js.map"},
		{"gzip, inline", "gzip", script(size, false, end), "app.3f9c.js.map"},
		{"gzip, inline and longer than the scan reads", "gzip", script(230<<10, true, end), "app.3f9c.js.map"},
		{"gzip stored blocks, inline and longer than the scan reads", "gzip-stored", script(230<<10, true, end), "app.3f9c.js.map"},
		{"gzip, in the blob store", "gzip", script(500<<10, true, end), "app.3f9c.js.map"},
		{"deflate", "deflate", script(size, false, end), "app.3f9c.js.map"},
		{"br", "br", script(size, false, end), "app.3f9c.js.map"},
		{"embedded map", "", script(size, false, mapDirective+"data:application/json;base64,e30=\n"), "data:inline"},
		{"first byte of the tail", "", script(size, false, exact), "app.3f9c.js.map"},
		{"one byte before the tail", "", script(size, false, exact+";"), ""},
		{"first byte of the tail, gzip", "gzip", script(size, false, exact), "app.3f9c.js.map"},
		{"one byte before the tail, gzip", "gzip", script(size, false, exact+";"), ""},
		{"the last directive counts", "", early + script(size, false, mapDirective+"chunk.js.map\n"+end), "app.3f9c.js.map"},
		{"the start is used when the end has none", "", early + script(size, false, ""), "vendor.js.map"},
		{"no directive", "", script(size, false, ""), ""},
		{"unknown encoding", "compress", script(size, false, end), ""},
		{"decompression bomb", "gzip", script(signalJSDecodeMax+size, false, end), ""},
		{"longest script that is decoded", "gzip", script(signalJSDecodeMax, false, end), "app.3f9c.js.map"},
		{"identity named", "identity", script(size, false, end), "app.3f9c.js.map"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := sourceMapDetail(t, 200, "/app.js", "application/javascript", tc.encoding, tc.body); got != tc.want {
				t.Fatalf("source map = %q, want %q", got, tc.want)
			}
		})
	}
	body := script(size, false, end)
	if got := sourceMapDetail(t, 200, "/static/app.js", "text/plain", "", body); got != "app.3f9c.js.map" {
		t.Errorf("script by its name: %q", got)
	}
	if got := sourceMapDetail(t, 404, "/app.js", "application/javascript", "", body); got != "" {
		t.Errorf("error page: %q, want none", got)
	}
	if got := sourceMapDetail(t, 200, "/page", "text/html", "", body); got != "" {
		t.Errorf("HTML page: %q, want none", got)
	}
}

// Every other response costs no read at all: a Traffic without a store would
// panic on one.
func TestScriptTailIsReadForLongScriptsOnly(t *testing.T) {
	t.Parallel()
	const size = signalJSDecodeBudget
	full := strings.Repeat(";", signalMaxBodyParse)
	for _, tc := range []struct {
		name, mime, path, prefix string
		status                   int
	}{
		{"HTML page", "text/html", "/page", full, 200},
		{"error page", "application/javascript", "/app.js", full, 404},
		{"short script", "application/javascript", "/app.js", full[1:], 200},
		{"no text", "application/javascript", "/app.js", "", 200},
	} {
		budget := signalJSBudget{compressed: size, plain: size}
		if got, text := (&Traffic{}).signalJSTail(t.Context(), "id", tc.mime, tc.path, tc.status, tc.prefix, "", "", []byte(full), &budget); got != "" || text != "" || budget != (signalJSBudget{compressed: size, plain: size}) {
			t.Errorf("%s: tail of %d bytes, budget %v", tc.name, len(got), budget)
		}
	}
}

// Decoding must leave a scan time for its other exchanges, so a host with many
// large bundles has the end of its newest ones read only. Plain ones do not count.
func TestScanDecodesTheNewestScriptsOnly(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	const size, fits = 6 << 20, 2
	for i := range fits + 1 {
		if err := tr.RecordExternal(ExternalExchange{Method: "GET", URL: fmt.Sprintf("https://bundles.test/app%d.js", i), Status: 200,
			ResponseHeaders: map[string]string{"Content-Type": "application/javascript", "Content-Encoding": "gzip"},
			ResponseBody:    gzipBytes(t, script(size, false, mapDirective+"app.js.map\n"))}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range fits + 1 {
		if err := tr.RecordExternal(ExternalExchange{Method: "GET", URL: fmt.Sprintf("https://bundles.test/plain%d.js", i), Status: 200,
			ResponseHeaders: map[string]string{"Content-Type": "application/javascript"}, ResponseBody: script(size, false, "")}); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	for _, s := range hostSignals(t, tr, "bundles.test") {
		if s.Kind == "sourcemap_exposed" {
			got = append(got, s.Template)
		}
	}
	slices.Sort(got)
	if want := []string{"/app1.js", "/app2.js"}; !slices.Equal(got, want) {
		t.Fatalf("source maps of %q, want %q", got, want)
	}
}

func TestScriptTailDecodesWithinItsBudget(t *testing.T) {
	t.Parallel()
	const size = 300 << 10
	body := script(size, false, mapDirective+"app.js.map\n")
	raw := []byte(gzipBytes(t, body))
	tail := func(raw []byte, budget *int) string {
		left := signalJSBudget{compressed: *budget, plain: size}
		got, _ := (&Traffic{}).signalJSTail(t.Context(), "id", "application/javascript", "/app.js", 200, body[:signalMaxBodyParse], "", "gzip", raw, &left)
		if *budget = left.compressed; left.plain != size {
			t.Errorf("a compressed script took %d bytes from the plain ones", size-left.plain)
		}
		return got
	}
	budget := size
	if got := tail(raw, &budget); got != body[size-signalJSTailBytes:] || budget != 0 {
		t.Fatalf("tail = %d bytes, budget left %d, want the last %d bytes and 0", len(got), budget, signalJSTailBytes)
	}
	for range 2 {
		if got := tail(raw, &budget); got != "" {
			t.Fatalf("a spent budget gave %d bytes", len(got))
		}
	}
	budget = size - 1
	if got := tail(raw, &budget); got != "" {
		t.Fatalf("a budget one byte short gave %d bytes", len(got))
	}
	// The end of a plain script can be had without the budget, the rest cannot.
	left := signalJSBudget{compressed: size, plain: 1000}
	if got, text := (&Traffic{}).signalJSTail(t.Context(), "id", "application/javascript", "/app.js", 200, body[:signalMaxBodyParse], "", "", []byte(body), &left); got != body[size-signalJSTailBytes:] || text != body[:1001] || left != (signalJSBudget{compressed: size, plain: -1}) {
		t.Fatalf("a plain script: tail of %d bytes, %d bytes of text, budget left %v", len(got), len(text), left)
	}
	// What is there of a cut body does not end where the script ends.
	budget = signalJSDecodeBudget
	if got := tail(raw[:len(raw)-20], &budget); got != "" {
		t.Fatalf("a cut body gave %d bytes", len(got))
	}
}
