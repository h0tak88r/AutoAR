package wire

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// Chunked framing is parsed the way a strict peer parses it: chunk-size is
// 1*HEXDIG with no surrounding whitespace and no sign, and every line in the
// chunk and trailer sections ends in CRLF. Each row below states what we
// decide and, where it differs, what a strict peer does with the same bytes.
func TestParseChunkSizeIsStrict(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		line string
		want int64
		err  error
	}{
		{name: "plain hex", line: "10", want: 16},
		{name: "uppercase hex", line: "A", want: 10},
		{name: "leading zeros", line: "000f", want: 15},
		{name: "chunk extension", line: "10;ext=1", want: 16},
		{name: "extension with quoted value", line: `10;ext="a b"`, want: 16},
		{name: "largest size", line: "7fffffffffffffff", want: 1<<63 - 1},

		{name: "leading space", line: " 10", err: errChunkSizeNotHex},
		{name: "trailing space", line: "10 ", err: errChunkSizeNotHex},
		{name: "leading tab", line: "\t10", err: errChunkSizeNotHex},
		{name: "BWS before the extension", line: "10 ;ext=1", want: 16},
		{name: "trailing carriage return", line: "10\r", err: errChunkSizeNotHex},
		{name: "plus sign", line: "+10", err: errChunkSizeNotHex},
		{name: "minus sign", line: "-1", err: errChunkSizeNotHex},
		{name: "0x prefix", line: "0x10", err: errChunkSizeNotHex},
		{name: "empty", line: "", err: errChunkSizeEmpty},
		{name: "empty extension name", line: "10;", err: errChunkExt},
		{name: "extension without name", line: "10;=1", err: errChunkExt},
		{name: "extension name with space", line: "10;ext name=1", err: errChunkExt},
		{name: "overflow", line: "8000000000000000", err: errChunkSizeOverflow},
		{name: "overflow by far", line: "ffffffffffffffff", err: errChunkSizeOverflow},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := parseChunkSize(tc.line)
			if tc.err != nil {
				if !errors.Is(err, tc.err) {
					t.Fatalf("parseChunkSize(%q) error = %v, want %v", tc.line, err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseChunkSize(%q) unexpected error: %v", tc.line, err)
			}
			if got != tc.want {
				t.Fatalf("parseChunkSize(%q) = %d, want %d", tc.line, got, tc.want)
			}
		})
	}
}

// A body a strict peer rejects must not read as complete here: completing it
// would frame the next response from bytes the peer never sent as a body.
func TestChunkedFramingRejectsWhatAStrictPeerRejects(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		body   string
		state  chunkParseState
		end    int
		errAny bool
	}{
		{
			name:  "complete",
			body:  "5\r\nhello\r\n0\r\n\r\n",
			state: chunkComplete,
			end:   15,
		},
		{
			name:  "complete with trailer",
			body:  "5\r\nhello\r\n0\r\nX-Trailer: v\r\n\r\n",
			state: chunkComplete,
			end:   29,
		},
		{
			name:  "empty body",
			body:  "0\r\n\r\n",
			state: chunkComplete,
			end:   5,
		},
		{
			name:  "missing final CRLF",
			body:  "5\r\nhello\r\n0\r\n",
			state: chunkIncomplete,
		},
		{
			name:  "chunk data truncated",
			body:  "5\r\nhel",
			state: chunkIncomplete,
		},
		{
			name:   "leading space in chunk size",
			body:   " 5\r\nhello\r\n0\r\n\r\n",
			state:  chunkMalformed,
			errAny: true,
		},
		{
			name:   "trailing space in chunk size",
			body:   "5 \r\nhello\r\n0\r\n\r\n",
			state:  chunkMalformed,
			errAny: true,
		},
		{
			name:   "bare LF line endings",
			body:   "5\nhello\n0\n\n",
			state:  chunkMalformed,
			errAny: true,
		},
		{
			name:   "missing CRLF after chunk data",
			body:   "5\r\nhelloX0\r\n\r\n",
			state:  chunkMalformed,
			errAny: true,
		},
		{
			name:   "trailer line without CRLF",
			body:   "5\r\nhello\r\n0\r\nX-Trailer: v\n\n",
			state:  chunkMalformed,
			errAny: true,
		},
		{
			name:   "negative chunk size",
			body:   "-5\r\nhello\r\n0\r\n\r\n",
			state:  chunkMalformed,
			errAny: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			end, state, err := scanChunked([]byte(tc.body), 0)
			if state != tc.state {
				t.Fatalf("state = %v, want %v (err %v)", state, tc.state, err)
			}
			if tc.errAny && err == nil {
				t.Fatal("malformed body reported no reason")
			}
			if tc.state == chunkComplete {
				if end != tc.end {
					t.Fatalf("end = %d, want %d", end, tc.end)
				}
				if !chunkedComplete([]byte(tc.body)) {
					t.Fatal("chunkedComplete said false for a complete body")
				}
				if got, ok := chunkedCompleteEnd([]byte(tc.body)); !ok || got != tc.end {
					t.Fatalf("chunkedCompleteEnd = %d,%v want %d,true", got, ok, tc.end)
				}
			} else if chunkedComplete([]byte(tc.body)) {
				t.Fatal("chunkedComplete said true for a body that is not complete")
			}
		})
	}
}

// The shape view dechunks to fingerprint a body and deliberately tolerates the
// framing differences the reader reports, so it keeps its own parser.
func TestChunkSizeLenientIsOnlyForTheShapeView(t *testing.T) {
	t.Parallel()
	for _, line := range []string{" 10", "10 ", "\t10"} {
		n, err := parseChunkSizeLenient(line)
		if err != nil || n != 16 {
			t.Fatalf("parseChunkSizeLenient(%q) = %d, %v; want 16, nil", line, n, err)
		}
		if _, err := parseChunkSize(line); err == nil {
			t.Fatalf("parseChunkSize(%q) accepted a line a strict peer rejects", line)
		}
	}
}

// End to end: a response whose chunk size a strict peer rejects is handed back
// truncated and named, instead of the reader waiting for a boundary the peer
// will never send.
func TestRawReaderKeepsALenientBodyAndNamesTheAnomaly(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 1024)
		_, _ = conn.Read(buf)
		// " 5" instead of "5": a strict peer rejects the body, a lenient one
		// reads it. The connection stays open, so the answer cannot come from a
		// close.
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n 5\r\nhello\r\n0\r\n\r\n")
		time.Sleep(2 * time.Second)
	}()

	start := time.Now()
	res, err := DoRawHTTP(context.Background(), RawHTTPRequest{
		Method:    "GET",
		URL:       "http://" + ln.Addr().String() + "/chunk-size",
		TimeoutMS: 1500,
	}, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	if res.Truncated {
		t.Fatalf("a body the target delimited was dropped: %+v", res)
	}
	if res.Error != "" {
		t.Fatalf("a readable body was reported as an error: %q", res.Error)
	}
	if want := " 5\r\nhello\r\n0\r\n\r\n"; string(res.Body) != want {
		t.Fatalf("body = %q, want the bytes the target sent %q", res.Body, want)
	}
	if !strings.Contains(res.FramingAnomaly, "chunk size") {
		t.Fatalf("framing anomaly = %q, want the strict verdict", res.FramingAnomaly)
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("reader waited %s for a boundary it did not need", took)
	}
}

// A body nothing can delimit keeps the strict verdict and stays truncated, so
// the caller is not told a body it never received is complete.
func TestRawReaderReportsAnUndelimitableBodyAsTruncated(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 1024)
		_, _ = conn.Read(buf)
		// "Z" is not a chunk size in any reading, and nothing follows it.
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZ")
		time.Sleep(2 * time.Second)
	}()

	res, err := DoRawHTTP(context.Background(), RawHTTPRequest{
		Method:    "GET",
		URL:       "http://" + ln.Addr().String() + "/undelimitable",
		TimeoutMS: 400,
	}, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated {
		t.Fatalf("an undelimitable body read as complete: %+v", res)
	}
	if !strings.Contains(res.FramingAnomaly, "chunk size") {
		t.Fatalf("framing anomaly = %q, want the strict verdict", res.FramingAnomaly)
	}
}

// The pipeline case: a lenient first response must not end the sequence, or
// every follower looks missing.
func TestRawSequenceKeepsReadingPastALenientBody(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 2048)
		_, _ = conn.Read(buf)
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n 5\r\nhello\r\n0\r\n\r\n")
		_, _ = io.WriteString(conn, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
		time.Sleep(2 * time.Second)
	}()

	url := "http://" + ln.Addr().String() + "/sequence"
	results, err := DoRawHTTPSequence(context.Background(), []RawHTTPRequest{
		{Method: "GET", URL: url, TimeoutMS: 1500},
		{Method: "GET", URL: url, TimeoutMS: 1500},
	}, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("got %d results, want 2", len(results))
	}
	if results[0].Truncated || results[0].FramingAnomaly == "" {
		t.Fatalf("first response: truncated=%v anomaly=%q", results[0].Truncated, results[0].FramingAnomaly)
	}
	if results[1].StatusCode != 204 {
		t.Fatalf("follower response = %d %q, want 204", results[1].StatusCode, results[1].Error)
	}
}

// The desync probe reads its responses through the same reader: a lenient
// carrier must not look like a missing follower.
func TestDesyncResponsesContinuePastALenientBody(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n 5\r\nhello\r\n0\r\n\r\n")
		_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
		time.Sleep(2 * time.Second)
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	results, err := readDesyncResponses(conn, []string{"GET", "GET"}, time.Now().Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if len(results) < 2 {
		t.Fatalf("read %d responses, want the follower too: %+v", len(results), results)
	}
	if results[0].FramingAnomaly == "" {
		t.Fatal("the lenient carrier's anomaly was not recorded")
	}
	if results[1].StatusCode != 403 {
		t.Fatalf("follower = %d, want 403", results[1].StatusCode)
	}
}

func TestRawReaderCompletesStrictChunkedBodyOnKeepAlive(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 1024)
		_, _ = conn.Read(buf)
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
		time.Sleep(2 * time.Second)
	}()

	start := time.Now()
	res, err := DoRawHTTP(context.Background(), RawHTTPRequest{
		Method:    "GET",
		URL:       "http://" + ln.Addr().String() + "/strict",
		TimeoutMS: 1500,
	}, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	if res.Truncated {
		t.Fatalf("strict chunked body marked truncated: %+v", res)
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("complete chunked body waited for the connection: %s", took)
	}
}

// The chunk-ext grammar is where parsers disagree most quietly: a space before
// the ";" belongs to the size token, an extension with no name is malformed,
// and a quoted value has to close. Peers that "just look for the next CRLF"
// accept every row below; the ones that parse the extension reject them.
func TestChunkExtensionShapes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		line string
		want int64
		ok   bool
	}{
		{"no extension", "1a", 26, true},
		{"token extension, no value", "10;name", 16, true},
		{"token extension with token value", "10;name=value", 16, true},
		{"quoted value with a space", `10;name="two words"`, 16, true},
		{"quoted value with an escaped quote", `10;name="a\"b"`, 16, true},
		{"several extensions", "10;a=1;b=2;c", 16, true},
		{"empty extension name", "10;", 0, false},
		{"BWS before the semicolon", "10 ;name", 16, true},
		{"BWS after the semicolon", "10; name", 16, true},
		{"empty extension value", "10;name=", 0, false},
		{"space inside a token value", "10;name=va lue", 0, false},
		{"unterminated quoted value", `10;name="open`, 0, false},
		{"escaped closing quote leaves it open", `10;name="a\"`, 0, false},
		{"control byte in a quoted value", "10;name=\"a\x01b\"", 0, false},
		{"extension name with a slash", "10;na/me", 0, false},
		{"BWS around the equals sign", "10 ; ext = value", 16, true},
		{"quoted value holding a semicolon", `10;ext="a;b"`, 16, true},
		{"quoted value holding an escaped semicolon", `10;ext="a\";b"`, 16, true},
		{"BWS before the semicolon with no name", "10 ;", 0, false},
		{"BWS with an empty value", "10 ; ext = ", 0, false},
		{"trailing BWS after the extension name", "10;name ", 0, false},
		{"trailing BWS after the extension value", "10;name=v ", 0, false},
		{"BWS before a following separator", "10;name ;other", 16, true},
		{"BWS before a following separator after a value", "10;name=v ;other", 16, true},
		{"leading space with an extension", " 10;name", 0, false},
		{"escaped control byte in a quoted value", "10;name=\"a\\\x01\"", 0, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := parseChunkSize(tc.line)
			if tc.ok {
				if err != nil {
					t.Fatalf("parseChunkSize(%q) = %v; the extension is well formed", tc.line, err)
				}
				if got != tc.want {
					t.Fatalf("parseChunkSize(%q) = %d, want %d", tc.line, got, tc.want)
				}
				return
			}
			if err == nil {
				t.Fatalf("parseChunkSize(%q) = %d, nil; a strict peer rejects this line", tc.line, got)
			}
			if !errors.Is(err, errChunkExt) && !errors.Is(err, errChunkSizeNotHex) && !errors.Is(err, errChunkSizeEmpty) {
				t.Fatalf("parseChunkSize(%q) = %v; want a typed framing error", tc.line, err)
			}
		})
	}
}

// A body whose chunks carry extensions is still a complete body: the extension
// is ignored by every peer, but it has to parse first.
func TestChunkedBodyWithExtensionsIsComplete(t *testing.T) {
	t.Parallel()
	body := []byte("5;name=value\r\nhello\r\n0;last=1\r\nX-Trailer: v\r\n\r\n")
	end, state, err := scanChunked(body, 0)
	if err != nil || state != chunkComplete {
		t.Fatalf("scanChunked = %d, %v, %v; want a complete body", end, state, err)
	}
	if end != len(body) {
		t.Fatalf("scanChunked end = %d, want %d", end, len(body))
	}
	if !chunkedComplete(body) {
		t.Fatal("chunkedComplete = false for a body with extensions")
	}
}

// A prefix that no appended byte can repair is malformed now, not incomplete.
// The reader used to spend its whole deadline on the first byte of a bad line.
func TestScanChunkedClassifiesPrefixesImmediately(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		body  string
		state chunkParseState
	}{
		{"non-hex size byte", "Z", chunkMalformed},
		{"lone CR", "\r", chunkMalformed},
		{"leading space only", " ", chunkMalformed},
		{"leading tab before a digit", "\t1", chunkMalformed},
		{"semicolon before any size digit", ";x", chunkMalformed},
		{"BWS then CR", "1 \r", chunkMalformed},
		{"extension name starts with a non-token byte", "1;=", chunkMalformed},
		{"extension name holds a non-token byte", "1;x/", chunkMalformed},
		{"second equals sign outside a value", "1;x==", chunkMalformed},
		{"extension value in progress before a CR", "1;x=v\r", chunkIncomplete},
		{"quoted extension value before a CR", "1;x=\"v\"\r", chunkIncomplete},
		{"next extension after a value", "1;x=v;y", chunkIncomplete},
		{"trailing BWS after the name before CR", "1;x \r", chunkMalformed},
		{"trailing BWS after a token value before CR", "1;x=v \r", chunkMalformed},
		{"trailing BWS after a quoted value before CR", "1;x=\"v\" \r", chunkMalformed},
		{"BWS before a following separator", "1;x ;y", chunkIncomplete},
		{"embedded CR inside an extension", "1;x=\rv", chunkMalformed},
		{"quoted extension value in progress", "1;x=\"/pa", chunkIncomplete},
		{"size prefix overflows int64", "8000000000000000", chunkMalformed},
		{"overflowing size prefix before CR", "8000000000000000\r", chunkMalformed},
		{"overflowing size prefix before a separator", "8000000000000000 ", chunkMalformed},
		{"overflowing size prefix before an extension", "8000000000000000;", chunkMalformed},
		{"trailer name with no colon yet", "0\r\nX", chunkIncomplete},
		{"colonless trailer name with its CR", "0\r\nX\r", chunkMalformed},
		{"empty trailer line before its LF", "0\r\n\r", chunkIncomplete},
		{"trailer field line before its LF", "0\r\nX-T: v\r", chunkIncomplete},
		{"trailer value still arriving", "0\r\nX: v\r", chunkIncomplete},
		{"trailer line starting with a colon", "0\r\n:", chunkMalformed},
		{"trailer name with a non-token byte", "0\r\nX/Y", chunkMalformed},
		{"extension name after BWS starts with a non-token byte", "1; =", chunkMalformed},
		{"space inside the size", "1 0", chunkMalformed},
		{"hex prefix", "1", chunkIncomplete},
		{"hex prefix and CR", "1\r", chunkIncomplete},
		{"size then BWS before the extension", "1 ;", chunkIncomplete},
		{"extension name still arriving", "1; a", chunkIncomplete},
		{"extension value still arriving", "1;name=v", chunkIncomplete},
		{"chunk data complete, delimiter missing", "1\r\naX", chunkMalformed},
		{"chunk data complete, CR only", "1\r\na\r", chunkIncomplete},
		{"trailer line with no colon", "0\r\nNoColon\r\n\r\n", chunkMalformed},
		{"trailer line with a space in the name", "0\r\nBad Name: v\r\n\r\n", chunkMalformed},
		{"trailer line folded onto the next", "0\r\nX-T: v\r\n more\r\n\r\n", chunkMalformed},
		{"trailer value carries a NUL", "0\r\nX: a\x00b\r\n\r\n", chunkMalformed},
		{"trailer value carries an embedded CR", "0\r\nX: a\rb\r\n\r\n", chunkMalformed},
		{"well formed trailer", "0\r\nX-T: v\r\n\r\n", chunkComplete},
		{"well formed trailer with BWS in the extension", "1 ; ext = v\r\na\r\n0\r\n\r\n", chunkComplete},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, state, err := scanChunked([]byte(tc.body), 0)
			if state != tc.state {
				t.Fatalf("scanChunked(%q) state = %v, want %v (err %v)", tc.body, state, tc.state, err)
			}
			if tc.state == chunkMalformed && err == nil {
				t.Fatalf("scanChunked(%q) is malformed with no error", tc.body)
			}
			if tc.state == chunkComplete && err != nil {
				t.Fatalf("scanChunked(%q) is complete but reported %v", tc.body, err)
			}
		})
	}
}

// A head that does not parse is still the error to report: the body's framing
// is moot when there is no response to attach it to.
func TestRawReaderReportsAnUnparseableHeadEvenWithBadChunkFraming(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 1024)
		_, _ = conn.Read(buf)
		// A status line with a non-numeric code, and a body a strict peer
		// rejects. The status line is the failure to name.
		_, _ = io.WriteString(conn, "HTTP/1.1 OK\r\nTransfer-Encoding: chunked\r\n\r\n 1\r\na\r\n0\r\n\r\n")
		time.Sleep(2 * time.Second)
	}()

	_, err = DoRawHTTP(context.Background(), RawHTTPRequest{
		Method:    "GET",
		URL:       "http://" + ln.Addr().String() + "/bad-head",
		TimeoutMS: 1500,
	}, (&net.Dialer{}).DialContext)
	if err == nil {
		t.Fatal("an unparseable status line returned no error")
	}
	if !strings.Contains(err.Error(), "status code") {
		t.Fatalf("error %q does not name the status line", err)
	}
}

// A sequence result carries the framing diagnostic on the result itself: the
// caller sees Truncated, and it has to see why.
func TestRawSequenceCarriesTheFramingAnomaly(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 2048)
		_, _ = conn.Read(buf)
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n 1\r\na\r\n0\r\n\r\n")
		time.Sleep(2 * time.Second)
	}()

	url := "http://" + ln.Addr().String() + "/sequence"
	results, err := DoRawHTTPSequence(context.Background(), []RawHTTPRequest{
		{Method: "GET", URL: url, TimeoutMS: 1500},
		{Method: "GET", URL: url, TimeoutMS: 1500},
	}, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) == 0 {
		t.Fatal("no results")
	}
	if results[0].Truncated {
		t.Fatalf("first result was dropped: %+v", results[0])
	}
	if !strings.Contains(results[0].FramingAnomaly, "chunk") {
		t.Fatalf("first result lost the framing verdict: %q", results[0].FramingAnomaly)
	}
}

// The review that held #1900 read the incremental extension validator and the
// complete one as disagreeing about trailing BWS before the CR. They agree: pin
// it over every extension string a chunk line can carry in five bytes or fewer,
// so the two readings cannot drift apart again.
func TestChunkExtPrefixAgreesWithTheCompleteValidator(t *testing.T) {
	t.Parallel()
	alpha := []byte{'a', '=', ';', ' ', '\t', '"'}
	checked := 0
	var walk func(pre []byte, depth int)
	walk = func(pre []byte, depth int) {
		if len(pre) > 0 {
			withCR := append(append([]byte(nil), pre...), '\r')
			full := validChunkExt(string(pre))
			prefix := chunkExtPrefixError(withCR)
			if (full == nil) != (prefix == nil) {
				t.Fatalf("%q: complete=%v prefix=%v", pre, full, prefix)
			}
			checked++
		}
		if depth == 0 {
			return
		}
		for _, c := range alpha {
			walk(append(append([]byte(nil), pre...), c), depth-1)
		}
	}
	walk(nil, 5)
	if checked < 1000 {
		t.Fatalf("only %d extension strings checked", checked)
	}
}
