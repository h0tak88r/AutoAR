package rawhttp

import (
	"bufio"
	"sort"
	"strconv"
	"strings"
	"time"
)

// RawResponse is a parsed HTTP response together with the signals a differential
// smuggling/race check needs: elapsed time and whether the read hit its
// deadline (a hang, which is the primary desync tell).
type RawResponse struct {
	StatusLine string
	Proto      string
	StatusCode int
	Reason     string
	Headers    []Header
	Body       []byte
	Elapsed    time.Duration
	TimedOut   bool
	Truncated  bool
	Err        string
}

// HeaderNames returns the response header names, sorted and lower-cased, for a
// stable header fingerprint in response bucketing.
func (r *RawResponse) HeaderNames() []string {
	names := make([]string, 0, len(r.Headers))
	for _, h := range r.Headers {
		names = append(names, strings.ToLower(h.fieldName()))
	}
	sort.Strings(names)
	return names
}

// HasSetCookie reports whether the response carries any Set-Cookie header.
func (r *RawResponse) HasSetCookie() bool {
	for _, h := range r.Headers {
		if strings.EqualFold(h.fieldName(), "Set-Cookie") {
			return true
		}
	}
	return false
}

// readRawResponse parses a response head and reads the body up to maxBody bytes.
// It never dechunks: the raw body bytes are what bucketing and length deltas
// work on. A non-nil error from the underlying reader is returned to the caller,
// which decides whether it was a timeout.
func readRawResponse(br *bufio.Reader, maxBody int) (*RawResponse, error) {
	resp := &RawResponse{}
	statusLine, err := readLine(br)
	if err != nil {
		return resp, err
	}
	resp.StatusLine = statusLine
	parseStatusLine(statusLine, resp)

	for {
		hl, err := readLine(br)
		if err != nil {
			return resp, err
		}
		if hl == "" {
			break
		}
		name, value := splitHeaderLine(hl)
		resp.Headers = append(resp.Headers, Header{Name: name, Value: value})
	}

	if maxBody <= 0 {
		maxBody = 65536
	}
	buf := make([]byte, 0, 4096)
	chunk := make([]byte, 4096)
	for len(buf) < maxBody {
		n, err := br.Read(chunk)
		if n > 0 {
			room := maxBody - len(buf)
			if n > room {
				buf = append(buf, chunk[:room]...)
				resp.Truncated = true
				break
			}
			buf = append(buf, chunk[:n]...)
		}
		if err != nil {
			resp.Body = buf
			return resp, err
		}
	}
	resp.Body = buf
	return resp, nil
}

// readLine reads a single CRLF- (or LF-) terminated line and returns it without
// the terminator.
func readLine(br *bufio.Reader) (string, error) {
	line, err := br.ReadString('\n')
	if line == "" {
		return "", err
	}
	line = strings.TrimRight(line, "\r\n")
	// A line that arrived without error is complete even if err==io.EOF trails.
	return line, nil
}

func parseStatusLine(line string, resp *RawResponse) {
	parts := strings.SplitN(line, " ", 3)
	if len(parts) >= 1 {
		resp.Proto = parts[0]
	}
	if len(parts) >= 2 {
		resp.StatusCode, _ = strconv.Atoi(strings.TrimSpace(parts[1]))
	}
	if len(parts) >= 3 {
		resp.Reason = parts[2]
	}
}

func splitHeaderLine(line string) (name, value string) {
	i := strings.IndexByte(line, ':')
	if i < 0 {
		return strings.TrimSpace(line), ""
	}
	return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:])
}
