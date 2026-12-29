package traffic

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// decodeBody undoes a single Content-Encoding layer (gzip, deflate, br or zstd)
// and returns at most limit decoded bytes. The proxy records bodies as they crossed
// the wire, so a compressed body has to be decoded before its text can be
// indexed or matched. ok is false when the body is not encoded, the encoding is
// unsupported or stacked, or nothing decodes. A truncated or corrupt stream
// yields what decoded before the error. The output is bounded because the body
// comes from the target.
func decodeBody(header http.Header, body []byte, limit int) (out []byte, ok bool) {
	if len(body) == 0 {
		return nil, false
	}
	return decodeBodyReader(header, bytes.NewReader(body), limit)
}

// HTTP deflate is zlib (RFC 9110); some servers send a raw deflate stream.
// RFC 1950 defines the zlib header. Peek because zlib.NewReader consumes bytes
// on failure, preventing a stream retry as raw flate.
func newDeflateReader(r io.Reader) (io.Reader, error) {
	br := bufio.NewReader(r)
	prefix, _ := br.Peek(2)
	if len(prefix) == 2 && prefix[0]&0x0f == 8 && prefix[0]>>4 <= 7 &&
		prefix[1]&0x20 == 0 && (uint16(prefix[0])<<8|uint16(prefix[1]))%31 == 0 {
		return zlib.NewReader(br)
	}
	return flate.NewReader(br), nil
}

// newZstdReader needs no Close: with a concurrency of 1 it starts no goroutines.
// RFC 9659 caps the window of HTTP zstd at 8 MB.
func newZstdReader(r io.Reader) (io.Reader, error) {
	return zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(8<<20))
}

// decodeBodyReader is decodeBody's streaming form. Callers that do not already
// own a bounded byte slice must bound body separately.
func decodeBodyReader(header http.Header, body io.Reader, limit int) (out []byte, ok bool) {
	out, _, ok = decodeBodyFull(header, body, limit)
	return out, ok
}

// singleContentEncoding returns the sole non-identity Content-Encoding token
// across all header lines, or ok=false when none or more than one is present.
func singleContentEncoding(header http.Header) (string, bool) {
	enc := ""
	for _, raw := range header.Values("Content-Encoding") {
		for part := range strings.SplitSeq(raw, ",") {
			switch v := strings.ToLower(strings.TrimSpace(part)); v {
			case "", "identity", "none":
			default:
				if enc != "" {
					return "", false
				}
				enc = v
			}
		}
	}
	if enc == "" {
		return "", false
	}
	return enc, true
}

// decodeBodyFull also reports whether out is the complete body: neither cut at
// limit nor the readable start of a damaged stream.
func decodeBodyFull(header http.Header, body io.Reader, limit int) (out []byte, complete, ok bool) {
	enc, ok := singleContentEncoding(header)
	if !ok {
		return nil, false, false
	}
	var zr io.Reader
	switch enc {
	case "gzip", "x-gzip":
		gz, err := gzip.NewReader(body)
		if err != nil {
			return nil, false, false
		}
		zr = gz
	case "deflate":
		z, err := newDeflateReader(body)
		if err != nil {
			return nil, false, false
		}
		zr = z
	case "br":
		zr = brotli.NewReader(body)
	case "zstd":
		z, err := newZstdReader(body)
		if err != nil {
			return nil, false, false
		}
		zr = z
	default:
		return nil, false, false
	}
	out, err := io.ReadAll(io.LimitReader(zr, int64(limit)+1))
	if err != nil && len(out) == 0 {
		return nil, false, false
	}
	if len(out) > limit {
		return out[:limit], false, true
	}
	return out, err == nil, true
}

// indexBody returns the full-text index text of a compressed body. ok is false
// when the body is not one decodeBody handles, and the index text spill
// computes stands. It does no locking, so callers run it before taking wmu.
func indexBody(header http.Header, body []byte) (text string, ok bool) {
	if len(body) == 0 {
		return "", false
	}
	return indexBodyReader(header, bytes.NewReader(body))
}

func indexBodyReader(header http.Header, body io.Reader) (text string, ok bool) {
	ct := header.Get("Content-Type")
	if isBinaryBody(ct, nil) {
		// A binary content type is never indexed, encoded or not.
		return "", false
	}
	dec, ok := decodeBodyReader(header, body, maxIndexBody)
	if !ok {
		return "", false
	}
	if isBinaryBody(ct, dec) {
		return "", true
	}
	return string(dec), true
}
