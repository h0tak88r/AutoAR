package hookvm

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"testing"
)

// The documented virtual stdlib surface (docs/traffic-tamper-hooks.md) is
// callable from a hook: one hook per documented package calls every documented
// function and records the result in a header. The resource-budget tests in
// vm_test.go cover what happens when one of them is abused.
func TestStdlibSurfaceMatchesDocumentation(t *testing.T) {
	const helpers = `
func mark(b bool) string {
	if b {
		return "1"
	}
	return "0"
}
`
	for _, tc := range []struct {
		name, imports, body string
		want                map[string]string
	}{
		{
			name:    "strings",
			imports: `"strings"`,
			body: `s := " Hello, World "
	req.SetHeader("X-A", mark(strings.Contains(s, "World")))
	req.SetHeader("X-B", mark(strings.HasPrefix(s, " He")))
	req.SetHeader("X-C", mark(strings.HasSuffix(s, "d ")))
	req.SetHeader("X-D", strings.TrimSpace(s))
	req.SetHeader("X-E", strings.ToLower(strings.TrimSpace(s)))
	req.SetHeader("X-F", strings.ToUpper("hi"))
	req.SetHeader("X-G", strings.TrimPrefix(strings.TrimSuffix(s, " "), " "))
	req.SetHeader("X-H", strings.ReplaceAll("a-b-c", "-", "+"))
	req.SetHeader("X-I", strings.Join(strings.Split("a,b,c", ","), "|"))
	req.SetHeader("X-J", strings.Repeat("ab", 3))`,
			want: map[string]string{"X-A": "1", "X-B": "1", "X-C": "1", "X-D": "Hello, World", "X-E": "hello, world", "X-F": "HI", "X-G": "Hello, World", "X-H": "a+b+c", "X-I": "a|b|c", "X-J": "ababab"},
		},
		{
			name:    "bytes",
			imports: `"bytes"`,
			body: `b := []byte("Hello")
	req.SetHeader("X-A", mark(bytes.Contains(b, []byte("ell"))))
	req.SetHeader("X-B", mark(bytes.HasPrefix(b, []byte("He"))))
	req.SetHeader("X-C", mark(bytes.HasSuffix(b, []byte("lo"))))
	req.SetHeader("X-D", mark(bytes.Equal(b, []byte("Hello"))))
	req.SetHeader("X-E", string(bytes.TrimSpace([]byte(" x "))))
	req.SetHeader("X-F", string(bytes.ToLower([]byte("AB"))))
	req.SetHeader("X-G", string(bytes.ToUpper([]byte("ab"))))
	req.SetHeader("X-H", string(bytes.ReplaceAll(b, []byte("l"), []byte("L"))))
	req.SetHeader("X-I", string(bytes.Repeat([]byte("ab"), 2)))`,
			want: map[string]string{"X-A": "1", "X-B": "1", "X-C": "1", "X-D": "1", "X-E": "x", "X-F": "ab", "X-G": "AB", "X-H": "HeLLo", "X-I": "abab"},
		},
		{
			name: "encoding/json and net/url",
			imports: `"encoding/json"
	"net/url"`,
			body: `v, err := json.Decode([]byte("{\"b\":2,\"a\":1}"))
	if err != nil {
		return err
	}
	m, _ := v.(map[string]any)
	out, err := json.Marshal(m)
	if err != nil {
		return err
	}
	req.SetHeader("X-Json", string(out))
	q, err := url.ParseQuery("a=1&a=2&b=x%20y")
	if err != nil {
		return err
	}
	req.SetHeader("X-Query", url.EncodeQuery(q))
	req.SetHeader("X-Esc", url.QueryEscape("a b&c"))
	un, err := url.QueryUnescape("a%20b")
	if err != nil {
		return err
	}
	req.SetHeader("X-Unesc", un)`,
			want: map[string]string{"X-Esc": "a+b%26c", "X-Json": `{"a":1,"b":2}`, "X-Query": "a=1&a=2&b=x+y", "X-Unesc": "a b"},
		},
		{
			name: "encoding/base64 and encoding/hex",
			imports: `"encoding/base64"
	"encoding/hex"`,
			body: `req.SetHeader("X-B64", base64.EncodeToString([]byte("hi?")))
	req.SetHeader("X-URL64", base64.URLEncodeToString([]byte("hi?")))
	dec, err := base64.DecodeString("aGk/")
	if err != nil {
		return err
	}
	req.SetHeader("X-Dec", string(dec))
	req.SetHeader("X-Hex", hex.EncodeToString([]byte("hi")))
	raw, err := hex.DecodeString("6869")
	if err != nil {
		return err
	}
	req.SetHeader("X-Unhex", string(raw))`,
			want: map[string]string{"X-B64": "aGk/", "X-Url64": "aGk_", "X-Dec": "hi?", "X-Hex": "6869", "X-Unhex": "hi"},
		},
		{
			name:    "regexp",
			imports: `"regexp"`,
			body: `matched, err := regexp.MatchString("^ab+c$", "abbc")
	if err != nil {
		return err
	}
	req.SetHeader("X-Match", mark(matched))
	req.SetHeader("X-Find", regexp.FindString("[0-9]+", "id=42"))
	req.SetHeader("X-Repl", regexp.ReplaceAllString("[0-9]", "a1b2", "#"))`,
			want: map[string]string{"X-Match": "1", "X-Find": "42", "X-Repl": "a#b#"},
		},
		{
			name: "crypto/sha256, crypto/hmac and strconv",
			imports: `"crypto/hmac"
	"crypto/sha256"
	"strconv"`,
			body: `req.SetHeader("X-Sha", sha256.Sum256Hex([]byte("abc")))
	req.SetHeader("X-Hmac", hmac.SHA256Hex([]byte("k"), []byte("v")))
	req.SetHeader("X-Itoa", strconv.Itoa(42))
	n, err := strconv.Atoi("7")
	if err != nil {
		return err
	}
	req.SetHeader("X-Atoi", strconv.Itoa(n))
	req.SetHeader("X-FmtBool", strconv.FormatBool(true))
	b, err := strconv.ParseBool("false")
	if err != nil {
		return err
	}
	req.SetHeader("X-ParsedBool", mark(b))`,
			want: map[string]string{
				"X-Sha":        hex.EncodeToString(sum256("abc")),
				"X-Hmac":       hmacHex("k", "v"),
				"X-Itoa":       "42",
				"X-Atoi":       "7",
				"X-FmtBool":    "true",
				"X-ParsedBool": "0",
			},
		},
		{
			name:    "errors",
			imports: `"errors"`,
			body: `err := errors.New("boom")
	req.SetHeader("X-Err", err.Error())`,
			want: map[string]string{"X-Err": "boom"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := "package hook\n\nimport (\n\t" + tc.imports + "\n)\n" + helpers + "\nfunc OnRequest(req *Request) error {\n\t" + tc.body + "\n\treturn nil\n}\n"
			prog, err := Compile("request", src)
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			req := &Request{Scheme: "https", Host: "h.test", Port: "443", Method: "GET", Path: "/"}
			if err := prog.RunRequest(context.Background(), req, RunOptions{}); err != nil {
				t.Fatalf("RunRequest: %v", err)
			}
			for key, want := range tc.want {
				// SetHeader stores the canonical key (X-URL64 -> X-Url64).
				got := req.Headers[http.CanonicalHeaderKey(key)]
				if len(got) != 1 || got[0] != want {
					t.Errorf("%s = %v, want %q", key, got, want)
				}
			}
		})
	}
}

func sum256(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

func hmacHex(key, data string) string {
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte(data))
	return hex.EncodeToString(m.Sum(nil))
}
