package huntengine

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Identity headers. The engine trusts them only with a valid signature.
const (
	HeaderUser = "X-Autoar-User"
	HeaderRole = "X-Autoar-Role"
	HeaderTime = "X-Autoar-Time"
	HeaderSig  = "X-Autoar-Signature"

	headerPrefix = "X-Autoar-"
)

// Roles a signed request can carry.
const (
	RoleAdmin   = "admin"
	RoleMember  = "member"
	RoleReader  = "reader"  // on somebody's behalf, for texts without passwords and keys
	RoleService = "service" // AutoAR itself: provisioning and syncing
)

// Sign removes the caller's own credentials and identity headers from req and
// adds AutoAR's signed ones. Call it last, once req's method and URL path are
// what the engine will receive: both are covered by the signature.
func (c Config) Sign(req *http.Request, user, role string, now time.Time) {
	for k := range req.Header {
		if strings.HasPrefix(http.CanonicalHeaderKey(k), headerPrefix) {
			delete(req.Header, k)
		}
	}
	req.Header.Del("Authorization")
	req.Header.Del("Cookie")
	user = cleanUser(user)
	ts := strconv.FormatInt(now.Unix(), 10)
	req.Header.Set(HeaderUser, user)
	req.Header.Set(HeaderRole, role)
	req.Header.Set(HeaderTime, ts)
	req.Header.Set(HeaderSig, signature(c.secret, req.Method, req.URL.EscapedPath(), user, role, ts))
}

func signature(secret []byte, method, path, user, role, ts string) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(strings.Join([]string{"v1", method, path, user, role, ts}, "\n")))
	return hex.EncodeToString(m.Sum(nil))
}

// cleanUser keeps a user name to one header-safe line: printable ASCII, at most
// 128 bytes. Anything else becomes "_", so two fields can never run together.
func cleanUser(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "autoar"
	}
	b := []byte(s)
	if len(b) > 128 {
		b = b[:128]
	}
	for i, ch := range b {
		if ch < 0x21 || ch > 0x7e {
			b[i] = '_'
		}
	}
	return string(b)
}
