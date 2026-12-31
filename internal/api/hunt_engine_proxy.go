package api

import (
	"errors"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// huntProxyTransport has no overall or header timeout on purpose: the engine's
// live streams stay open for hours, and a closed tab cancels its request.
var huntProxyTransport = &http.Transport{
	Proxy:                 nil, // the engine is a neighbour; never through an outbound proxy
	DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
	TLSHandshakeTimeout:   10 * time.Second,
	ExpectContinueTimeout: time.Second,
	MaxIdleConns:          128,
	MaxIdleConnsPerHost:   64,
	IdleConnTimeout:       90 * time.Second,
	DisableCompression:    true, // pass the encoding through, never unpack a stream
}

// registerHuntProxyRoutes serves the hunt engine's pages and API under /hunt.
// It is mounted before the rate limiter, which covers /api/* only: the pages
// poll and stream more than that limit allows.
func registerHuntProxyRoutes(r *gin.Engine, auth gin.HandlerFunc) {
	r.Any(huntengine.MountPath, func(c *gin.Context) {
		if c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead {
			huntProxyFail(c, false, http.StatusMethodNotAllowed, "Method not allowed.")
			return
		}
		to := huntengine.MountPath + "/"
		if q := c.Request.URL.RawQuery; q != "" {
			to += "?" + q
		}
		c.Redirect(http.StatusTemporaryRedirect, to)
	})
	r.Any(huntengine.MountPath+"/*path", func(c *gin.Context) { huntProxy(c, auth) })
}

// huntProxy forwards one request. Only /hunt/api/ carries an identity, and only
// after the dashboard login; everything else is the engine's static pages, sent
// without one, so a path the two sides read differently still gets nothing.
func huntProxy(c *gin.Context, auth gin.HandlerFunc) {
	path, rawPath, ok := huntEnginePath(c.Request.URL)
	if !ok {
		huntProxyFail(c, strings.HasPrefix(c.Request.URL.Path, huntengine.MountPath+"/api/"), http.StatusNotFound, "Page not found.")
		return
	}
	isAPI := path == "/api" || strings.HasPrefix(path, "/api/")

	cfg, err := huntengine.Load()
	if errors.Is(err, huntengine.ErrOff) {
		huntProxyFail(c, isAPI, http.StatusNotFound, "The AutoAi engine is not set up on this server.")
		return
	}
	if err != nil {
		utils.GetLogger().Warnf("[HUNT] engine configuration: %v", err)
		huntProxyFail(c, isAPI, http.StatusBadGateway, "The AutoAi engine is not set up correctly. See AutoAR's log.")
		return
	}

	var user, role string
	if isAPI {
		switch c.Request.Method {
		case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		default:
			huntProxyFail(c, true, http.StatusMethodNotAllowed, "Method not allowed.")
			return
		}
		auth(c)
		if c.IsAborted() {
			return
		}
		user, role = currentUsername(c), huntengine.RoleMember
		if c.GetString("auth_role") == roleAdmin {
			role = huntengine.RoleAdmin
		}
		if huntRemovesAssets.MatchString(c.Request.Method + " " + path) {
			if err := keepHuntAssets(c.Request.Context()); err != nil {
				utils.GetLogger().Warnf("[HUNT] copy the newest assets before %s %s: %v", c.Request.Method, path, err)
				huntProxyFail(c, true, http.StatusServiceUnavailable, "Nothing was removed, because AutoAR has not copied the newest assets of the hunts yet. Try again in a minute.")
				return
			}
		}
	} else if c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead {
		huntProxyFail(c, false, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}

	clientIP := c.ClientIP()
	proxy := &httputil.ReverseProxy{
		Transport:     huntProxyTransport,
		FlushInterval: -1, // live streams arrive event by event
		ErrorLog:      log.New(io.Discard, "", 0),
		Rewrite: func(pr *httputil.ProxyRequest) {
			out := pr.Out
			base := cfg.BaseURL
			out.URL.Scheme, out.URL.Host = base.Scheme, base.Host
			out.URL.Path = strings.TrimRight(base.Path, "/") + path
			out.URL.RawPath = strings.TrimRight(base.EscapedPath(), "/") + rawPath
			out.Host = pr.In.Host // the engine compares Origin with it
			for k := range out.Header {
				if huntCallerHeader(k) {
					delete(out.Header, k)
				}
			}
			out.Header.Set("X-Forwarded-For", clientIP)
			if !isAPI {
				out.Header.Del("Connection")
				out.Header.Del("Upgrade")
				out.Body, out.ContentLength = http.NoBody, 0
				return
			}
			cfg.Sign(out, user, role, time.Now())
		},
		ModifyResponse: func(res *http.Response) error { return huntProxyResponse(res, cfg, isAPI) },
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() != nil {
				c.Status(499) // the tab was closed; nobody reads this
				return
			}
			utils.GetLogger().Warnf("[HUNT] engine request %s %s: %v", r.Method, path, err)
			msg := "The AutoAi engine is not answering."
			if errors.Is(err, errHuntIdentity) {
				msg = "The AutoAi engine refused AutoAR's sign-in. " + huntengine.SecretEnv + " and the clock must be the same on both."
			}
			huntProxyFail(c, isAPI, http.StatusBadGateway, msg)
		},
	}

	defer func() {
		rec := recover()
		if rec == nil {
			return
		}
		if err, ok := rec.(error); !ok || !errors.Is(err, http.ErrAbortHandler) {
			panic(rec)
		}
		// The engine went away in the middle of an answer. Break the connection,
		// so the browser sees a failure instead of a short but complete reply.
		c.Abort()
		if conn, _, err := http.NewResponseController(c.Writer).Hijack(); err == nil {
			_ = conn.Close()
			return
		}
		panic(http.ErrAbortHandler)
	}()
	proxy.ServeHTTP(c.Writer, c.Request)
}

// huntEnginePath strips /hunt from the request path and returns the decoded and
// the encoded rest. It refuses every spelling AutoAR and the engine could read
// as two different routes: an encoded slash or prefix, dot segments, empty
// segments, backslashes, control characters and a second /hunt.
func huntEnginePath(u *url.URL) (path, raw string, ok bool) {
	raw, ok = strings.CutPrefix(u.EscapedPath(), huntengine.MountPath)
	if !ok || !strings.HasPrefix(raw, "/") {
		return "", "", false
	}
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
		return "", "", false
	}
	path, err := url.PathUnescape(raw)
	if err != nil || strings.Contains(path, "//") || strings.ContainsFunc(path, func(r rune) bool {
		return r == '\\' || r < 0x20 || r == 0x7f
	}) {
		return "", "", false
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			return "", "", false
		}
	}
	if path == huntengine.MountPath || strings.HasPrefix(path, huntengine.MountPath+"/") {
		return "", "", false
	}
	return path, raw, true
}

// huntCallerHeader reports whether a request header says who the caller is or
// where it comes from. The engine gets those from AutoAR only.
func huntCallerHeader(k string) bool {
	k = http.CanonicalHeaderKey(k)
	switch k {
	case "Authorization", "Cookie", "Proxy-Authorization", "Forwarded", "X-Real-Ip", "True-Client-Ip", "Cf-Connecting-Ip":
		return true
	}
	return strings.HasPrefix(k, "X-Autoar-") || strings.HasPrefix(k, "X-Forwarded-")
}

var errHuntIdentity = errors.New("the engine refused the signed identity (401)")

// huntProxyResponse fits the engine's answer into AutoAR's origin.
func huntProxyResponse(res *http.Response, cfg huntengine.Config, isAPI bool) error {
	// The login was already checked here. A 401 passed on would send a signed-in
	// user to the login page, over and over.
	if isAPI && res.StatusCode == http.StatusUnauthorized {
		return errHuntIdentity
	}
	h := res.Header
	h.Del("Set-Cookie") // AutoAR's cookies live on this origin; the engine needs none
	for k := range h {
		if strings.HasPrefix(k, "Access-Control-") {
			delete(h, k) // corsMiddleware decides
		}
	}
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "SAMEORIGIN")
	if strings.HasPrefix(h.Get("Content-Type"), "text/event-stream") {
		h.Set("X-Accel-Buffering", "no") // nginx in front of AutoAR
	}
	if isAPI {
		// Captured evidence is target content: never let it run on this origin.
		h.Add("Content-Security-Policy", "default-src 'none'; sandbox")
	} else {
		// The pages can read the dashboard's token, so they get its policy.
		h.Add("Content-Security-Policy", cspBase+"; "+cspSelfStyles+"; "+cspConnectSelf)
	}
	if loc := h.Get("Location"); loc != "" {
		h.Set("Location", huntLocation(loc, cfg.BaseURL))
	}
	return nil
}

// huntLocation maps a redirect from the engine's own paths back under /hunt.
func huntLocation(loc string, base *url.URL) string {
	u, err := url.Parse(loc)
	if err != nil {
		return huntengine.MountPath + "/"
	}
	if u.Host != "" {
		if !strings.EqualFold(u.Host, base.Host) {
			return loc
		}
		u.Scheme, u.Host = "", ""
	}
	p := u.EscapedPath()
	if !strings.HasPrefix(p, "/") || p == huntengine.MountPath || strings.HasPrefix(p, huntengine.MountPath+"/") {
		return u.String()
	}
	u.Path, u.RawPath = huntengine.MountPath+u.Path, huntengine.MountPath+p
	return u.String()
}

// huntProxyFail answers for the engine: JSON for its API, a short page for the
// frame. The dashboard recognises the page by its meta tag (hunt-engine.js).
func huntProxyFail(c *gin.Context, isAPI bool, status int, msg string) {
	c.Header("Cache-Control", "no-store")
	if isAPI {
		c.AbortWithStatusJSON(status, gin.H{"error": msg})
		return
	}
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("X-Frame-Options", "SAMEORIGIN")
	c.Header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'self'")
	m := html.EscapeString(msg)
	c.Data(status, "text/html; charset=utf-8", []byte(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="autoar-hunt-error" content="`+m+`"><title>Hunt engine</title>
<style>:root{color-scheme:light dark}body{font:15px/1.5 system-ui,sans-serif;display:grid;place-items:center;min-height:90vh;margin:0;text-align:center}</style>
</head><body><main><p>`+m+`</p><p><a href="/ui/" target="_top">Back to AutoAR</a></p></main></body></html>`))
	c.Abort()
}
