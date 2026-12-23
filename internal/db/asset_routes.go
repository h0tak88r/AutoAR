package db

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"maps"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// AssetRoute is a route of a host, a row of asset_endpoints, or a script file, a row of
// asset_scripts.
type AssetRoute struct {
	Script  bool   // has no method and no parameters
	Method  string // "" when nobody saw the request
	Host    string
	Domain  string
	Port    int // 0 = the scheme's own
	Path    string
	Params  string
	URL     string
	Source  string // scan, js, hunt or traffic
	Private bool
	Seen    int64 // unix time
}

// NewAssetRoute turns an address that was seen into its route. Addresses have the same one
// when they differ only in the numbers, ids and texts of the path and in the values of the
// parameters, and scripts when they are builds of the same file. No value of a parameter is
// kept, and no secret in the path. body holds the names of the parameters in the body of the
// request. ok is false for pictures, styles and the like, and for what is no address at all.
// Domain, Source, Private and Seen are for the caller to fill in.
func NewAssetRoute(raw, method string, body []string) (r AssetRoute, ok bool) {
	raw = strings.TrimSpace(raw)
	if len(raw) > 2000 {
		return r, false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return r, false
	}
	own := routeSchemes[u.Scheme]
	r.Method, r.Host = strings.ToUpper(method), routeHost(u.Hostname())
	if own == "" || r.Host == "" || r.Method != "" && !routeMethod.MatchString(r.Method) {
		return r, false
	}
	if p := u.Port(); p != "" && p != own {
		if r.Port, err = strconv.Atoi(p); err != nil || r.Port < 1 || r.Port > 65535 {
			return r, false
		}
	}
	at := r.Host
	if strings.Contains(at, ":") {
		at = "[" + at + "]"
	}
	if r.Port != 0 {
		at += ":" + strconv.Itoa(r.Port)
	}
	if p := u.EscapedPath(); routeScript.MatchString(p) {
		shown, folded, ok := routePath(p, scriptPart)
		r.Script, r.Method, r.Path, r.URL = true, "", folded, u.Scheme+"://"+at+shown
		return r, ok
	}
	shown, folded, ok := routePath(u.EscapedPath(), routePart)
	if !ok {
		return r, false
	}
	var names, params []string
	for part := range strings.SplitSeq(u.RawQuery, "&") {
		if n := routeParam(part); n != "" {
			names, params = append(names, n), append(params, n+"(query)")
		}
	}
	for _, n := range body {
		if n = routeParam(n + "="); n != "" {
			params = append(params, n+"(body)")
		}
	}
	slices.Sort(names)
	slices.Sort(params)
	names, params = slices.Compact(names), slices.Compact(params)
	r.Path, r.Params, r.URL = folded, strings.Join(params[:min(len(params), 30)], ","), u.Scheme+"://"+at+shown
	if len(names) > 0 {
		r.URL += "?" + strings.Join(names[:min(len(names), 30)], "=&") + "="
	}
	return r, true
}

// Key is what makes two addresses the same route, or the same script.
func (r AssetRoute) Key() string {
	scheme, _, _ := strings.Cut(r.URL, "://")
	if r.Script {
		scheme = ""
	}
	sum := sha256.Sum256([]byte(strings.Join([]string{r.Method, scheme, r.Host, strconv.Itoa(r.Port), r.Path, r.Params}, "|")))
	return base64.RawURLEncoding.EncodeToString(sum[:12])
}

var (
	routeSchemes  = map[string]string{"http": "80", "https": "443", "ws": "80", "wss": "443"}
	routeMethod   = regexp.MustCompile(`^[A-Z]{1,20}$`)
	routeHostName = regexp.MustCompile(`^(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?\.)+[a-z](?:[a-z0-9-]*[a-z0-9])$`)

	routeScript = regexp.MustCompile(`(?i)\.m?js(;[^/]*)?/*$`)

	// What a page loads to look as it does.
	routeFiles = func() map[string]bool {
		m := map[string]bool{}
		for _, ending := range strings.Fields(`png jpg jpeg jpe jfif gif svg svgz webp avif ico bmp tif tiff heic psd cur
			woff woff2 ttf eot otf css scss sass less cjs jsx tsx map
			mp4 m4v m4a m4s webm avi mov mp3 wav ogg ogv oga flac aac wma wmv flv f4v swf mpg mpeg mkv 3gp vtt srt`) {
			m["."+ending] = true
		}
		return m
	}()

	routeEnding   = regexp.MustCompile(`^\.[A-Za-z][A-Za-z0-9]{0,5}$`)
	routeVersion  = regexp.MustCompile(`^(?i:v\d{1,8}(\.\d{1,3}){0,2}|\d{1,3}(\.\d{1,3}){1,2})(?i:(alpha|beta|rc)\d{0,2})?$`)
	routeDate     = regexp.MustCompile(`^\d{4}-\d\d(-\d\d)?$`)
	routeAPI      = regexp.MustCompile(`(?i)^(.*api|rest|rpc|ajax|graphql|v\d{1,2})$`)
	routeNumber   = regexp.MustCompile(`^(?i:p|page-?)?\d+$`)
	routeID       = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|^[0-9a-f]{24}$`)
	routeTemplate = regexp.MustCompile(`^(:[A-Za-z_]\w*|\$?\{[^{}]*\}|\[[\w.-]+\]|<[\w:]+>)$`)
	routeBase64   = regexp.MustCompile(`^[A-Za-z0-9+_-]{2,}={1,2}$`)
	routePair     = regexp.MustCompile(`^([^=]{1,60}=).`)
	routeMail     = regexp.MustCompile(`[^@]@[^@]+\.[^@]+$|:[^@]+@`) // also bob:password@host

	// A key and what a person writes, see routeSecret.
	routeRun   = regexp.MustCompile(`[\w~-]{16,}`)
	routeWord  = regexp.MustCompile(`^([A-Z]?[a-z]+|[A-Z]+|\d+)$`)
	routeWords = regexp.MustCompile(`[A-Z][a-z]{2,}|[a-z]{3,}|[A-Z]{3,}|\d{3,}`)

	routeName     = regexp.MustCompile(`^[A-Za-z_$][\w$.:\[\]-]{0,59}$`)
	routeIndex    = regexp.MustCompile(`\[\d+\]`)
	routeTracking = regexp.MustCompile(`(?i)^(utm_.*|[a-z_]*clk?id|[gw]braid|_g[al]|mc_[ce]id|igshid|_openstat)$`)

	scriptWord  = regexp.MustCompile(`%[0-9A-Fa-f]{2}|(?i:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})|[A-Za-z0-9]+`)
	scriptRun   = regexp.MustCompile(`[\w~-]{20,}`)
	scriptCamel = regexp.MustCompile(`^[A-Z]?[a-z]+([A-Z][a-z]+)*$`)
	scriptIDs   = regexp.MustCompile(`\{id\}([._-]\{id\})+`)
	nextBuild   = regexp.MustCompile(`^[\w-]{21}$`)
)

func routeHost(h string) string {
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.Unmap().WithZone("").String()
	}
	if len(h) > 253 || !routeHostName.MatchString(h) {
		return ""
	}
	return h
}

// routePath returns an escaped path as it was seen, but without its secrets, and the folded
// one, in which empty parts and a slash at the end do not count.
func routePath(p string, part func(seg, before string) (shown, folded string, ok bool)) (shown, folded string, ok bool) {
	last := ""
	for seg := range strings.SplitSeq(strings.TrimPrefix(p, "/"), "/") {
		seg, _, _ = strings.Cut(seg, ";") // ;jsessionid=... and other values
		shown += "/"
		if seg == "" {
			continue
		}
		s, f, ok := part(seg, last)
		if !ok {
			return "", "", false
		}
		shown, folded, last = shown+s, folded+"/"+f, seg
	}
	return shown, cmp.Or(folded, "/"), !routeFiles[strings.ToLower(path.Ext(last))]
}

// routePart folds one part of a path, the one after before. A part that names one of many
// things becomes {id} or {slug}, with its ending as in {id}.json, and a part of the
// application stays. shown is what may be stored of the real one.
func routePart(seg, before string) (shown, folded string, ok bool) {
	if rest := strings.TrimLeft(seg, "abcdefghijklmnopqrstuvwxyz._~-"); len(seg) <= 24 && rest == "" ||
		len(seg) < 16 && strings.Trim(rest, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ._~-") == "" {
		return seg, seg, true // most are such a word
	}
	s, err := url.PathUnescape(seg)
	if err != nil {
		return "", "", false
	}
	if strings.ContainsAny(s, ":$[{<@") && (routeTemplate.MatchString(s) || routeMail.MatchString(s)) { // /users/:id and /users/${id} come from scripts
		return "{id}", "{id}", true
	}
	if strings.ContainsAny(s, "\"'<>`{}|\\^") || strings.ContainsFunc(s, unicode.IsControl) {
		return "", "", false
	}
	if strings.Contains(s, "=") {
		if m := routePair.FindStringSubmatch(s); m != nil && !routeBase64.MatchString(s) {
			pair := url.PathEscape(m[1]) + "{id}"
			return pair, pair, true
		}
	}
	ending := path.Ext(s)
	if !routeEnding.MatchString(ending) {
		ending = ""
	}
	s = strings.TrimSuffix(s, ending)
	ending = strings.ToLower(ending)
	if routeSecret(s) {
		return "{id}" + ending, "{id}" + ending, true
	}
	digits := 0
	for _, c := range s {
		if unicode.IsDigit(c) {
			digits++
		}
	}
	switch n := utf8.RuneCountInString(s); {
	case digits > 0 && (routeVersion.MatchString(s) || routeDate.MatchString(s) && routeAPI.MatchString(before)):
		return seg, seg, true
	case digits > 0 && (routeNumber.MatchString(s) || routeID.MatchString(s)):
		return seg, "{id}" + ending, true
	case n > 40, n > 24 && strings.Count(s, "-") >= 3:
		return seg, "{slug}" + ending, true
	case digits >= 4:
		return seg, "{id}" + ending, true
	}
	return seg, seg, true
}

// APIPart reports whether a part of a path begins an API: /api, /rest, /v2.
func APIPart(part string) bool {
	return len(part) > 1 && strings.Contains("iItTcCxXlL0123456789", part[len(part)-1:]) && routeAPI.MatchString(part)
}

// scriptPart folds one part of the path of a script: a folder like one of a route, only that
// a version is folded too, and in a name the number of a version and the hash of a build
// become {id}. So main.3f2a1bc4.js is main.{id}.js, and jquery-3.5.1.min.js jquery-{id}.min.js.
func scriptPart(seg, before string) (shown, folded string, ok bool) {
	s, err := url.PathUnescape(seg)
	if err != nil || strings.ContainsAny(s, "\"'<>`{}|\\^") || strings.ContainsFunc(s, unicode.IsControl) {
		return "", "", false
	}
	if routeBase64.MatchString(s) || strings.HasPrefix(s, "eyJ") && len(s) > 20 || routeMail.MatchString(s) {
		return "{id}", "{id}", true
	}
	if !routeScript.MatchString(seg) {
		if before == "static" && nextBuild.MatchString(s) { // /_next/static/<build>/_buildManifest.js
			return seg, "{id}", true
		}
		if shown, f, _ := routePart(seg, before); f != seg {
			return shown, f, true
		}
	} else if m := routePair.FindStringSubmatch(s); m != nil {
		pair := url.PathEscape(m[1]) + "{id}.js"
		return pair, pair, true
	}
	id := func(is func(string) bool) func(string) string {
		return func(w string) string {
			if is(w) {
				return "{id}"
			}
			return w
		}
	}
	folded = scriptWord.ReplaceAllStringFunc(scriptRun.ReplaceAllStringFunc(seg, id(scriptHash)), id(scriptBuild))
	return seg, scriptIDs.ReplaceAllString(folded, "{id}"), true
}

// scriptHash reports whether a long run of letters and digits is a hash in base64, such as
// js_G4pu-MrT0b2K9xQwZ7Lr3_vYcD8sNfE1aHjUoPi5mXt: the kind of the letters changes all the time.
func scriptHash(run string) bool {
	seen, turns, last := map[rune]bool{}, 0, rune(run[0])
	for i, c := range run {
		switch {
		case unicode.IsDigit(c):
			c = '0'
		case unicode.IsUpper(c):
			c = 'A'
		case unicode.IsLower(c):
			c = 'a'
		}
		seen[c] = true
		if i > 0 && c != last {
			turns++
		}
		last = c
	}
	return seen['0'] && seen['A'] && seen['a'] && turns*100 >= 45*len(run)
}

// scriptBuild reports whether a word in the name of a script is a number, a version or the
// hash of a build.
func scriptBuild(w string) bool {
	var digits, small, big, turns int
	last := ' '
	for _, c := range w {
		kind := 'a'
		switch {
		case unicode.IsDigit(c):
			digits, kind = digits+1, '0'
		case unicode.IsUpper(c):
			big++
		default:
			small++
		}
		if kind != last {
			turns, last = turns+1, kind
		}
	}
	switch {
	case w[0] == '%':
		return false
	case digits == 0:
		return len(w) == 8 && big > 0 && small > 0 && !scriptCamel.MatchString(w) // fyaRqClR
	case digits == len(w), routeVersion.MatchString(w), strings.Contains(w, "-"):
		return true
	case strings.Trim(w, "0123456789abcdef") == "":
		return len(w) >= 6
	}
	return len(w) >= 8 && (big > 0 && small > 0 || turns > 3)
}

// routeSecret reports whether a part of a path is a key or a token, or an id that looks like
// one. That is a long run of letters and digits that nobody writes: a word in which both are
// mixed, groups like ab12-cd34-ef56, or capital and small letters in no order. A key of small
// letters alone cannot be told from words, and one of fewer than 16 characters is no secret.
func routeSecret(s string) bool {
	if strings.HasSuffix(s, "=") && routeBase64.MatchString(s) || strings.HasPrefix(s, "eyJ") && len(s) > 20 || routeID.MatchString(s) {
		return true
	}
	for _, run := range routeRun.FindAllString(s, -1) {
		var groups, mixed, size, letters, odd int
		for _, w := range strings.FieldsFunc(run, func(c rune) bool { return c == '-' || c == '_' || c == '~' }) {
			digits := 0
			for _, c := range w {
				if unicode.IsDigit(c) {
					digits++
				}
			}
			if len(w) >= 16 && digits > 1 && len(w)-digits > 1 {
				return true
			}
			if len(w) > 3 {
				if groups++; groups == 1 {
					size = len(w)
				} else if len(w) != size {
					size = 0
				}
				if digits > 0 && digits < len(w) {
					mixed++
				}
			}
			letters += len(w)
			if !routeWord.MatchString(w) {
				odd += len(routeWords.ReplaceAllString(w, ""))
			}
		}
		if size > 0 && groups > 2 && mixed > 1 ||
			odd >= 6 && odd*4 >= letters && strings.ToLower(run) != run && strings.ToUpper(run) != run {
			return true
		}
	}
	return false
}

// routeParam returns the name in a name=value of a query, "" when there is none. Names that
// only say where a visitor came from do not count.
func routeParam(part string) string {
	n, _, hasValue := strings.Cut(part, "=")
	if d, err := url.QueryUnescape(n); err == nil {
		n = d
	}
	n = strings.TrimPrefix(n, "amp;")
	if strings.Contains(n, "[") {
		n = routeIndex.ReplaceAllString(n, "[]")
	}
	if !routeName.MatchString(n) || routeTracking.MatchString(n) {
		return ""
	}
	if _, f, _ := routePart(n, ""); f != n || !hasValue && (len(n) > 20 || strings.ContainsAny(n, "0123456789")) {
		return "" // a value that stands alone
	}
	return n
}

// SaveAssetRoutes stores routes and scripts. A row that is there already only gets the times
// it was seen, a script also its newest address. What a private scan saw never shows in a row
// that is not private: such a row stays as it is, and a private one that is seen in public
// becomes that of the public.
func SaveAssetRoutes(routes []AssetRoute) error {
	c, err := ensureAssetTables()
	if err != nil {
		return err
	}
	type row struct {
		AssetRoute
		first int64
	}
	rows := map[bool]map[string]row{false: {}, true: {}}
	for _, r := range routes {
		k := r.Key()
		old, there := rows[r.Script][k]
		switch {
		case !there || old.Private && !r.Private:
			old = row{r, r.Seen}
		case r.Private && !old.Private:
			continue
		case r.Script && r.Seen > old.Seen:
			old.URL = r.URL
		}
		old.first, old.Seen = min(old.first, r.Seen), max(old.Seen, r.Seen)
		rows[r.Script][k] = old
	}
	for script, rows := range rows {
		into, newer := `asset_endpoints AS t (method, port, params, `, ``
		if script {
			into, newer = `asset_scripts AS t (`, ` OR excluded.last_seen > t.last_seen`
		}
		// In the order of the keys, so that two writers never wait for each other.
		for part := range slices.Chunk(slices.Sorted(maps.Keys(rows)), 500) {
			var args []any
			for _, k := range part {
				r := rows[k]
				if !script {
					args = append(args, r.Method, r.Port, r.Params)
				}
				args = append(args, k, r.Host, r.Domain, r.Path, r.URL, r.Source, r.Private, r.first, r.Seen)
			}
			values := `(` + strings.Repeat(`?,`, len(args)/len(part)-1) + `?)`
			// What is seen all day long is written once an hour.
			if err := c.exec(`INSERT INTO `+into+`key, host, domain, path, url, source, private, first_seen, last_seen)
				VALUES `+values+strings.Repeat(`,`+values, len(part)-1)+`
				ON CONFLICT (key) DO UPDATE SET private = excluded.private,
					url = CASE WHEN t.private <> excluded.private`+newer+` THEN excluded.url ELSE t.url END,
					source = CASE WHEN t.private <> excluded.private THEN excluded.source ELSE t.source END,
					first_seen = CASE WHEN t.private <> excluded.private OR excluded.first_seen < t.first_seen THEN excluded.first_seen ELSE t.first_seen END,
					last_seen = CASE WHEN t.private <> excluded.private OR excluded.last_seen > t.last_seen THEN excluded.last_seen ELSE t.last_seen END
				WHERE (t.private AND NOT excluded.private) OR (t.private = excluded.private
					AND (excluded.last_seen >= t.last_seen + 3600 OR excluded.first_seen <= t.first_seen - 3600))`, args...); err != nil {
				return err
			}
		}
	}
	return nil
}

// HideAssetRoutes makes the rows of routes and scripts private again, for a scan that was
// made private after they were stored.
func HideAssetRoutes(routes []AssetRoute) error {
	c, err := ensureAssetTables()
	if err != nil {
		return err
	}
	keys := map[string][]string{}
	for _, r := range routes {
		table := "asset_endpoints"
		if r.Script {
			table = "asset_scripts"
		}
		keys[table] = append(keys[table], r.Key())
	}
	for table, keys := range keys {
		slices.Sort(keys) // like SaveAssetRoutes
		for part := range slices.Chunk(keys, 500) {
			var args []any
			for _, k := range part {
				args = append(args, k)
			}
			if err := c.exec(`UPDATE `+table+` SET private = TRUE WHERE key IN (?`+strings.Repeat(`,?`, len(part)-1)+`)`, args...); err != nil {
				return err
			}
		}
	}
	return nil
}
