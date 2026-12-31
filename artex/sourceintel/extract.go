package sourceintel

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"time"
)

var skippedDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	"dist":         true,
	"build":        true,
	".venv":        true,
	"venv":         true,
	"__pycache__":  true,
	"target":       true,
	".next":        true,
	".nuxt":        true,
	".idea":        true,
	".vscode":      true,
}

func languageForExt(ext string) string {
	switch strings.ToLower(ext) {
	case ".go":
		return "go"
	case ".py":
		return "python"
	case ".js", ".jsx", ".mjs", ".cjs":
		return "javascript"
	case ".ts", ".tsx", ".mts", ".cts":
		return "typescript"
	case ".java":
		return "java"
	case ".php":
		return "php"
	}
	for lang, l := range moreLanguages {
		if slices.Contains(l.exts, strings.ToLower(ext)) {
			return lang
		}
	}
	return ""
}

func hasSkippedDirComponent(relSlash string, isDir bool) bool {
	if relSlash == "" || relSlash == "." {
		return false
	}
	check := relSlash
	if !isDir {
		check = path.Dir(relSlash)
		if check == "." || check == "/" {
			return false
		}
	}
	for _, part := range strings.Split(check, "/") {
		if skippedDirs[part] {
			return true
		}
	}
	return false
}

// resolveSymlinkInRoot resolves relSlash step-by-step through root.Lstat and
// root.Readlink without ever leaving root. Absolute symlinks, escapes past
// root, broken targets, and loops (>40 hops) return ("", nil, false).
func resolveSymlinkInRoot(root *os.Root, relSlash string) (string, os.FileInfo, bool) {
	const maxHops = 40
	cur := relSlash
	hops := 0
	for {
		parts := strings.Split(cur, "/")
		prefix := ""
		restarted := false
		for i, part := range parts {
			if part == "" || part == "." {
				continue
			}
			if part == ".." {
				return "", nil, false
			}
			next := part
			if prefix != "" {
				next = prefix + "/" + part
			}
			fi, err := root.Lstat(filepath.FromSlash(next))
			if err != nil {
				return "", nil, false
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				hops++
				if hops > maxHops {
					return "", nil, false
				}
				linkTarget, err := root.Readlink(filepath.FromSlash(next))
				if err != nil {
					return "", nil, false
				}
				if filepath.IsAbs(linkTarget) || strings.HasPrefix(linkTarget, "/") || strings.HasPrefix(linkTarget, "\\") {
					return "", nil, false
				}
				joined := filepath.ToSlash(linkTarget)
				if prefix != "" {
					joined = prefix + "/" + joined
				}
				if i+1 < len(parts) {
					joined = joined + "/" + strings.Join(parts[i+1:], "/")
				}
				cleaned := path.Clean(joined)
				if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
					return "", nil, false
				}
				cur = cleaned
				restarted = true
				break
			}
			prefix = next
		}
		if !restarted {
			if prefix == "" {
				prefix = "."
			}
			fi, err := root.Stat(filepath.FromSlash(prefix))
			if err != nil {
				return "", nil, false
			}
			return prefix, fi, true
		}
	}
}

func readDirFromRoot(root *os.Root, dirRel string) ([]os.DirEntry, error) {
	df, err := root.Open(filepath.FromSlash(dirRel))
	if err != nil {
		return nil, err
	}
	defer df.Close()
	entries, err := df.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	return entries, nil
}

// ExtractDir walks root offline with strict caps and os.Root symlink escape
// rejection to produce a deterministic artex.source_surface.v1 document.
func ExtractDir(root string, opts ExtractOptions) (*Surface, error) {
	if strings.TrimSpace(root) == "" {
		return nil, errors.New("root directory is required")
	}
	// Preserve root verbatim so a validated pathname is never altered before opening.
	st, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("stat root: %w", err)
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("root path %q is not a directory", root)
	}
	osRoot, err := os.OpenRoot(root)
	if err != nil {
		return nil, fmt.Errorf("open root: %w", err)
	}
	defer osRoot.Close()

	if strings.TrimSpace(opts.RepoName) == "" {
		if absRoot, aerr := filepath.Abs(root); aerr == nil {
			opts.RepoName = filepath.Base(absRoot)
		} else {
			opts.RepoName = filepath.Base(root)
		}
	}
	return ExtractRoot(osRoot, opts)
}

// ExtractRoot walks an already-opened os.Root handle offline with strict caps,
// bounded in-memory candidate retention, and symlink confinement to produce a
// deterministic artex.source_surface.v1 document.
func ExtractRoot(root *os.Root, opts ExtractOptions) (*Surface, error) {
	if root == nil {
		return nil, errors.New("root handle is required")
	}
	opts = opts.withDefaults()
	st, err := root.Stat(".")
	if err != nil {
		return nil, fmt.Errorf("stat root: %w", err)
	}
	if !st.IsDir() {
		return nil, errors.New("root handle is not a directory")
	}

	rootEntries, err := readDirFromRoot(root, ".")
	if err != nil {
		return nil, fmt.Errorf("list root directory: %w", err)
	}

	repoName := RedactSecrets(strings.TrimSpace(opts.RepoName))
	if repoName == "" {
		repoName = RedactSecrets(filepath.Base(root.Name()))
	}
	rootHint := RedactSecrets(strings.TrimSpace(opts.RootHint))
	if rootHint == "" {
		rootHint = repoName
	}

	surf := &Surface{
		Schema:   SchemaVersion,
		RepoName: repoName,
		RootHint: rootHint,
	}
	langSet := map[string]bool{}
	guards := railsGuards{}
	visitedDirs := map[string]bool{".": true}

	routeCollector := newBoundedRouteCollector(opts.MaxRoutes)
	sinkCollector := newBoundedSinkCollector(opts.MaxSinks, opts.MaxSnippetRunes)
	full := func() bool {
		return surf.Stats.FilesScanned >= opts.MaxFiles || !opts.Deadline.IsZero() && time.Now().After(opts.Deadline)
	}
	// scan reads one file. label is how the surface names it.
	scan := func(lang, relPath, label, content string) {
		defer func() { // a reader that fails on what a file holds costs this file only
			if v := recover(); v != nil {
				surf.Stats.FilesSkipped++
				slog.Warn("[sourceintel] reader failed", "language", lang, "panic", v, "stack", string(debug.Stack()))
			}
		}()
		surf.Stats.FilesScanned++
		langSet[lang] = true
		if lang == "ruby" {
			guards.read(relPath, content)
		}
		fileRoutes, fileSinks, fileEntries := scanSourceFile(lang, relPath, content, opts.MaxSnippetRunes)
		for _, r := range fileRoutes {
			r.File = label
			routeCollector.add(r)
		}
		for _, sk := range fileSinks {
			sk.File = label
			sinkCollector.add(sk)
		}
		if len(fileEntries) > 0 {
			for i := range fileEntries {
				fileEntries[i].File = label
			}
			cut := false
			surf.Entrypoints, cut = boundEntrypoints(append(surf.Entrypoints, fileEntries...))
			surf.Stats.EntrypointsTruncated = surf.Stats.EntrypointsTruncated || cut
		}
	}
	type sourceMap struct {
		target, rel string
		size        int64
	}
	var maps []sourceMap

	type walkFrame struct {
		displayDir string
		realDir    string
		entries    []os.DirEntry
		idx        int
	}
	stack := []walkFrame{{displayDir: ".", realDir: ".", entries: rootEntries, idx: 0}}

	for len(stack) > 0 && !surf.Stats.FilesTruncated {
		top := &stack[len(stack)-1]
		if top.idx >= len(top.entries) {
			stack = stack[:len(stack)-1]
			continue
		}
		ent := top.entries[top.idx]
		top.idx++

		name := ent.Name()
		displayRel := name
		if top.displayDir != "." {
			displayRel = top.displayDir + "/" + name
		}
		realEntryRel := name
		if top.realDir != "." {
			realEntryRel = top.realDir + "/" + name
		}

		linfo, err := root.Lstat(filepath.FromSlash(realEntryRel))
		if err != nil {
			surf.Stats.FilesSkipped++
			continue
		}

		targetRel := realEntryRel
		targetInfo := linfo
		if linfo.Mode()&os.ModeSymlink != 0 {
			resolvedRel, rinfo, ok := resolveSymlinkInRoot(root, realEntryRel)
			if !ok {
				surf.Stats.SymlinksRejected++
				surf.Stats.FilesSkipped++
				continue
			}
			targetRel = resolvedRel
			targetInfo = rinfo
		}

		if targetInfo.IsDir() {
			if skippedDirs[name] || hasSkippedDirComponent(targetRel, true) {
				continue
			}
			if visitedDirs[targetRel] {
				continue
			}
			visitedDirs[targetRel] = true
			childEntries, err := readDirFromRoot(root, targetRel)
			if err != nil {
				surf.Stats.FilesSkipped++
				continue
			}
			stack = append(stack, walkFrame{displayDir: displayRel, realDir: targetRel, entries: childEntries, idx: 0})
			continue
		}

		if hasSkippedDirComponent(targetRel, false) {
			continue
		}

		if !targetInfo.Mode().IsRegular() {
			surf.Stats.FilesSkipped++
			continue
		}

		if IsSourceMap(name) {
			maps = append(maps, sourceMap{targetRel, normalizeRelFile(displayRel), targetInfo.Size()})
			continue
		}
		lang := languageForExt(filepath.Ext(name))
		if lang == "" {
			continue
		}

		if full() {
			surf.Stats.FilesTruncated = true
			break
		}
		if targetInfo.Size() > opts.MaxFileBytes {
			surf.Stats.FilesSkipped++
			continue
		}

		data, ok := readBoundedFileFromRoot(root, targetRel, opts.MaxFileBytes)
		if !ok {
			surf.Stats.FilesSkipped++
			continue
		}

		relPath := normalizeRelFile(displayRel)
		if f, ok := FirstPartySource(relPath, data); ok {
			surf.Files = append(surf.Files, f)
		}
		content := string(data)
		scan(LanguageOfFile(name, content), relPath, relPath, content)
	}

	// Maps come last, so that what they hold takes the place of no file.
	left := int64(maxSourceMapsBytes)
	for _, m := range maps {
		if surf.Stats.FilesTruncated = surf.Stats.FilesTruncated || full(); surf.Stats.FilesTruncated {
			break
		}
		data, ok := []byte(nil), false
		if maxBytes := min(MaxSourceMapBytes, left); m.size <= maxBytes {
			data, ok = readBoundedFileFromRoot(root, m.target, maxBytes)
		}
		if !ok {
			surf.Stats.FilesSkipped++
			continue
		}
		left -= int64(len(data))
		for _, src := range unpackSourceMap(data, opts.MaxFileBytes) {
			if full() {
				surf.Stats.FilesTruncated = true
				break
			}
			scan(LanguageOfFile(src.name, src.content), src.name, m.rel+sourceMapSep+src.name, src.content)
		}
	}

	for lang := range langSet {
		surf.Languages = append(surf.Languages, lang)
	}
	surf.Languages = dedupeSortedStrings(surf.Languages, true)
	surf.Routes, surf.Stats.RoutesTruncated = routeCollector.finalize()
	guards.guard(surf.Routes)
	surf.Sinks, surf.Stats.SinksTruncated = sinkCollector.finalize()
	return surf, nil
}

func readBoundedFileFromRoot(root *os.Root, relSlash string, maxBytes int64) ([]byte, bool) {
	f, err := root.Open(filepath.FromSlash(relSlash))
	if err != nil {
		return nil, false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxBytes {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, false
	}
	if isBinary(data) {
		return nil, false
	}
	return data, true
}

func isBinary[T string | []byte](data T) bool {
	return bytes.IndexByte([]byte(data[:min(len(data), 512)]), 0) >= 0
}

// Language route patterns.
var (
	// Go: http.HandleFunc, mux.HandleFunc, Handle, gin/echo/chi router methods.
	// Require a leading "/" (or Go 1.22 "METHOD /path") to avoid false positives on Header.Get("...") or Query().Get("...").
	reGoHandle     = regexp.MustCompile(`\b(?:HandleFunc|Handle)\s*\(\s*["'` + "`" + `]((?:(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+)?/[^"'` + "`" + `]*)["'` + "`" + `]\s*,\s*([^,)]+)`)
	reGoRouterVerb = regexp.MustCompile(`\.\s*(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|Get|Post|Put|Delete|Patch|Any)\s*\(\s*["'` + "`" + `](/[^"'` + "`" + `]*)["'` + "`" + `]`)
	reGoMethodPath = regexp.MustCompile(`^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(/\S*)$`)

	// Python: Flask/FastAPI decorators and Django path/re_path.
	rePyRouteDec  = regexp.MustCompile(`@\s*[A-Za-z_][A-Za-z0-9_.]*\.route\s*\(\s*["']([^"']+)["']([^)]*)\)`)
	rePyVerbDec   = regexp.MustCompile(`@\s*[A-Za-z_][A-Za-z0-9_.]*\.(get|post|put|delete|patch|options|head)\s*\(\s*["']([^"']+)["']`)
	rePyMethods   = regexp.MustCompile(`methods\s*=\s*[\[(]([^\]\)]+)[\])]`)
	rePyDef       = regexp.MustCompile(`^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	rePyDjangoURL = regexp.MustCompile(`\b(?:re_path|path)\s*\(\s*r?["']([^"']*)["']\s*,\s*([A-Za-z0-9_.]+)`)

	// JS/TS: Express/Fastify/Koa/Hono and Next.js App/Pages API handlers.
	// Require a leading "/" to skip app.get("port") / app.get("trust proxy") config lookups.
	reJSRoute       = regexp.MustCompile(`\b(?:app|router|server|fastify|api|v\d+|[a-zA-Z0-9_]*[Rr]outer)\.(get|post|put|delete|patch|all|options|head)\s*\(\s*["'` + "`" + `](/[^"'` + "`" + `]*)["'` + "`" + `]([^;\n]*)`)
	reNextAppExport = regexp.MustCompile(`\bexport\s+(?:async\s+)?(?:function|const|let)\s+(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b`)
	reNextReqMethod = regexp.MustCompile(`req\.method\s*===?\s*["'](GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)["']`)

	// Java: Spring MVC mappings.
	reJavaClassDecl   = regexp.MustCompile(`\bclass\s+[A-Za-z_][A-Za-z0-9_]*`)
	reJavaMapping     = regexp.MustCompile(`@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)\s*(?:\(([^)]*)\))?`)
	reJavaQuotedStr   = regexp.MustCompile(`"([^"]*)"`)
	reJavaReqMethod   = regexp.MustCompile(`RequestMethod\.(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)`)
	reJavaMethodDecl  = regexp.MustCompile(`\b(?:public|protected|private)\s+[\w<>\[\], ?]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	reJavaPathAttrVal = regexp.MustCompile(`(?:path|value)\s*=\s*(?:\{\s*)?"([^"]*)"`)

	// PHP: Laravel / Slim Route::verb.
	rePHPRoute = regexp.MustCompile(`\bRoute::(get|post|put|delete|patch|any)\s*\(\s*["']([^"']+)["']([^;\n]*)`)
	// Route::match(['get', 'post'], '/path', ...): the methods come first.
	rePHPMatchRoute = regexp.MustCompile(`\bRoute::match\s*\(\s*(\[[^\]]*\]|array\s*\([^)]*\)|["'][^"']*["'])\s*,\s*["']([^"']+)["']([^;\n]*)`)
	// A comment, or a quoted string with the => that makes it an array key.
	rePHPMethodToken = regexp.MustCompile(`/\*.*?(?:\*/|$)|["']([^"']*)["'](\s*=>)?`)
	// [UserController::class, 'show']
	rePHPAction = regexp.MustCompile(`\[\s*(?:\w*\\)*(\w+)::class\s*,\s*["'](\w+)["']\s*\]`)
	// 'UserController@show'
	rePHPActionRef = regexp.MustCompile(`["'](?:\w*\\)*(\w+)@(\w+)["']`)

	reInlineHandler = regexp.MustCompile(`=>|\bfunction\b[^(]*\(`)
	// The object in front of the call that declares a route.
	reRouteObject = regexp.MustCompile(`([\w$]+)\s*\.\s*\w+\s*\(\s*["'` + "`" + `]`)

	// Path parameter extractors.
	reParamBraces   = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_]*)(?:[:?][^}]*)?\}`)
	reParamColon    = regexp.MustCompile(`/:([A-Za-z_][A-Za-z0-9_]*)`)
	reParamAngle    = regexp.MustCompile(`<(?:[A-Za-z_][A-Za-z0-9_]*:)?([A-Za-z_][A-Za-z0-9_]*)>`)
	reParamBrackets = regexp.MustCompile(`\[\.\.\.([A-Za-z_][A-Za-z0-9_]*)\]|\[([A-Za-z_][A-Za-z0-9_]*)\]`)
	reParamNamedRe  = regexp.MustCompile(`\(\?P<([A-Za-z_][A-Za-z0-9_]*)>`)

	// Optional parameters: {id?} in Laravel and ASP.NET, :id? in Express.
	reOptionalBraces = regexp.MustCompile(`\{([^{}?]+)\?\}`)
	// The colon must start a segment: the ? in /urn:note?/x is a query.
	reOptionalColon = regexp.MustCompile(`((?:^|/):[A-Za-z_][A-Za-z0-9_]*(?:\([^()]*\))?)\?(/|$)`)

	// Auth classification heuristics.
	reAuthProtected = regexp.MustCompile(`(?i)\b(require_?auth|auth_?required|login_?required|jwt_?required|permission_?required|authmiddleware|authenticate|isauthenticated|is_authenticated|isadmin|is_admin|preauthorize|@secured|@rolesallowed|verify_?token|verify_?jwt|getserversession|getsession|get_current_user|current_user|currentuser|securitycontextholder|passport\.authenticate|auth:sanctum|auth:api|middleware\(['"]auth|protect|checkrole|authorize)\b`)
	reAuthPublic    = regexp.MustCompile(`(?i)\b(allow_?anonymous|allowany|permitall|public_?route|no_?auth|skip_?auth)\b`)
	rePublicPath    = regexp.MustCompile(`(?i)^(?:/api(?:/v\d+)?)?/(?:healthz?|readyz?|ping|status|login|signin|register|signup|forgot[-_]?password|reset[-_]?password|public|docs|openapi|swagger)(?:/|$)`)
	reSensitivePath = regexp.MustCompile(`(?i)/(?:admin|auth|login|token|session|role|permission|user|account|profile|order|invoice|payment|billing|transfer|checkout|refund|coupon|credit|internal|settings|secret|key)(?:/|$)`)
	reBizLogicPath  = regexp.MustCompile(`(?i)/(?:order|orders|pay|payment|checkout|transfer|refund|coupon|credit|balance|wallet|cart|subscribe|billing|withdraw)(?:/|$)`)
	reIDORPath      = regexp.MustCompile(`(?i)/(?:user|users|order|orders|account|accounts|invoice|invoices|profile|profiles|doc|docs|document|file|files|item|items|record|records|project|projects|org|tenant|ticket|message)(?:/|$)`)
)

// Sink patterns.
var (
	reSQLKeyword = regexp.MustCompile(`(?i)\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b`)
	reSQLDynGo   = regexp.MustCompile(`(?:fmt\.Sprintf\s*\(|\.(?:Query|QueryRow|Exec)(?:Context)?\s*\([^)]*(?:\+|fmt\.Sprintf))`)
	reSQLDynPy   = regexp.MustCompile(`(?:\.execute\s*\(\s*(?:f["']|["'][^"']*["']\s*(?:%|\.format|\+))|\.raw\s*\(\s*(?:f["']|["'][^"']*["']\s*(?:%|\.format|\+)))`)
	reSQLDynJS   = regexp.MustCompile(`(?:\.(?:query|execute|raw)\s*\(\s*(?:` + "`" + `[^` + "`" + `]*\$\{|["'][^"']*["']\s*\+))`)
	reSQLDynJava = regexp.MustCompile(`(?:executeQuery|executeUpdate|createStatement|createNativeQuery)\s*\([^)]*(?:\+|String\.format)`)
	reSQLDynPHP  = regexp.MustCompile(`(?:mysqli_query|->query|DB::raw|DB::select)\s*\([^)]*(?:\$[A-Za-z_]|\.)`)

	reRCEGo   = regexp.MustCompile(`\bexec\.Command(?:Context)?\s*\(\s*(?:["'](?:sh|bash|cmd|powershell)["']|[A-Za-z_][A-Za-z0-9_.]*)`)
	reRCEPy   = regexp.MustCompile(`\b(?:os\.system|os\.popen)\s*\(|\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^)]*shell\s*=\s*True|\b(?:eval|exec)\s*\(`)
	reRCEJS   = regexp.MustCompile(`\b(?:child_process\.)?(?:exec|execSync)\s*\(|\bnew\s+Function\s*\(|\beval\s*\(`)
	reRCEJava = regexp.MustCompile(`Runtime\.getRuntime\s*\(\s*\)\.exec\s*\(|\bnew\s+ProcessBuilder\s*\(`)
	reRCEPHP  = regexp.MustCompile(`\b(?:shell_exec|system|passthru|proc_open|popen|exec)\s*\(`)

	reDeserPy   = regexp.MustCompile(`\b(?:pickle\.loads?|marshal\.loads?)\s*\(|\byaml\.load\s*\(`)
	reDeserJava = regexp.MustCompile(`\bObjectInputStream\b|\.readObject\s*\(|\bXMLDecoder\b`)
	reDeserPHP  = regexp.MustCompile(`\bunserialize\s*\(`)
	reDeserJS   = regexp.MustCompile(`\bnode-serialize\b|\bserialize\.unserialize\s*\(`)

	reSSRFGo   = regexp.MustCompile(`\bhttp\.(?:Get|Post|Head|NewRequest(?:WithContext)?)\s*\(\s*(?:[A-Za-z_][A-Za-z0-9_.]*|fmt\.Sprintf|[^"'\x60)]*\+)`)
	reSSRFPy   = regexp.MustCompile(`\b(?:requests|httpx)\.(?:get|post|put|delete|head|request)\s*\(\s*(?:f["']|[A-Za-z_][A-Za-z0-9_.]*|[^"')]*(?:\+|\.format|%))|\burllib\.request\.urlopen\s*\(\s*(?:f["']|[A-Za-z_])`)
	reSSRFJS   = regexp.MustCompile(`\b(?:fetch|axios\.(?:get|post|put|delete|request))\s*\(\s*(?:` + "`" + `[^` + "`" + `]*\$\{|[A-Za-z_][A-Za-z0-9_.]*|[^{"'\x60)]*\+)`)
	reSSRFJava = regexp.MustCompile(`\bnew\s+URL\s*\(\s*[A-Za-z_][A-Za-z0-9_.]*|\bgetForObject\s*\(\s*[A-Za-z_][A-Za-z0-9_.]*`)
	reSSRFPHP  = regexp.MustCompile(`\bfile_get_contents\s*\(\s*\$|\bcurl_setopt\s*\([^)]*CURLOPT_URL\s*,\s*\$`)

	reSSTIPy   = regexp.MustCompile(`\brender_template_string\s*\(|\bjinja2\.Template\s*\(|\bTemplate\s*\(\s*[A-Za-z_]`)
	reSSTIJS   = regexp.MustCompile(`\b(?:ejs|pug)\.render\s*\(|\bhandlebars\.compile\s*\(|\bnunjucks\.renderString\s*\(`)
	reSSTIJava = regexp.MustCompile(`\bVelocity\.evaluate\s*\(`)
	reSSTIPHP  = regexp.MustCompile(`->createTemplate\s*\(`)

	rePathGo   = regexp.MustCompile(`\b(?:os\.(?:ReadFile|Open|WriteFile)|ioutil\.ReadFile)\s*\([^)]*filepath\.Join\s*\(|\bhttp\.ServeFile\s*\(`)
	rePathPy   = regexp.MustCompile(`\b(?:send_file|send_from_directory)\s*\(|\bopen\s*\(\s*os\.path\.join\s*\(`)
	rePathJS   = regexp.MustCompile(`\b(?:fs\.(?:readFile|readFileSync|createReadStream|writeFile)|res\.sendFile)\s*\(\s*(?:path\.join|path\.resolve|` + "`" + `[^` + "`" + `]*\$\{|[A-Za-z_][A-Za-z0-9_.]*)`)
	rePathJava = regexp.MustCompile(`\b(?:new\s+File|Paths\.get)\s*\([^)]*\+`)
	rePathPHP  = regexp.MustCompile(`\b(?:file_get_contents|readfile|include|include_once|require|require_once)\s*\(\s*\$`)

	reRedirect = regexp.MustCompile(`\b(?:http\.Redirect|res\.redirect|HttpResponseRedirect)\s*\(|\bredirect\s*\(\s*(?:request\.|req\.|[A-Za-z_][A-Za-z0-9_.]*)|\bheader\s*\(\s*["']Location:\s*["']\s*\.`)
	reXSS      = regexp.MustCompile(`\bdangerouslySetInnerHTML\b|\.innerHTML\s*=|\bdocument\.write\s*\(|\btemplate\.HTML\s*\(|\b(?:Markup|mark_safe)\s*\(`)

	reDjangoNamedGrp    = regexp.MustCompile(`\(\?P<([A-Za-z_][A-Za-z0-9_]*)>[^)]*\)`)
	rePlaceholderSecret = regexp.MustCompile(`(?i)^(?:\$\{.*\}|<[^>]+>|\[REDACTED\]|changeme|example|placeholder|dummy|sample|test[_-]?(?:key|secret|pass|token)?|your[_-].*|xxx+|000+|12345678|password|secret|localhost)$`)
)

func scanSourceFile(lang, relPath, content string, maxSnippetRunes int) ([]SourceRoute, []SourceSink, []Entrypoint) {
	lines := strings.Split(content, "\n")
	var routes []SourceRoute
	var sinks []SourceSink
	var entries []Entrypoint
	var code []string          // the lines without comments, once they are known
	var joined, plain []string // see language.statements
	more, isMore := moreLanguages[lang]

	switch lang {
	case "go":
		routes = extractGoRoutes(relPath, lines)
	case "python":
		routes = extractPythonRoutes(relPath, lines)
	case "javascript", "typescript":
		routes = extractJSRoutes(relPath, lines)
	case "java":
		routes = extractJavaRoutes(relPath, lines)
	case "php":
		routes = extractPHPRoutes(relPath, lines)
	default:
		if !isMore {
			break
		}
		// Cut after it is masked: half a string would turn what follows inside out.
		code = cutLines(codeLines(lang, lines))
		joined = code
		if more.statements != nil {
			joined, plain = more.statements(code, cutLines(strings.Split(Mask(lang, content, true), "\n")))
		}
		if more.routes != nil {
			routes = more.routes(relPath, cutLines(lines), code)
		}
		if more.entries != nil {
			entries = more.entries(relPath, code)
		}
		lines = code // a comment holds no call
	}

	if joined == nil {
		joined = lines
	}
	sinks = extractSinks(lang, relPath, joined, maxSnippetRunes)
	if isMore && len(sinks) > 0 {
		if plain == nil {
			plain = cutLines(strings.Split(Mask(lang, content, true), "\n"))
		}
		// A line that is all text, as in a heredoc, calls nothing.
		sinks = slices.DeleteFunc(sinks, func(sk SourceSink) bool {
			return sk.Kind != SinkHardcodedSecret && strings.TrimSpace(plain[sk.Line-1]) == "" ||
				sk.Symbol == rubyShell && !strings.ContainsAny(plain[sk.Line-1], "`%")
		})
	}

	if len(routes) == 0 && len(sinks) == 0 {
		return nil, nil, entries
	}

	// Attach file-level sink hints and path-derived risk hints onto routes.
	var fileSinkHints []string // each kind once: every route goes through them
	for _, sk := range sinks {
		if !slices.Contains(fileSinkHints, sk.Kind) {
			fileSinkHints = append(fileSinkHints, sk.Kind)
		}
	}
	for i := range routes {
		routes[i].Params = dedupeSortedStrings(append(routes[i].Params, extractPathParams(routes[i].Path)...), false)
		routes[i].RiskHints = deriveRouteRiskHints(routes[i], fileSinkHints)
	}

	if code == nil {
		code = codeLines(lang, lines)
	}
	// A urls.py that includes others is the one of the project.
	project := lang == "python" && (strings.Contains(content, "include(") || strings.Contains(content, "admin.site.urls"))
	for i := range routes {
		seen, at := &routes[i].seen, routes[i].Line-1
		if i > 0 && routes[i-1].Line == routes[i].Line { // one line can declare any number
			seen.whole, seen.text = routes[i-1].seen.whole, routes[i-1].seen.text
			continue
		}
		object := firstGroup(reRouteObject.FindStringSubmatch(lines[at]))
		seen.whole = seen.whole || appObjects[object] || project && object == ""
		// A route that is a file has the first line for its place.
		seen.text = at > 0 && strings.TrimSpace(code[at]) == ""
	}
	var inCode []SourceSink // those of one line
	for i, sk := range sinks {
		at := sk.Line - 1
		if code[at] == lines[at] {
			continue
		}
		if i == 0 || sinks[i-1].Line != sk.Line {
			inCode = extractSinks(lang, relPath, code[at:at+1], maxSnippetRunes)
		}
		sinks[i].seen.text = !slices.ContainsFunc(inCode, func(c SourceSink) bool { return c.Kind == sk.Kind })
	}
	if isMore {
		code = joined
	}
	attributeSinks(lang, code, plain, routes, sinks)
	if len(routes) == 0 && more.inputOnly != nil {
		sinks = slices.DeleteFunc(sinks, func(sk SourceSink) bool { return more.inputOnly[sk.Kind] && sk.Param == "" })
	}

	return routes, sinks, entries
}

func extractPathParams(routePath string) []string {
	var params []string
	for _, m := range reParamBraces.FindAllStringSubmatch(routePath, -1) {
		params = append(params, m[1])
	}
	for _, m := range reParamColon.FindAllStringSubmatch(routePath, -1) {
		params = append(params, m[1])
	}
	for _, m := range reParamAngle.FindAllStringSubmatch(routePath, -1) {
		params = append(params, m[1])
	}
	for _, m := range reParamBrackets.FindAllStringSubmatch(routePath, -1) {
		if m[1] != "" {
			params = append(params, m[1])
		} else if m[2] != "" {
			params = append(params, m[2])
		}
	}
	for _, m := range reParamNamedRe.FindAllStringSubmatch(routePath, -1) {
		params = append(params, m[1])
	}
	return dedupeSortedStrings(params, false)
}

const maxDecorators = 10 // lines read before a route

func pythonRouteAuthContext(lines []string, idx int) string {
	start := idx
	for start > max(0, idx-maxDecorators) {
		prev := strings.TrimSpace(lines[start-1])
		if strings.HasPrefix(prev, "@") {
			start--
			continue
		}
		break
	}
	end := idx
	for j := idx + 1; j < len(lines) && j <= idx+6; j++ {
		tr := strings.TrimSpace(lines[j])
		if tr == "" {
			break
		}
		end = j
		if rePyDef.MatchString(lines[j]) {
			// Include multi-line def signature up to closing "):"
			for k := j; k < len(lines) && k <= j+4; k++ {
				end = k
				if strings.Contains(lines[k], "):") || strings.Contains(lines[k], ") ->") {
					break
				}
			}
			break
		}
		if !strings.HasPrefix(tr, "@") {
			break
		}
	}
	return strings.Join(lines[start:end+1], "\n")
}

func javaRouteAuthContext(lines []string, idx int) string {
	start := idx
	for start > max(0, idx-maxDecorators) {
		prev := strings.TrimSpace(lines[start-1])
		if strings.HasPrefix(prev, "@") {
			start--
			continue
		}
		break
	}
	end := idx
	for j := idx + 1; j < len(lines) && j <= idx+6; j++ {
		tr := strings.TrimSpace(lines[j])
		if tr == "" {
			break
		}
		end = j
		if strings.Contains(tr, "{") {
			break
		}
	}
	return strings.Join(lines[start:end+1], "\n")
}

func phpRouteAuthContext(lines []string, idx int) string {
	end := idx
	for j := idx; j < len(lines) && j <= idx+3; j++ {
		end = j
		if strings.Contains(lines[j], ";") {
			break
		}
	}
	return strings.Join(lines[idx:end+1], "\n")
}

func classifyAuthHint(routePath, ctx string) string {
	if reAuthProtected.MatchString(ctx) {
		return AuthHintProtected
	}
	if reAuthPublic.MatchString(ctx) || rePublicPath.MatchString(routePath) {
		return AuthHintPublic
	}
	return AuthHintUnknown
}

func deriveRouteRiskHints(r SourceRoute, fileSinkKinds []string) []string {
	var hints []string
	if r.AuthHint == AuthHintProtected || reSensitivePath.MatchString(r.Path) {
		hints = append(hints, "authn_authz")
	}
	if len(r.Params) > 0 || reIDORPath.MatchString(r.Path) {
		hints = append(hints, "idor_bola")
	}
	if r.Method == "POST" || r.Method == "PUT" || r.Method == "PATCH" || r.Method == "DELETE" || len(r.Params) > 0 {
		hints = append(hints, "injection")
	}
	if reBizLogicPath.MatchString(r.Path) {
		hints = append(hints, "business_logic")
	}
	for _, sk := range fileSinkKinds {
		switch sk {
		case SinkSSRF:
			hints = append(hints, "ssrf")
		case SinkSQLi, SinkRCE, SinkSSTI, SinkXSS, SinkDeserialization, SinkPathTraversal:
			hints = append(hints, "injection")
		case SinkOpenRedirect:
			hints = append(hints, "misconfig")
		case SinkHardcodedSecret:
			hints = append(hints, "secrets_leakage")
		case SinkMemorySafety:
			hints = append(hints, "native_code")
		}
	}
	return dedupeSortedStrings(hints, true)
}

func extractGoRoutes(relPath string, lines []string) []SourceRoute {
	var routes []SourceRoute
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") {
			continue
		}
		if m := reGoHandle.FindStringSubmatch(line); m != nil {
			method := "ANY"
			rpath := m[1]
			if mp := reGoMethodPath.FindStringSubmatch(strings.TrimSpace(rpath)); mp != nil {
				method = mp[1]
				rpath = mp[2]
			}
			rpath = normalizeRoutePath(rpath)
			handler := strings.TrimSpace(strings.TrimSuffix(m[2], ")"))
			routes = append(routes, SourceRoute{
				Method:   method,
				Path:     rpath,
				File:     relPath,
				Line:     i + 1,
				Handler:  handler,
				AuthHint: classifyAuthHint(rpath, line),
			})
			continue
		}
		if m := reGoRouterVerb.FindStringSubmatch(line); m != nil {
			rpath := normalizeRoutePath(m[2])
			handler := lastArgument(line[strings.Index(line, m[0])+len(m[0]):])
			if strings.HasPrefix(handler, "func(") {
				handler = "inline"
			}
			routes = append(routes, SourceRoute{
				Method:   normalizeHTTPMethod(m[1]),
				Path:     rpath,
				File:     relPath,
				Line:     i + 1,
				Handler:  extractLastHandlerArg(handler),
				AuthHint: classifyAuthHint(rpath, line),
			})
		}
	}
	return routes
}

// lastArgument returns the last argument of a call from the rest of its line, which
// starts behind the first argument.
func lastArgument(rest string) string {
	depth, start, quote := 0, len(rest), byte(0)
	for i := 0; i < len(rest); i++ {
		switch c := rest[i]; {
		case quote != 0:
			if c == quote {
				quote = 0
			} else if c == '\\' && quote != '`' {
				i++
			}
		case c == '"' || c == '\'' || c == '`':
			quote = c
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			if depth--; depth < 0 {
				return strings.TrimSpace(rest[min(start, i):i])
			}
		case c == ',' && depth == 0:
			start = i + 1
		}
	}
	return strings.TrimSpace(rest[start:])
}

func extractLastHandlerArg(args string) string {
	args = strings.TrimSpace(args)
	if args == "" {
		return ""
	}
	parts := strings.Split(args, ",")
	last := strings.TrimSpace(parts[len(parts)-1])
	last = strings.TrimRight(last, "); ")
	if strings.HasPrefix(last, "func(") || strings.HasPrefix(last, "async ") || strings.HasPrefix(last, "(") {
		return "inline"
	}
	return last
}

// inlineHandler returns the handler that was read, or "inline" when the rest of the
// line holds a function that it does not show.
func inlineHandler(read, rest string) string {
	if reInlineHandler.MatchString(rest) && !handlerOf(SourceRoute{Handler: read}).inline {
		return "inline"
	}
	return read
}

func extractPythonRoutes(relPath string, lines []string) []SourceRoute {
	var routes []SourceRoute
	findHandler := func(idx int) (string, routeSeen) {
		for j := idx + 1; j < len(lines) && j <= idx+6; j++ {
			if m := rePyDef.FindStringSubmatch(lines[j]); m != nil {
				return m[1], routeSeen{at: j + 1}
			}
		}
		return "", routeSeen{}
	}
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if m := rePyRouteDec.FindStringSubmatch(line); m != nil {
			rpath := normalizeRoutePath(m[1])
			methods := []string{"GET"}
			if mm := rePyMethods.FindStringSubmatch(m[2]); mm != nil {
				var parsed []string
				for _, tok := range strings.Split(mm[1], ",") {
					v := strings.Trim(strings.TrimSpace(tok), `"'`)
					if v != "" {
						parsed = append(parsed, normalizeHTTPMethod(v))
					}
				}
				if len(parsed) > 0 {
					methods = parsed
				}
			}
			handler, seen := findHandler(i)
			ctx := pythonRouteAuthContext(lines, i)
			authHint := classifyAuthHint(rpath, ctx)
			for _, meth := range methods {
				routes = append(routes, SourceRoute{
					Method:   meth,
					Path:     rpath,
					File:     relPath,
					Line:     i + 1,
					Handler:  handler,
					AuthHint: authHint,
					seen:     seen,
				})
			}
			continue
		}
		if m := rePyVerbDec.FindStringSubmatch(line); m != nil {
			rpath := normalizeRoutePath(m[2])
			handler, seen := findHandler(i)
			ctx := pythonRouteAuthContext(lines, i)
			routes = append(routes, SourceRoute{
				Method:   normalizeHTTPMethod(m[1]),
				Path:     rpath,
				File:     relPath,
				Line:     i + 1,
				Handler:  handler,
				AuthHint: classifyAuthHint(rpath, ctx),
				seen:     seen,
			})
			continue
		}
		if m := rePyDjangoURL.FindStringSubmatch(line); m != nil {
			rpath := strings.TrimPrefix(m[1], "^")
			rpath = strings.TrimSuffix(rpath, "$")
			rpath = reDjangoNamedGrp.ReplaceAllString(rpath, "{$1}")
			rpath = normalizeRoutePath(rpath)
			routes = append(routes, SourceRoute{
				Method:   "ANY",
				Path:     rpath,
				File:     relPath,
				Line:     i + 1,
				Handler:  strings.TrimSpace(m[2]),
				AuthHint: classifyAuthHint(rpath, line),
			})
		}
	}
	return routes
}

func nextJSRoutePath(relPath string) (routePath string, isAppRouter bool, ok bool) {
	p := normalizeRelFile(relPath)
	if strings.HasPrefix(p, "src/") {
		p = strings.TrimPrefix(p, "src/")
	}
	// Next.js App Router: app/api/**/route.{ts,js,tsx,jsx}
	if strings.HasPrefix(p, "app/api/") {
		base := filepath.Base(p)
		ext := filepath.Ext(base)
		stem := strings.TrimSuffix(base, ext)
		if stem == "route" {
			dir := strings.TrimPrefix(filepath.ToSlash(filepath.Dir(p)), "app")
			return normalizeRoutePath(dir), true, true
		}
	}
	// Next.js Pages Router: pages/api/**/*.{ts,js,tsx,jsx}
	if strings.HasPrefix(p, "pages/api/") {
		trimmed := strings.TrimPrefix(p, "pages")
		ext := filepath.Ext(trimmed)
		trimmed = strings.TrimSuffix(trimmed, ext)
		trimmed = strings.TrimSuffix(trimmed, "/index")
		return normalizeRoutePath(trimmed), false, true
	}
	return "", false, false
}

func isJSImportLine(trimmed string) bool {
	return strings.HasPrefix(trimmed, "import ") ||
		strings.HasPrefix(trimmed, "import{") ||
		strings.HasPrefix(trimmed, "import(") ||
		strings.Contains(trimmed, "require(")
}

func filterNonImportJSLines(lines []string) string {
	var b strings.Builder
	for _, line := range lines {
		tr := strings.TrimSpace(line)
		if tr == "" || strings.HasPrefix(tr, "//") || strings.HasPrefix(tr, "/*") || strings.HasPrefix(tr, "*") || isJSImportLine(tr) {
			continue
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

func braceDeltaOutsideStrings(line string) (opens, closes int) {
	return braceDeltaForLang(line, "go")
}

func braceDeltaForLang(line, lang string) (opens, closes int) {
	inSingle, inDouble, inBacktick := false, false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inSingle {
			if c == '\\' && i+1 < len(line) {
				i++
				continue
			}
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < len(line) {
				i++
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		if inBacktick {
			if c == '\\' && lang != "go" && i+1 < len(line) {
				i++
				continue
			}
			if c == '`' {
				inBacktick = false
			}
			continue
		}
		switch c {
		case '/':
			if i+1 < len(line) && line[i+1] == '/' {
				return opens, closes
			}
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '`':
			inBacktick = true
		case '{':
			opens++
		case '}':
			closes++
		}
	}
	return opens, closes
}

func jsBlockSlice(lines []string, startIdx, endLimit int) string {
	if endLimit > len(lines) {
		endLimit = len(lines)
	}
	depth := 0
	seenOpen := false
	var block []string
	for j := startIdx; j < endLimit; j++ {
		line := lines[j]
		block = append(block, line)
		opens, closes := braceDeltaForLang(line, "javascript")
		if opens > 0 {
			seenOpen = true
		}
		depth += opens - closes
		if seenOpen && depth <= 0 {
			break
		}
	}
	return filterNonImportJSLines(block)
}

func extractJSRoutes(relPath string, lines []string) []SourceRoute {
	var routes []SourceRoute

	if rpath, isAppRouter, ok := nextJSRoutePath(relPath); ok {
		if isAppRouter {
			type appExport struct {
				idx    int
				method string
				name   string
			}
			var exports []appExport
			for i, line := range lines {
				if m := reNextAppExport.FindStringSubmatch(line); m != nil {
					exports = append(exports, appExport{
						idx:    i,
						method: normalizeHTTPMethod(m[1]),
						name:   m[1],
					})
				}
			}
			for k, ex := range exports {
				endLimit := len(lines)
				if k+1 < len(exports) {
					endLimit = exports[k+1].idx
				}
				body := jsBlockSlice(lines, ex.idx, endLimit)
				routes = append(routes, SourceRoute{
					Method:   ex.method,
					Path:     rpath,
					File:     relPath,
					Line:     ex.idx + 1,
					Handler:  ex.name,
					AuthHint: classifyAuthHint(rpath, body),
				})
			}
			if len(exports) == 0 {
				routes = append(routes, SourceRoute{
					Method:   "ANY",
					Path:     rpath,
					File:     relPath,
					Line:     1,
					Handler:  "route",
					AuthHint: classifyAuthHint(rpath, filterNonImportJSLines(lines)),
				})
			}
		} else {
			type methodBranch struct {
				idx    int
				method string
			}
			var branches []methodBranch
			methodsSeen := map[string]bool{}
			for i, line := range lines {
				if m := reNextReqMethod.FindStringSubmatch(line); m != nil {
					meth := normalizeHTTPMethod(m[1])
					if !methodsSeen[meth] {
						methodsSeen[meth] = true
						branches = append(branches, methodBranch{idx: i, method: meth})
					}
				}
			}
			if len(branches) > 0 {
				sharedHeader := filterNonImportJSLines(lines[:branches[0].idx])
				for k, br := range branches {
					endLimit := len(lines)
					if k+1 < len(branches) {
						endLimit = branches[k+1].idx
					}
					body := jsBlockSlice(lines, br.idx, endLimit)
					routes = append(routes, SourceRoute{
						Method:   br.method,
						Path:     rpath,
						File:     relPath,
						Line:     br.idx + 1,
						Handler:  "handler",
						AuthHint: classifyAuthHint(rpath, sharedHeader+"\n"+body),
					})
				}
			} else {
				routes = append(routes, SourceRoute{
					Method:   "ANY",
					Path:     rpath,
					File:     relPath,
					Line:     1,
					Handler:  "handler",
					AuthHint: classifyAuthHint(rpath, filterNonImportJSLines(lines)),
				})
			}
		}
	}

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") {
			continue
		}
		if m := reJSRoute.FindStringSubmatch(line); m != nil {
			rpath := normalizeRoutePath(m[2])
			handler := inlineHandler(extractLastHandlerArg(m[3]), m[3])
			routes = append(routes, SourceRoute{
				Method:   normalizeHTTPMethod(m[1]),
				Path:     rpath,
				File:     relPath,
				Line:     i + 1,
				Handler:  handler,
				AuthHint: classifyAuthHint(rpath, line),
			})
		}
	}
	return routes
}

func javaAnnotationTargetsClass(lines []string, idx int) bool {
	for j := idx + 1; j < len(lines) && j <= idx+10; j++ {
		tr := strings.TrimSpace(lines[j])
		if tr == "" || strings.HasPrefix(tr, "//") || strings.HasPrefix(tr, "/*") || strings.HasPrefix(tr, "*") || strings.HasPrefix(tr, "@") {
			continue
		}
		return reJavaClassDecl.MatchString(lines[j])
	}
	return false
}

func extractJavaRoutes(relPath string, lines []string) []SourceRoute {
	var routes []SourceRoute
	type javaClassScope struct {
		startDepth int
		prefix     string
	}
	var classStack []javaClassScope
	pendingClassPrefix := ""
	awaitingClassBrace := false
	awaitingClassDepth := 0
	braceDepth := 0

	parseSpringPath := func(args string) string {
		if m := reJavaPathAttrVal.FindStringSubmatch(args); m != nil {
			return m[1]
		}
		if m := reJavaQuotedStr.FindStringSubmatch(args); m != nil {
			return m[1]
		}
		return ""
	}

	// The next method, on the line of the annotation or before another one.
	findJavaHandler := func(idx int) (string, routeSeen) {
		for j := idx; j < len(lines) && j <= idx+6 && (j == idx || !reJavaMapping.MatchString(lines[j])); j++ {
			if m := reJavaMethodDecl.FindStringSubmatch(lines[j]); m != nil {
				return m[1], routeSeen{at: j + 1}
			}
		}
		return "", routeSeen{}
	}

	activePrefix := func() string {
		if len(classStack) == 0 {
			return ""
		}
		return classStack[len(classStack)-1].prefix
	}

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		opens, closes := braceDeltaForLang(line, "java")
		depthBefore := braceDepth

		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "*") {
			continue
		}

		if reJavaClassDecl.MatchString(line) {
			if opens > 0 {
				classStack = append(classStack, javaClassScope{
					startDepth: depthBefore,
					prefix:     pendingClassPrefix,
				})
				pendingClassPrefix = ""
				awaitingClassBrace = false
			} else {
				awaitingClassBrace = true
				awaitingClassDepth = depthBefore
			}
			braceDepth += opens - closes
			for len(classStack) > 0 && braceDepth <= classStack[len(classStack)-1].startDepth {
				classStack = classStack[:len(classStack)-1]
			}
			continue
		}

		if awaitingClassBrace && opens > 0 {
			classStack = append(classStack, javaClassScope{
				startDepth: awaitingClassDepth,
				prefix:     pendingClassPrefix,
			})
			pendingClassPrefix = ""
			awaitingClassBrace = false
		}

		if m := reJavaMapping.FindStringSubmatch(line); m != nil {
			ann := m[1]
			args := m[2]
			subPath := parseSpringPath(args)

			if ann == "RequestMapping" && javaAnnotationTargetsClass(lines, i) {
				pendingClassPrefix = subPath
			} else {
				method := "ANY"
				switch ann {
				case "GetMapping":
					method = "GET"
				case "PostMapping":
					method = "POST"
				case "PutMapping":
					method = "PUT"
				case "DeleteMapping":
					method = "DELETE"
				case "PatchMapping":
					method = "PATCH"
				case "RequestMapping":
					if rm := reJavaReqMethod.FindStringSubmatch(args); rm != nil {
						method = rm[1]
					}
				}

				combined := activePrefix()
				if subPath != "" {
					if combined != "" && !strings.HasSuffix(combined, "/") && !strings.HasPrefix(subPath, "/") {
						combined += "/"
					}
					combined += subPath
				}
				rpath := normalizeRoutePath(combined)
				ctx := javaRouteAuthContext(lines, i)
				handler, seen := findJavaHandler(i)
				routes = append(routes, SourceRoute{
					Method:   method,
					Path:     rpath,
					File:     relPath,
					Line:     i + 1,
					Handler:  handler,
					AuthHint: classifyAuthHint(rpath, ctx),
					seen:     seen,
				})
			}
		}

		braceDepth += opens - closes
		if braceDepth < 0 {
			braceDepth = 0
		}
		for len(classStack) > 0 && braceDepth <= classStack[len(classStack)-1].startDepth {
			classStack = classStack[:len(classStack)-1]
		}
	}
	return routes
}

func extractPHPRoutes(relPath string, lines []string) []SourceRoute {
	var routes []SourceRoute
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") {
			continue
		}
		var methods []string
		m := rePHPRoute.FindStringSubmatch(line)
		if m != nil {
			methods = []string{m[1]}
		} else if m = rePHPMatchRoute.FindStringSubmatch(line); m != nil {
			for _, w := range rePHPMethodToken.FindAllStringSubmatch(m[1], -1) {
				if w[1] != "" && w[2] == "" {
					methods = append(methods, w[1])
				}
			}
			if len(methods) == 0 { // a constant or a variable
				methods = []string{"any"}
			}
		}
		if m != nil {
			rpath := normalizeRoutePath(m[2])
			ctx := phpRouteAuthContext(lines, i)
			handler := extractLastHandlerArg(m[3])
			if a := rePHPAction.FindStringSubmatch(m[3]); a != nil {
				handler = a[1] + "@" + a[2]
			} else if a := rePHPActionRef.FindStringSubmatch(m[3]); a != nil && !reActionRef.MatchString(handler) {
				handler = a[1] + "@" + a[2]
			} else if a == nil {
				handler = inlineHandler(handler, m[3])
			}
			authHint := classifyAuthHint(rpath, ctx)
			for _, method := range methods {
				routes = append(routes, SourceRoute{
					Method:   normalizeHTTPMethod(method),
					Path:     rpath,
					File:     relPath,
					Line:     i + 1,
					Handler:  handler,
					AuthHint: authHint,
				})
			}
		}
	}
	return routes
}

func isCommentLine(lang, trimmed string) bool {
	if trimmed == "" {
		return true
	}
	switch lang {
	case "python":
		return strings.HasPrefix(trimmed, "#")
	case "php":
		return strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*")
	default:
		return strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*")
	}
}

// In the languages with a table, a file gives so many sinks of one kind, and is not read
// for more calls after so many of any kind. A surface keeps far fewer, so it tells anyway
// that there are more. When their lines are long, the last ones show only the call.
const (
	maxFileSinks    = 2 * DefaultMaxSinks
	maxFileCalls    = 10 * maxFileSinks
	maxFileSnippets = 50_000 // bytes of the lines they stand on
)

func extractSinks(lang, relPath string, lines []string, maxSnippetRunes int) []SourceSink {
	var sinks []SourceSink
	more, isMore := moreLanguages[lang]
	count, calls, shown := map[string]int{}, 0, 0 // for these languages
	add := func(kind string, lineNum int, symbol, rawLine string) {
		if count[kind]++; isMore && count[kind] > maxFileSinks {
			return
		}
		if shown += len(rawLine); isMore && shown > maxFileSnippets {
			rawLine = symbol // to look for secrets in the line takes too long
		}
		sinks = append(sinks, SourceSink{
			Kind:    kind,
			File:    relPath,
			Line:    lineNum,
			Symbol:  symbol,
			Snippet: sanitizeSinkSnippet(kind, rawLine, maxSnippetRunes),
		})
	}

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if isMore && trimmed != "" { // their lines come without comments
			ln := i + 1
			if more.sinks != nil && calls < maxFileCalls {
				for _, s := range more.sinks(line) {
					calls++
					add(s.kind, ln, s.symbol, line)
				}
			}
			if count[SinkHardcodedSecret] < maxFileSinks {
				if sym, ok := detectHardcodedSecret(line); ok {
					add(SinkHardcodedSecret, ln, sym, line)
				}
			}
			continue
		}
		if isCommentLine(lang, trimmed) {
			continue
		}
		ln := i + 1

		// 1. SQL injection sinks.
		if reSQLKeyword.MatchString(line) {
			switch lang {
			case "go":
				if reSQLDynGo.MatchString(line) {
					add(SinkSQLi, ln, "sql_format_or_concat", line)
				}
			case "python":
				if reSQLDynPy.MatchString(line) {
					add(SinkSQLi, ln, "cursor.execute", line)
				}
			case "javascript", "typescript":
				if reSQLDynJS.MatchString(line) {
					add(SinkSQLi, ln, "sql_query", line)
				}
			case "java":
				if reSQLDynJava.MatchString(line) {
					add(SinkSQLi, ln, "jdbc_statement", line)
				}
			case "php":
				if reSQLDynPHP.MatchString(line) {
					add(SinkSQLi, ln, "sql_query", line)
				}
			}
		}

		// 2. RCE / OS command execution sinks.
		switch lang {
		case "go":
			if reRCEGo.MatchString(line) {
				add(SinkRCE, ln, "exec.Command", line)
			}
		case "python":
			if reRCEPy.MatchString(line) && !strings.Contains(line, ".exec(") {
				add(SinkRCE, ln, "os_exec", line)
			}
		case "javascript", "typescript":
			if reRCEJS.MatchString(line) && !strings.Contains(line, "RegExp") && !strings.Contains(line, "regex") && !strings.Contains(line, ".exec(") {
				add(SinkRCE, ln, "child_process_exec", line)
			} else if strings.Contains(line, "child_process.exec(") || strings.Contains(line, "child_process.execSync(") {
				add(SinkRCE, ln, "child_process.exec", line)
			}
		case "java":
			if reRCEJava.MatchString(line) {
				add(SinkRCE, ln, "Runtime.exec", line)
			}
		case "php":
			if reRCEPHP.MatchString(line) {
				add(SinkRCE, ln, "php_exec", line)
			}
		}

		// 3. Deserialization sinks.
		switch lang {
		case "python":
			if reDeserPy.MatchString(line) {
				if !strings.Contains(line, "yaml.load(") || (!strings.Contains(line, "SafeLoader") && !strings.Contains(line, "CSafeLoader") && !strings.Contains(line, "BaseLoader")) {
					add(SinkDeserialization, ln, "unsafe_deserialize", line)
				}
			}
		case "java":
			if reDeserJava.MatchString(line) {
				add(SinkDeserialization, ln, "ObjectInputStream", line)
			}
		case "php":
			if reDeserPHP.MatchString(line) {
				add(SinkDeserialization, ln, "unserialize", line)
			}
		case "javascript", "typescript":
			if reDeserJS.MatchString(line) {
				add(SinkDeserialization, ln, "node_unserialize", line)
			}
		}

		// 4. SSRF sinks.
		switch lang {
		case "go":
			if reSSRFGo.MatchString(line) {
				add(SinkSSRF, ln, "http_client", line)
			}
		case "python":
			if reSSRFPy.MatchString(line) {
				add(SinkSSRF, ln, "http_request", line)
			}
		case "javascript", "typescript":
			if reSSRFJS.MatchString(line) {
				add(SinkSSRF, ln, "fetch_or_axios", line)
			}
		case "java":
			if reSSRFJava.MatchString(line) {
				add(SinkSSRF, ln, "url_fetch", line)
			}
		case "php":
			if reSSRFPHP.MatchString(line) {
				add(SinkSSRF, ln, "php_url_fetch", line)
			}
		}

		// 5. SSTI sinks.
		switch lang {
		case "python":
			if reSSTIPy.MatchString(line) {
				add(SinkSSTI, ln, "template_render", line)
			}
		case "javascript", "typescript":
			if reSSTIJS.MatchString(line) {
				add(SinkSSTI, ln, "template_render", line)
			}
		case "java":
			if reSSTIJava.MatchString(line) {
				add(SinkSSTI, ln, "Velocity.evaluate", line)
			}
		case "php":
			if reSSTIPHP.MatchString(line) {
				add(SinkSSTI, ln, "createTemplate", line)
			}
		}

		// 6. Path traversal sinks.
		switch lang {
		case "go":
			if rePathGo.MatchString(line) {
				add(SinkPathTraversal, ln, "file_read_join", line)
			}
		case "python":
			if rePathPy.MatchString(line) {
				add(SinkPathTraversal, ln, "send_file_or_open", line)
			}
		case "javascript", "typescript":
			if rePathJS.MatchString(line) {
				add(SinkPathTraversal, ln, "fs_read_or_sendFile", line)
			}
		case "java":
			if rePathJava.MatchString(line) {
				add(SinkPathTraversal, ln, "file_path_concat", line)
			}
		case "php":
			if rePathPHP.MatchString(line) {
				add(SinkPathTraversal, ln, "php_file_access", line)
			}
		}

		// 7. Open redirect sinks.
		if reRedirect.MatchString(line) {
			add(SinkOpenRedirect, ln, "redirect", line)
		}

		// 8. XSS sinks.
		if reXSS.MatchString(line) {
			add(SinkXSS, ln, "raw_html_sink", line)
		}

		// 9. Hardcoded secrets (snippet is ALWAYS redacted by BoundSnippet -> RedactSecrets).
		if sym, ok := detectHardcodedSecret(line); ok {
			add(SinkHardcodedSecret, ln, sym, line)
		}
	}

	return sinks
}

func detectHardcodedSecret(line string) (string, bool) {
	if rePrivateKeyBlock.MatchString(line) {
		return "private_key", true
	}
	// Most lines hold no text that all matches of a pattern have, and to look for that is faster.
	if hasAny(line, "AKIA", "ASIA") && reAWSAccessKey.MatchString(line) {
		return "aws_access_key", true
	}
	if hasAny(line, "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_") && reGitHubToken.MatchString(line) {
		return "github_token", true
	}
	if hasAny(line, "k_live_", "k_test_") && reStripeKey.MatchString(line) {
		return "stripe_key", true
	}
	if strings.Contains(line, "xox") && reSlackToken.MatchString(line) {
		return "slack_token", true
	}
	if strings.Contains(line, "AIza") && reGoogleAPIKey.MatchString(line) {
		return "google_api_key", true
	}
	// (?i) also takes two letters that only become s and k when they are changed to upper and lower case.
	if !hasAny(strings.ToLower(strings.ToUpper(line)), "secret", "pass", "pwd", "key", "token") {
		return "", false
	}
	if key, val, ok := findSecretAssignment(line, 8); ok {
		// Ignore env lookups or obvious placeholder values.
		if strings.Contains(line, "os.Getenv") || strings.Contains(line, "os.environ") ||
			strings.Contains(line, "process.env") || strings.Contains(line, "System.getenv") ||
			strings.Contains(line, "getenv(") {
			return "", false
		}
		trimmedVal := strings.TrimSpace(val)
		if trimmedVal == "" || rePlaceholderSecret.MatchString(trimmedVal) {
			return "", false
		}
		return strings.ToLower(key), true
	}
	return "", false
}

func hasAny(s string, texts ...string) bool {
	return slices.ContainsFunc(texts, func(text string) bool { return strings.Contains(s, text) })
}
