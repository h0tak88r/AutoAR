package api

// The routes on the Assets page come from what AutoAR finds anyway: the lists of addresses
// that scans leave on disk, the endpoints in js_endpoints (JS monitor and hunts) and the
// captured traffic. One worker looks for new ones once a minute, so a scan neither waits for
// it nor fails with it. It remembers how far it came and goes on there after a restart, and it
// rests as long as it works.

import (
	"bufio"
	"encoding/json"
	"errors"
	"hash/maphash"
	"io"
	"math/bits"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// assetList is a file with addresses that a scan left behind.
type assetList struct {
	name    string // below the results folder
	host    string // what was scanned
	stored  bool   // its domain was stored when the list was found
	scripts bool   // the addresses were found in scripts
	private bool
	size    int64
	seen    int64 // when it was written
}

// assetListMark says how far a list was read.
type assetListMark struct {
	Size    int64 `json:"size"`
	Seen    int64 `json:"seen"`
	Read    int64 `json:"read"`
	Private bool  `json:"private,omitempty"`
	Hide    bool  `json:"hide,omitempty"` // it was made private after it was read
}

// assetLists returns the lists on disk that are not in marks as read, the newest first, and
// forgets the marks of lists that are gone. A list whose scan has not ended has to wait.
func assetLists(results string, marks map[string]assetListMark) ([]assetList, error) {
	active, err := db.ListActiveScans()
	if err != nil {
		return nil, err
	}
	private, err := db.PrivateScanIDs()
	if err != nil {
		return nil, err
	}
	hidden, err := db.PrivateScanTargets()
	if err != nil {
		return nil, err
	}
	domainOf, err := db.AssetDomains()
	if err != nil {
		return nil, err
	}
	real, err := filepath.EvalSymlinks(results)
	if err != nil {
		return nil, nil // nothing was scanned
	}
	var lists []assetList
	there := map[string]bool{}
	for _, pattern := range []string{"*/urls/all-urls.txt", "*/urls.json", "*/katana-urls.json", "*/js-endpoints.json"} {
		files, err := filepath.Glob(filepath.Join(results, pattern))
		if err != nil {
			return nil, err
		}
		for _, file := range files {
			info, err := os.Lstat(file)
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			name, _ := filepath.Rel(results, file)
			if at, err := filepath.EvalSymlinks(file); err != nil || at != filepath.Join(real, name) {
				continue // a link may show the list of a private scan
			}
			l := assetList{name: filepath.ToSlash(name), size: info.Size(), seen: info.ModTime().Unix(), scripts: path.Base(name) == "js-endpoints.json"}
			there[l.name] = true
			folder, _, _ := strings.Cut(l.name, "/")
			ofScan := !strings.HasSuffix(l.name, "/urls/all-urls.txt")
			if ofScan {
				l.private = private[folder]
			} else {
				if _, stored := domainOf(folder); !stored {
					// The files of a deleted domain stay on disk. When it is added again, they
					// are read again.
					there[l.name] = false
					continue
				}
				l.host = folder
				l.private = slices.ContainsFunc(hidden, func(target string) bool {
					return utils.SanitizeTargetSegment(target) == folder || utils.RootDomain(target) == folder
				})
			}
			if m := marks[l.name]; m.Size == l.size && m.Seen == l.seen && m.Read >= l.size && m.Private == l.private {
				continue
			}
			if ofScan {
				scan, err := db.GetScan(folder)
				if err != nil || scan == nil {
					continue
				}
				l.host = scan.Target
			}
			l.host = db.HostOf(l.host)
			_, l.stored = domainOf(l.host)
			if !slices.ContainsFunc(active, func(s *db.ScanRecord) bool {
				return s.ScanID == folder || !ofScan && utils.RootDomain(s.Target) == utils.RootDomain(l.host)
			}) {
				lists = append(lists, l)
			}
		}
	}
	for name := range marks {
		if !there[name] {
			delete(marks, name)
		}
	}
	slices.SortFunc(lists, func(a, b assetList) int { return int(b.seen - a.seen) })
	return lists, nil
}

// assetPart is how many lines of a list are looked at together, to keep the names of a huge
// one out of the memory. The longest lists that crawlers left so far have 600,000.
var assetPart = 1_000_000

var (
	errAssetsEnough = errors.New("enough")                 // ends eachLine before the end of a file
	errAssetsGone   = errors.New("the domain was deleted") // while its list was read
)

// readAssetList stores the routes of a list. mark says where to begin, and save is called
// with the new mark each time some are stored.
func readAssetList(file string, l assetList, mark assetListMark, rest func(), save func(assetListMark) error) error {
	if mark.Size != l.size || mark.Seen != l.seen || mark.Private != l.private {
		mark = assetListMark{Size: l.size, Seen: l.seen, Private: l.private, Hide: l.private && (mark.Hide || mark.Read > 0 && !mark.Private)}
	}
	store := func(routes []db.AssetRoute, end int64) error {
		defer rest()
		domainOf, release, err := db.HoldDomains()
		if err != nil {
			return err
		}
		defer release()
		if _, stored := domainOf(l.host); l.stored && !stored {
			return errAssetsGone
		}
		for i := range routes {
			routes[i].Domain, _ = domainOf(routes[i].Host)
		}
		if mark.Hide {
			if err := db.HideAssetRoutes(routes); err != nil {
				return err
			}
		}
		if err := db.SaveAssetRoutes(routes); err != nil {
			return err
		}
		mark.Read = end
		return save(mark)
	}
	var err error
	for from, end := int64(-1), int64(0); err == nil && end > from; {
		from = end
		end, err = readAssetPart(file, l, from, mark.Read, rest, store)
	}
	if err == nil {
		err = store(nil, l.size)
	}
	if err == errAssetsGone {
		return nil
	}
	return err
}

// readAssetPart calls store with the routes in the lines after from that end after read, 500
// at a time. It returns where the part ends.
func readAssetPart(file string, l assetList, from, read int64, rest func(), store func([]db.AssetRoute, int64) error) (end int64, err error) {
	// The names in the paths are counted first. Most lines are a route that was there before,
	// with other values: these are not looked at again.
	var isNew []bool
	tree, had := newPathTree(), map[string]bool{}
	root := utils.RootDomain(l.host)
	end = from
	if err := eachLine(file, from, func(line string, at int64) error {
		if len(isNew) == assetPart {
			return errAssetsEnough
		}
		if len(isNew)%5000 == 0 {
			rest()
		}
		r, ok := listedRoute(line, l)
		if ok = ok && (r.Host == root || strings.HasSuffix(r.Host, "."+root)); ok {
			if !l.scripts {
				tree.add(r)
			}
			key := r.Key()
			ok, had[key] = !had[key], true
		}
		isNew, end = append(isNew, ok), at
		return nil
	}); err != nil || end <= read {
		return end, err
	}
	tree.count()

	clear(had)
	var part []db.AssetRoute
	n := -1
	if err := eachLine(file, from, func(line string, at int64) error {
		if n++; n >= len(isNew) {
			return errAssetsEnough
		}
		if !isNew[n] || at <= read {
			return nil
		}
		r, ok := listedRoute(line, l)
		if ok {
			r.Path, ok = tree.fold(r)
		}
		if !ok || had[r.Key()] {
			return nil
		}
		had[r.Key()] = true
		if part = append(part, r); len(part) < 500 {
			return nil
		}
		defer func() { part = part[:0] }()
		return store(part, at)
	}); err != nil {
		return end, err
	}
	return end, store(part, end)
}

// listedRoute returns the route in a line of a list, which is plain text or the JSON of a
// scan, with one address on a line.
func listedRoute(line string, l assetList) (r db.AssetRoute, ok bool) {
	line = strings.TrimSuffix(strings.TrimSpace(line), ",")
	line = strings.TrimPrefix(line, `"endpoint": `)
	if strings.HasPrefix(line, `"`) {
		var s string
		if json.Unmarshal([]byte(line), &s) != nil {
			return r, false
		}
		line = s
	}
	method, source := "GET", "scan"
	if l.scripts {
		method, source = "", "js"
		if strings.HasPrefix(line, "/") && !strings.HasPrefix(line, "//") {
			line = "https://" + l.host + line
		}
	}
	r, ok = db.NewAssetRoute(line, method, nil)
	r.Source, r.Private, r.Seen = source, l.private, l.seen
	return r, ok && (l.scripts || !archiveJunk(r.Path))
}

// eachLine calls f with each line of a file after from, and where it ends, until f has enough.
// A line that is longer than any address is left out.
func eachLine(file string, from int64, f func(line string, end int64) error) error {
	in, err := os.Open(file)
	if err != nil {
		return err
	}
	defer in.Close()
	if _, err := in.Seek(from, io.SeekStart); err != nil {
		return err
	}
	lines, end := bufio.NewReaderSize(in, 64<<10), from
	for tooLong := false; ; {
		line, err := lines.ReadSlice('\n')
		end += int64(len(line))
		if err == bufio.ErrBufferFull {
			tooLong = true
			continue
		}
		if len(line) > 0 && !tooLong {
			if err := f(string(line), end); err == errAssetsEnough {
				return nil
			} else if err != nil {
				return err
			}
		}
		tooLong = false
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// The crawlers of web archives try every word of a script as an address (/gtm.start,
// /shop/gtm.js, /shop/0.5em) and lose their way (/a/b/a/b/a/b). Nobody ever got an answer there.
var (
	archiveWords = regexp.MustCompile(`(?i)&[a-z_]+=|%3f.*%3d|` + // a query without its question mark
		`/(undefined|null|nan|noticeerror|%5bobject%20object%5d|%23[^/]*|--?[a-z]+(-[a-z]+)*|-?(\d+|\d*\.\d+)(px|r?em|deg|pt|v[hw]|fr|%25|m?s))(/|$)|` +
		`%e2%80%(9[89cd]|a6)|%c2%(a0|ab|bb)|(%20|[,:;*()]|\.\.|./gtm\.js)$`)

	// What a page can end with. True for programs and data.
	pageEndings = func() map[string]bool {
		m := map[string]bool{}
		for program, endings := range map[bool]string{
			true: `php php3 php4 php5 php7 phtml asp aspx ashx asmx ascx axd svc jsp jspx jspa jsf faces do action
				cfm cfc cgi fcgi pl py rb nsf dll exe json jsonp jsonld xml graphql gql wsdl wadl
				bak old orig save swp tmp copy sql db sqlite mdb env conf config cfg ini properties yml yaml toml log`,
			false: `html htm shtml shtm xhtml html5 js mjs ejs hbs tpl tmpl inc rss atom rdf xsd xsl xslt dtd txt text md csv tsv lock proto
				xls xlsx xlsm doc docx ppt pptx rtf odt ods pdf eps epub ics vcf
				zip gz tgz bz2 xz tar rar 7z jar war apk ipa aab msi dmg pkg deb rpm iso img bin dat wasm torrent manifest webmanifest
				key pem crt cer pub p12 pfx sh bat ps1 git gitignore svn hg htaccess htpasswd ds_store npmrc well-known`,
		} {
			for _, ending := range strings.Fields(endings) {
				m["."+ending] = program
			}
		}
		return m
	}()
)

func isPage(ending string) bool {
	_, ok := pageEndings[strings.ToLower(ending)]
	return ok
}

// archiveJunk reports whether a folded path is one that an archive made up.
func archiveJunk(p string) bool {
	parts := strings.Split(p, "/")
	last := len(parts) - 1
	if ending := path.Ext(parts[last]); ending != "" && !isPage(ending) {
		// /api/v1/users.list is a method of an API
		if last < 2 || slices.ContainsFunc(parts[1:last], func(part string) bool { return !db.APIPart(part) }) {
			return true
		}
	}
	again, odd := 0, strings.ContainsAny(p, "%&,:;*()") || strings.HasSuffix(p, "..") || strings.HasSuffix(p, "/gtm.js")
	for i, part := range parts {
		if part == "" || part[0] == '{' {
			continue
		}
		if slices.Contains(parts[:i], part) {
			again++
		}
		odd = odd || strings.Contains("-.0123456789uUnN", part[:1])
	}
	return again > 1 || odd && archiveWords.MatchString(p)
}

// pathTree counts the names in the paths of a list, to tell the parts of the application from
// the names of things: users, products, shared files. Of all names at one depth below the
// same first part the ones seen most often stay, since login and search are among them, and
// the others become {slug}: /user/{slug}/photos.
type pathTree struct {
	seed  maphash.Seed
	names map[uint64]pathName
	at    map[uint64]uint32    // by the name of a folder on a host: how deep it was seen, a bit for each depth
	rare  map[pathLevel]uint32 // where there are too many: what was seen no more often than this goes
}

type pathName struct {
	level pathLevel
	seen  uint32
}

type pathLevel struct {
	first uint64
	depth uint8
	most  uint16 // how many names stay
}

const (
	mostNames         = 200
	mostRoutes        = 1000 // the first part of a path, what is behind /api, /v2 and the like, programs and data
	mostScripts       = 500
	mostScriptFolders = 50 // a crawler looks for a script below every page
)

func newPathTree() *pathTree {
	return &pathTree{maphash.MakeSeed(), map[uint64]pathName{}, map[uint64]uint32{}, map[pathLevel]uint32{}}
}

// walk calls f with each part of a path. name is the part at its level, folder the part on
// this host, 0 for the last one.
func (t *pathTree) walk(r db.AssetRoute, f func(i int, part string, name, folder uint64, level pathLevel)) {
	type host struct {
		name   string
		script bool
	}
	type below struct {
		host uint64
		part string
	}
	type at struct {
		level pathLevel
		part  string
	}
	root := maphash.Comparable(t.seed, host{r.Host, r.Script})
	level, api := pathLevel{first: root}, false
	parts := strings.Split(r.Path[1:], "/")
	for i, part := range parts {
		folder, last := maphash.Comparable(t.seed, below{root, part}), i == len(parts)-1
		if last {
			folder = 0
		}
		switch {
		case r.Script && last:
			level.most = mostScripts
		case r.Script:
			level.most = mostScriptFolders
		case i == 0, api, last && pageEndings[strings.ToLower(path.Ext(part))]:
			level.most = mostRoutes
		default:
			level.most = mostNames
		}
		f(i, part, maphash.Comparable(t.seed, at{level, part}), folder, level)
		if i == 0 {
			level.first = folder
		}
		level.depth++
		api = api || db.APIPart(part)
	}
}

func (t *pathTree) add(r db.AssetRoute) {
	t.walk(r, func(i int, _ string, name, folder uint64, level pathLevel) {
		t.names[name] = pathName{level, t.names[name].seen + 1}
		if folder != 0 {
			t.at[folder] |= 1 << min(i, 31)
		}
	})
}

func (t *pathTree) count() {
	seen := map[pathLevel][]uint32{}
	for _, n := range t.names {
		seen[n.level] = append(seen[n.level], n.seen)
	}
	for level, times := range seen {
		most := int(level.most)
		if len(times) > 10*most { // hardly anything but things
			most /= 5
		}
		if len(times) > most {
			slices.Sort(times)
			t.rare[level] = times[len(times)-most-1]
		}
	}
}

// fold returns the path without the names of things. ok is false where a crawler went in
// circles: three folders of the path are ones that it met at six depths and more.
func (t *pathTree) fold(r db.AssetRoute) (folded string, ok bool) {
	circles := 0
	t.walk(r, func(_ int, part string, name, folder uint64, level pathLevel) {
		if part == "" || part[0] == '{' {
			folded += "/" + part
			return
		}
		if bits.OnesCount32(t.at[folder]) >= 6 {
			circles++
		}
		if rare, many := t.rare[level]; many && t.names[name].seen <= rare {
			ending := path.Ext(part)
			if !isPage(ending) {
				ending = ""
			}
			part = "{slug}" + strings.ToLower(ending)
		}
		folded += "/" + part
	})
	return folded, circles < 3
}

// restAsLong returns a function that sleeps as long as the work since its last call took.
func restAsLong() func() {
	last := time.Now()
	return func() {
		time.Sleep(min(time.Since(last), 5*time.Second))
		last = time.Now()
	}
}
