package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
	scopemod "github.com/h0tak88r/AutoAR/internal/scanner/scope"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// AutoAR and the hunts tell each other about hosts. What the scans know about a hunt's
// targets is in its assets when it starts, and what AutoAR learns while it runs is added.
// What its agents record comes into AutoAR's tables like the result of a scan.

const (
	huntAssetsCursorKey  = "hunt_engine.assets_after"
	huntScriptsCursorKey = "hunt_engine.scripts_after"
	// What a hunt is given at most: the hosts, and the assets they become. The engine
	// takes no more in one call, and every lookup in ten times as much takes a second.
	huntHostsMax         = 5000
	huntHostAssetsMax    = 20000
	huntHostPortsMax     = 100
	huntHostEndpointsMax = 50  // more when the hunt has room for all its hosts
	huntHostEndpointsTop = 200 // the engine keeps no more of one host
	huntAddressesMax     = 1000
	huntHostsEvery       = 5 * time.Minute
	huntAlikeHosts       = 8  // so many live hosts with one page title are one page
	huntSharedAddress    = 10 // the ports of an address with more names, as of a CDN, are not those of a name
	// huntKeepTime is less than a browser waits for its answer.
	huntKeepTime = 45 * time.Second
)

// huntHost is a host as the engine takes and gives it (KnownHost in
// artex/db/autoar_assets.go, the fields are in docs/HUNT_ENGINE.md).
type huntHost struct {
	Host      string             `json:"host"`
	Live      bool               `json:"live,omitempty"` // without it nobody knows
	SeenAt    time.Time          `json:"seen_at"`
	URLs      []huntHostURL      `json:"urls,omitempty"`
	CNAMEs    []string           `json:"cnames,omitempty"`
	Ports     []huntHostPort     `json:"ports,omitempty"`
	Endpoints []huntHostEndpoint `json:"endpoints,omitempty"`
}

type huntHostURL struct {
	URL          string   `json:"url"`
	Status       int      `json:"status,omitempty"`
	Title        string   `json:"title,omitempty"`
	Technologies []string `json:"technologies,omitempty"`
}

type huntHostPort struct {
	Port int `json:"port"`
}

type huntHostEndpoint struct {
	Method string `json:"method,omitempty"`
	URL    string `json:"url"`
}

// sum changes with everything but the time.
func (h huntHost) sum() uint64 {
	h.SeenAt = time.Time{}
	raw, _ := json.Marshal(h)
	f := fnv.New64a()
	_, _ = f.Write(raw)
	return f.Sum64()
}

// ── Which hosts ──────────────────────────────────────────────────────────────

// huntHosts are entries of a scope, ready for many hosts to be looked up.
type huntHosts struct {
	names, below map[string]bool // "app.acme.com"; "acme.com" of "*.acme.com"
	patterns     []*regexp.Regexp
	nets         [][2]netip.Addr
}

func newHuntHosts(entries []string) *huntHosts {
	s := &huntHosts{names: map[string]bool{}, below: map[string]bool{}}
	for _, e := range entries {
		s.add(e)
	}
	return s
}

func (s *huntHosts) add(entry string) {
	if lo, hi, ok := huntAssetRange(entry); ok {
		s.nets = append(s.nets, [2]netip.Addr{lo, hi})
		return
	}
	host, _, wild, mid := huntAssetHost(entry)
	switch {
	case mid:
		if re := db.ScopePattern(entry); re != nil {
			s.patterns = append(s.patterns, re)
		}
	case host != "" && wild:
		s.below[host] = true
	case host != "":
		s.names[host] = true
	}
}

func (s *huntHosts) has(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return slices.ContainsFunc(s.nets, func(n [2]netip.Addr) bool {
			return n[0].BitLen() == ip.BitLen() && !ip.Less(n[0]) && !n[1].Less(ip)
		})
	}
	return s.names[host] || slices.ContainsFunc(db.ParentDomains(host)[1:], func(d string) bool { return s.below[d] }) ||
		slices.ContainsFunc(s.patterns, func(re *regexp.Regexp) bool { return re.MatchString(host) })
}

// inScope returns a function that says whether verdict is "in" for a host name or an
// address. verdict reads the inventory for each host: with ten thousands that takes minutes.
func (p *huntProgram) inScope() func(host string) bool {
	in, out := newHuntHosts(nil), p.excluded()
	for _, a := range p.In {
		host, _, _, mid := huntAssetHost(a.Asset)
		_, _, addresses := huntAssetRange(a.Asset)
		if addresses || mid && a.TypeClass == db.ProgramAssetWeb || !mid && huntAssetIsWeb(a) || host == strings.ToLower(strings.TrimSpace(a.Asset)) && !mid {
			in.add(a.Asset)
		}
	}
	return func(host string) bool { return in.has(host) && !out.has(host) }
}

// excluded are the hosts that the program names as out of scope.
func (p *huntProgram) excluded() *huntHosts {
	out := newHuntHosts(nil)
	for _, a := range p.Out {
		_, path, _, _ := huntAssetHost(a.Asset)
		if _, _, addresses := huntAssetRange(a.Asset); addresses || path == "" {
			out.add(a.Asset)
		}
	}
	return out
}

// ── AutoAR to a hunt ─────────────────────────────────────────────────────────

// huntAssets is what AutoAR has on the hosts that a hunt may test.
type huntAssets struct {
	Hosts     []huntHost // the most useful ones, for the hunt's assets
	Roots     []huntRoot // all of them, counted; the largest first
	Addresses int
	Routes    int      // endpoints that scans collected
	Paths     []string // of an interface, from scripts that do not say which host they are on
}

type huntRoot struct {
	Domain      string
	Names, Live int
	Searched    int64 // when AutoAR last looked for its names or found one, 0 = never
}

// huntTargetRoots are the registered domains of a hunt's targets.
func huntTargetRoots(targets []string) (domains []string) {
	for _, t := range targets {
		if host, _, _, _ := huntAssetHost(t); host != "" {
			domains = appendUniqueStr(domains, utils.RootDomain(strings.ReplaceAll(strings.TrimPrefix(host, "*."), "*", "x")))
		}
	}
	return domains
}

// knownHosts collects it for the targets of a hunt, as far as the program has them in
// scope. The most useful come first: what was found after since, then live hosts, those
// that the program names itself before all others.
func (p *huntProgram) knownHosts(targets []string, since int64) (huntAssets, error) {
	var out huntAssets
	inScope, given, domains := p.inScope(), newHuntHosts(targets), huntTargetRoots(targets)
	named := map[string]bool{}
	for _, a := range p.In {
		if h, _, wild, mid := huntAssetHost(a.Asset); h != "" && !wild && !mid {
			named[h] = true
		}
	}

	type ranked struct {
		db.KnownHost
		rank int
	}
	var list []ranked
	roots, alike := map[string]*huntRoot{}, map[string]int{}
	first := func() {
		for i := range list {
			h := &list[i]
			switch h.rank = huntHostRank(h.SubdomainStatus); {
			case !h.IsLive && h.HTTPStatus+h.HTTPSStatus == 0:
				h.rank = 6
			case named[h.Subdomain]:
				h.rank = -1
			case h.Title != "" && alike[h.Title] > huntAlikeHosts: // a wildcard name shows one page under every name
				h.rank = 5
			}
			if since > 0 && h.FoundAt > since {
				h.rank -= 10
			}
		}
		slices.SortFunc(list, func(a, b ranked) int {
			return cmp.Or(a.rank-b.rank, cmp.Compare(b.FoundAt, a.FoundAt), strings.Compare(a.Subdomain, b.Subdomain))
		})
		list = list[:min(len(list), huntHostsMax)]
	}
	if err := db.HostsUnder(domains, func(h db.KnownHost) {
		if !given.has(h.Subdomain) || !inScope(h.Subdomain) {
			return
		}
		root := utils.RootDomain(h.Subdomain)
		if roots[root] == nil {
			roots[root] = &huntRoot{Domain: root}
		}
		roots[root].Names++
		if h.IsLive {
			roots[root].Live++
			alike[h.Title]++
		}
		if list = append(list, ranked{KnownHost: h}); len(list) >= 4*huntHostsMax {
			first()
		}
	}); err != nil {
		return huntAssets{}, err
	}
	for _, r := range roots {
		out.Roots = append(out.Roots, *r)
	}
	slices.SortFunc(out.Roots, func(a, b huntRoot) int { return cmp.Or(b.Names-a.Names, strings.Compare(a.Domain, b.Domain)) })

	addresses, all, err := huntKnownAddresses(given, inScope)
	if err != nil {
		return huntAssets{}, err
	}
	out.Addresses = all
	first()
	list = list[:min(len(list), huntHostsMax-len(addresses))]
	at := make(map[string]int, len(list))
	names := make([]string, len(list))
	for i, k := range list {
		at[k.Subdomain], names[i] = i, k.Subdomain
		h := huntHost{Host: k.Subdomain, SeenAt: time.Unix(k.FoundAt, 0).UTC(), CNAMEs: huntList(k.CNAMEs)}
		if k.IsLive || k.HTTPStatus+k.HTTPSStatus > 0 {
			h.Live, h.SeenAt = true, time.Unix(k.SeenAt, 0).UTC()
		}
		if k.HTTPSStatus > 0 {
			h.URLs = append(h.URLs, huntHostURL{URL: cmp.Or(k.HTTPSURL, "https://"+k.Subdomain), Status: k.HTTPSStatus})
		}
		if k.HTTPStatus > 0 {
			h.URLs = append(h.URLs, huntHostURL{URL: cmp.Or(k.HTTPURL, "http://"+k.Subdomain), Status: k.HTTPStatus})
		}
		if len(h.URLs) > 0 { // the page that was looked at
			h.URLs[0].Title, h.URLs[0].Technologies = k.Title, huntList(k.Techs)
		}
		out.Hosts = append(out.Hosts, h)
	}
	ports, err := db.PortsOf(names)
	if err != nil {
		return huntAssets{}, err
	}
	if err := db.EndpointsUnder(domains, func(e db.JSEndpoint) {
		method, hunted := strings.CutPrefix(e.SourceJS, db.SourceHunt+" ")
		if !hunted {
			if method = ""; !huntAPIPath.MatchString(e.Endpoint) {
				return
			}
		}
		if strings.HasPrefix(e.Endpoint, "/") {
			if len(out.Paths) < huntKnownEndpointsMax {
				out.Paths = appendUniqueStr(out.Paths, e.Endpoint)
			}
			return
		}
		if u, err := url.Parse(e.Endpoint); err == nil {
			if i, ok := at[strings.ToLower(u.Hostname())]; ok && len(out.Hosts[i].Endpoints) < huntHostEndpointsMax {
				out.Hosts[i].Endpoints = append(out.Hosts[i].Endpoints, huntHostEndpoint{method, e.Endpoint})
			}
		}
	}); err != nil {
		return huntAssets{}, err
	}
	// Every host goes in. Ports and endpoints take the room that is left, in the same order,
	// and after them the endpoints that the scans collected.
	room := huntHostAssetsMax - len(addresses)
	for _, h := range out.Hosts {
		room -= 1 + len(h.URLs)
	}
	for i := range out.Hosts {
		h := &out.Hosts[i]
		h.Ports = huntPorts(ports[h.Host][:min(len(ports[h.Host]), room)])
		room -= len(h.Ports)
		h.Endpoints = h.Endpoints[:min(len(h.Endpoints), room)]
		room -= len(h.Endpoints)
	}
	each := min(max(room/max(len(out.Hosts), 1), huntHostEndpointsMax), huntHostEndpointsTop)
	for part := range slices.Chunk(out.Hosts, 500) {
		if room == 0 {
			break
		}
		var live []string
		for _, h := range part {
			if h.Live {
				live = append(live, h.Host)
			}
		}
		routes, err := db.RoutesOf(live, each)
		if err != nil {
			return huntAssets{}, err
		}
		for i := range part {
			h := &part[i]
			for _, r := range routes[h.Host] {
				if room > 0 && len(h.Endpoints) < each && !slices.ContainsFunc(h.Endpoints, func(e huntHostEndpoint) bool { return e.URL == r.URL }) {
					h.Endpoints = append(h.Endpoints, huntHostEndpoint{r.Method, r.URL})
					out.Routes++
					room--
				}
			}
		}
	}
	out.Hosts = append(out.Hosts, addresses...)
	return out, nil
}

// huntKnownAddresses are the addresses among the targets for which AutoAR has open ports,
// the newest first. all counts those beyond huntAddressesMax too.
func huntKnownAddresses(given *huntHosts, inScope func(host string) bool) (out []huntHost, all int, err error) {
	if len(given.nets) == 0 {
		return nil, 0, nil
	}
	at := map[string]int{} // in out, -1 for an address that is left out
	err = db.AddressPorts(func(r db.HostPort) {
		i, seen := at[r.Host]
		if !seen {
			i = -1
			if ip, err := netip.ParseAddr(r.Host); err == nil && ip.String() == r.Host && given.has(r.Host) && inScope(r.Host) {
				if all++; len(out) < huntAddressesMax {
					i, out = len(out), append(out, huntHost{Host: r.Host, Live: true, SeenAt: time.Unix(r.LastSeen, 0).UTC()})
				}
			}
			at[r.Host] = i
		}
		if i < 0 || len(out[i].Ports) == huntHostPortsMax {
			return
		}
		if p := (huntHostPort{r.Port}); !slices.Contains(out[i].Ports, p) { // tcp and udp
			out[i].Ports = append(out[i].Ports, p)
		}
	})
	for _, h := range out {
		slices.SortFunc(h.Ports, func(a, b huntHostPort) int { return a.Port - b.Port })
	}
	return out, all, err
}

func huntPorts(ports []int) (out []huntHostPort) {
	for _, port := range ports[:min(len(ports), huntHostPortsMax)] {
		out = append(out, huntHostPort{port})
	}
	return out
}

// huntList splits a list that a scan stored with commas.
func huntList(s string) (out []string) {
	if s == "[]" || s == "null" {
		return nil
	}
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// lines says in the text of the hunt what is in its assets.
func (a huntAssets) lines() []string {
	var parts []string
	names, more := 0, huntRoot{}
	for i, r := range a.Roots {
		names += r.Names
		if i >= huntKnownRootsMax {
			more.Names, more.Live = more.Names+r.Names, more.Live+r.Live
			continue
		}
		part := fmt.Sprintf("%d under %s, %d of them live", r.Names, r.Domain, r.Live)
		if r.Searched > 0 {
			part += " (last discovery " + time.Unix(r.Searched, 0).UTC().Format(time.DateOnly) + ")"
		}
		parts = append(parts, part)
	}
	if more.Names > 0 {
		parts = append(parts, fmt.Sprintf("%d under %d more domains, %d of them live", more.Names, len(a.Roots)-huntKnownRootsMax, more.Live))
	}
	if a.Addresses > 0 {
		parts = append(parts, fmt.Sprintf("IP addresses with open ports: %d", a.Addresses))
	}
	if len(parts) == 0 {
		return nil
	}
	given := "They are"
	if len(a.Hosts) < names+a.Addresses {
		given = fmt.Sprintf("The %d most useful ones are", len(a.Hosts))
	}
	routes := ""
	if a.Routes > 0 {
		routes = fmt.Sprintf(" With them are endpoints from earlier scans and web archives (%d), some of which can be gone.", a.Routes)
	}
	return []string{"Hosts AutoAR knows: " + strings.Join(parts, "; ") + ". " + given + " among the assets of this hunt (list_assets; a live web host is a service with a status_code)." + routes +
		" New hosts that the hunt records are saved in AutoAR. Where this looks incomplete or old, let AutoAR search again with the tool autoar_scan, if you have it: your own subfinder, crt.sh and web archives get no answer unless the operator opened them."}
}

// huntTaskRow is what AutoAR stored about a task of the engine, which was created then. A
// new database of the engine counts its tasks from 1 again: a row that is older than the
// task is of another one. AutoAR stores a row when the engine has answered.
func huntTaskRow(id, created int64) (db.HuntEngineTask, bool, error) {
	task, ok, err := db.GetHuntEngineTask(id)
	return task, ok && created <= task.CreatedAt+60, err
}

// giveHosts adds to every running hunt what AutoAR has learned about its targets since.
// After a restart a hunt gets everything once more, which changes nothing there.
func (b *huntBridge) giveHosts(ctx context.Context, cl *huntengine.Client) error {
	var list struct {
		Tasks []huntEngineTask `json:"tasks"`
	}
	if err := cl.JSON(ctx, http.MethodGet, "/api/tasks", nil, &list); err != nil {
		return err
	}
	given := map[int64]map[string]uint64{}
	var failed []error
	for _, t := range list.Tasks {
		id, _ := strconv.ParseInt(t.ID, 10, 64)
		if t.state() != "running" {
			continue
		}
		task, ok, err := huntTaskRow(id, t.Created)
		if err != nil || !ok || len(task.Targets) == 0 {
			failed = append(failed, err)
			continue
		}
		p, err := loadHuntProgram(task.Platform, task.Handle)
		if err != nil {
			if !errors.Is(err, errHuntNoProgram) {
				failed = append(failed, err)
			}
			continue
		}
		known, err := p.knownHosts(task.Targets, task.CreatedAt)
		if err != nil {
			failed = append(failed, err)
			continue
		}
		had, sums := b.given[id], map[string]uint64{}
		if had == nil {
			had = map[string]uint64{}
		}
		given[id] = had
		var news []huntHost
		for _, h := range known.Hosts {
			if sum := h.sum(); had[h.Host] != sum {
				news, sums[h.Host] = append(news, h), sum
			}
		}
		if len(news) == 0 {
			continue
		}
		err = cl.JSON(ctx, http.MethodPost, "/api/autoar/assets", map[string]any{"task_id": id, "hosts": news}, nil)
		if ae := (*huntengine.APIError)(nil); errors.As(err, &ae) && (ae.Status == http.StatusNotFound || ae.Status == http.StatusConflict) {
			continue // it is being deleted
		}
		if err != nil {
			failed = append(failed, fmt.Errorf("hunt %d: %w", id, err))
			continue
		}
		maps.Copy(had, sums)
	}
	b.given = given
	return errors.Join(failed...)
}

// ── A hunt to AutoAR ─────────────────────────────────────────────────────────

// huntAsset is one asset of the engine: a host, with what this asset says of it.
type huntAsset struct {
	huntHost
	Names []string `json:"names"` // that point to an address
	Tasks []int64  `json:"tasks"` // the hunts that recorded it
}

// huntAssetCopy copies assets of the engine into AutoAR's tables.
type huntAssetCopy struct {
	cl      *huntengine.Client
	hide    *strings.Replacer
	scopes  map[int64]func(host string) bool // what each hunt may test
	created map[string]int64                 // when the engine made its tasks, nil until it is needed
}

func newHuntAssetCopy(cl *huntengine.Client) (*huntAssetCopy, error) {
	hide, err := huntAccountMask()
	return &huntAssetCopy{cl: cl, hide: hide, scopes: map[int64]func(string) bool{}}, err
}

// syncHuntAssets copies what hunts recorded since the last round. It sends no message: the
// hosts show among the new assets.
func syncHuntAssets(ctx context.Context, cl *huntengine.Client) error {
	after, err := db.GetSetting(huntAssetsCursorKey)
	if err != nil {
		return err
	}
	c, err := newHuntAssetCopy(cl)
	if err != nil {
		return err
	}
	for range huntUpdatePagesMax {
		next, more, err := c.page(ctx, "after="+url.QueryEscape(after))
		if err != nil {
			return err
		}
		if next != after {
			if err := db.SetSetting(huntAssetsCursorKey, next); err != nil {
				return err
			}
		}
		if after = next; !more {
			break
		}
	}
	return nil
}

// syncHuntScripts puts the script files that hunts loaded since the last round among the
// scripts of Assets, like those of a scan. It reads the engine's Traffic list, whose times
// never go back. A file on a host of no domain that AutoAR has is somebody else's: a hunt's
// own domains came with its hosts.
func syncHuntScripts(ctx context.Context, cl *huntengine.Client) error {
	after, err := db.GetSetting(huntScriptsCursorKey)
	if err != nil {
		return err
	}
	const size = 500
	query := url.Values{"path": {"js"}, "status": {"200"}, "sort": {"ts"}, "order": {"asc"}, "size": {strconv.Itoa(size)}}
	if after != "" {
		query.Set("since", after) // that second included, it may not have been over
	}
	for page := range huntUpdatePagesMax {
		query.Set("page", strconv.Itoa(page))
		var out struct {
			Exchanges []struct {
				TS  time.Time `json:"ts"`
				URL string    `json:"url"`
			} `json:"exchanges"`
		}
		if err := cl.JSON(ctx, http.MethodGet, "/api/traffic?"+query.Encode(), nil, &out); err != nil {
			return err
		}
		if len(out.Exchanges) == 0 {
			return nil
		}
		var scripts []db.AssetRoute
		for _, e := range out.Exchanges {
			if r, ok := db.NewAssetRoute(e.URL, "", nil); ok && r.Script {
				r.Source, r.Seen = db.SourceHunt, e.TS.Unix()
				scripts = append(scripts, r)
			}
		}
		if err := saveHuntScripts(scripts); err != nil {
			return err
		}
		if err := db.SetSetting(huntScriptsCursorKey, out.Exchanges[len(out.Exchanges)-1].TS.UTC().Format(time.RFC3339)); err != nil {
			return err
		}
		if len(out.Exchanges) < size {
			return nil
		}
	}
	return nil
}

func saveHuntScripts(scripts []db.AssetRoute) error {
	domainOf, release, err := db.HoldDomains()
	if err != nil {
		return err
	}
	defer release()
	var own []db.AssetRoute
	for _, r := range scripts {
		var stored bool
		if r.Domain, stored = domainOf(r.Host); stored {
			own = append(own, r)
		}
	}
	return db.SaveAssetRoutes(own)
}

// huntRemovesAssets are the requests of the engine's pages that can take assets away.
var huntRemovesAssets = regexp.MustCompile(`^(DELETE /api/(tasks/[^/]+|assets|companies/[^/]+)|POST /api/tasks/([^/]+/archive|archive/batch))$`)

// keepHuntAssets copies what the next rounds would, before such a request goes on.
func keepHuntAssets(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, huntKeepTime)
	defer cancel()
	cl, err := huntengine.NewClient()
	if err != nil {
		return err
	}
	after, err := db.GetSetting(huntAssetsCursorKey)
	if err != nil {
		return err
	}
	c, err := newHuntAssetCopy(cl)
	for more := true; more && err == nil; {
		after, more, err = c.page(ctx, "now=1&after="+url.QueryEscape(after))
	}
	return err
}

// page copies one page of assets and returns where the next one starts.
func (c *huntAssetCopy) page(ctx context.Context, query string) (next string, more bool, err error) {
	var out struct {
		Assets []huntAsset `json:"assets"`
		Next   string      `json:"next"`
		More   bool        `json:"more"`
	}
	if err := c.cl.JSON(ctx, http.MethodGet, "/api/autoar/assets?"+query, nil, &out); err != nil {
		return "", false, err
	}
	hosts, err := c.hosts(ctx, out.Assets)
	if err != nil {
		return "", false, err
	}
	return out.Next, out.More, db.SaveHuntHosts(hosts)
}

// hosts puts the assets of a page together by host. It leaves out the hosts that belong
// neither to a domain of AutoAR's own nor to what the hunt may test.
func (c *huntAssetCopy) hosts(ctx context.Context, assets []huntAsset) ([]db.HuntHost, error) {
	var above []string
	tasks := map[string][]int64{}
	for i, a := range assets {
		assets[i].Names = append([]string{a.Host}, a.Names...)
		for _, name := range assets[i].Names {
			above = append(above, db.ParentDomains(name)...)
			tasks[name] = append(tasks[name], a.Tasks...)
		}
	}
	slices.Sort(above)
	domains, err := db.DomainsNamed(slices.Compact(above))
	if err != nil {
		return nil, err
	}
	at := map[string]int{} // in out, -1 for a host that is left out
	var out []db.HuntHost
	now := time.Now().Unix()
	for _, a := range assets {
		for _, name := range a.Names {
			i, seen := at[name]
			if !seen {
				domain, ok, err := c.home(ctx, name, tasks[name], domains)
				if err != nil {
					return nil, err
				}
				if i = -1; ok {
					i, out = len(out), append(out, db.HuntHost{Host: name, Domain: domain})
				}
				at[name] = i
			}
			if i < 0 {
				continue
			}
			h := &out[i]
			h.SeenAt = max(h.SeenAt, min(a.SeenAt.Unix(), now))
			for _, p := range a.Ports {
				if name != a.Host && len(a.Names) > huntSharedAddress {
					break
				}
				// That the web answers shows on the host itself, as after a port scan.
				if p.Port != 80 && p.Port != 443 && !slices.Contains(h.Ports, p.Port) {
					h.Ports = append(h.Ports, p.Port)
				}
			}
			if name == a.Host {
				c.describe(h, a)
			}
		}
	}
	return out, nil
}

// describe adds what an asset says of its host. A page can repeat the password of a test
// account.
func (c *huntAssetCopy) describe(h *db.HuntHost, a huntAsset) {
	clean := func(s string) string { return redactHuntText(c.hide.Replace(s)) }
	for _, name := range a.CNAMEs {
		if db.SanitizeHostname(name) == name {
			h.CNAMEs = appendUniqueStr(h.CNAMEs, name)
		}
	}
	for _, u := range a.URLs {
		at, err := url.Parse(u.URL)
		if err != nil || !strings.EqualFold(at.Hostname(), h.Host) {
			continue
		}
		for _, t := range u.Technologies {
			h.Techs = appendUniqueStr(h.Techs, clean(t))
		}
		if u.Status < 100 || u.Status > 999 { // nothing answered
			continue
		}
		h.Live = true
		// A host has the address, status and title of its front page, as after a scan.
		if strings.Trim(at.Path, "/") != "" || at.RawQuery != "" {
			continue
		}
		switch root, title := at.Scheme+"://"+h.Host, clean(u.Title); {
		case at.Scheme == "http" && (at.Port() == "" || at.Port() == "80"):
			h.HTTPURL, h.HTTPStatus, h.Title = root, u.Status, cmp.Or(h.Title, title)
		case at.Scheme == "https" && (at.Port() == "" || at.Port() == "443"):
			h.HTTPSURL, h.HTTPSStatus, h.Title = root, u.Status, cmp.Or(title, h.Title)
		}
	}
	for _, e := range a.Endpoints {
		link, _, _ := strings.Cut(e.URL, "?") // what is in the query is of one request
		if at, err := url.Parse(link); err == nil && strings.EqualFold(at.Hostname(), h.Host) && len(link) <= 1024 && clean(link) == link {
			h.Endpoints = append(h.Endpoints, db.JSEndpoint{Endpoint: link, SourceJS: db.SourceHunt + " " + clipRunes(e.Method, 20)})
		}
	}
}

// home is the domain that a name is kept under, "" for an address. ok is false for a host
// that is below no domain of AutoAR's own and that none of the hunts that recorded it may
// test. On a site that many companies share, AutoAR's domain says nothing of its neighbours.
func (c *huntAssetCopy) home(ctx context.Context, host string, tasks []int64, domains map[string]bool) (domain string, ok bool, err error) {
	if _, err := netip.ParseAddr(host); err != nil {
		if db.SanitizeHostname(host) != host || strings.Contains(host, "*") {
			return "", false, nil
		}
		domain = utils.RootDomain(host)
		above := db.ParentDomains(host)
		for i := slices.Index(above, domain); i >= 0; i-- { // the registrable one first
			if domains[above[i]] && !scopemod.IsSharedSite(above[i]) {
				return above[i], true, nil
			}
		}
	}
	for _, id := range tasks {
		mayTest, err := c.scope(ctx, id)
		if err != nil {
			return "", false, err
		}
		if mayTest(host) {
			return domain, true, nil
		}
	}
	return "", false, nil
}

// scope says what a hunt may test: what its program has in scope, or for a hunt that was
// started on the engine's own page what the engine lets it reach.
func (c *huntAssetCopy) scope(ctx context.Context, id int64) (func(host string) bool, error) {
	if in := c.scopes[id]; in != nil {
		return in, nil
	}
	if c.created == nil {
		var list struct {
			Tasks []huntEngineTask `json:"tasks"`
		}
		if err := c.cl.JSON(ctx, http.MethodGet, "/api/tasks", nil, &list); err != nil {
			return nil, err
		}
		c.created = map[string]int64{}
		for _, t := range list.Tasks {
			c.created[t.ID] = t.Created
		}
	}
	task, ok, err := huntTaskRow(id, c.created[strconv.FormatInt(id, 10)])
	if err != nil {
		return nil, err
	}
	if ok {
		p, err := loadHuntProgram(task.Platform, task.Handle)
		if err == nil {
			c.scopes[id] = p.inScope()
			return c.scopes[id], nil
		}
		if !errors.Is(err, errHuntNoProgram) {
			return nil, err
		}
	}
	var scope struct {
		Egress []huntGrant `json:"egress"`
	}
	err = c.cl.JSON(ctx, http.MethodGet, fmt.Sprintf("/api/tasks/%d/scope", id), nil, &scope)
	if ae := (*huntengine.APIError)(nil); err != nil && (!errors.As(err, &ae) || ae.Status != http.StatusNotFound) {
		return nil, err
	}
	reach := newHuntHosts(nil)
	for _, g := range scope.Egress {
		if reach.add(g.Value); g.Kind == "domain" {
			reach.add("*." + g.Value)
		}
	}
	c.scopes[id] = reach.has
	return reach.has, nil
}
