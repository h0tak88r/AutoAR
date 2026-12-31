package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/oob"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/scopeguard"
	"github.com/Autumn-27/artex/traffic"
)

// The scope guard (package scopeguard) lets every process of a hunt reach the
// hosts of its scope and nothing else. This file tells it what the scope is and
// passes its refusals on to the agents and the task's records.

const (
	// envScopeGuard=off turns the guard off: hunts then run without it.
	envScopeGuard = "ARTEX_SCOPE_GUARD"
	// envScopeAllowHosts names hosts every hunt may reach besides its scope,
	// comma-separated. A host covers its sub-domains. Default: none. What AutoAR
	// hands over counts before it (limitsEnv).
	envScopeAllowHosts = "ARTEX_SCOPE_ALLOW_HOSTS"
)

// guardBinDir comes first on the PATH of commands behind the guard. It holds an
// nmap that asks the guard for each connection: a direct connection always
// succeeds up to the guard, so the stock nmap calls every port open.
const guardBinDir = "/app/guard-bin"

// scopeGuardFor is the running guard, for the places that start agent processes.
var scopeGuardFor atomic.Pointer[scopeguard.Guard]

// ScopeGuardWanted reports whether hunts are to run behind the guard.
func ScopeGuardWanted(sandboxMode string) bool {
	return sandboxMode != sandbox.ModeRequired && !strings.EqualFold(strings.TrimSpace(os.Getenv(envScopeGuard)), "off")
}

// StartScopeGuard installs the guard before the server starts. It returns no
// guard when none is needed: under ARTEX_SANDBOX=required each task has a network
// of its own, and ARTEX_SCOPE_GUARD=off is the operator's decision. problem says
// why the guard is not up although it should be; no hunt may start then.
func StartScopeGuard(sandboxMode string, p ExecPrivilege, proxyAddr string, ports ...string) (g *scopeguard.Guard, problem string) {
	if !ScopeGuardWanted(sandboxMode) {
		if sandboxMode != sandbox.ModeRequired {
			log.Printf("[scope] WARNING: %s=off: agent commands can reach every host, in scope or not", envScopeGuard)
		}
		return nil, ""
	}
	cfg := scopeguard.Config{UID: p.UID, GID: p.GID, Ports: enginePorts(ports)}
	if proxyAddr == "" {
		proxyAddr = "127.0.0.1:8788" // nobody listens there, the guard answers for it
	}
	host, port, _ := net.SplitHostPort(proxyAddr)
	if host == "" || host == "localhost" {
		host = "127.0.0.1"
	}
	addr, err := netip.ParseAddrPort(net.JoinHostPort(host, port))
	if err == nil {
		cfg.ProxyAddr = addr
		if !p.Enabled {
			err = errors.New("agent processes do not run as a user of their own")
		} else {
			g, err = scopeguard.Start(cfg)
		}
	}
	if err != nil {
		problem = fmt.Sprintf("the scope guard, which keeps the commands of an AutoAi run inside its scope, could not be set up: %v. No run starts without it. To run without protection, set %s=off.", err, envScopeGuard)
		log.Print("[scope] ERROR: " + problem)
		return nil, problem
	}
	log.Print("[scope] the scope guard is on: agent commands reach the hosts of their hunt's scope only")
	return g, ""
}

// enginePorts are the ports of these addresses and those of the callback listeners, where
// a command could report the callback of its own blind probe.
func enginePorts(addrs []string) (ports []uint16) {
	for _, a := range append(slices.Clone(addrs), os.Getenv(oob.EnvHTTPAddr), os.Getenv(oob.EnvDNSAddr)) {
		if _, port, err := net.SplitHostPort(strings.TrimSpace(a)); err == nil {
			if n, err := strconv.ParseUint(port, 10, 16); err == nil {
				ports = append(ports, uint16(n))
			}
		}
	}
	return ports
}

// WithScopeGuard passes on the result of StartScopeGuard.
func WithScopeGuard(g *scopeguard.Guard, problem string) Option {
	return func(s *Server) { s.scopeGuard, s.scopeGuardProblem = g, problem }
}

// guardOwner is the hunt or the chat of a run; the zero value for neither.
func guardOwner(ri agent.RunInfo) scopeguard.Owner {
	if ri.TaskID > 0 {
		return scopeguard.Owner{TaskID: ri.TaskID}
	}
	if raw, ok := strings.CutPrefix(ri.SessionID, "conv-"); ok {
		if id, err := strconv.ParseInt(raw, 10, 64); err == nil {
			return scopeguard.Owner{ConversationID: id}
		}
	}
	return scopeguard.Owner{}
}

// startScopeGuard connects the guard to the stores and the agents.
func (s *Server) startScopeGuard() {
	s.engine.guardProblem = s.guardProblem
	g := s.scopeGuard
	scopeGuardFor.Store(g)
	if g == nil {
		agent.SetNetworkGuard(nil)
		egress.SetFallback(egress.Profile{})
		s.m.interceptor.SetNetworkGuarded(nil)
		s.m.interceptor.SetBrowserGuarded(nil)
		s.m.interceptor.SetRequestsWatched(nil)
		intercept.SetRequestCheck(nil)
		return
	}
	// Bounty programs expect a limit. The setting can change it, not remove it, for
	// commands and for the engine's own HTTP tools alike: they share one queue.
	pace, _ := egress.ProfileByName("balanced")
	pace.CacheTTL, pace.MaxRetries = 0, 0 // the limit and its burst for race tests, no more
	egress.SetFallback(pace)
	if egress.ConfiguredProfile().RPS <= 0 {
		log.Print("[scope] no noise profile is set: the guard keeps to the rate of \"balanced\"")
	}
	// The logs name the hosts of every hunt.
	audit := filepath.Join(s.m.dir, "egress-audit")
	if err := errors.Join(os.MkdirAll(audit, 0o700), os.Chmod(audit, 0o700)); err != nil {
		log.Printf("[scope] close the connection logs to agents: %v", err)
	}
	removeLeftBrowserDirs() // the guard's start has ended their processes
	never, asked := s.neverAddrs(), &scopeAsks{}
	words := func(o scopeguard.Owner, rs []scopeguard.Refusal) string {
		return s.huntRefusals(context.Background(), asked, never, o, rs)
	}
	huntWords.Store(&words)
	sourceHunt.Store(s.m.PG().RetestSourceTask)
	recorderCA.Store(s.m.ProxyCACert)
	g.SetHooks(scopeguard.Hooks{
		Policy: func(o scopeguard.Owner) (*sandbox.EgressPolicy, error) { return s.scopePolicy(o, never) },
		Recorder: func() scopeguard.Recorder {
			if tr := s.m.Traffic(); tr != nil && s.m.TrafficEnabled() {
				return tr
			}
			return nil
		},
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if tr := s.m.Traffic(); tr != nil {
				return tr.OpenUpstream(ctx, network, addr) // through the global proxy when one is set
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
		Pace: guardPace,
		Hunt: s.huntOf,
		Part: s.autoar.markOwnHit,
		AuditPath: func(o scopeguard.Owner) string {
			return filepath.Join(s.m.dir, "egress-audit", o.ID(), "egress.jsonl")
		},
		Refused: func(o scopeguard.Owner, r scopeguard.Refusal) {
			s.scopeRefused(o, r)
			s.askForHost(asked, o, r)
		},
	})
	s.m.interceptor.SetNetworkGuarded(func() bool { return true })
	s.m.interceptor.SetBrowserGuarded(s.runsOwnBrowsers)
	s.m.interceptor.SetGuardLets(s.guardLets(never))
	s.m.interceptor.SetGuardAddresses(s.guardAddresses(never))
	deletes := s.watchDeletes()
	if tr := s.m.Traffic(); tr != nil {
		tr.SetOwnerCheck(s.checkRewritten(never))
	}
	agent.SetNetworkGuard(&agent.NetworkGuard{
		ShellEnv: func(ctx context.Context) []string {
			o := guardOwner(agent.RunInfoFrom(ctx))
			gid, err := g.GID(o)
			if err != nil {
				log.Printf("[scope] no network for the commands of %s: %v", o.ID(), err)
				return nil
			}
			run := s.execPriv.forOwner(o)
			env := []string{envExecNetGID + "=" + execIDString(gid), envExecUID + "=" + execIDString(run.UID),
				envExecFileGIDs + "=" + execIDList(run.fileGroups())}
			if run.Home != "" {
				env = append(env, envExecHome+"="+run.Home)
			}
			if _, err := os.Stat(filepath.Join(guardBinDir, "nmap")); err == nil {
				env = append(env, envScanProxy+"=socks5h://"+g.ProxyAddr().String(), "PATH="+guardBinDir+string(os.PathListSeparator)+os.Getenv("PATH"))
			}
			if !s.m.TrafficEnabled() {
				// Otherwise the variables name the recording proxy already.
				for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"} {
					env = append(env, k+"=http://"+g.ProxyAddr().String())
				}
			}
			return env
		},
		Policy: func(ctx context.Context) *sandbox.EgressPolicy {
			p, err := s.scopePolicy(guardOwner(agent.RunInfoFrom(ctx)), never)
			if err != nil {
				p, _ = sandbox.NewEgressPolicy("", nil, nil, nil) // allows nothing
			}
			return p
		},
		Refused: func(ctx context.Context, since time.Time, call string) string {
			o := guardOwner(agent.RunInfoFrom(ctx))
			return s.refusals(ctx, asked, never, o, refusalsFor(g.Refusals(o, since), call)) + deletes.note(s.huntOf(o), since)
		},
		Send: func(ctx context.Context, method, url string, h http.Header, body []byte, total int) error {
			return s.checkRaw(ctx, guardOwner(agent.RunInfoFrom(ctx)), agent.SandboxEgressPolicy(ctx), method, url, h, body, total)
		},
		Ask: func(ctx context.Context, hunt int64, host, reason string) (string, string, error) {
			return s.askHost(ctx, asked, never, hunt, host, reason)
		},
	})
}

// huntOf is the hunt whose records and test accounts o works with: its own, or for a
// retest those of the hunt that found the bug. 0 for any other chat.
func (s *Server) huntOf(o scopeguard.Owner) int64 {
	if o.ConversationID <= 0 {
		return o.TaskID
	}
	id, err := s.m.PG().RetestSourceTask(o.ConversationID)
	if err != nil {
		log.Printf("[scope] the hunt chat %d belongs to: %v", o.ConversationID, err)
	}
	return id
}

// guardPaceLimit is how long a request may wait for its turn. Beyond it the
// client gets a 429: it runs far more threads than the rate can serve.
const guardPaceLimit = 30 * time.Second

func guardPace(ctx context.Context, host string) error {
	return egress.WaitWithin(ctx, host, guardPaceLimit)
}

// checkRaw does what the recording proxy does with a request, for one of a tool that dials
// past it: it checks the address, the host the request names and what it deletes, puts on
// what the program demands and waits for its turn. total is what the call sends at once.
func (s *Server) checkRaw(ctx context.Context, o scopeguard.Owner, p *sandbox.EgressPolicy, method, rawURL string, h http.Header, body []byte, total int) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	if err := p.CheckURL(ctx, rawURL); err != nil {
		return err
	}
	if named := (&url.URL{Host: h.Get("Host")}).Hostname(); !strings.EqualFold(named, u.Hostname()) && publicName(named) {
		// Many sites share one front end, and it answers for the name in the Host header: the
		// request would reach whoever owns that name.
		if err := p.CheckName(ctx, named, sandbox.AnyPort); err != nil {
			return fmt.Errorf("the Host header: %w. A front end that several companies share would hand the request to the owner of %s. "+
				"To test how %s treats a Host that is not its own, name one that nobody owns, such as check.invalid, or an internal one: those are sent. "+
				"No person has to open anything for that, so this is no blocker", err, named, u.Hostname())
		}
	}
	hunt, task := s.huntOf(o), ""
	if hunt > 0 {
		task = strconv.FormatInt(hunt, 10)
		if id, err := s.requestIdentity(hunt); err == nil && id.PerSecond > 0 && float64(total) > max(id.PerSecond, 1) {
			return fmt.Errorf("not sent: the program allows %g requests a second for the whole hunt, and this call sends %d without a pause", id.PerSecond, total)
		}
	}
	if tr := s.m.Traffic(); tr != nil {
		if why := tr.CheckRequest(task, method, u, h, body); why != "" {
			return errors.New(why)
		}
	}
	if err := intercept.Identify(ctx, task, o.ConversationID, h); err != nil {
		return err
	}
	return guardPace(ctx, u.Hostname())
}

// checkRewritten is checkRaw for a request of WebFetch or of a hunt's HTTP tool that a
// rewrite rule or a hook changed on its way out.
func (s *Server) checkRewritten(never []netip.Prefix) traffic.OwnerCheck {
	return func(ctx context.Context, owner, method string, u *url.URL, h http.Header, body []byte) error {
		task, chat := egress.ParseOwner(owner)
		o := scopeguard.Owner{ConversationID: chat}
		o.TaskID, _ = strconv.ParseInt(task, 10, 64)
		p, err := s.scopePolicy(o, never)
		if err != nil {
			return err
		}
		return s.checkRaw(ctx, o, p, method, u.String(), h, body, 1)
	}
}

// publicName reports whether host is a name or an address of the Internet. Any other, such
// as admin.internal, can only be a virtual host of the server the request goes to.
func publicName(host string) bool { return intercept.PublicName(host) }

// guardLets tells the target gate what the guard lets a chat or a hunt reach, so that nobody
// is asked for it.
func (s *Server) guardLets(never []netip.Prefix) func(db.TargetScopeRef) func(string, int) bool {
	return func(ref db.TargetScopeRef) func(string, int) bool {
		p, err := s.scopePolicy(scopeguard.Owner{TaskID: ref.TaskID, ConversationID: ref.ConversationID}, never)
		return func(host string, port int) bool {
			if a, perr := netip.ParseAddr(host); ref.TaskID == 0 && (host == "localhost" || perr == nil && a.Unmap().IsLoopback()) {
				return true // the chat's own servers, which the guard does not see
			}
			return err == nil && p.CheckName(context.Background(), host, port) == nil
		}
	}
}

// scopePolicy is what o may reach now: the scope the operator approved and the
// hosts a person approved one by one, less every block rule. An allow rule opens
// nothing by itself: it marks what may be approved.
func (s *Server) scopePolicy(o scopeguard.Owner, never []netip.Prefix) (*sandbox.EgressPolicy, error) {
	if s.captureMissing() {
		return nil, errors.New("traffic capture is off") // also what a chat left running
	}
	if o.TaskID > 0 {
		id := strconv.FormatInt(o.TaskID, 10)
		t, ok := s.m.Task(id)
		switch {
		case !ok || s.engine.IsDeleting(id):
			return nil, errors.New("this hunt no longer exists")
		case s.engine.IsPaused(id):
			return nil, errors.New("this hunt is paused")
		case db.IsTerminal(t.lifecycleSnapshot().Status):
			return nil, errors.New("this hunt has ended")
		}
	}
	return s.scopeOf(o, never)
}

// scopeOf is scopePolicy whether or not anything of o may run now.
func (s *Server) scopeOf(o scopeguard.Owner, never []netip.Prefix) (*sandbox.EgressPolicy, error) {
	unreadable := func(err error) (*sandbox.EgressPolicy, error) {
		log.Printf("[scope] read the scope of %s: %v", o.ID(), err)
		return nil, errors.New("the scope cannot be read right now")
	}
	var info agent.SandboxRunInfo
	var rules taskRules
	ref := db.TargetScopeRef{ConversationID: o.ConversationID}
	pg := s.m.PG()
	taskID := o.TaskID
	switch {
	case o.TaskID > 0:
		ref = db.TargetScopeRef{TaskID: o.TaskID}
	case o.ConversationID > 0:
		// A retest of a finding works in the scope of the hunt that found it.
		var err error
		if taskID, err = pg.RetestSourceTask(o.ConversationID); err != nil {
			return unreadable(err)
		}
	default:
		return nil, errors.New("no hunt or chat")
	}
	var err error
	if taskID > 0 {
		info, rules, err = readTaskScope(context.Background(), pg, s.m.dir, strconv.FormatInt(taskID, 10), false)
	} else {
		rules.block, err = pg.ListAssetInterceptRules()
		for _, r := range rules.block {
			if r.Enabled {
				info.DenyRules = append(info.DenyRules, sandbox.DenyRule{Kind: r.Kind, Pattern: r.Pattern})
			}
		}
	}
	if err != nil {
		return unreadable(err)
	}
	pins, err := pg.ScopeTargetPins(ref)
	if err != nil {
		return unreadable(err)
	}
	if len(info.ScopeCIDRs) > 0 { // nothing else opens a private address
		helpers, err := helperAddrs()
		if err != nil {
			return unreadable(err)
		}
		never = slices.Concat(never, scopeguard.Never(helpers...))
	}
	limits, err := limitsEnv(pg)
	if err != nil {
		return unreadable(err)
	}
	return buildScopePolicy(o.ID(), info, rules, pins, scopeAllowHosts(limits(envScopeAllowHosts)), never)
}

func scopeAllowHosts(list string) []string {
	var out []string
	for h := range strings.SplitSeq(list, ",") {
		if h = strings.Trim(strings.ToLower(strings.TrimSpace(h)), "."); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// listedAlone tells the hosts that the program lists without what is below them.
func listedAlone(allow []db.AssetInterceptRule) func(host string) bool {
	exact, suffix := map[string]bool{}, map[string]bool{}
	for _, r := range allow {
		if !r.Enabled {
			continue
		}
		h := strings.Trim(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(r.Pattern)), "*."), ".")
		switch r.Kind {
		case "exact_domain":
			exact[h] = true
		case "domain_suffix":
			suffix[h] = true
		}
	}
	return func(host string) bool { return exact[host] && !suffix[host] }
}

// buildScopePolicy puts a policy together. A scope row covers its sub-domains,
// except one that an exact_domain allow rule names: the program lists that host
// alone.
func buildScopePolicy(id string, info agent.SandboxRunInfo, rules taskRules, pins []*db.TargetPin, extra []string, never []netip.Prefix) (*sandbox.EgressPolicy, error) {
	alone := listedAlone(rules.allow)
	domains := slices.Clone(extra)
	for _, d := range info.ScopeDomains {
		if name, _, _ := strings.Cut(d, ":"); alone(name) { // the port of a row that opens only one
			d = "=" + d // this name only
		}
		domains = append(domains, d)
	}
	p, err := sandbox.NewEgressPolicy(id, domains, info.ScopeCIDRs, nil)
	if err != nil {
		return nil, err
	}
	var deny []sandbox.DenyRule
	for _, r := range info.DenyRules {
		if k := r.Kind; k != "exact_url" && k != "fuzzy_url" && k != "fuzzy_ip" {
			deny = append(deny, r)
		}
	}
	if err := p.SetDeny(deny); err != nil {
		return nil, err
	}
	p.Never = never
	for _, pin := range pins {
		// Turbo's own approvals are the model's, not a person's.
		if pin.Status == "active" && pin.DecidedBy != db.DecidedByTurbo {
			p.Approved = append(p.Approved, sandbox.HostPort{Host: strings.TrimSuffix(strings.ToLower(pin.Host), "."), Port: pin.Port})
		}
	}
	// The rules a DenyRule cannot express. Those without a path (".host" and
	// "://host", as AutoAR writes them, also with "/" or ":" at the end) are about
	// hosts and are matched on the host alone: an excluded host in a query string
	// excludes nothing.
	var hostRules, urlRules, ipRules []db.AssetInterceptRule
	for _, r := range rules.block {
		switch {
		case !r.Enabled:
		case r.Kind == "fuzzy_ip":
			ipRules = append(ipRules, r)
		case r.Kind == "fuzzy_url" && !strings.Contains(strings.TrimSuffix(strings.Replace(r.Pattern, "://", "", 1), "/"), "/"):
			hostRules = append(hostRules, r)
		case r.Kind == "exact_url" || r.Kind == "fuzzy_url":
			urlRules = append(urlRules, r)
		}
	}
	p.BlockedHost = func(host string, port int) (string, bool) {
		if _, err := netip.ParseAddr(host); err == nil {
			_, _, hit := db.MatchAssetInterceptRules(ipRules, nil, []string{host}, nil)
			return "out of scope for this program", hit
		}
		h := strings.ToLower(strings.TrimSuffix(host, "."))
		urls := []string{"http://" + h + "/", "https://" + h + "/"}
		if port > 0 {
			hp := net.JoinHostPort(h, strconv.Itoa(port))
			urls = append(urls, "http://"+hp+"/", "https://"+hp+"/")
		}
		_, _, hit := db.MatchAssetInterceptRules(hostRules, nil, nil, urls)
		return "out of scope for this program", hit
	}
	if len(urlRules) > 0 {
		p.BlockedURL = func(raw string) (string, bool) {
			_, _, hit := db.MatchAssetInterceptRules(urlRules, nil, nil, []string{raw, plainURL(raw)})
			return "out of scope for this program", hit
		}
	}
	return p, nil
}

// plainURL is an address as the server reads it: without the usual port, escaped
// letters, double slashes and dot segments.
func plainURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	host := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(u.Host, ":80"), ":443"), ".")
	at := path.Clean("/" + u.Path)
	if strings.HasSuffix(u.Path, "/") && at != "/" {
		at += "/"
	}
	if u.RawQuery != "" {
		at += "?" + u.RawQuery
	}
	return u.Scheme + "://" + host + at
}

// neverAddrs are the networks no scope opens. They are looked up once.
func (s *Server) neverAddrs() []netip.Prefix {
	s.neverOnce.Do(func() { s.never = scopeguard.Never(s.ownAddrs()...) })
	return s.never
}

// ownAddrs are the addresses of this container, its gateway, the database, AutoAR and
// the optional helpers. No scope opens them, even one that covers their network.
func (s *Server) ownAddrs() []netip.Addr {
	var out []netip.Addr
	ifs, _ := net.InterfaceAddrs()
	for _, a := range ifs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr())
			if p.Addr().Is4() && p.Bits() < 31 {
				out = append(out, p.Masked().Addr().Next()) // where Docker puts the gateway
			}
		}
	}
	var pgAddr string
	if err := s.m.PG().QueryRow(`SELECT COALESCE(host(inet_server_addr()),'')`).Scan(&pgAddr); err == nil {
		if a, err := netip.ParseAddr(pgAddr); err == nil {
			out = append(out, a)
		}
	}
	hosts := []string{"host.docker.internal"}
	if s.autoar != nil && s.autoar.origin != nil {
		hosts = append(hosts, s.autoar.origin.Hostname())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, h := range hosts {
		addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		if err == nil {
			out = append(out, addrs...)
		}
	}
	helpers, _ := helperAddrs()
	return append(out, helpers...)
}

// helperAddrs are the addresses of Ghidra, which asks nobody who he is and holds the
// files of every hunt, and of the world model. They can start after the engine, or
// again with another address. The error is a lookup without an answer.
func helperAddrs() ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var out []netip.Addr
	for _, k := range []string{"ARTEX_GHIDRA_URL", "ARTEX_JEPA_URL"} {
		u, err := url.Parse(os.Getenv(k))
		if err != nil || u.Hostname() == "" {
			continue
		}
		addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
		var no *net.DNSError
		if errors.As(err, &no) && no.IsTimeout {
			return nil, err
		}
		out = append(out, addrs...)
	}
	return out, nil
}

// scopeRefused records the first refusal of a host in the hunt's activity.
func (s *Server) scopeRefused(o scopeguard.Owner, r scopeguard.Refusal) {
	log.Printf("[scope] %s: refused %s (%s)", o.ID(), net.JoinHostPort(r.Host, strconv.Itoa(r.Port)), r.Reason)
	if o.TaskID <= 0 || r.Background {
		return // what a page asks for by itself is in the audit log only
	}
	who := "a command"
	if o.Browser {
		who = "the browser"
	}
	if t, ok := s.m.Task(strconv.FormatInt(o.TaskID, 10)); ok && t.Store != nil {
		_, _ = t.Store.AppendActivity(db.Activity{Kind: "system", IsError: true,
			Summary: "Out of scope: " + who + " tried to reach " + r.Host + ", nothing was sent. Reason: " + r.Reason})
	}
}

// refusalsFor leaves out the hosts without a connection that call, the input and output
// of a tool, does not name: the guard keeps one list for all workers of a hunt.
func refusalsFor(rs []scopeguard.Refusal, call string) []scopeguard.Refusal {
	return slices.DeleteFunc(rs, func(r scopeguard.Refusal) bool { return r.Unreached && !strings.Contains(call, r.Host) })
}

// refusalNote is what the agent reads below the output of its command.
func refusalNote(rs []scopeguard.Refusal) string {
	seen := map[string]bool{}
	var final, other, dead strings.Builder
	for _, r := range rs {
		if r.Unreached {
			if strings.Count(dead.String(), "\n") < 20 {
				fmt.Fprintf(&dead, "- %s:%d: %s\n", r.Host, r.Port, r.Reason)
			}
			continue
		}
		if seen[r.Host] {
			continue
		}
		if len(seen) == 20 {
			final.WriteString("- and more\n")
			break
		}
		seen[r.Host] = true
		if r.Unchecked {
			fmt.Fprintf(&other, "- %s: %s\n", r.Host, r.Reason)
		} else {
			fmt.Fprintf(&final, "- %s is out of scope: %s\n", r.Host, r.Reason)
		}
	}
	note := ""
	if final.Len() > 0 {
		note = "\n[Scope guard] Refused while this ran, nothing was sent:\n" + final.String() +
			"This is final. Do not try these hosts again, by any program or address. Go on with what is in scope."
	}
	if other.Len() > 0 {
		note += "\n[Scope guard] Not sent, for a reason that says nothing about the host; try again later:\n" + strings.TrimSuffix(other.String(), "\n")
	}
	if dead.Len() > 0 {
		note += "\n[Scope guard] These gave no answer, for the reason given. A 502, a timeout or a \"Connection Established\" that a command shows for them only says this: it is neither an answer of the host nor a fault of the proxy.\n" + strings.TrimSuffix(dead.String(), "\n")
	}
	return note
}
