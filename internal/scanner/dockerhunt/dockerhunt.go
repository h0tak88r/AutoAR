// Package dockerhunt finds a target's public container images and exposed
// Docker infrastructure, and pulls secrets out of image layers.
//
// For a root domain it:
//  1. guesses namespaces from the brand name ("acme" -> acme, acmeco, acmehq,
//     …) on Docker Hub, GHCR (GitHub owners) and Quay, searches Docker Hub and
//     Quay for the brand, then rates each namespace's link to the target
//     (profile website / company, descriptions and build steps naming the
//     domain);
//  2. reads the build history of each repo's newest tags (Docker Hub's API,
//     or the image config on GHCR and Quay; no layer is downloaded) and flags
//     steps that copy keys or carry secrets (COPY id_rsa, ENV *_TOKEN=…);
//  3. runs TruffleHog over the layers of the newest tag of each linked repo
//     plus every flagged tag, watching the registry pull limit. Found keys are
//     verified against their provider only for namespaces clearly the
//     target's (high confidence) and never with NoVerify;
//  4. probes the target's live hosts, read-only, for an open Docker registry,
//     Docker Engine API, Harbor or Portainer.
//
// Everything is read-only: tokens are only requested for public pulls, and
// infrastructure probes are GETs of version/catalog endpoints.
package dockerhunt

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// Options configures a run. Zero values pick the defaults.
type Options struct {
	Target        string   // root domain (example.com) or a namespace (acme, ghcr.io/acme, quay.io/acme)
	Namespaces    []string // namespaces the operator names as the target's (treated as confirmed); bare names are Docker Hub
	MaxNamespaces int      // namespaces to inspect (default 25)
	MaxRepos      int      // repos per namespace (default 100)
	MaxTags       int      // tags per repo whose build history is read (default 5)
	MaxDeep       int      // images TruffleHog scans (default 15)
	MaxImageBytes int64    // skip deep scans of bigger images (default 3 GiB compressed)
	SkipDeep      bool     // history + inventory only
	SkipInfra     bool     // no probes of the target's hosts
	NoVerify      bool     // never let TruffleHog test found keys against their provider
	MaxLookups    int      // namespace names looked up per registry (default 3 * MaxNamespaces)
	// Strict is for a sweep over many companies: only what is clearly the target's (high
	// confidence) is pulled and reported. A namespace that just has the name is listed.
	Strict      bool
	InfraOnly   bool                   // only probe the target's hosts, no registries
	HostAllowed func(host string) bool // nil = probe every host of the target
	// Route is how the target\'s hosts are reached; nil = from here. When it fails they are not
	// asked at all.
	Route       func(ctx context.Context) (*Route, error)
	Clients     *Clients // shared by the runs of a sweep; nil = clients of its own
	Aliases     []string // other root domains of the same company (example.de), which count as its name too
	HubUser     string   // Docker Hub username (optional)
	HubToken    string   // Docker Hub personal access token (optional)
	GitHubToken string   // GitHub token (optional): 5,000 API calls an hour instead of 60; with read:packages it lists GHCR packages
}

func (o *Options) defaults() {
	if o.MaxNamespaces <= 0 {
		o.MaxNamespaces = 25
	}
	if o.MaxRepos <= 0 {
		o.MaxRepos = 100
	}
	if o.MaxTags <= 0 {
		o.MaxTags = 5
	}
	if o.MaxLookups <= 0 {
		o.MaxLookups = o.MaxNamespaces * 3
	}
	if o.MaxDeep <= 0 {
		o.MaxDeep = 15
	}
	if o.MaxImageBytes <= 0 {
		o.MaxImageBytes = 3 << 30
	}
}

// Namespace is a registry namespace (Docker Hub namespace, GitHub owner on
// GHCR, Quay namespace) considered for the target.
type Namespace struct {
	Registry   string     `json:"registry"`
	Name       string     `json:"namespace"`
	Confidence string     `json:"confidence"`
	Evidence   []string   `json:"evidence"`
	Profile    *Profile   `json:"profile,omitempty"`
	RepoCount  int        `json:"repo_count"`
	Repos      []RepoInfo `json:"repos,omitempty"`
}

// RepoInfo is a repository with the tags whose history was read.
type RepoInfo struct {
	Repo
	TagCount int   `json:"tag_count"`
	Tags     []Tag `json:"tags,omitempty"`
}

// Result is what a run found.
type Result struct {
	Target      string          `json:"target"`
	RootDomain  string          `json:"root_domain,omitempty"`
	Namespaces  []*Namespace    `json:"namespaces"`
	HistoryHits []HistoryHit    `json:"history_hits"`
	Secrets     []string        `json:"-"` // sanitized TruffleHog JSON lines
	DeepScanned []string        `json:"deep_scanned"`
	DeepSkipped []string        `json:"deep_skipped,omitempty"`
	Exposures   []InfraExposure `json:"exposures"`
	NotProbed   string          `json:"not_probed,omitempty"` // why the hosts were not asked
	PullBudget  PullBudget      `json:"pull_budget"`
	domains     []string        // RootDomain and its aliases
}

// Clients are the registry clients of a run. A sweep shares one set, so that its
// domains wait for the same request limits.
type Clients struct {
	hub        *hubClient
	gh         *githubClient
	ghcr, quay *ociClient
}

// NewClients returns clients for a sweep. GitHub's limit is shared with the rest of
// AutoAR: these leave githubReserve requests of every hour to it and wait for the next one.
func NewClients(hubUser, hubToken, githubToken string) *Clients {
	c := newClients(hubUser, hubToken, githubToken)
	c.gh.wait = c.gh.token != ""
	return c
}

func newClients(hubUser, hubToken, githubToken string) *Clients {
	return &Clients{hub: newHubClient(hubUser, hubToken), gh: newGitHubClient(githubToken), ghcr: newGHCRClient(), quay: newQuayClient()}
}

func logf(format string, args ...any) { logger.GetLogger().Infof(format, args...) }

func warnf(format string, args ...any) {
	utils.RecordScanWarning(utils.GetCurrentScanID(), format, args...)
}

// capf reports a limit that was reached. In a sweep that is how it is meant, not a warning.
func capf(opts Options) func(string, ...any) {
	if opts.Strict {
		return logf
	}
	return warnf
}

// Run executes the scan and writes its files into the scan's folder.
func Run(ctx context.Context, opts Options) (*Result, error) {
	res, err := Hunt(ctx, opts)
	if err == nil {
		writeOutputs(res)
	}
	return res, err
}

// Hunt executes the scan and writes nothing.
func Hunt(ctx context.Context, opts Options) (*Result, error) {
	opts.defaults()
	target := strings.ToLower(strings.TrimSpace(opts.Target))
	if target == "" && len(opts.Namespaces) == 0 {
		return nil, fmt.Errorf("a root domain or a namespace is required")
	}
	res := &Result{Target: target}
	cl := opts.Clients
	if cl == nil {
		cl = newClients(opts.HubUser, opts.HubToken, opts.GitHubToken)
	}
	hub, gh, ghcr, quay := cl.hub, cl.gh, cl.ghcr, cl.quay
	if opts.Clients != nil || opts.InfraOnly {
		// A sweep says it once.
	} else if hub.user != "" && hub.pat != "" {
		logf("[DOCKER] Using Docker Hub account %s for registry pulls", hub.user)
	} else {
		logf("[DOCKER] No Docker Hub token set: registry pulls are anonymous (lower pull limit)")
	}

	// "ghcr.io/acme" or a target without a dot is a namespace, not a domain.
	brand := ""
	switch {
	case hasRegistryPrefix(target):
		opts.Namespaces = append([]string{target}, opts.Namespaces...)
	case strings.Contains(target, "."):
		res.RootDomain = utils.RootDomain(target)
		brand = BrandLabel(res.RootDomain)
		res.domains = append([]string{res.RootDomain}, opts.Aliases...)
	case target != "":
		opts.Namespaces = append([]string{target}, opts.Namespaces...)
	}
	named := map[string][]string{}
	for _, n := range opts.Namespaces {
		reg, name := splitRegistryName(n)
		named[reg] = append(named[reg], name)
	}

	if opts.InfraOnly {
		brand, named = "", nil
	}
	hubOpts := opts
	hubOpts.Namespaces = named[RegDockerHub]
	res.Namespaces = discoverNamespaces(ctx, hub, res.domains, brand, hubOpts)
	if brand != "" || len(named[RegGHCR]) > 0 {
		if gh.token == "" && opts.Clients == nil {
			logf("[DOCKER] No GitHub token set: GHCR discovery uses the anonymous GitHub API (60 calls an hour)")
		}
		res.Namespaces = append(res.Namespaces, discoverGHCR(ctx, gh, ghcr, res.domains, brand, named[RegGHCR], opts)...)
	}
	if brand != "" || len(named[RegQuay]) > 0 {
		res.Namespaces = append(res.Namespaces, discoverQuay(ctx, quay, res.domains, brand, named[RegQuay], opts)...)
	}

	readHistory(ctx, hub, map[string]*ociClient{RegGHCR: ghcr, RegQuay: quay}, res, opts)
	sortNamespaces(res.Namespaces)
	if opts.Strict {
		keepClearHits(res)
	}

	if !opts.SkipDeep {
		deepScan(ctx, hub, res, opts)
	}
	if !opts.SkipInfra && res.RootDomain != "" {
		var err error
		if res.Exposures, err = probeInfra(ctx, res.RootDomain, opts); err != nil && ctx.Err() == nil {
			res.NotProbed = err.Error()
			warnf("[DOCKER] The hosts of %s were not asked for Docker services: %v", res.RootDomain, err)
		}
	}

	linked := 0
	for _, ns := range res.Namespaces {
		if ns.Confidence != ConfLow {
			linked++
		}
	}
	perReg := map[string]int{}
	for _, ns := range res.Namespaces {
		perReg[ns.Registry]++
	}
	logf("[SUMMARY] docker exposure on %s: %d namespace(s) linked (%d checked: Docker Hub %d, GHCR %d, Quay %d), %d risky build step(s), %d possible key(s) in %d image(s), %d exposed Docker service(s)",
		firstNonEmpty(res.RootDomain, target), linked, len(res.Namespaces), perReg[RegDockerHub], perReg[RegGHCR], perReg[RegQuay],
		len(res.HistoryHits), len(res.Secrets), len(res.DeepScanned), len(res.Exposures))
	return res, nil
}

// keepClearHits drops the build steps of images that may be somebody else's.
func keepClearHits(res *Result) {
	clear := map[string]bool{}
	for _, ns := range res.Namespaces {
		for _, r := range ns.Repos {
			clear[r.Ref()] = ns.Confidence == ConfHigh
		}
	}
	res.HistoryHits = slices.DeleteFunc(res.HistoryHits, func(h HistoryHit) bool {
		repo, _, _ := strings.Cut(h.Image, ":")
		return !clear[repo]
	})
}

// maxEvidence caps the reasons kept per namespace; search can match dozens of
// repos in one namespace.
const maxEvidence = 6

// discoverNamespaces builds the namespace list: operator-named first, then
// brand-name variants that exist, then search hits.
func discoverNamespaces(ctx context.Context, hub *hubClient, domains []string, brand string, opts Options) []*Namespace {
	byName := map[string]*Namespace{}
	var order []string
	add := func(name, conf, evidence string) *Namespace {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" {
			return nil
		}
		if ns, ok := byName[name]; ok {
			if confRank(conf) > confRank(ns.Confidence) {
				ns.Confidence = conf
			}
			if len(ns.Evidence) < maxEvidence {
				ns.Evidence = appendUnique(ns.Evidence, evidence)
			}
			return ns
		}
		ns := &Namespace{Registry: RegDockerHub, Name: name, Confidence: conf, Evidence: []string{evidence}}
		byName[name] = ns
		order = append(order, name)
		return ns
	}

	for _, n := range opts.Namespaces {
		add(n, ConfHigh, "named by the operator")
	}
	if brand != "" {
		for _, n := range NamespaceCandidates(brand) {
			add(n, ConfMedium, fmt.Sprintf("namespace is the brand name %q or a common variant", brand))
		}
		// Search by brand and by domain. Hub search splits words and matches
		// any of them, so most hits are unrelated: keep a hit only when its
		// description names the domain (mentionConf) or its namespace contains
		// the brand (low, listed for review, never pulled).
		for _, q := range utils.UniqueStrings([]string{brand, firstNonEmpty(domains...)}) {
			if q == "" {
				continue
			}
			hits, total, err := hub.search(ctx, q, 200)
			if err != nil {
				warnf("[DOCKER] Docker Hub search %q failed: %v", q, err)
				continue
			}
			kept := 0
			for _, h := range hits {
				ns := strings.SplitN(h.Repo, "/", 2)[0]
				root := namedDomain(h.Description, domains)
				switch {
				case root != "":
					add(ns, mentionConf(ns, brand), fmt.Sprintf("repo %s description names %s", h.Repo, root))
				case searchNamespaceMatches(ns, brand):
					add(ns, ConfLow, fmt.Sprintf("search %q matched %s", q, h.Repo))
				default:
					continue
				}
				kept++
			}
			logf("[DOCKER] Docker Hub search %q: %d result(s), %d kept", q, total, kept)
		}
	}

	// Keep namespaces that exist and have public repos. Only existing
	// namespaces count toward MaxNamespaces; a missing one is one cheap 404,
	// capped by maxLookups.
	var out []*Namespace
	found, lookups := 0, 0
	sort.SliceStable(order, func(i, j int) bool {
		return confRank(byName[order[i]].Confidence) > confRank(byName[order[j]].Confidence)
	})
	for i, name := range order {
		if found >= opts.MaxNamespaces || lookups >= opts.MaxLookups {
			capf(opts)("[DOCKER] Stopped after %d namespace lookup(s); %d more candidate(s) not checked", lookups, len(order)-i)
			break
		}
		if ctx.Err() != nil {
			break
		}
		lookups++
		ns := byName[name]
		prof, ok, err := hub.profile(ctx, name)
		if err != nil {
			warnf("[DOCKER] Profile lookup for %s failed: %v", name, err)
			continue
		}
		if !ok {
			continue
		}
		found++
		ns.Profile = &prof
		if root := profileDomain(name, domains, prof.ProfileURL, prof.Company, prof.FullName, prof.Location); root != "" {
			ns.Confidence = ConfHigh
			ns.Evidence = appendUnique(ns.Evidence, "profile names "+root)
		}
		repos, total, err := hub.repos(ctx, name, opts.MaxRepos)
		if err != nil {
			warnf("[DOCKER] Listing repos of %s failed: %v", name, err)
		}
		ns.RepoCount = total
		if total == 0 {
			continue
		}
		if total > len(repos) {
			warnf("[DOCKER] %s has %d repos; only the first %d are checked", name, total, len(repos))
		}
		for _, r := range repos {
			ns.Repos = append(ns.Repos, RepoInfo{Repo: r})
			if root := namedDomain(r.Description, domains); root != "" && ns.Confidence != ConfHigh && mentionConf(name, brand) == ConfHigh {
				ns.Confidence = ConfHigh
				ns.Evidence = appendUnique(ns.Evidence, fmt.Sprintf("repo %s description names %s", r.Ref(), root))
			}
		}
		logf("[DOCKER] Docker Hub namespace %s (%s, %s confidence): %d public repo(s)", name, prof.Type, ns.Confidence, total)
		out = append(out, ns)
	}
	return out
}

// readHistory reads build history for the tags of every repo in a linked
// namespace and flags risky steps. Build steps that name the target's domain
// raise a namespace to high confidence.
func readHistory(ctx context.Context, hub *hubClient, oci map[string]*ociClient, res *Result, opts Options) {
	for _, ns := range res.Namespaces {
		if ns.Confidence == ConfLow {
			continue // search-only hits: listed, not read
		}
		for ri := range ns.Repos {
			repo := &ns.Repos[ri]
			if ctx.Err() != nil {
				return
			}
			if reg := oci[ns.Registry]; reg != nil {
				readOCIHistory(ctx, reg, res, ns, repo, opts)
				continue
			}
			tags, total, err := hub.tags(ctx, ns.Name, repo.Name, opts.MaxTags)
			if err != nil {
				warnf("[DOCKER] Tags of %s failed: %v", repo.Ref(), err)
				continue
			}
			repo.TagCount, repo.Tags = total, tags
			seen := map[string]bool{}
			for _, tg := range tags {
				if tg.Digest != "" && seen[tg.Digest] {
					continue
				}
				seen[tg.Digest] = true
				imgs, err := hub.history(ctx, ns.Name, repo.Name, tg.Name)
				if err != nil {
					warnf("[DOCKER] History of %s:%s failed: %v", repo.Ref(), tg.Name, err)
					continue
				}
				img := pickImage(imgs)
				if img == nil {
					continue
				}
				steps := make([]string, len(img.Layers))
				for i, l := range img.Layers {
					steps[i] = l.Instruction
				}
				triageSteps(res, ns, repo.Ref()+":"+tg.Name, img.Digest, steps)
			}
		}
	}
	if n := len(res.HistoryHits); n > 0 {
		logf("[DOCKER] %d risky build step(s) found in image history", n)
	}
}

// pickImage prefers linux/amd64, then any linux image.
func pickImage(imgs []TagImage) *TagImage {
	var linux *TagImage
	for i := range imgs {
		if imgs[i].OS == "linux" && imgs[i].Architecture == "amd64" {
			return &imgs[i]
		}
		if linux == nil && (imgs[i].OS == "linux" || imgs[i].OS == "") {
			linux = &imgs[i]
		}
	}
	return linux
}

func confRank(c string) int {
	switch c {
	case ConfHigh:
		return 3
	case ConfMedium:
		return 2
	case ConfLow:
		return 1
	}
	return 0
}

func sortNamespaces(list []*Namespace) {
	sort.SliceStable(list, func(i, j int) bool { return confRank(list[i].Confidence) > confRank(list[j].Confidence) })
}

func appendUnique(list []string, s string) []string {
	for _, x := range list {
		if x == s {
			return list
		}
	}
	return append(list, s)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// parseTime reads Docker Hub timestamps; zero when unparsable.
func parseTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}
