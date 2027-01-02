package dockerhunt

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
)

type nsCandidate struct {
	name, conf, evidence string
}

// ociCandidates: operator-named namespaces (high), then brand-name variants
// (medium), deduplicated.
func ociCandidates(named []string, brand, where string) []nsCandidate {
	var out []nsCandidate
	seen := map[string]bool{}
	add := func(n, conf, ev string) {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" || seen[n] {
			return
		}
		seen[n] = true
		out = append(out, nsCandidate{n, conf, ev})
	}
	for _, n := range named {
		add(n, ConfHigh, "named by the operator")
	}
	if brand != "" {
		for _, n := range NamespaceCandidates(brand) {
			add(n, ConfMedium, fmt.Sprintf("%s name is the brand name %q or a common variant", where, brand))
		}
	}
	return out
}

// discoverGHCR finds GitHub owners for the target and their public GHCR
// images. GitHub has no anonymous package listing, so images are listed
// through the packages API when the token may read it, and otherwise found by
// asking GHCR for an image named after each of the owner's repositories.
func discoverGHCR(ctx context.Context, gh *githubClient, reg *ociClient, domains []string, brand string, named []string, opts Options) []*Namespace {
	cands := ociCandidates(named, brand, "GitHub owner")
	var out []*Namespace
	found, lookups := 0, 0
	for i, c := range cands {
		if found >= opts.MaxNamespaces || lookups >= opts.MaxLookups {
			capf(opts)("[DOCKER] GHCR: stopped after %d owner lookup(s); %d more candidate(s) not checked", lookups, len(cands)-i)
			break
		}
		if ctx.Err() != nil {
			break
		}
		lookups++
		prof, ok, err := gh.profile(ctx, c.name)
		if errors.Is(err, errGitHubLimit) {
			warnf("[DOCKER] GHCR: GitHub API rate limit reached after %d owner lookup(s); set a GitHub token in Settings to check more", lookups)
			break
		}
		if err != nil {
			warnf("[DOCKER] GHCR: %v", err)
			continue
		}
		if !ok {
			continue
		}
		found++
		owner := strings.ToLower(prof.Login)
		ns := &Namespace{Registry: RegGHCR, Name: owner, Confidence: c.conf, Evidence: []string{c.evidence},
			Profile: &Profile{Namespace: owner, Type: prof.Type, FullName: prof.Name, Company: prof.Company, Location: prof.Location, ProfileURL: prof.Blog}}
		if root := profileDomain(c.name, domains, prof.Blog, prof.Company, prof.Name, prof.Location, prof.Email); root != "" {
			ns.Confidence = ConfHigh
			ns.Evidence = appendUnique(ns.Evidence, "GitHub profile names "+root)
		}
		images, how := ghcrImages(ctx, gh, reg, owner, prof.Type == "Organization", opts.MaxRepos)
		ns.RepoCount = len(images)
		if len(images) == 0 {
			continue
		}
		for _, r := range images {
			ns.Repos = append(ns.Repos, RepoInfo{Repo: r})
			if root := namedDomain(r.Description, domains); root != "" && ns.Confidence != ConfHigh {
				ns.Confidence = ConfHigh
				ns.Evidence = appendUnique(ns.Evidence, fmt.Sprintf("image %s description names %s", r.Ref(), root))
			}
		}
		logf("[DOCKER] GHCR owner %s (%s, %s confidence): %d public image(s) (%s)", owner, prof.Type, ns.Confidence, len(images), how)
		out = append(out, ns)
	}
	return out
}

// ghcrImages lists an owner's public GHCR images and says how it found them.
func ghcrImages(ctx context.Context, gh *githubClient, reg *ociClient, owner string, isOrg bool, max int) ([]Repo, string) {
	pkgs, ok, err := gh.containerPackages(ctx, owner, isOrg)
	if err != nil && !errors.Is(err, errGitHubLimit) {
		warnf("[DOCKER] GHCR: packages of %s: %v", owner, err)
	}
	if ok {
		var out []Repo
		for _, p := range pkgs {
			name := strings.ToLower(p.Name)
			if p.Visibility != "public" || !imagePathRe.MatchString(owner+"/"+name) {
				continue
			}
			desc := ""
			if p.Repository != nil {
				desc = p.Repository.Description
			}
			out = append(out, Repo{Registry: RegGHCR, Namespace: owner, Name: name, Description: desc, LastUpdated: p.UpdatedAt})
			if len(out) >= max {
				break
			}
		}
		return out, "package list"
	}

	repos, err := gh.repos(ctx, owner, max)
	if err != nil {
		warnf("[DOCKER] GHCR: %v", err)
	}
	found := make([]bool, len(repos))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, r := range repos {
		name := strings.ToLower(r.Name)
		if !imagePathRe.MatchString(owner + "/" + name) {
			continue
		}
		wg.Add(1)
		go func(i int, path string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if _, ok, err := reg.pullToken(ctx, path); err == nil && ok {
				found[i] = true
			}
		}(i, owner+"/"+name)
	}
	wg.Wait()
	var out []Repo
	for i, r := range repos {
		if found[i] {
			out = append(out, Repo{Registry: RegGHCR, Namespace: owner, Name: strings.ToLower(r.Name), Description: r.Description, LastUpdated: r.PushedAt})
		}
	}
	return out, fmt.Sprintf("checked %d repo name(s)", len(repos))
}

// discoverQuay finds the target's Quay namespaces: operator-named, brand-name
// variants with public repositories, and search hits.
func discoverQuay(ctx context.Context, reg *ociClient, domains []string, brand string, named []string, opts Options) []*Namespace {
	cands := ociCandidates(named, brand, "Quay namespace")
	seen := map[string]int{}
	for i, c := range cands {
		seen[c.name] = i
	}
	if brand != "" {
		hits, err := reg.quaySearch(ctx, brand)
		if err != nil {
			warnf("[DOCKER] Quay search %q failed: %v", brand, err)
		}
		kept := 0
		for _, h := range hits {
			ns := strings.SplitN(h.Repo, "/", 2)[0]
			conf, ev := "", ""
			root := namedDomain(h.Description, domains)
			switch {
			case root != "":
				conf, ev = mentionConf(ns, brand), fmt.Sprintf("quay.io/%s description names %s", h.Repo, root)
			case searchNamespaceMatches(ns, brand):
				conf, ev = ConfLow, fmt.Sprintf("Quay search %q matched quay.io/%s", brand, h.Repo)
			default:
				continue
			}
			kept++
			if i, ok := seen[ns]; ok {
				if confRank(conf) > confRank(cands[i].conf) {
					cands[i].conf, cands[i].evidence = conf, ev
				}
				continue
			}
			seen[ns] = len(cands)
			cands = append(cands, nsCandidate{ns, conf, ev})
		}
		logf("[DOCKER] Quay search %q: %d result(s), %d kept", brand, len(hits), kept)
	}
	sort.SliceStable(cands, func(i, j int) bool { return confRank(cands[i].conf) > confRank(cands[j].conf) })

	var out []*Namespace
	found, lookups := 0, 0
	for i, c := range cands {
		if found >= opts.MaxNamespaces || lookups >= opts.MaxLookups {
			capf(opts)("[DOCKER] Quay: stopped after %d namespace lookup(s); %d more candidate(s) not checked", lookups, len(cands)-i)
			break
		}
		if ctx.Err() != nil {
			break
		}
		lookups++
		repos, err := reg.quayRepos(ctx, c.name, opts.MaxRepos)
		if err != nil {
			warnf("[DOCKER] Quay: %v", err)
			continue
		}
		if len(repos) == 0 {
			continue
		}
		found++
		ns := &Namespace{Registry: RegQuay, Name: c.name, Confidence: c.conf, Evidence: []string{c.evidence}, RepoCount: len(repos)}
		for _, r := range repos {
			ns.Repos = append(ns.Repos, RepoInfo{Repo: r})
			if root := namedDomain(r.Description, domains); root != "" && ns.Confidence != ConfHigh && mentionConf(c.name, brand) == ConfHigh {
				ns.Confidence = ConfHigh
				ns.Evidence = appendUnique(ns.Evidence, fmt.Sprintf("repo %s description names %s", r.Ref(), root))
			}
		}
		logf("[DOCKER] Quay namespace %s (%s confidence): %d public repo(s)", c.name, ns.Confidence, len(repos))
		out = append(out, ns)
	}
	return out
}

// readOCIHistory reads the build history of a GHCR or Quay repo's newest tags
// from the image config (no layer download) and flags risky steps.
func readOCIHistory(ctx context.Context, reg *ociClient, res *Result, ns *Namespace, repo *RepoInfo, opts Options) {
	path := ns.Name + "/" + repo.Name
	token, ok, err := reg.pullToken(ctx, path)
	if err != nil || !ok {
		if err == nil {
			err = fmt.Errorf("no public pull token")
		}
		warnf("[DOCKER] %s: %v", repo.Ref(), err)
		return
	}
	var tags []Tag
	switch reg.registry {
	case RegQuay:
		if tags, err = reg.quayTags(ctx, ns.Name, repo.Name, opts.MaxTags); err != nil {
			warnf("[DOCKER] %v", err)
			return
		}
		repo.TagCount = len(tags)
	default:
		all, err := reg.tagList(ctx, path, token)
		if err != nil {
			warnf("[DOCKER] %v", err)
			if len(all) == 0 {
				return
			}
		}
		repo.TagCount = len(all)
		// Release tags often share one image (latest, v1.2.0, 1.2): read
		// up to 4 candidates per wanted image to find distinct ones.
		for _, n := range pickOCITags(all, opts.MaxTags*4) {
			tags = append(tags, Tag{Name: n})
		}
	}

	seen := map[string]bool{}
	for _, tg := range tags {
		if ctx.Err() != nil || len(repo.Tags) >= opts.MaxTags {
			break
		}
		img, err := reg.image(ctx, path, tg.Name, token)
		if err != nil {
			warnf("[DOCKER] History of %s:%s failed: %v", repo.Ref(), tg.Name, err)
			continue
		}
		if img.Digest != "" && seen[img.Digest] {
			continue // same image under another tag
		}
		seen[img.Digest] = true
		tg.Digest = firstNonEmpty(img.Digest, tg.Digest)
		tg.FullSize = img.Size
		tg.LastUpdated = firstNonEmpty(tg.LastUpdated, img.Created)
		repo.Tags = append(repo.Tags, tg)
		triageSteps(res, ns, repo.Ref()+":"+tg.Name, tg.Digest, img.Steps)
	}
	// Newest first, so the layer scan takes Tags[0] as the newest image.
	sort.SliceStable(repo.Tags, func(i, j int) bool {
		return parseTime(repo.Tags[i].LastUpdated).After(parseTime(repo.Tags[j].LastUpdated))
	})
}

// pickOCITags chooses which tags of a registry tag list to read: "latest"
// first, then the most recent. GHCR lists tags in push order (checked live),
// so the newest are at the end. Signature and attestation tags are skipped.
func pickOCITags(all []string, max int) []string {
	var out []string
	has := map[string]bool{}
	for _, t := range all {
		if t == "latest" {
			out = append(out, t)
			has[t] = true
			break
		}
	}
	for i := len(all) - 1; i >= 0 && len(out) < max; i-- {
		if t := all[i]; !has[t] && !skipTag(t) {
			out = append(out, t)
			has[t] = true
		}
	}
	return out
}

// triageSteps flags risky build steps of one image. A step naming the
// target's domain raises the namespace to high confidence.
func triageSteps(res *Result, ns *Namespace, ref, digest string, steps []string) {
	for i, step := range steps {
		if root := namedDomain(step, res.domains); root != "" && ns.Confidence != ConfHigh {
			ns.Confidence = ConfHigh
			ns.Evidence = appendUnique(ns.Evidence, fmt.Sprintf("build step of %s names %s", ref, root))
		}
		for _, r := range TriageInstruction(step) {
			res.HistoryHits = append(res.HistoryHits, HistoryHit{
				Image: ref, Digest: digest, Step: i + 1, Rule: r.name,
				Severity: r.severity, Instruction: MaskInstruction(step),
			})
		}
	}
}
