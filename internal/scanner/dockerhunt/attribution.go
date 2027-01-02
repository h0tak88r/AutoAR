package dockerhunt

import (
	"regexp"
	"slices"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/utils"
	"golang.org/x/net/publicsuffix"
)

// Confidence that a Docker Hub namespace belongs to the target.
const (
	ConfHigh   = "high"   // the namespace profile names the target's domain, its images do and it has the company name, or the operator named it
	ConfMedium = "medium" // the namespace is the company name or a common variant of it
	ConfLow    = "low"    // only a keyword search hit, or a repo of somebody else that mentions the domain
)

// namespaceSuffixes are the endings companies add when their plain name is
// taken on Docker Hub ("acme" -> "acmeco", "acmehq").
var namespaceSuffixes = []string{"", "co", "inc", "hq", "io", "app", "dev", "labs", "tech", "corp", "official", "team", "eng", "cloud", "ops", "docker"}

var nsValidRe = regexp.MustCompile(`^[a-z0-9]{2,30}$`)

// BrandLabel is the registrable label of a domain without its public suffix:
// "app.acme-corp.co.uk" -> "acme-corp".
func BrandLabel(target string) string {
	host := utils.HostOf(target)
	if host == "" {
		return ""
	}
	etld1, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		etld1 = host
	}
	suffix, _ := publicsuffix.PublicSuffix(etld1)
	label := strings.TrimSuffix(etld1, "."+suffix)
	if i := strings.LastIndex(label, "."); i >= 0 {
		label = label[i+1:]
	}
	return label
}

// NamespaceCandidates lists Docker Hub namespaces worth checking for a brand
// label. Docker IDs are lowercase letters and digits, so separators are
// dropped ("acme-corp" -> "acmecorp").
func NamespaceCandidates(label string) []string {
	base := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		return -1
	}, strings.ToLower(label))
	if base == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if nsValidRe.MatchString(s) && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, suf := range namespaceSuffixes {
		add(base + suf)
	}
	return out
}

// ProfileNamesTarget reports whether a namespace profile field (company,
// profile URL, full name, location) points at the target's domain.
func ProfileNamesTarget(rootDomain string, fields ...string) bool {
	rootDomain = strings.ToLower(strings.TrimSpace(rootDomain))
	if rootDomain == "" {
		return false
	}
	for _, f := range fields {
		f = strings.ToLower(f)
		if f == "" {
			continue
		}
		if h := utils.HostOf(f); h == rootDomain || strings.HasSuffix(h, "."+rootDomain) {
			return true
		}
		if strings.Contains(f, "@"+rootDomain) || strings.Contains(f, "://"+rootDomain) || strings.Contains(f, "."+rootDomain) || f == rootDomain {
			return true
		}
	}
	return false
}

// SharedHosting are services where others have a page, an app or an account. Their own
// images and hosts are not that company's, and a link to one says nothing about whose
// something is.
var SharedHosting = map[string]bool{
	"github.com": true, "gitlab.com": true, "bitbucket.org": true, "docker.com": true, "quay.io": true, "npmjs.com": true, "pypi.org": true,
	"apple.com": true, "google.com": true, "microsoft.com": true, "amazonaws.com": true, "cloudfront.net": true, "windows.net": true,
	"facebook.com": true, "linkedin.com": true, "twitter.com": true, "x.com": true, "youtube.com": true, "instagram.com": true, "t.me": true,
	"notion.site": true, "atlassian.net": true, "zendesk.com": true, "salesforce.com": true, "hackerone.com": true, "bugcrowd.com": true,
}

// namedDomain is the domain of the target that text names, "" for none.
func namedDomain(text string, domains []string) string {
	i := slices.IndexFunc(domains, func(d string) bool { return !SharedHosting[d] && MentionsDomain(text, d) })
	if i < 0 {
		return ""
	}
	return domains[i]
}

// profileDomain is the domain of the target that the profile of namespace ns points at, ""
// for none. To github.com anybody's profile does: there the name has to fit too.
func profileDomain(ns string, domains []string, fields ...string) string {
	i := slices.IndexFunc(domains, func(d string) bool {
		return ProfileNamesTarget(d, fields...) && (!SharedHosting[d] || mentionConf(ns, BrandLabel(d)) == ConfHigh)
	})
	if i < 0 {
		return ""
	}
	return domains[i]
}

// MentionsDomain reports whether text (a build step, a label value) names the
// target domain, one of its subdomains, or an address at it. "acme.com" does
// not match inside "notacme.com" or "acme.com.evil.net".
func MentionsDomain(text, rootDomain string) bool {
	rootDomain = strings.ToLower(strings.TrimSpace(rootDomain))
	if rootDomain == "" {
		return false
	}
	t := strings.ToLower(text)
	for from := 0; from < len(t); {
		j := strings.Index(t[from:], rootDomain)
		if j < 0 {
			return false
		}
		i := from + j
		end := i + len(rootDomain)
		beforeOK := i == 0 || !isLabelChar(t[i-1])
		afterOK := end == len(t) || !isHostChar(t[end]) ||
			(t[end] == '.' && (end+1 == len(t) || !isHostChar(t[end+1])))
		if beforeOK && afterOK {
			return true
		}
		from = i + 1
	}
	return false
}

func isLabelChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
}

func isHostChar(c byte) bool { return isLabelChar(c) || c == '.' }

// mentionConf rates a namespace with a repo whose description names the target's domain.
// Anybody can write about a company ("inspired by https://example.com"): it only counts
// for a namespace that has the company's name too.
func mentionConf(ns, brand string) string {
	if slices.Contains(NamespaceCandidates(brand), strings.ToLower(ns)) || searchNamespaceMatches(ns, brand) {
		return ConfHigh
	}
	return ConfLow
}

// searchNamespaceMatches: a search hit's namespace is kept (as a low-confidence
// lead) only when it contains the brand label. Labels shorter than 4
// characters match too much to be useful.
func searchNamespaceMatches(ns, brand string) bool {
	b := strings.ToLower(strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			return r
		}
		return -1
	}, brand))
	if len(b) < 4 {
		return false
	}
	return strings.Contains(strings.ToLower(ns), b)
}
