package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/h0tak88r/AutoAR/internal/db"
	subdomainsmod "github.com/h0tak88r/AutoAR/internal/scanner/subdomains"
	urlsmod "github.com/h0tak88r/AutoAR/internal/scanner/urls"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// A search that an agent of a hunt asks for, with the engine's tool autoar_scan. Its own
// subfinder, crt.sh and the web archives answer nothing: the scope guard closes them, and that
// stays so. AutoAR asks them instead, as a scan on the Scans page, and sends nothing to the
// target. The names it finds are stored as those of every scan, and the hunt gets the ones it
// may test in the usual way (giveHosts).

const (
	huntScanKeep = 24 * time.Hour // how long a result answers for its domain
	huntScanMax  = 20             // for one hunt, of those that it started
	huntScanRows = 100            // one line each
	huntScanTold = 20             // domains that a refusal names
)

// huntScanKind is a scan that a hunt can ask for.
type huntScanKind struct {
	about string
	run   func(domain string, hostOnly bool) error
	also  []string // the scan types whose result holds the same
}

var huntScanKinds = map[string]huntScanKind{
	"subdomains": {"names from public sources", func(domain string, _ bool) error {
		_, err := subdomainsmod.EnumerateSubdomainsPassive(domain)
		return err
	}, []string{"domain_run", "recon"}},
	"urls": {"URLs from web archives", func(domain string, hostOnly bool) error {
		_, err := urlsmod.CollectArchivedURLs(domain, hostOnly)
		return err
	}, []string{"domain_run"}},
}

var huntScanMu sync.Mutex // one after the other looks for a scan and starts one

// scan starts the search that is asked for, or says how far it is and what it found.
func (b *huntRecordBook) scan(in huntRecordAsk) (gin.H, *huntError, error) {
	kind, ok := huntScanKinds[in.Kind]
	if !ok {
		return nil, huntRefuse(http.StatusBadRequest, "The type is subdomains or urls."), nil
	}
	domain, refused := huntRecordHost(in.Host)
	if refused != nil {
		return nil, refused, nil
	}
	at, err := b.scope("")
	if err != nil {
		return nil, nil, err
	}
	at.now(in.Scope)
	wide, ok := at.searches(in.Kind, domain)
	if !ok {
		return nil, at.notSearched(in.Kind, domain), nil
	}
	scan, err := lastHuntScan(in.Kind, domain, wide)
	if err != nil {
		return nil, nil, err
	}
	if scan == nil {
		p, _, refused := huntProgramNow(b.task.Platform, b.task.Handle)
		if refused != nil {
			return nil, refused, nil
		}
		at = b.scopeOf(p, "")
		at.now(in.Scope)
		if wide, ok = at.searches(in.Kind, domain); !ok {
			return nil, at.notSearched(in.Kind, domain), nil // the program took it out since
		}
		if scan, refused, err = b.startScan(in.Kind, kind, domain, wide); refused != nil || err != nil {
			return nil, refused, err
		}
	}
	return b.scanned(in, domain, wide, scan, at)
}

// now adds the scope of the hunt as the engine has it. What AutoAR gave it for the program, as
// the reason says, counts as long as the program lists it. What a person added counts unless the
// program excludes it.
func (s *huntRecordScope) now(scope []huntGrant) {
	s.opened = newHuntHosts(nil)
	for _, g := range scope {
		to, below := s.opened, g.Kind == "root_domain" || g.Kind == "domain"
		switch g.Reason {
		case huntGranted + ": *." + g.Value:
			to, below = s.given, true
		case huntGranted + ": " + g.Value, huntGranted + " (AutoAR)":
			to, below = s.given, false
		}
		to.add(g.Value)
		if below {
			to.add("*." + g.Value)
		}
	}
}

// searches reports whether the hunt can have domain searched, and whether that is a search of
// everything below it as well. A hunt that has one host gets the addresses of that host.
func (s *huntRecordScope) searches(kind, domain string) (wide, ok bool) {
	if domain == "" {
		return false, false
	}
	wide = s.given.below[domain] && s.p.verdict("*."+domain) == "in" || s.opened.below[domain] && s.p.verdict("*."+domain) != "out"
	if kind == "subdomains" {
		return wide, wide && utils.RootDomain(domain) == domain
	}
	return wide, wide || s.has(domain)
}

// notSearched says what the hunt can ask for instead of domain.
func (s *huntRecordScope) notSearched(kind, domain string) *huntError {
	can := func(kind string) (out []string) {
		all := map[string]bool{}
		for _, hosts := range []*huntHosts{s.given, s.opened} {
			maps.Copy(all, hosts.below)
			maps.Copy(all, hosts.names)
		}
		for _, d := range slices.Sorted(maps.Keys(all)) {
			if _, ok := s.searches(kind, d); ok {
				if len(out) == huntScanTold {
					return append(out, "and more")
				}
				out = append(out, d)
			}
		}
		return out
	}
	why := "Name a domain or a host of this hunt."
	switch {
	case domain != "" && kind == "subdomains":
		why = "AutoAR searches names only below a whole domain: example.com when *.example.com is in the scope of this hunt, or when the operator opened example.com for it as a root domain."
	case domain != "":
		why = domain + " is not in the scope of this hunt."
	}
	if may := can(kind); len(may) > 0 {
		why += " With type=" + kind + " this hunt can ask for: " + strings.Join(may, ", ") + "."
	} else if urls := can("urls"); len(urls) > 0 {
		why += " This hunt has none. With type=urls it can ask for: " + strings.Join(urls, ", ") + "."
	} else {
		why += " There is nothing that this hunt can ask for."
	}
	return huntRefuse(http.StatusBadRequest, "%s", why)
}

// lastHuntScan is the scan that answers for domain: one that a hunt asked for in the last 24
// hours, whatever came of it, or a full one that worked. A search of the one host does not
// answer for everything below it (wide).
func lastHuntScan(kind, domain string, wide bool) (*db.ScanRecord, error) {
	scans, err := db.ScansOfTarget(domain, time.Now().Add(-huntScanKeep).Unix())
	if err != nil {
		return nil, err
	}
	private, err := db.PrivateScanIDs()
	if err != nil {
		return nil, err
	}
	for _, s := range scans {
		switch {
		case private[s.ScanID], wide && commandFlag(s.Command, "host"):
		case s.ScanType == kind && (commandFlag(s.Command, "passive") || s.Status == "completed" || mcpActiveScanStatuses[s.Status]),
			s.Status == "completed" && slices.Contains(huntScanKinds[kind].also, s.ScanType):
			return &s, nil
		}
	}
	return nil, nil
}

func (b *huntRecordBook) startScan(name string, kind huntScanKind, domain string, wide bool) (*db.ScanRecord, *huntError, error) {
	huntScanMu.Lock()
	defer huntScanMu.Unlock()
	if scan, err := lastHuntScan(name, domain, wide); scan != nil || err != nil {
		return scan, nil, err // another agent was faster
	}
	of := fmt.Sprintf("hunt=%d", b.task.TaskID)
	switch n, err := db.CountScansWithOption(of, b.task.CreatedAt-60); {
	case err != nil:
		return nil, nil, err
	case n >= huntScanMax:
		return nil, huntRefuse(http.StatusTooManyRequests, "This hunt has asked for %d searches already, more it does not get.", huntScanMax), nil
	}
	id := uuid.NewString()
	recordScanInitiator(id, b.task.StartedBy)
	recordScanName(id, fmt.Sprintf("Hunt %d on %s: %s", b.task.TaskID, b.id.Handle, kind.about))
	startHuntScan(id, name, domain, inprocessCommand(name, domain, "passive=true", boolOpt("host", !wide), of))
	for range 100 { // its row says to the next one that it is there
		if scan, err := db.GetScan(id); err == nil && scan != nil {
			return scan, nil, nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return nil, nil, errors.New("the scan was not recorded")
}

// startHuntScan runs a search as scanID: a new scan, or one a restart starts again.
func startHuntScan(scanID, kind, domain, command string) {
	hostOnly := commandFlag(command, "host")
	go RunScanInProcessWithCommand(scanID, kind, domain, command, func() error { return huntScanKinds[kind].run(domain, hostOnly) })
}

// scanned is how far a scan is, and when it has ended what the hunt may test of what it found.
func (b *huntRecordBook) scanned(in huntRecordAsk, domain string, wide bool, scan *db.ScanRecord, at *huntRecordScope) (gin.H, *huntError, error) {
	about := gin.H{"scan": scan.ScanID, "state": scan.Status, "started": scan.StartedAt.UTC().Format("2006-01-02 15:04 MST")}
	if !mcpFinishedScanStatuses[scan.Status] {
		about["next"] = "It goes on by itself and can take ten minutes and more. Go on with other work, and ask again with the same arguments."
		return about, nil, nil
	}
	name, rows, outside := "names", []string{}, 0
	if in.Kind == "urls" {
		name = "urls"
		content, _, err := loadFileContentMax(scan.ScanID, "urls.json", 100<<20)
		if err != nil && scan.Status == "completed" {
			return nil, nil, err
		}
		var list struct {
			Items []string `json:"items"`
		}
		_ = json.Unmarshal(content, &list) // a scan without a result writes another form
		seen := map[string]bool{}
		for _, line := range list.Items {
			r, ok := db.NewAssetRoute(line, "", nil)
			if !ok || seen[r.URL] || archiveJunk(r.Path) || !wide && r.Host != domain {
				continue
			}
			if seen[r.URL] = true; !at.has(r.Host) {
				outside++
			} else if huntRecordWords(in.Text, r.URL) {
				rows = append(rows, r.URL)
			}
		}
	} else {
		known, since := 0, scan.StartedAt.Unix()-60
		if err := db.HostsUnder([]string{domain}, func(h db.KnownHost) {
			switch in := at.has(h.Subdomain); {
			case in:
				if known++; h.FoundAt >= since {
					rows = append(rows, h.Subdomain)
				}
			case h.FoundAt >= since:
				outside++
			}
		}); err != nil {
			return nil, nil, err
		}
		rows = slices.DeleteFunc(rows, func(host string) bool { return !huntRecordWords(in.Text, host) })
		about["names_known"] = known
	}
	slices.Sort(rows)
	from := min(in.Offset, len(rows))
	part := rows[from:min(from+huntScanRows, len(rows))]
	for i, line := range part {
		part[i] = b.line(line, 500)
	}
	for k, v := range huntRecordPage(name, part, len(part), from, len(rows)) {
		about[k] = v
	}
	about["out_of_scope"] = outside
	return about, nil, nil
}
