package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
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
	huntScanMax  = 5              // for one hunt
	huntScanRows = 100            // one line each
)

// huntScanKind is a scan that a hunt can ask for.
type huntScanKind struct {
	about string
	run   func(domain string) error
	also  []string // the scan types whose result holds the same
}

var huntScanKinds = map[string]huntScanKind{
	"subdomains": {"names from public sources", func(domain string) error {
		_, err := subdomainsmod.EnumerateSubdomainsPassive(domain)
		return err
	}, []string{"domain_run", "recon"}},
	"urls": {"URLs from web archives", func(domain string) error {
		_, err := urlsmod.CollectArchivedURLs(domain)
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
	notWhole := huntRefuse(http.StatusBadRequest, "AutoAR searches only a whole domain that this hunt has with a wildcard: example.com when *.example.com is in its scope.")
	if domain == "" || utils.RootDomain(domain) != domain || !at.whole(domain) {
		return nil, notWhole, nil
	}
	scan, err := lastHuntScan(in.Kind, domain)
	if err != nil {
		return nil, nil, err
	}
	if scan == nil {
		p, _, refused := huntProgramNow(b.task.Platform, b.task.Handle)
		if refused != nil {
			return nil, refused, nil
		}
		if at = b.scopeOf(p, ""); !at.whole(domain) {
			return nil, notWhole, nil // the program took it out since
		}
		if scan, refused, err = b.startScan(in.Kind, kind, domain); refused != nil || err != nil {
			return nil, refused, err
		}
	}
	return b.scanned(in, domain, scan, at)
}

// whole reports whether the hunt has everything below domain, and the program still has it in scope.
func (s *huntRecordScope) whole(domain string) bool {
	return s.given.below[domain] && s.p.verdict("*."+domain) == "in"
}

// lastHuntScan is the scan that answers for domain: one that a hunt asked for in the last 24
// hours, whatever came of it, or a full one that worked.
func lastHuntScan(kind, domain string) (*db.ScanRecord, error) {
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
		case private[s.ScanID]:
		case s.ScanType == kind && (commandFlag(s.Command, "passive") || s.Status == "completed" || mcpActiveScanStatuses[s.Status]),
			s.Status == "completed" && slices.Contains(huntScanKinds[kind].also, s.ScanType):
			return &s, nil
		}
	}
	return nil, nil
}

func (b *huntRecordBook) startScan(name string, kind huntScanKind, domain string) (*db.ScanRecord, *huntError, error) {
	huntScanMu.Lock()
	defer huntScanMu.Unlock()
	if scan, err := lastHuntScan(name, domain); scan != nil || err != nil {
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
	startHuntScan(id, name, domain, inprocessCommand(name, domain, "passive=true", of))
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
	go RunScanInProcessWithCommand(scanID, kind, domain, command, func() error { return huntScanKinds[kind].run(domain) })
}

// scanned is how far a scan is, and when it has ended what the hunt may test of what it found.
func (b *huntRecordBook) scanned(in huntRecordAsk, domain string, scan *db.ScanRecord, at *huntRecordScope) (gin.H, *huntError, error) {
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
			if !ok || seen[r.URL] || archiveJunk(r.Path) {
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
