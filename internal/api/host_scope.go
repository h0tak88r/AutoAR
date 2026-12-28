package api

// Is a host in scope, and for which program? Asked before a scan, a request or a
// test account goes there.

import (
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/triage"
)

// triageScopeFor maps the catalog's program match for a host (exact host or
// covering wildcard; out-of-scope entries win) to a scope verdict, including
// programs the watcher has seen paused or closed.
func triageScopeFor(host string) triage.Scope {
	if w := workingForNode.Load(); w != nil {
		return w.scopeFor(host)
	}
	if sc, ok := inventoryScopeFor(host); ok {
		return sc
	}
	programs := raceProgramsForHost(host)
	if len(programs) == 0 {
		return triage.Scope{Status: "unknown"}
	}
	p := programs[0]
	label := strings.TrimSpace(p.Source + " " + p.Handle)
	if !p.InScope {
		return triage.Scope{Status: "out", Program: label}
	}
	if st := catalogProgramInactive(programPauseStates(), p); st != "" {
		return triage.Scope{Status: "paused", Program: label + " (" + st + ")"}
	}
	return triage.Scope{Status: "in", Program: label}
}

// inventoryScopeFor answers from the synced scope inventory (the platforms'
// own scope for the operator's programs, and imported programs) before the
// public catalog, which drops or flattens private wildcards. Per program an
// out-of-scope entry wins; across programs an in-scope one does. An imported
// program on a known platform is the same program as its synced copy
// ("manual acme" from HackerOne is "h1 acme"): the import usually adds the
// policy's exclusions, so the two are judged together. What the platform has
// removed is not in scope any more, whatever the copy says.
func inventoryScopeFor(host string) (triage.Scope, bool) {
	rows, err := db.ProgramScopeAssetsCoveringHost(host)
	if err != nil || len(rows) == 0 {
		return triage.Scope{}, false
	}
	type verdict struct {
		label string
		in    bool
		key   string
	}
	var importedOn map[string]string // imported handle -> platform code
	var order []string
	byProgram := map[string]*verdict{}
	for _, r := range rows {
		platform := r.Platform
		// "manual:h1" is a hand-added or imported program's catalog copy,
		// mirrored into the inventory at startup: the same program as "h1".
		if code, ok := strings.CutPrefix(platform, importedPlatform+":"); ok && code != "" {
			platform = code
		} else if platform == importedPlatform {
			if importedOn == nil {
				importedOn = map[string]string{}
				for _, p := range loadImportedPrograms() {
					importedOn[p.Handle] = importedCatalogPlatform(p.Platform)
				}
			}
			if code := importedOn[strings.ToLower(r.Handle)]; code != "" {
				platform = code
			}
		}
		if platform != r.Platform && r.InScope {
			at := r
			at.Asset, at.AssetType = host, "url" // the host, when it is a wildcard that covers it
			if removed, err := removedScopeOf(platform, r.Handle); err != nil || removed.covers(at) {
				continue
			}
		}
		k := strings.ToLower(platform + "|" + r.Handle)
		v := byProgram[k]
		if v == nil {
			v = &verdict{label: platform + " " + r.Handle, in: true, key: k}
			byProgram[k] = v
			order = append(order, k)
		}
		if !r.InScope {
			v.in = false
		}
	}
	if len(order) == 0 {
		return triage.Scope{Status: "unknown"}, true
	}
	var paused *verdict
	for _, k := range order {
		v := byProgram[k]
		if !v.in {
			continue
		}
		switch programPauseStates()[v.key] {
		case "paused", "closed":
			if paused == nil {
				paused = v
			}
			continue
		}
		return triage.Scope{Status: "in", Program: v.label}, true
	}
	if paused != nil {
		return triage.Scope{Status: "paused", Program: paused.label + " (" + programPauseStates()[paused.key] + ")"}, true
	}
	return triage.Scope{Status: "out", Program: byProgram[order[0]].label}, true
}

// removedScope is what a platform had in a program and no longer lists. A copy of the
// program that was made by hand does not bring it back.
type removedScope struct {
	at     map[string]int64 // asset key → when that was noticed
	listed bool             // the platform still lists the program
}

func removedScopeOf(platform, handle string) (r removedScope, err error) {
	r.at, r.listed, err = db.RemovedProgramAssets(platform, handle)
	return r, err
}

// gone tells whether the platform removed an asset that a copy of that date has. While
// the platform lists the program the date does not matter: one more host added to a copy
// does not make its others new. A program that left altogether may have been added again.
func (r removedScope) gone(key string, copied int64) bool {
	at, ok := r.at[key]
	return ok && (r.listed || copied <= at)
}

// covers tells an in-scope entry of a copy that is gone, itself or with a wildcard over it.
func (r removedScope) covers(a db.ProgramScopeAsset) bool {
	if !a.InScope || !strings.HasPrefix(a.Platform, importedPlatform) {
		return false
	}
	if r.gone(db.ProgramScopeAssetKey(a), a.LastSeenAt) {
		return true
	}
	parent, _, _, _ := huntAssetHost(a.Asset)
	for more := true; more; {
		if _, parent, more = strings.Cut(parent, "."); more && r.gone("*."+parent, a.LastSeenAt) {
			return true
		}
	}
	return false
}
