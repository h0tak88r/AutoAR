package api

import (
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// recordPrograms puts findings and tests that agents send under a name AutoAR does not know
// where the hunts look: under the one stored program that has the host in its scope. It serves
// one call and remembers what it read.
type recordPrograms struct {
	known  map[string]bool
	hosts  map[string]*huntProgram // nil when none or several have the host
	loaded []*huntProgram
}

// file returns the platform and the program to store, and a sentence when they are others than
// the call named.
func (r *recordPrograms) file(platform, program, host string) (string, string, string) {
	if program == "" || r.knows(platform, program) {
		return platform, program, ""
	}
	p := r.withHost(db.NormalizeTarget(host))
	if p == nil {
		return platform, program, ""
	}
	at := firstNonEmptyStr(p.id.own(), p.id.Platform)
	return at, p.id.Handle, fmt.Sprintf("AutoAR knows no program %q, so this is filed under %s %s, the only one with this host in its scope.", clipRunes(program, 80), at, p.id.Handle)
}

// knows goes by the name alone: agents often leave the platform out or name another one.
func (r *recordPrograms) knows(platform, program string) bool {
	key := strings.ToLower(platform + "|" + program)
	if known, ok := r.known[key]; ok {
		return known
	}
	rows, err := db.CatalogProgramsNamed(program)
	known := err != nil || len(rows) > 0 || slices.ContainsFunc(huntProgramList(), func(p ProgramSummary) bool {
		return strings.EqualFold(p.Handle, program) || strings.EqualFold(p.Name, program)
	})
	if !known {
		p, err := r.load(platform, program) // some are in the scope tables only
		known = err != nil || p != nil
	}
	if r.known == nil {
		r.known = map[string]bool{}
	}
	r.known[key] = known
	return known
}

// withHost is the only stored program that has host in its scope.
func (r *recordPrograms) withHost(host string) *huntProgram {
	if p, ok := r.hosts[host]; ok || !huntOneOwner(host) {
		return p
	}
	matches, err := catalogByDomain(host, 20)
	rows, err2 := db.ProgramScopeAssetsCoveringHost(host)
	var with []*huntProgram
	look := func(platform, handle string) {
		p, err3 := r.load(platform, handle)
		if err = errors.Join(err, err3); p != nil && p.verdict(host) == "in" && !slices.Contains(with, p) {
			with = append(with, p)
		}
	}
	for _, m := range matches {
		if m.MatchKind != db.CatalogMatchRelated {
			look(catalogPlatform(m.Source, m.Handle, m.URL))
		}
	}
	for _, a := range rows {
		look(a.Platform, a.Handle)
	}
	var only *huntProgram
	if err = errors.Join(err, err2); err != nil {
		log.Printf("[programs] which programs have %s in scope: %v", host, err)
	} else if len(with) == 1 {
		only = with[0]
	}
	if r.hosts == nil {
		r.hosts = map[string]*huntProgram{}
	}
	r.hosts[host] = only
	return only
}

// load reads a program once, whatever name of its platform is asked for. nil is one that is not there.
func (r *recordPrograms) load(platform, handle string) (*huntProgram, error) {
	if i := slices.IndexFunc(r.loaded, func(p *huntProgram) bool { return p.id.is(platform, handle) }); i >= 0 {
		return r.loaded[i], nil
	}
	p, err := loadHuntProgram(platform, handle)
	if errors.Is(err, errHuntNoProgram) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	r.loaded = append(r.loaded, p)
	return p, nil
}
