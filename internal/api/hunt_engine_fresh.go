package api

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/bbcatalog"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// A hunt goes by the scope its program has today: a host that left the scope since
// the last sync must not get a single request.

const (
	huntScopeFresh = 30 * time.Minute   // read this recently: not read again
	huntScopeOld   = 7 * 24 * time.Hour // older than this and unreadable: no hunt
)

// huntScopeWait is how long a hunt waits for the platform. Tests shorten it.
var huntScopeWait = 20 * time.Second

// huntProgramNow is huntProgramRead for a program that takes reports, which its
// platform may have just told.
func huntProgramNow(platform, handle string) (*huntProgram, string, *huntError) {
	p, note, herr := huntProgramRead(platform, handle)
	if herr == nil && p.Inactive != "" {
		return nil, "", huntRefuse(http.StatusConflict, "%s is %s right now, so it cannot be hunted.", p.Name, p.Inactive)
	}
	return p, note, herr
}

// huntProgramRead reads the program for a new hunt, its scope from the platform
// first when AutoAR can. note says how old the scope is when it could not.
func huntProgramRead(platform, handle string) (p *huntProgram, note string, herr *huntError) {
	if p, herr = huntProgramFor(platform, handle); herr != nil || p.source == "" {
		return p, "", herr // added by hand: the scope is the operator's word
	}
	name, age := platformName(p.source), time.Since(p.readAt)
	if !bbcatalog.CanRefresh(p.source) {
		if !p.readAt.IsZero() && age > huntScopeOld {
			note = fmt.Sprintf("The scope of %s was last read from %s on %s, and AutoAR cannot read it again by itself.", p.Name, name, huntDate(p.readAt))
		}
		return p, note, nil
	}
	if age < huntScopeFresh && p.Inactive == "" { // a paused one may be open by now
		return p, "", nil
	}
	err := readHuntScope(p.source, p.id.Handle)
	programPauseStatesInvalidate() // the platform has just told that too
	if err == nil {
		p, herr = huntProgramFor(platform, handle)
		return p, "", herr
	}
	log.Printf("[hunt-engine] read the scope of %s now: %v", p.label(), err)
	if errors.Is(err, bbcatalog.ErrPaused) {
		p.Inactive = "paused"
		return p, "", nil
	}
	if errors.Is(err, bbcatalog.ErrNotVisible) {
		return nil, "", huntRefuse(http.StatusConflict, "%s says that %s is not there, or not visible to any of your accounts, so it cannot be hunted.", name, p.Name)
	}
	if !p.readAt.IsZero() && age < huntScopeOld {
		return p, fmt.Sprintf("The scope of %s could not be read from %s just now. The hunt goes by the one read on %s, %s ago.", p.Name, name, huntDate(p.readAt), huntAge(age)), nil
	}
	stored := "AutoAR has not read it before"
	if !p.readAt.IsZero() {
		stored = "the stored one is from " + huntDate(p.readAt)
	}
	account := strings.Join(p.seenBy, ", ")
	if ae := (*bbcatalog.AccountError)(nil); errors.As(err, &ae) {
		account = ae.Account
	}
	todo := "Try again later, or renew the"
	switch {
	case errors.Is(err, bbcatalog.ErrNoAccount):
		todo, account = "Add a", ""
	case errors.Is(err, bbcatalog.ErrToken):
		todo = "Renew the"
	}
	if account != "" {
		account = " \"" + account + "\""
	}
	return nil, "", huntRefuse(http.StatusConflict, "The scope of %s could not be read from %s, and %s, so nothing was started. %s %s account%s in Settings.",
		p.Name, name, stored, todo, name, account)
}

// huntProgramFor is loadHuntProgram with the refusals in words.
func huntProgramFor(platform, handle string) (*huntProgram, *huntError) {
	p, err := loadHuntProgram(platform, handle)
	if errors.Is(err, errHuntNoProgram) {
		return nil, huntRefuse(http.StatusNotFound, "AutoAR does not know the program %s %s.", clipRunes(platform, 40), clipRunes(handle, 130))
	}
	if err != nil {
		log.Printf("[hunt-engine] read scope of %s %s: %v", platform, handle, err)
		return nil, huntRefuse(http.StatusInternalServerError, "The program's scope could not be read, so nothing was started.")
	}
	return p, nil
}

// readHuntScope reads and stores the program's scope, and waits for that at most
// huntScopeWait. A read that takes longer is stored too, for the next hunt.
func readHuntScope(code, handle string) error {
	done := make(chan error, 1)
	utils.SafeGo("hunt-engine:scope", func() { done <- bbcatalog.RefreshProgram(code, handle) })
	select {
	case err := <-done:
		return err
	case <-time.After(huntScopeWait):
		return fmt.Errorf("no answer within %s", huntScopeWait)
	}
}

// platformName is a platform as people write it.
func platformName(code string) string {
	for _, p := range platforms {
		if p.ID == code {
			return p.Name
		}
	}
	return code
}

func huntDate(t time.Time) string { return t.UTC().Format("2 January 2006") }

func huntAge(d time.Duration) string {
	n, unit := int(d.Hours()), "hour"
	if n >= 48 {
		n, unit = n/24, "day"
	}
	if n = max(n, 1); n > 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", n, unit)
}
