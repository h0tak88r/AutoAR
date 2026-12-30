package api

// The exchanges sync every hour behind everybody's back. When one stops, the
// balance on the Money page just gets old, so Discord hears about it: once when
// the second try, an hour later, fails too, and once when it is over.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const (
	moneySyncFailingKey = "money_sync_failing"
	// The scheduler tries again every hour; one bad moment is no news.
	moneySyncWarnAfter = 50 * time.Minute
)

// moneySyncFailure is a source that does not sync at the moment.
type moneySyncFailure struct {
	Since int64  `json:"since"`          // when the first try failed
	Told  bool   `json:"told,omitempty"` // Discord knows
	Why   string `json:"why,omitempty"`  // for the Money page
}

// moneySyncTell posts a card to the channel for money. Tests replace it.
var moneySyncTell = func(card utils.DiscordCard) error {
	return utils.SendDiscord(context.Background(), "money_sync", card)
}

func moneyLoadSyncFailures() map[string]moneySyncFailure {
	all := map[string]moneySyncFailure{}
	if raw, _ := db.GetSetting(moneySyncFailingKey); raw != "" {
		if err := json.Unmarshal([]byte(raw), &all); err != nil {
			log.Printf("[money] %s is not readable: %v", moneySyncFailingKey, err)
		}
	}
	return all
}

func moneySaveSyncFailures(all map[string]moneySyncFailure) {
	raw, err := json.Marshal(all)
	if err == nil {
		err = db.SetSetting(moneySyncFailingKey, string(raw))
	}
	if err != nil {
		log.Printf("[money] %s not saved: %v", moneySyncFailingKey, err)
	}
}

// moneySyncFailed notes that the scheduler could not sync a source, and warns
// when that goes on. A warning that did not arrive is tried again with the sync.
func moneySyncFailed(source string, why error, now time.Time) {
	log.Printf("[money] auto-sync %s failed: %v", strings.ToLower(source), why)
	all := moneyLoadSyncFailures()
	f, failing := all[source]
	was := f
	f.Why = moneySyncWhy(source, why, func(s string) string { return strings.ReplaceAll(s, "`", "") })
	defer func() {
		if f != was {
			all[source] = f
			moneySaveSyncFailures(all)
		}
	}()
	switch {
	case !failing:
		f.Since = now.Unix()
	case !f.Told && now.Sub(time.Unix(f.Since, 0)) >= moneySyncWarnAfter:
		card := utils.DiscordCard{
			Title: source + " does not sync", URL: "/money", Level: "warn",
			Text: moneySyncWhy(source, why, utils.DiscordEscape) + "\nThe balance on the Money page stays as it was. AutoAR tries again every hour.",
		}
		if accts, _ := loadMoneyJSON[MoneyAccount](moneyAccountsKey); moneyFindAccount(accts, source) >= 0 {
			if at, err := time.Parse(time.RFC3339, strings.TrimSpace(accts[moneyFindAccount(accts, source)].LastSync)); err == nil {
				card.Fields = []utils.DiscordField{{Name: "Last sync", Value: fmt.Sprintf("<t:%d:R>", at.Unix())}}
			}
		}
		if err := moneySyncTell(card); err != nil {
			log.Printf("[money] the warning about %s was not sent: %v", source, err)
			return
		}
		f.Told = true
	}
}

// moneySyncWorks ends what moneySyncFailed began. It does not matter who synced:
// the button and the relay count too.
func moneySyncWorks(source string) {
	all := moneyLoadSyncFailures()
	f, failing := all[source]
	if !failing {
		return
	}
	if f.Told {
		if err := moneySyncTell(utils.DiscordCard{Title: source + " is up to date again", URL: "/money", Level: "ok"}); err != nil {
			log.Printf("[money] the all-clear about %s was not sent: %v", source, err)
		}
	}
	delete(all, source)
	moneySaveSyncFailures(all)
}

// moneySyncState says how an account gets its figures, for the Money page and
// the overview over MCP.
type moneySyncState struct {
	Account      string `json:"account"`
	Mode         string `json:"mode"`                    // "auto": AutoAR asks the platform by itself; "manual": somebody brings them
	Ready        bool   `json:"ready"`                   // auto: its key or login is set
	LastSync     string `json:"last_sync,omitempty"`     // RFC 3339
	Late         bool   `json:"late,omitempty"`          // auto: syncs were missed; manual: a new statement is due
	FailingSince string `json:"failing_since,omitempty"` // RFC 3339
	Why          string `json:"why,omitempty"`
	Through      string `json:"through,omitempty"` // manual: the last day the statement covers
}

// moneySyncLateAfter leaves the scheduler a tick or two after the cooldown.
func moneySyncLateAfter(account string) time.Duration {
	return moneySyncCooldown(account) + 3*moneySyncTick
}

// moneySyncStates lists the accounts and the sources that are set up but have not
// brought anything yet.
func moneySyncStates(accts []MoneyAccount, now time.Time) []moneySyncState {
	h1User, h1Token := moneyH1Credentials()
	auto := []struct {
		name  string
		ready bool
	}{
		{"Binance", moneyEnvSet("BINANCE_API_KEY", "BINANCE_API_SECRET")},
		{"Bybit", moneyEnvSet("BYBIT_API_KEY", "BYBIT_API_SECRET")},
		{"HackerOne", h1User != "" && h1Token != ""},
		{moneyYWHAccountName, len(accounts.For("ywh")) > 0},
	}
	failing := moneyLoadSyncFailures()
	out := []moneySyncState{}
	isAuto := map[string]bool{}
	for _, src := range auto {
		isAuto[strings.ToLower(src.name)] = true
		i := moneyFindAccount(accts, src.name)
		if i < 0 && !src.ready {
			continue
		}
		st := moneySyncState{Account: src.name, Mode: "auto", Ready: src.ready}
		if i >= 0 {
			st.LastSync = accts[i].LastSync
			at, err := time.Parse(time.RFC3339, strings.TrimSpace(st.LastSync))
			st.Late = src.ready && (err != nil || now.Sub(at) > moneySyncLateAfter(src.name))
		}
		if f, bad := failing[src.name]; bad && src.ready {
			st.FailingSince, st.Why = time.Unix(f.Since, 0).UTC().Format(time.RFC3339), f.Why
		}
		out = append(out, st)
	}
	for _, a := range accts {
		if isAuto[strings.ToLower(strings.TrimSpace(a.Name))] {
			continue
		}
		st := moneySyncState{Account: a.Name, Mode: "manual", LastSync: a.LastSync}
		if strings.EqualFold(strings.TrimSpace(a.Name), moneyQNBAccountName) {
			qnb := moneyQNBStatus(now)
			st.Late, _ = qnb["due"].(bool)
			st.Through, _ = qnb["statement_through"].(string)
		}
		out = append(out, st)
	}
	return out
}

func moneyEnvSet(names ...string) bool {
	return !slices.ContainsFunc(names, func(n string) bool { return strings.TrimSpace(os.Getenv(n)) == "" })
}

var (
	moneyHTTPStatusRE = regexp.MustCompile(` http ([0-9]{3}): `)
	moneyBybitSaysRE  = regexp.MustCompile(` api -?[0-9]+: (.+)$`)
	moneyBinanceSays  = regexp.MustCompile(`"msg"\s*:\s*"([^"]+)"`)
	moneyAboutKeyRE   = regexp.MustCompile(`(?i)\b(api[- ]?key|key|signature|sign|permissions?|ip)\b`)
)

// moneySyncWhy says in a sentence or two why a source did not sync and what can
// be done. Addresses stay out of it: those of signed requests hold the signature.
// escape prepares what the other side wrote for where it is shown.
func moneySyncWhy(source string, err error, escape func(string) string) string {
	short := func(s string) string {
		if r := []rune(s); len(r) > 200 {
			s = string(r[:200]) + "…"
		}
		return escape(s)
	}
	var line *url.Error
	if errors.As(err, &line) {
		return fmt.Sprintf("%s could not be reached: %s.", source, short(line.Err.Error()))
	}
	status := ""
	if m := moneyHTTPStatusRE.FindStringSubmatch(err.Error()); m != nil {
		status = m[1]
	}
	if status == "403" || status == "451" {
		return fmt.Sprintf("%s refuses requests from this server (HTTP %s). Until it takes them again, `scripts/money_relay.py` can sync from your own computer.", source, status)
	}
	if strings.HasPrefix(status, "5") {
		return fmt.Sprintf("%s has a problem of its own (HTTP %s).", source, status)
	}
	for _, re := range []*regexp.Regexp{moneyBybitSaysRE, moneyBinanceSays} {
		if m := re.FindStringSubmatch(err.Error()); m != nil {
			says := fmt.Sprintf("%s says: %s.", source, short(strings.TrimRight(m[1], ". ")))
			if moneyAboutKeyRE.MatchString(m[1]) {
				says += " The key is in Settings, Keys."
			}
			return says
		}
	}
	if status != "" {
		return fmt.Sprintf("%s answered HTTP %s.", source, status)
	}
	return source + " sent an answer that AutoAR can't read."
}
