package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/dbbackup"
	"github.com/h0tak88r/AutoAR/internal/huntllm"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// What a setting may hold (known_settings.go), for the page and the MCP server alike.

// settingCheck returns the form a value is saved in, or what is wrong with it. An empty
// value clears a setting and is not checked.
type settingCheck func(value string) (string, error)

// clean is the value as it is saved, or what is wrong with it, with the name of the setting.
func (s setting) clean(value string) (string, error) {
	v := strings.TrimSpace(value)
	var err error
	if v != "" && s.check != nil {
		v, err = s.check(v)
	}
	if err == nil && strings.ContainsAny(v, "\r\n\x00") {
		err = errors.New("a value has one line")
	}
	if err != nil {
		return "", fmt.Errorf("%s: %w", s.name, err)
	}
	return v, nil
}

// onOff is a switch that is saved with these words. It also takes them in place of on and off.
func onOff(on, off string) settingCheck {
	return func(v string) (string, error) {
		switch v = strings.ToLower(v); {
		case v == "on", v == on, on == "1" && v == "true":
			return on, nil
		case v == "off", v == off, on == "1" && v == "false":
			return off, nil
		}
		return "", errors.New("this is a switch: on or off")
	}
}

func whole(from, to int) settingCheck {
	return func(v string) (string, error) {
		n, err := strconv.Atoi(v)
		if err != nil || n < from || n > to {
			return "", fmt.Errorf("a whole number from %d to %d", from, to)
		}
		return strconv.Itoa(n), nil
	}
}

func decimal(v string, to float64) (string, error) {
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || math.IsNaN(f) || f < 0 || f > to {
		return "", fmt.Errorf("a number from 0 to %g", to)
	}
	return strconv.FormatFloat(f, 'f', -1, 64), nil
}

func cvssScore(v string) (string, error) { return decimal(v, 10) }
func percent(v string) (string, error)   { return decimal(v, 100) }

var eurosRE = regexp.MustCompile(`^[0-9]{1,9}(\.[0-9]{1,6})?$`)

// euros is an amount as the hunt engine reads it (agent/budget.go), in the currency of its
// prices of the models.
func euros(v string) (string, error) {
	if !eurosRE.MatchString(v) {
		return "", errors.New("an amount in EUR, such as 5 or 2.50")
	}
	return v, nil
}

func oneOf(words ...string) settingCheck {
	return func(v string) (string, error) {
		if v = strings.ToLower(v); !slices.Contains(words, v) {
			return "", errors.New("one of " + strings.Join(words, ", "))
		}
		return v, nil
	}
}

func nucleiSeverity(v string) (string, error) {
	return oneOf("info", "low", "medium", "high", "critical")(v)
}

func goRegex(v string) (string, error) {
	_, err := regexp.Compile(v)
	return v, err
}

// oneToken refuses two tokens glued together (credentialTokenPrefixes).
func oneToken(v string) (string, error) {
	if countTokenPrefixes(v) > 1 {
		return "", errors.New("this looks like two tokens pasted together")
	}
	return v, nil
}

func keyList(v string) (string, error) { return tokens(utils.ParseKeyList(v)) }

// aiKeyList: an AI provider takes several keys, separated by commas.
func aiKeyList(v string) (string, error) { return tokens(brain.SplitKeys(v)) }

func tokens(keys []string) (string, error) {
	for _, k := range keys {
		if _, err := oneToken(k); err != nil {
			return "", err
		}
	}
	return strings.Join(keys, ","), nil
}

// aiModel takes "default" for the provider's own one.
func aiModel(v string) (string, error) {
	if strings.EqualFold(v, "default") {
		return "", nil
	}
	return v, nil
}

func huntModel(v string) (string, error) {
	if v, _ = aiModel(v); v != "" && !huntllm.ValidModel(v) {
		return "", errors.New("this is not a model id")
	}
	return v, nil
}

func huntAgentPicks(v string) (string, error) {
	picks, err := huntllm.ParsePicks(v)
	return huntllm.FormatPicks(picks), err
}

func planMaxCalls(v string) (string, error) {
	n, ok := huntllm.ParsePlanMaxCalls(v)
	if !ok {
		return "", errors.New("a whole number of planning calls, 0 for no limit")
	}
	return strconv.Itoa(n), nil
}

func aiProvider(v string) (string, error) {
	p, ok := brain.ProviderByID(v)
	if !ok {
		return "", errors.New("unknown provider")
	}
	if p.AdminOnly() {
		return "", errors.New(p.Name + " can't be the active provider: it only serves AI calls an admin starts")
	}
	return p.ID, nil
}

func backupBucket(v string) (string, error) { return v, dbbackup.ValidateBucket(v) }

// scanCeiling is a number of hours, saved as a Go duration.
func scanCeiling(v string) (string, error) {
	if n, err := strconv.Atoi(v); err == nil {
		v = strconv.Itoa(n) + "h"
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return "", errors.New("a number of hours, such as 72")
	}
	if d == 0 {
		return "", nil // back to the default
	}
	return v, nil
}

func watchInterval(v string) (string, error) {
	if d, err := time.ParseDuration(v); err != nil || d < time.Minute || d > 24*time.Hour {
		return "", errors.New("a time from 1m to 24h, such as 5m")
	}
	return v, nil
}

func watchPlatforms(v string) (string, error) {
	var out []string
	for _, p := range utils.ParseKeyList(v) {
		if p = canonicalWatchPlatform(p); !slices.Contains([]string{"h1", "bc", "it", "ywh", "ha", "sa"}, p) {
			return "", errors.New("platforms are h1, bc, it, ywh, ha and sa")
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return strings.Join(out, ","), nil
}

var templateIDRE = regexp.MustCompile(`^[\w.:-]{1,200}$`)

func templateIDs(v string) (string, error) {
	ids := utils.ParseKeyList(v)
	for _, id := range ids {
		if !templateIDRE.MatchString(id) {
			return "", fmt.Errorf("%q is not the id of a nuclei template", clipRunes(id, 60))
		}
	}
	return strings.Join(ids, ","), nil
}

func radarWords(v string) (string, error) {
	var out []string
	for _, w := range strings.Split(v, ",") {
		if w = strings.TrimSpace(w); w == "" || slices.Contains(out, w) {
			continue
		}
		if len(w) < 2 || len(w) > 60 {
			return "", fmt.Errorf("%q: a word has 2 to 60 characters", clipRunes(w, 60))
		}
		out = append(out, w)
	}
	return strings.Join(out, ", "), nil
}

func discordChannel(v string) (string, error) {
	if m := discordChannelLinkRE.FindStringSubmatch(v); m != nil {
		v = m[1]
	}
	if !utils.ValidDiscordChannel(v) {
		return "", errors.New("a channel ID is a long number: right-click the channel in Discord and choose Copy Channel ID")
	}
	return v, nil
}

func discordWebhook(v string) (string, error) { return v, validateWebhookURL(v) }

func discordBotToken(v string) (string, error) {
	if v = strings.TrimSpace(strings.TrimPrefix(v, "Bot ")); !discordBotTokenRE.MatchString(v) {
		return "", errors.New("this is not a bot token: copy it from the Bot page of your application in the Discord developer portal")
	}
	return v, nil
}

func huntAliasList(v string) (string, error) {
	aliases, err := parseHuntAliases(v)
	return strings.Join(aliases, ", "), err
}

func publicURL(v string) (string, error) {
	if u, err := url.Parse(v); err != nil || u.Scheme != "https" || u.User != nil {
		return "", errors.New("an address that begins with https://")
	}
	return v, utils.ValidatePublicHTTPURL(v)
}

// webOrigin is an address without a path. Whether it is reached from outside is looked up
// when a hunt needs it (huntCallbackBase).
func webOrigin(v string) (string, error) {
	u, err := url.Parse(strings.TrimRight(v, "/"))
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("an address without a path, such as https://autoar.example.com")
	}
	return u.String(), nil
}

// hostNameRE is a whole name in lower case: no address, no wildcard, no port, no path.
var hostNameRE = regexp.MustCompile(`^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])$`)

const maxHostList = 50

// hostList reads names separated by commas or spaces. The scope guard of the hunts checks
// the addresses behind them at every connection and opens no private one.
func hostList(v string) (string, error) {
	var out []string
	for _, raw := range utils.ParseKeyList(v) {
		h := strings.Trim(strings.ToLower(raw), ".")
		suffix, icann := publicsuffix.PublicSuffix(h)
		why := ""
		switch {
		case len(h) > 253 || !hostNameRE.MatchString(h):
			why = "write the name of one host, such as crt.sh: no address, no *, no port and no path"
		case !icann && !strings.Contains(suffix, "."):
			why = "this is not a name on the Internet"
		case suffix == h:
			why = "this would open everything under it"
		}
		if why != "" {
			return "", fmt.Errorf("%s: %s", clipRunes(raw, 100), why)
		}
		if !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	if len(out) > maxHostList {
		return "", fmt.Errorf("at most %d hosts", maxHostList)
	}
	return strings.Join(out, ","), nil
}

// opensAutoAR names the host of a list that opens AutoAR itself, which is reached at base.
func opensAutoAR(list, base string) string {
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	for _, h := range utils.ParseKeyList(list) {
		if strings.HasSuffix("."+strings.ToLower(u.Hostname()), "."+strings.ToLower(h)) {
			return h
		}
	}
	return ""
}

func configText(config any) string {
	b, _ := json.Marshal(config)
	return string(b)
}

// jsonChange reads the fields of a change into a config, and refuses one it does not have.
func jsonChange(change string, into any) error {
	d := json.NewDecoder(strings.NewReader(change))
	d.DisallowUnknownFields()
	if err := d.Decode(into); err != nil {
		return errors.New("send the fields to change as JSON: " + strings.TrimPrefix(err.Error(), "json: "))
	}
	return nil
}
