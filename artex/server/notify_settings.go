package server

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// Pointers distinguish an omitted field from false, an empty URL or a zero
// render limit (no truncation).
type notifySettingsPatch struct {
	Enabled           *bool   `json:"notify_enabled"`
	PublicBaseURL     *string `json:"notify_public_base_url"`
	DigestIntervalMin *int    `json:"notify_digest_interval_min"`
	SummaryMaxRunes   *int    `json:"notify_summary_max_runes"`
	AssetsMaxShown    *int    `json:"notify_assets_max_shown"`
}

// values validates the entire notification patch before putSettings writes
// anything, including settings outside this group.
func (p notifySettingsPatch) values() (map[string]string, error) {
	if p == (notifySettingsPatch{}) {
		return nil, nil
	}
	values := make(map[string]string, 5)
	if p.Enabled != nil {
		values[settingNotifyEnabled] = strconv.FormatBool(*p.Enabled)
	}
	if p.PublicBaseURL != nil {
		base := strings.TrimSpace(*p.PublicBaseURL)
		if base != "" {
			u, err := url.Parse(base)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
				return nil, errors.New("backlink base URL must start with http:// or https:// and include a host")
			}
		}
		values[settingNotifyPublicBaseURL] = trimTrailingSlash(base)
	}
	if n := p.DigestIntervalMin; n != nil {
		if *n < 1 || *n > 24*60 {
			return nil, errors.New("digest interval must be between 1 and 1440 minutes")
		}
		values[settingNotifyDigestMinutes] = strconv.Itoa(*n)
	}
	if n := p.SummaryMaxRunes; n != nil {
		if *n < 0 || *n > notifySummaryMaxRunesCap {
			return nil, fmt.Errorf("summary limit must be between 0 and %d characters (0 = no truncation)", notifySummaryMaxRunesCap)
		}
		values[settingNotifySummaryMaxRunes] = strconv.Itoa(*n)
	}
	if n := p.AssetsMaxShown; n != nil {
		if *n < 0 || *n > notifyAssetsMaxShownCap {
			return nil, fmt.Errorf("asset limit must be between 0 and %d (0 = no truncation)", notifyAssetsMaxShownCap)
		}
		values[settingNotifyAssetsMaxShown] = strconv.Itoa(*n)
	}
	return values, nil
}
