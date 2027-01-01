package api

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/bbsa"
	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntllm"
	"github.com/h0tak88r/AutoAR/internal/r2storage"
)

// Saving settings and showing those that stand over the server's own (known_settings.go).

// save checks a value and keeps it over a restart. It returns the form that is saved. The
// caller says settingsChanged.
func (s setting) save(value string) (string, error) {
	if s.kind == settingServer {
		return "", errors.New(s.name + " is set in the server's file .env, and read when AutoAR starts")
	}
	v, err := s.clean(value)
	if err != nil {
		return "", err
	}
	if err := s.get(v); err != nil {
		return "", err
	}
	if s.kind == settingTable {
		return v, db.SetSetting(s.name, v)
	}
	return v, saveEnvSetting(s.name, v)
}

// get fetches what a checked value names.
func (s setting) get(v string) error {
	if s.fetch == nil || v == "" {
		return nil
	}
	if err := s.fetch(v); err != nil {
		return fmt.Errorf("%s: %w", s.name, err)
	}
	return nil
}

// settingsChanged has AutoAR go by the new values of these settings where it read them
// before. usedMOAT is brain.UsesMOAT before the change.
func settingsChanged(names []string, usedMOAT bool) {
	var programs, storage, hunts bool
	for _, name := range names {
		switch name {
		case "H1_USERNAME", "H1_TOKEN", "BUGCROWD_TOKEN", "INTIGRITI_TOKEN", "YWH_TOKEN", "HACKADVISOR_TOKEN", "HACKADVISOR_INCLUDE_NATIVE",
			bbsa.TokenEnvKey, bbsa.DatabaseEnvKey:
			programs = true
		case "USE_R2_STORAGE", "R2_ACCOUNT_ID", "R2_ACCESS_KEY_ID", "R2_SECRET_KEY", "R2_BUCKET_NAME":
			storage = true
		case "OPENROUTER_API_KEY", "COMMANDCODE_API_KEY", "OPENCODE_API_KEY", "OPENCODE_GO_API_KEY", "DEEPSEEK_API_KEY",
			"OPENSCALE_API_KEY", "AI_GATEWAY_API_KEY", "MILLIONSEEK_API_KEY", "ZHIPU_API_KEY":
			hunts = true
		case brain.OnlyActiveEnv:
			hunts = true
		case huntllm.OpenCodeGoEnv, huntllm.CommandCodeEnv, huntllm.VercelEnv, huntllm.MillionSeekEnv:
			hunts = hunts || os.Getenv(name) == "on"
		default:
			if huntHandedOver[name] != "" {
				huntLimitsSaved.Add(1)
				huntReady.Store(false) // the next hunt waits for them, and those that run get the hosts within huntTick
			}
		}
	}
	if programs {
		refreshProgramsCacheAsync()
	}
	if storage {
		r2storage.Reload()
	}
	if hunts {
		go huntsGoOn() // those that wait for a model try the new key or plan at once
	}
	moatSwitched(usedMOAT)
	invalidateConfigPayloadCache()
}

var settingLook = time.Minute

// sleepInterval waits for an interval that Settings can change meanwhile: a shorter one
// counts at once, not only after the old one.
func sleepInterval(interval func() time.Duration) {
	for start := time.Now(); ; {
		left := interval() - time.Since(start)
		if left <= 0 {
			return
		}
		time.Sleep(min(left, settingLook))
	}
}

type settingView struct {
	Value string `json:"value"`
	From  string `json:"from"`  // saved, server or default
	Under string `json:"under"` // what counts when nothing is saved
}

// under is the value that counts when nothing is saved: the server's, else the default.
func (s setting) under() string {
	serverEnv.Lock()
	v, known := serverEnv.was[s.name]
	serverEnv.Unlock()
	if !known {
		if saved, _ := db.GetSetting(s.name); strings.TrimSpace(saved) == "" {
			v = os.Getenv(s.name)
		}
	}
	if c, err := s.clean(v); err == nil && c != "" {
		return c
	}
	if s.name == huntAllowHostsEnv {
		return v
	}
	return s.def
}

// GET /api/settings/values: the settings that stand over the server's own, those that
// only the server changes, and what a watcher that is on still lacks. None is a secret.
func apiSettingValues(c *gin.Context) {
	values := map[string]settingView{}
	for _, s := range knownSettings {
		if s.kind == settingOver || s.kind == settingServer {
			v, from := s.inForce()
			values[s.name] = settingView{Value: v, From: from, Under: s.under()}
		}
	}
	lacks := map[string]string{}
	if !programWatchHeard() {
		lacks["PROGRAM_MONITOR"] = "a Discord channel for programs and scope"
	}
	if len(h1Accounts()) == 0 {
		lacks["DISCLOSURE_WATCH"] = "a HackerOne account"
	}
	if nucleiTemplateAPIKey() == "" {
		lacks["NUCLEI_TEMPLATE_WATCH"] = "a ProjectDiscovery key"
	}
	switch { // the watcher brings the new templates, and the race pass takes from those that run
	case !settingOn("NUCLEI_TEMPLATE_WATCH"):
		lacks["NUCLEI_TEMPLATE_AUTORUN"], lacks["RACE_PASS"] = "the watcher for Nuclei templates", "the watcher for Nuclei templates"
	case !nucleiTemplateAutoRunEnabled():
		lacks["RACE_PASS"] = "new Nuclei templates to run"
	}
	base, _, why := huntCallbackBase(c.Request.Context())
	c.JSON(http.StatusOK, gin.H{
		"values":        values,
		"lacks":         lacks,
		"rescan_digest": loadRescanDigestConfig(),
		"autopilot_on":  loadAutopilotConfig().Enabled,
		"public":        gin.H{"address": base, "why_not": why},
	})
}
