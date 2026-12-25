package jepa

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Modes of the world model.
const (
	ModeOff    = "off"    // the service is never called
	ModeShadow = "shadow" // the service is asked and compared with what happened, nothing acts on it
	ModeActive = "active" // confident predictions hold calls back and verified surprises raise hints
)

// Config is how the panel uses the world model service.
type Config struct {
	Mode    string
	URL     string
	Token   string
	Record  bool          // keep the archive of transitions the trainer reads
	Timeout time.Duration // deadline of one call to the service
	// TauSurprise is the surprise from which a signal is raised, and
	// TauUncertain the uncertainty up to which a prediction is acted on.
	TauSurprise  float32
	TauUncertain float32
}

// Enabled reports whether the configuration asks for anything at all.
func (c Config) Enabled() bool {
	return c.Mode != ModeOff || c.Record
}

// FromEnv reads the configuration from the ARTEX_JEPA_* variables. Without
// any of them the model is off and nothing is recorded. When the mode is off,
// recording stays off by default; a deployment that wants the archive without
// the service must opt in with an explicit ARTEX_JEPA_RECORD=true.
func FromEnv() (Config, error) {
	c := Config{Mode: ModeOff, Timeout: 200 * time.Millisecond, TauSurprise: 1, TauUncertain: 0.5}
	switch m := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_JEPA_MODE"))); m {
	case "", ModeOff:
	case ModeShadow, ModeActive:
		c.Mode = m
	default:
		return c, errors.New("ARTEX_JEPA_MODE must be off, shadow or active")
	}
	c.URL = strings.TrimSpace(os.Getenv("ARTEX_JEPA_URL"))
	c.Token = strings.TrimSpace(os.Getenv("ARTEX_JEPA_TOKEN"))
	// A file that runs no command, such as a Compose .env, hands over
	// $(openssl rand -hex 32) as written: those characters would be the token
	// of every installation that copied the line.
	if strings.Contains(c.Token, "$(") || strings.Contains(c.Token, "${") {
		return c, errors.New("ARTEX_JEPA_TOKEN holds an unexpanded $( or ${: set it to what the command prints, not to the command")
	}
	record := strings.TrimSpace(os.Getenv("ARTEX_JEPA_RECORD"))
	if record != "" {
		on, err := strconv.ParseBool(record)
		if err != nil {
			return c, errors.New("ARTEX_JEPA_RECORD must be true or false")
		}
		c.Record = on
	}
	if c.Mode == ModeOff && record == "" {
		c.Record = false
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_JEPA_TIMEOUT")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Millisecond || d > time.Second {
			return c, errors.New("ARTEX_JEPA_TIMEOUT must be a duration between 1ms and 1s")
		}
		c.Timeout = d
	}
	for name, dst := range map[string]*float32{
		"ARTEX_JEPA_TAU_SURPRISE":  &c.TauSurprise,
		"ARTEX_JEPA_TAU_UNCERTAIN": &c.TauUncertain,
	} {
		v := strings.TrimSpace(os.Getenv(name))
		if v == "" {
			continue
		}
		f, err := strconv.ParseFloat(v, 32)
		if err != nil || !(f > 0 && f <= 100) {
			return c, fmt.Errorf("%s must be a number between 0 and 100", name)
		}
		*dst = float32(f)
	}
	if c.Mode != ModeOff {
		if c.URL == "" || c.Token == "" {
			return c, fmt.Errorf("ARTEX_JEPA_MODE=%s needs ARTEX_JEPA_URL and ARTEX_JEPA_TOKEN", c.Mode)
		}
		if _, _, err := serviceAddr(c.URL); err != nil {
			return c, fmt.Errorf("ARTEX_JEPA_URL: %w", err)
		}
	}
	return c, nil
}
