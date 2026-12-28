package api

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// The settings tool of the MCP server. It reads and changes what is in the list of settings
// (known_settings.go), with the checks of the page.

func mcpSettingTool(role, name, key, value string) map[string]any {
	if name == "list_settings" {
		return mcpListSettings(role)
	}
	key = strings.TrimSpace(key)
	if key == "" {
		return mcpErr(errors.New("key is required"))
	}
	denied := mcpDeniedSettings[strings.ToLower(key)]
	s, known := settingNamed(key)
	if role != mcpRoleAdmin && memberClosedSetting(s.name) {
		return mcpErr(fmt.Errorf("%s is not available to this MCP token (member access)", s.name))
	}
	unknown := fmt.Errorf("there is no setting %q; action=list names them", clipRunes(key, 60))
	switch name {
	case "get_setting":
		if denied {
			return mcpErr(fmt.Errorf("%s is not readable over MCP", key))
		}
		if !known {
			return mcpErr(unknown)
		}
		v, from := s.inForce()
		if s.secret() {
			v = mcpMask(s.name, v)
		}
		if v != "" && from != fromSaved {
			v += " (" + mcpSettingFrom(s, from) + ")"
		}
		return mcpText(v)
	case "set_setting":
		switch {
		case denied:
			return mcpErr(fmt.Errorf("%s can never be written over MCP", key))
		case !known:
			return mcpErr(unknown)
		case s.noMCP != "":
			return mcpErr(fmt.Errorf("%s is not changed over MCP: %s", s.name, s.noMCP))
		}
		if off := s.heldOff(); off != "" {
			return mcpErr(fmt.Errorf("%s has no effect now: %s=off in the server's file .env holds it off", s.name, off))
		}
		usedMOAT := brain.UsesMOAT()
		if _, err := s.save(value); err != nil {
			return mcpErr(err)
		}
		settingsChanged([]string{s.name}, usedMOAT)
		mcpAudit("settings.update", "", "keys: "+s.name)
		v, from := s.inForce()
		switch {
		case v == "":
			return mcpText(s.name + " is not set now")
		case s.secret():
			return mcpText("set " + s.name)
		}
		return mcpText(fmt.Sprintf("set %s: %s (%s)", s.name, v, mcpSettingFrom(s, from)))
	}
	return mcpErr(errors.New("unknown settings tool"))
}

// heldOff names the switch of the server that keeps a feature off whatever is saved for it.
func (s setting) heldOff() string {
	for config, name := range map[string]string{rescanDigestConfigKey: "RESCAN_DIGEST", autopilotConfigKey: "SCOPE_AUTOPILOT"} {
		if s.name == config && !settingOn(name) {
			return name
		}
	}
	return ""
}

func mcpSettingFrom(s setting, from string) string {
	switch {
	case s.kind == settingServer && from == fromServer:
		return "set on the server, which alone changes it"
	case s.kind == settingServer:
		return "default, and only the server changes it"
	case from == fromServer:
		return "set on the server"
	}
	return from
}

// mcpListSettings names every setting with its value and where that comes from. Of a secret
// it says only whether there is one. Below them is what else AutoAR keeps in the same table:
// the data of the Money page is there too, so a member gets the settings alone.
func mcpListSettings(role string) map[string]any {
	all, err := db.GetAllSettings()
	if err != nil {
		return mcpErr(err)
	}
	lines := make([]string, 0, len(knownSettings))
	for _, s := range knownSettings {
		delete(all, s.name)
		if role != mcpRoleAdmin && memberClosedSetting(s.name) {
			continue
		}
		v, from := s.inForce()
		switch {
		case v == "":
			lines = append(lines, s.name+" is not set")
			continue
		case s.secret():
			v = "••••"
		}
		line := fmt.Sprintf("%s = %s (%s)", s.name, v, mcpSettingFrom(s, from))
		if s.noMCP != "" {
			line += ", read-only here"
		}
		lines = append(lines, line)
	}
	slices.Sort(lines)
	if role != mcpRoleAdmin {
		return mcpText(strings.Join(lines, "\n"))
	}
	rest := make([]string, 0, len(all))
	for k, v := range all {
		if mcpDeniedSettings[strings.ToLower(k)] || mcpSecretKeyShape(k) {
			v = "••••"
		}
		if n := utf8.RuneCountInString(v); n > 200 { // some are whole caches
			v = string([]rune(v)[:200]) + fmt.Sprintf("… (%d characters)", n)
		}
		rest = append(rest, k+" = "+v)
	}
	slices.Sort(rest)
	if len(rest) > 0 {
		lines = append(append(lines, "", "Not settings, but kept in the same place:"), rest...)
	}
	return mcpText(strings.Join(lines, "\n"))
}
