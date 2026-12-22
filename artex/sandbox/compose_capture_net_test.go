package sandbox

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// composeServiceNetworks reads the networks of one service from the text of a
// compose file (two-space indentation, as the repository's files use).
func composeServiceNetworks(t *testing.T, file, service string) []string {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	inService, inNetworks := false, false
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		switch indent := len(line) - len(strings.TrimLeft(line, " ")); {
		case indent <= 2:
			inService, inNetworks = indent == 2 && trimmed == service+":", false
		case inService && indent == 4:
			inNetworks = trimmed == "networks:"
		case inService && inNetworks && strings.HasPrefix(trimmed, "- "):
			out = append(out, strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")))
		}
	}
	return out
}

// composeNetworkInternal reports whether the top-level network name of a
// compose file is declared with internal: true.
func composeNetworkInternal(t *testing.T, file, name string) bool {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	inNetworks, inNet := false, false
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		switch indent := len(line) - len(strings.TrimLeft(line, " ")); {
		case indent == 0:
			inNetworks, inNet = trimmed == "networks:", false
		case inNetworks && indent == 2:
			inNet = trimmed == name+":"
		case inNet && trimmed == "internal: true":
			return true
		}
	}
	return false
}

// The panel is not on the egress network: every task's proxy is there, with
// any container an operator attaches, and all of them would reach the panel
// (:8787) and the recording proxy (:8788), which has no destination check. It
// reaches the chained proxies on an internal capture network instead.
func TestComposePanelIsOffTheEgressNetwork(t *testing.T) {
	for _, file := range []string{"../docker-compose.yml", "../docker-compose.ghcr.yml", "../docker-compose.sandbox.yml"} {
		nets := composeServiceNetworks(t, file, "artex")
		if len(nets) == 0 {
			t.Fatalf("%s: no networks read for the artex service", file)
		}
		if slices.Contains(nets, "egress-net") {
			t.Errorf("%s: the panel joins egress-net: %v", file, nets)
		}
		if !slices.Contains(nets, "capture-net") {
			t.Errorf("%s: the panel does not join capture-net: %v", file, nets)
		}
		if !composeNetworkInternal(t, file, "capture-net") {
			t.Errorf("%s: capture-net is not declared internal: true", file)
		}
		if composeNetworkInternal(t, file, "egress-net") {
			t.Errorf("%s: egress-net read as internal: the reader is wrong", file)
		}
	}
}
