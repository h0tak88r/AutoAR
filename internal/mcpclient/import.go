package mcpclient

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

// ocConfig is the slice of an OpenCode config we read: mcp.servers.
type ocConfig struct {
	MCP struct {
		Servers map[string]ocServer `json:"servers"`
	} `json:"mcp"`
}

type ocServer struct {
	Type        string            `json:"type"`
	Command     []string          `json:"command"`
	Environment map[string]string `json:"environment"`
	Env         map[string]string `json:"env"`
	URL         string            `json:"url"`
	Headers     map[string]string `json:"headers"`
}

// ImportOpenCode reads an OpenCode config file and returns its MCP servers as
// AutoAR Server configs. Every server is returned DISABLED: the operator opts
// each one in before the agent can reach it. Secret references ({file:...} /
// {env:...}) in env and headers are preserved verbatim — never resolved here, so
// no raw secret is read or copied.
func ImportOpenCode(path string) ([]Server, error) {
	b, err := os.ReadFile(expandHome(path))
	if err != nil {
		return nil, fmt.Errorf("mcpclient: read opencode config: %w", err)
	}
	return ParseOpenCode(b)
}

// ParseOpenCode parses the bytes of an OpenCode config (its mcp.servers block)
// and returns the servers DISABLED, same rules as ImportOpenCode. Use this when
// the config is pasted in rather than on disk — AutoAR runs on a server that has
// no copy of the operator's local OpenCode config, so paste is the usual path.
func ParseOpenCode(b []byte) ([]Server, error) {
	var cfg ocConfig
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("mcpclient: parse opencode config: %w", err)
	}
	if len(cfg.MCP.Servers) == 0 {
		return nil, fmt.Errorf("mcpclient: no mcp.servers found in the config")
	}
	names := make([]string, 0, len(cfg.MCP.Servers))
	for name := range cfg.MCP.Servers {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]Server, 0, len(names))
	for _, name := range names {
		oc := cfg.MCP.Servers[name]
		s := Server{Name: name, Enabled: false}
		if oc.URL != "" || oc.Type == TransportRemote {
			s.Type = TransportRemote
			s.URL = oc.URL
			s.Headers = oc.Headers
		} else {
			s.Type = TransportLocal
			s.Command = oc.Command
			s.Env = oc.Environment
			if s.Env == nil {
				s.Env = oc.Env
			}
		}
		out = append(out, s)
	}
	return out, nil
}

func expandHome(p string) string {
	if strings.HasPrefix(p, "~") {
		if home, err := os.UserHomeDir(); err == nil {
			return home + strings.TrimPrefix(p, "~")
		}
	}
	return p
}

// DefaultOpenCodeConfigPath is where OpenCode keeps its config.
const DefaultOpenCodeConfigPath = "~/.config/opencode/opencode.json"
