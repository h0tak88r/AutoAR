package mcpclient

import "testing"

const sampleOpenCode = `{
  "mcp": {
    "servers": {
      "hackerone": {
        "type": "local",
        "command": ["h1-mcp", "--stdio"],
        "environment": {"H1_API_TOKEN": "{file:~/.config/opencode/secrets/h1}"}
      },
      "asm": {
        "type": "remote",
        "url": "https://asm.example.com/mcp",
        "headers": {"Authorization": "{env:ASM_TOKEN}"}
      }
    }
  }
}`

func TestParseOpenCode(t *testing.T) {
	servers, err := ParseOpenCode([]byte(sampleOpenCode))
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 2 {
		t.Fatalf("want 2 servers, got %d", len(servers))
	}
	// Sorted by name: asm, hackerone.
	if servers[0].Name != "asm" || servers[1].Name != "hackerone" {
		t.Fatalf("want [asm hackerone], got [%s %s]", servers[0].Name, servers[1].Name)
	}

	asm := servers[0]
	if asm.Type != TransportRemote {
		t.Errorf("asm transport: want remote, got %q", asm.Type)
	}
	if asm.URL != "https://asm.example.com/mcp" {
		t.Errorf("asm url: %q", asm.URL)
	}
	if asm.Headers["Authorization"] != "{env:ASM_TOKEN}" {
		t.Errorf("asm header not preserved verbatim: %q", asm.Headers["Authorization"])
	}

	h1 := servers[1]
	if h1.Type != TransportLocal {
		t.Errorf("hackerone transport: want local, got %q", h1.Type)
	}
	if len(h1.Command) != 2 || h1.Command[0] != "h1-mcp" {
		t.Errorf("hackerone command: %v", h1.Command)
	}
	if h1.Env["H1_API_TOKEN"] != "{file:~/.config/opencode/secrets/h1}" {
		t.Errorf("hackerone secret ref not preserved verbatim: %q", h1.Env["H1_API_TOKEN"])
	}

	// Every imported server must be opt-in (disabled) and no secret resolved.
	for _, s := range servers {
		if s.Enabled {
			t.Errorf("%s imported enabled; must be disabled", s.Name)
		}
	}
}

func TestParseOpenCodeEmpty(t *testing.T) {
	if _, err := ParseOpenCode([]byte(`{"mcp":{"servers":{}}}`)); err == nil {
		t.Fatal("want error for empty server set")
	}
	if _, err := ParseOpenCode([]byte(`not json`)); err == nil {
		t.Fatal("want error for invalid json")
	}
}
