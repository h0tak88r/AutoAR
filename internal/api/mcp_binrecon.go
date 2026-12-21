package api

// MCP tool over internal/binrecon: static, read-only intake of an
// operator-supplied binary.
//
// SCOPE (MVP): static parse only. The file is never executed — the tool
// detects the container format (ELF / Mach-O / PE), lists sections, imported
// symbols and linked libraries where the format exposes them, extracts
// printable strings, and flags the interesting ones (http(s) URLs,
// secret-looking tokens, filesystem paths). No disassembly, no decompilation,
// no Ghidra: full reverse engineering is a deliberate follow-up.
//
// Classification: member-allowed. It reads a path the operator hands it and
// returns a structured summary; it touches no secrets, settings, money or
// scan state, so it sits on the member allowlist like the other reference /
// analysis tools (see mcp_member.go).

import (
	"fmt"

	"github.com/h0tak88r/AutoAR/internal/binrecon"
)

func init() {
	mcpTools = append(mcpTools, binaryReconMCPTools...)
}

var binaryReconMCPTools = []mcpTool{
	{Name: "binary_recon",
		Description: "Static, read-only recon of an operator-supplied binary (MVP). Give a filesystem `path`; the tool NEVER executes the file — it only parses it. Returns: detected format (elf | macho | pe | unknown) and architecture; the section list (name, size, address); imported libraries and imported symbols where the format exposes them (ELF DT_NEEDED + dynsym, Mach-O dylibs + undefined symbols, PE import table); printable strings (min length configurable) with a total count; and the interesting strings flagged by category — `url` (http/https), `secret` (AWS/GitHub/Slack/Google/OpenAI keys, JWTs, PEM private keys, and key=value shapes like api_key=..., \"password\": ...), `path` (absolute Unix/Windows paths). A fat/universal Mach-O is summarised per architecture. A file whose magic matches but whose body is corrupt still returns strings, with the parse problem in `parse_warnings`. No disassembly/decompilation here — that is a follow-up.",
		InputSchema: obj(map[string]any{
			"path":           strProp("filesystem path to the binary to analyze (operator-supplied; read-only, never executed)"),
			"min_string_len": intProp("shortest printable run reported as a string (default 4)"),
			"max_strings":    intProp("cap on returned strings — the full count is still reported in strings_total (default 500)"),
		}, "path")},
}

// callBinaryReconTool handles the binary_recon tool. The bool reports whether
// name was this tool.
func callBinaryReconTool(name string, getStr func(string) string, getInt func(string, int) int) (map[string]any, bool) {
	if name != "binary_recon" {
		return nil, false
	}
	path := getStr("path")
	if path == "" {
		return mcpErr(fmt.Errorf("path is required (filesystem path to the binary; it is only read, never executed)")), true
	}
	opts := &binrecon.Options{
		MinStringLen: getInt("min_string_len", 0),
		MaxStrings:   getInt("max_strings", 0),
	}
	rep, err := binrecon.Analyze(path, opts)
	if err != nil {
		return mcpErr(err), true
	}
	header := fmt.Sprintf("binary_recon (static, not executed): %s — format=%s arch=%q, %d section(s), %d imported lib(s), %d imported symbol(s), %d string(s), %d interesting.\n",
		rep.Name, rep.Format, rep.Arch, len(rep.Sections), rep.LibrariesTotal, rep.SymbolsTotal, rep.StringsTotal, len(rep.Interesting))
	return mcpText(header + mcpJSON(rep)), true
}
