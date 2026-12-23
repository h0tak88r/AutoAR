package api

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// brArgs builds the getStr/getInt pair mcpCallTool hands its tool handlers.
func brArgs(m map[string]any) (func(string) string, func(string, int) int) {
	getStr := func(k string) string { s, _ := m[k].(string); return strings.TrimSpace(s) }
	getInt := func(k string, def int) int {
		if f, ok := m[k].(float64); ok {
			return int(f)
		}
		if i, ok := m[k].(int); ok {
			return i
		}
		return def
	}
	return getStr, getInt
}

func brCall(t *testing.T, m map[string]any) map[string]any {
	t.Helper()
	getStr, getInt := brArgs(m)
	res, handled := callBinaryReconTool("binary_recon", getStr, getInt)
	if !handled {
		t.Fatalf("binary_recon not handled by callBinaryReconTool")
	}
	return res
}

func brText(t *testing.T, res map[string]any) string {
	t.Helper()
	content, _ := res["content"].([]map[string]any)
	if len(content) == 0 {
		t.Fatalf("empty content: %v", res)
	}
	text, _ := content[0]["text"].(string)
	return text
}

// writeMiniELF writes a minimal valid little-endian x86-64 ELF (NULL + .text +
// .shstrtab) plus a trailing recognizable URL string, so the tool exercises
// both container parsing and string flagging.
func writeMiniELF(t *testing.T) string {
	t.Helper()
	shstr := []byte("\x00.text\x00.shstrtab\x00")
	const ehSize = 64
	shstrOff := int64(ehSize)
	shoff := shstrOff + int64(len(shstr))

	var out []byte
	le := binary.LittleEndian
	put16 := func(v uint16) { b := make([]byte, 2); le.PutUint16(b, v); out = append(out, b...) }
	put32 := func(v uint32) { b := make([]byte, 4); le.PutUint32(b, v); out = append(out, b...) }
	put64 := func(v uint64) { b := make([]byte, 8); le.PutUint64(b, v); out = append(out, b...) }

	out = append(out, 0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	put16(2)  // e_type ET_EXEC
	put16(62) // e_machine EM_X86_64
	put32(1)  // e_version
	put64(0)  // e_entry
	put64(0)  // e_phoff
	put64(uint64(shoff))
	put32(0)      // e_flags
	put16(ehSize) // e_ehsize
	put16(0)      // e_phentsize
	put16(0)      // e_phnum
	put16(64)     // e_shentsize
	put16(3)      // e_shnum
	put16(2)      // e_shstrndx
	out = append(out, shstr...)
	shdr := func(name, typ uint32, flags, addr, off, size uint64) {
		put32(name)
		put32(typ)
		put64(flags)
		put64(addr)
		put64(off)
		put64(size)
		put32(0)
		put32(0)
		put64(0)
		put64(0)
	}
	shdr(0, 0, 0, 0, 0, 0)
	shdr(1, 1, 6, 0x1000, 0, 0x20)
	shdr(7, 3, 0, 0, uint64(shstrOff), uint64(len(shstr)))
	out = append(out, []byte("https://recon.example.com/leak\x00")...)

	path := filepath.Join(t.TempDir(), "sample.elf")
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestMCPBinaryReconTool(t *testing.T) {
	path := writeMiniELF(t)
	res := brCall(t, map[string]any{"path": path})
	if res["isError"] == true {
		t.Fatalf("binary_recon errored: %v", res)
	}
	text := brText(t, res)
	for _, want := range []string{"format=elf", ".text", ".shstrtab", "recon.example.com", `"category": "url"`} {
		if !strings.Contains(text, want) {
			t.Errorf("binary_recon output missing %q\n---\n%s", want, text)
		}
	}
}

func TestMCPBinaryReconErrors(t *testing.T) {
	// Missing path.
	if res := brCall(t, map[string]any{}); res["isError"] != true {
		t.Errorf("missing path should be an error result: %v", res)
	}
	// Nonexistent file.
	if res := brCall(t, map[string]any{"path": filepath.Join(t.TempDir(), "nope.bin")}); res["isError"] != true {
		t.Errorf("nonexistent file should be an error result: %v", res)
	}
}

// The tool must be advertised and routed through the normal dispatch path.
func TestMCPBinaryReconAdvertisedAndRouted(t *testing.T) {
	found := false
	for _, tl := range mcpTools {
		if tl.Name == "binary_recon" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("binary_recon is not in mcpTools")
	}
	if !mcpMemberTools["binary_recon"] {
		t.Error("binary_recon should be member-allowed")
	}
	// Dispatch through mcpCallTool (admin path) to prove the tail routing works.
	// mcpTestSetup points db at a database of its own so the db.Init() inside
	// mcpCallToolRole does not fall back to a (missing) Postgres.
	mcpTestSetup(t)
	path := writeMiniELF(t)
	res := mcpCallTool("binary_recon", map[string]any{"path": path})
	if res["isError"] == true {
		t.Fatalf("mcpCallTool(binary_recon) errored: %v", res)
	}
}
