package server

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/skill"
)

// The uploaded skill is installed under the name the skill parser reads from the
// frontmatter, which is YAML: comments and nested mappings are not part of it.
func TestSkillNameFromFrontmatterYAML(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"trailing comment":   "---\nname: web-recon # internal\ndescription: x\n---\n",
		"nested name before": "---\nmetadata:\n  name: Jane Doe\nname: web-recon\ndescription: x\n---\n",
		"text after closing": "---\nmetadata:\n  name: Jane Doe\nname: web-recon\n--- # end of metadata\n\tbody\n",
	}
	for label, md := range cases {
		if got, err := skillNameFromFrontmatter([]byte(md)); err != nil || got != "web-recon" {
			t.Errorf("%s: name = %q, want web-recon", label, got)
		}
	}
}

// A frontmatter that is not valid YAML still gives its name line, and one with
// no name leaves the caller to fall back to the folder or zip name.
func TestSkillNameFromFrontmatterFallback(t *testing.T) {
	t.Parallel()
	cases := []struct{ md, want string }{
		{"---\nname: web-recon\ndescription: scope: all hosts\n---\n", "web-recon"},
		{"---\r\nname: 'web-recon'\r\ndescription: x\r\n---\r\n", "web-recon"},
		{"---\nmetadata:\n  name: Jane Doe\n---\n", ""},
		{" ---\nname: web-recon\n---\n", "web-recon"},
		{"---\nname: web-recon\nmcps: {a: b}\n---\n", "web-recon"}, // the loader ignores it
		{"# no frontmatter\n", ""},
		{"# Rules\n---\ndescription: [normal]\n---\n", ""},             // not frontmatter for the loader
		{"---\nname: |-\n  web-recon\n  ---\n---\n", "web-recon\n---"}, // refused later too
		{"---\nname: ' web-recon '\n---\n", " web-recon "},             // refused later, as the loader keeps the spaces
	}
	for _, c := range cases {
		if got, err := skillNameFromFrontmatter([]byte(c.md)); err != nil || got != c.want {
			t.Errorf("skillNameFromFrontmatter(%q) = %q, want %q", c.md, got, c.want)
		}
	}
}

// The YAML parser takes minutes on a frontmatter with this many keys, so the
// upload refuses it without parsing it.
func TestSkillNameFromHugeFrontmatterIsRefused(t *testing.T) {
	var b strings.Builder
	b.WriteString("---\nname: web-recon\n")
	for i := range 200_000 {
		fmt.Fprintf(&b, "k%d: 1\n", i)
	}
	b.WriteString("---\n")
	start := time.Now()
	if got, err := skillNameFromFrontmatter([]byte(b.String())); err == nil {
		t.Errorf("name = %q, want an error", got)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
}

// An upload is installed under the name the skill loader reads. Frontmatter over
// the size limit is refused, not installed under a nested name.
func TestUploadSkillNameMatchesLoader(t *testing.T) {
	t.Parallel()
	archive := func(size int) []byte {
		head, tail := "metadata:\n  name: nested\n  note: ", "\nname: web-recon\ndescription: x"
		fm := head + strings.Repeat("a", size-len(head)-len(tail)) + tail
		return buildZip(t, zipFile{name: "SKILL.md", body: "---\n" + fm + "\n---\nbody\n"})
	}
	dir := t.TempDir()
	rr, _ := uploadZip(t, dir, "demo.zip", archive(maxSkillYAMLBytes+1))
	if rr.Code != 400 || !strings.Contains(rr.Body.String(), "longer than 16 KiB") {
		t.Fatalf("over the limit: status = %d, body = %s", rr.Code, rr.Body)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("a refused upload left %v (%v)", entries, err)
	}
	rr, out := uploadZip(t, dir, "demo.zip", archive(maxSkillYAMLBytes))
	if rr.Code != 201 {
		t.Fatalf("at the limit: status = %d, body = %s", rr.Code, rr.Body)
	}
	reg, err := skill.LoadDir(dir)
	if err != nil || len(reg.List()) != 1 {
		t.Fatalf("LoadDir: %v (%d skills)", err, len(reg.List()))
	}
	if got := reg.List()[0].Name; got != "web-recon" || out["name"] != got {
		t.Fatalf("uploaded as %v, loaded as %q, want web-recon", out["name"], got)
	}
}

// The size limit is for the frontmatter alone, which ends where the skill loader
// ends it: at the first line that starts with "---", even with a comment on it.
func TestUploadSkillBodyIsNotFrontmatter(t *testing.T) {
	t.Parallel()
	for _, closing := range []string{"---", "--- # end of metadata", "---\r"} {
		body := strings.Repeat("Check every host.\n", maxSkillYAMLBytes/10)
		md := "---\nmetadata:\n  name: nested\nname: web-recon\ndescription: finds hosts\n" + closing + "\n" + body
		dir := t.TempDir()
		rr, out := uploadZip(t, dir, "demo.zip", buildZip(t, zipFile{name: "SKILL.md", body: md}))
		if rr.Code != 201 {
			t.Errorf("closing %q: status = %d, body = %s", closing, rr.Code, rr.Body)
			continue
		}
		reg, err := skill.LoadDir(dir)
		if err != nil || len(reg.List()) != 1 {
			t.Fatalf("closing %q: LoadDir: %v", closing, err)
		}
		if got := reg.List()[0]; got.Name != "web-recon" || got.Description != "finds hosts" || out["name"] != got.Name {
			t.Errorf("closing %q: uploaded as %v, loaded as %q (%q)", closing, out["name"], got.Name, got.Description)
		}
	}
}

// The skill loader drops the whole frontmatter when a text field is not text, so
// the upload must not report success.
func TestSkillNameFromFrontmatterRefusesWrongTypes(t *testing.T) {
	t.Parallel()
	for _, md := range []string{
		"---\nname: web-recon # note\ndescription: [normal]\n---\n",
		"---\nname: web-recon\nlicense: {a: b}\n---\n",
		"---\nname: [web-recon]\n---\n",
	} {
		if got, err := skillNameFromFrontmatter([]byte(md)); err == nil {
			t.Errorf("skillNameFromFrontmatter(%q) = %q, want an error", md, got)
		}
	}
}
