package codegraph

import (
	"path"
	"strings"
)

// locate finds the file of the tree that an import means.
func (t *tables) locate(file int32, im *Import) {
	f := t.ix.Files[file]
	switch f.Lang {
	case "go":
		if n, ok := t.dirs["go:"+im.Path]; ok {
			im.Target = t.ix.Files[n].dir
		}
	case "python":
		t.locatePython(f, im)
	case "javascript", "typescript":
		im.Target = t.scriptFile(f, im.Path)
	case "rust":
		t.locateRust(f, im)
	case "ruby":
		for _, p := range []string{path.Join(f.dir, im.Path), path.Join("lib", im.Path), im.Path} {
			if im.Target = t.first(p, p+".rb"); im.Target != "" {
				return
			}
		}
	case "c", "cpp":
		if im.Target = t.first(path.Join(f.dir, im.Path)); im.Target == "" {
			im.Target = t.first(im.Path, "include/"+im.Path, "src/"+im.Path)
		}
	case "java", "csharp", "php":
		lang := family(f.Lang)
		if id, ok := t.byKey[key{lang + ":" + dotted(im.Path), im.Name}]; ok && im.Name != "" {
			im.Target = t.ix.Files[t.classes[id].file].Path
		}
	}
}

// first returns the first of the paths that the tree has.
func (t *tables) first(paths ...string) string {
	for _, p := range paths {
		if _, ok := t.files[p]; ok {
			return p
		}
	}
	return ""
}

// locatePython looks for a module from the directory of the file upwards.
func (t *tables) locatePython(f *FileInfo, im *Import) {
	module := strings.TrimLeft(im.Path, ".")
	dots := len(im.Path) - len(module)
	rel := strings.ReplaceAll(module, ".", "/")
	dir := f.dir
	for range min(dots, maxDepth) - 1 {
		dir = path.Dir(dir)
	}
	for {
		base := path.Join(dir, rel)
		if sources := path.Join(dir, "src", rel); dots == 0 && t.first(sources+".py", path.Join(sources, "__init__.py")) != "" {
			base = sources
		}
		if im.Name != "" && im.Name != "*" { // from package import module
			if im.Target = t.first(path.Join(base, im.Name)+".py", path.Join(base, im.Name, "__init__.py")); im.Target != "" {
				im.module = true
				return
			}
		}
		im.module = im.Name == ""
		if module != "" {
			im.Target = t.first(base + ".py")
		}
		if im.Target == "" {
			im.Target = t.first(path.Join(base, "__init__.py"))
		}
		if im.Target != "" && (module != "" || dots > 0) || dots > 0 || dir == "." || dir == "/" {
			return
		}
		im.Target = ""
		dir = path.Dir(dir)
	}
}

var scriptEndings = []string{"", ".ts", ".tsx", ".js", ".jsx", ".mts", ".mjs", ".cjs", ".cts", ".d.ts", "/index.ts", "/index.tsx", "/index.js", "/index.jsx", "/index.mjs"}

// scriptFile finds the file of an import of JavaScript: a path from the file, or one that
// starts with @/ or ~/ as most set-ups have it for their source directory.
func (t *tables) scriptFile(f *FileInfo, module string) string {
	try := func(base string) string {
		for _, e := range scriptEndings {
			if p := t.first(base + e); p != "" {
				return p
			}
		}
		if stem, ok := strings.CutSuffix(base, ".js"); ok { // TypeScript names what it builds
			return t.first(stem+".ts", stem+".tsx")
		}
		if stem, ok := strings.CutSuffix(base, ".jsx"); ok {
			return t.first(stem + ".tsx")
		}
		return ""
	}
	if strings.HasPrefix(module, ".") {
		return try(path.Join(f.dir, module))
	}
	if len(module) < 3 || module[1] != '/' || module[0] != '@' && module[0] != '~' {
		return ""
	}
	for dir := f.dir; ; dir = path.Dir(dir) {
		if p := try(path.Join(dir, "src", module[2:])); p != "" {
			return p
		}
		if p := try(path.Join(dir, module[2:])); p != "" {
			return p
		}
		if dir == "." || dir == "/" {
			return ""
		}
	}
}

// crateRoot returns the file that is the crate of a file of Rust.
func (t *tables) crateRoot(f *FileInfo) string {
	for dir := f.dir; ; dir = path.Dir(dir) {
		if p := t.first(path.Join(dir, "lib.rs"), path.Join(dir, "main.rs")); p != "" || dir == "." || dir == "/" {
			return p
		}
	}
}

func isRustRoot(f *FileInfo) bool {
	base := path.Base(f.Path)
	return base == "mod.rs" || base == "lib.rs" || base == "main.rs"
}

// submodule returns the file of a module that belongs to the one of a file.
func (t *tables) submodule(f *FileInfo, name string) string {
	switch f.Lang {
	case "rust":
		dir := f.dir
		if !isRustRoot(f) {
			dir = strings.TrimSuffix(f.Path, ".rs")
		}
		return t.first(path.Join(dir, name)+".rs", path.Join(dir, name, "mod.rs"))
	case "python":
		if path.Base(f.Path) == "__init__.py" {
			return t.first(path.Join(f.dir, name)+".py", path.Join(f.dir, name, "__init__.py"))
		}
	}
	return ""
}

// parentModule returns the file of the module around that of a file of Rust.
func (t *tables) parentModule(f *FileInfo) string {
	dir := f.dir
	if base := path.Base(f.Path); base == "lib.rs" || base == "main.rs" {
		return ""
	} else if base == "mod.rs" {
		dir = path.Dir(dir)
	}
	return t.first(path.Join(dir, "mod.rs"), path.Join(dir, "lib.rs"), path.Join(dir, "main.rs"), dir+".rs")
}

// locateRust follows a path from the crate, or from the module of the file.
func (t *tables) locateRust(f *FileInfo, im *Import) {
	at := f.Path
	var parts []string
	if im.Path != "" {
		parts = strings.Split(im.Path, "::")
	}
	if im.Name != "" {
		parts = append(parts, im.Name)
	}
	for i, p := range parts {
		next := ""
		switch {
		case p == "crate" && i == 0:
			next = t.crateRoot(f)
		case p == "super":
			next = t.parentModule(t.ix.Files[t.files[at]])
		case p == "self" && i == 0:
			next = at
		default:
			next = t.submodule(t.ix.Files[t.files[at]], p)
		}
		if next == "" {
			if i > 0 && i == len(parts)-1 && im.Name != "" { // a name in the module
				im.Target = at
			}
			return
		}
		at = next
	}
	if len(parts) > 0 {
		im.Target, im.module = at, true
	}
}
