package codegraph

import (
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"math"
	"slices"
	"strconv"
	"strings"
)

// maxGoDepth is how many brackets of a Go file can be open at once: the parser and the
// walk below call themselves for each.
const maxGoDepth = 1000

// goBuiltin are the names that need no import. A call of one is no edge, and a type in
// the place of a function is a conversion.
var goBuiltin = words("append cap clear close complex copy delete imag len make max min new panic print println real recover " +
	"bool byte complex64 complex128 error float32 float64 int int8 int16 int32 int64 rune string uint uint8 uint16 uint32 uint64 uintptr any comparable " +
	"nil true false iota _")

type goReader struct {
	*parsed
	f     *FileInfo
	base  int               // of the positions
	names map[int]string    // see reader.routes
	fun   map[ast.Node]bool // what is called, or part of a longer name
}

func readGo(f *FileInfo, p *parsed) {
	var open [256]int // of each kind, as one that is missing ends no other for the parser
	depth := 0
	for i := 0; i < len(f.Masked); i++ {
		switch b := f.Masked[i]; b {
		case '(', '[', '{':
			open[b]++
			depth++
		case ')', ']', '}':
			if o := opening(b); open[o] > 0 {
				open[o]--
				depth--
			}
		}
		if depth > maxGoDepth {
			p.note("nesting")
			return
		}
	}
	fset := gotoken.NewFileSet()
	file, err := parser.ParseFile(fset, "", f.Content, parser.SkipObjectResolution)
	if err != nil {
		p.note("syntax error, read as far as possible")
	}
	if file == nil || file.Name == nil {
		return
	}
	g := &goReader{parsed: p, f: f, base: fset.File(file.FileStart).Base(), names: map[int]string{}, fun: map[ast.Node]bool{}}
	for _, route := range f.Scan.Routes {
		if h := route.HandlerRef(); h.Inline {
			g.names[route.Line] = h.Name
		}
	}
	f.Package = file.Name.Name // Build makes a path of it
	for _, im := range file.Imports {
		path, _ := strconv.Unquote(im.Path.Value)
		found := Import{Path: path}
		if im.Name != nil {
			found.Alias = im.Name.Name
		}
		if found.Alias == "." {
			found.Alias = "*"
		}
		p.addImport(f, found, g.at(im.Pos()))
	}
	for _, d := range file.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			g.function(d)
		case *ast.GenDecl:
			g.general(d)
		}
	}
}

func (g *goReader) at(p gotoken.Pos) int { return min(max(int(p)-g.base, 0), len(g.f.Content)) }

func (g *goReader) symbol(s *Symbol, node ast.Node, body *ast.BlockStmt) {
	s.from, s.to = int32(g.at(node.Pos())), int32(g.at(node.End()))
	s.Line = g.f.line(int(s.from))
	s.body = Span{int(s.to), int(s.to)}
	if body != nil {
		s.body = Span{g.at(body.Lbrace) + 1, g.at(body.Rbrace)}
	}
	g.syms = append(g.syms, s)
}

func (g *goReader) function(d *ast.FuncDecl) {
	s := &Symbol{Kind: KindFunction, Name: d.Name.Name}
	if d.Recv != nil && len(d.Recv.List) > 0 {
		s.Kind, s.Owner = KindMethod, strings.TrimLeft(goType(d.Recv.List[0].Type), "*")
	}
	g.symbol(s, d, d.Body)
	if d.Recv != nil {
		g.variables(d.Recv, s.from, s.to)
	}
	g.signature(s, d.Type)
	if d.Body != nil {
		g.walk(d.Body)
	}
}

// signature notes the parameters and the results of a function.
func (g *goReader) signature(s *Symbol, t *ast.FuncType) {
	if t.Params != nil {
		for _, p := range t.Params.List {
			if _, ok := p.Type.(*ast.Ellipsis); ok {
				s.maxArgs = math.MinInt32
			}
			for _, n := range p.Names {
				s.Params = append(s.Params, clip(n.Name, 100))
			}
			if len(p.Names) == 0 {
				s.Params = append(s.Params, "_")
			}
		}
		g.variables(t.Params, s.from, s.to)
	}
	s.minArgs = int32(len(s.Params))
	if s.maxArgs < 0 {
		s.minArgs, s.maxArgs = s.minArgs-1, -1
	} else {
		s.maxArgs = s.minArgs
	}
	if t.Results != nil {
		var types []string
		for _, r := range t.Results.List {
			for range max(len(r.Names), 1) {
				types = append(types, goType(r.Type))
			}
		}
		s.results = clipType(strings.Join(types, "\t"))
		g.variables(t.Results, s.from, s.to)
	}
}

func (g *goReader) variables(list *ast.FieldList, from, to int32) {
	for _, v := range list.List {
		for _, n := range v.Names {
			g.addVar(n.Name, variable{expr: typeExpr(goType(v.Type)), from: from, to: to, at: -1})
		}
	}
}

func typeExpr(t string) string {
	if t == "" {
		return ""
	}
	return "{" + t + "}"
}

// goType writes a type down as far as a method can be called on it or on its elements.
func goType(e ast.Expr) string {
	prefix := ""
	for range maxSteps {
		switch t := e.(type) {
		case *ast.Ident:
			return prefix + t.Name
		case *ast.SelectorExpr:
			if x, ok := t.X.(*ast.Ident); ok {
				return prefix + x.Name + "." + t.Sel.Name
			}
			return ""
		case *ast.StarExpr:
			e, prefix = t.X, prefix+"*"
		case *ast.ParenExpr:
			e = t.X
		case *ast.ArrayType:
			e, prefix = t.Elt, prefix+"[]"
		case *ast.Ellipsis:
			e, prefix = t.Elt, prefix+"[]"
		case *ast.MapType:
			e, prefix = t.Value, prefix+"[]"
		case *ast.ChanType:
			e, prefix = t.Value, prefix+"[]"
		case *ast.IndexExpr:
			e = t.X
		case *ast.IndexListExpr:
			e = t.X
		default:
			return ""
		}
	}
	return ""
}

func (g *goReader) general(d *ast.GenDecl) {
	for _, spec := range d.Specs {
		switch spec := spec.(type) {
		case *ast.TypeSpec:
			g.typeSpec(spec)
		case *ast.ValueSpec:
			g.values(spec, int32(len(g.f.Content)), true)
		}
	}
}

// typeSpec adds a type. One that stands for another keeps the methods of that.
func (g *goReader) typeSpec(spec *ast.TypeSpec) {
	name := spec.Name.Name
	kind := KindClass
	at := int32(g.at(spec.Pos()))
	switch t := spec.Type.(type) {
	case *ast.StructType:
		kind = KindStruct
		for _, f := range t.Fields.List {
			typ := goType(f.Type)
			for _, n := range f.Names {
				g.addField(field{class: name, name: n.Name, expr: typeExpr(typ), at: at})
			}
			if len(f.Names) == 0 && typ != "" { // embedded
				typ = strings.TrimLeft(typ, "*")
				g.addBase(base{class: name, name: typ, at: at})
				g.addField(field{class: name, name: typ[strings.LastIndexByte(typ, '.')+1:], expr: typeExpr(typ), at: at})
			}
		}
	case *ast.InterfaceType:
		kind = KindInterface
		for _, m := range t.Methods.List {
			if ft, ok := m.Type.(*ast.FuncType); ok && len(m.Names) > 0 {
				result := ""
				if ft.Results != nil && len(ft.Results.List) > 0 {
					result = goType(ft.Results.List[0].Type)
				}
				g.methods[name] = append(g.methods[name], m.Names[0].Name)
				g.addField(field{class: name, name: m.Names[0].Name + "()", expr: typeExpr(result), at: at})
			} else if typ := goType(m.Type); typ != "" {
				g.addBase(base{class: name, name: typ, at: at})
			}
		}
	default:
		if typ := goType(spec.Type); spec.Assign.IsValid() && typ != "" {
			g.addBase(base{class: name, name: typ, at: at})
		}
	}
	g.symbol(&Symbol{Kind: kind, Name: name}, spec, nil)
	g.syms[len(g.syms)-1].body.Start = g.at(spec.Type.Pos())
}

// values notes the variables of var a, b T = x, y. A function that is assigned to a
// variable of the package is one with the name of the variable.
func (g *goReader) values(spec *ast.ValueSpec, to int32, global bool) {
	from := int32(g.at(spec.End()))
	if global {
		from = 0
	}
	for i, n := range spec.Names {
		g.fun[n] = true
		v := variable{from: from, to: to, at: int32(g.at(spec.Pos()))}
		if spec.Type != nil {
			v.expr = typeExpr(goType(spec.Type))
			if i < len(spec.Values) {
				switch spec.Values[i].(type) {
				case *ast.Ident, *ast.SelectorExpr: // it can be a function
					v.expr = strings.TrimPrefix(v.expr+"\n"+g.expr(spec.Values[i]), "\n")
				}
			}
		} else if len(spec.Values) == len(spec.Names) {
			v.expr = g.expr(spec.Values[i])
		} else if len(spec.Values) == 1 {
			v.expr = g.result(spec.Values[0], i)
		}
		if global && i < len(spec.Values) {
			if lit, ok := spec.Values[i].(*ast.FuncLit); ok {
				s := &Symbol{Kind: KindFunction, Name: n.Name}
				g.symbol(s, spec, lit.Body)
				g.signature(s, lit.Type)
				g.walk(lit.Body)
				continue
			}
		}
		g.addVar(n.Name, v)
	}
	if global {
		for _, v := range spec.Values {
			if _, ok := v.(*ast.FuncLit); !ok {
				g.walk(v)
			}
		}
	}
}

// expr writes the value of an expression down, see variable. "" when it is too much.
func (g *goReader) expr(e ast.Expr) string {
	suffix := ""
	for range 2 * maxSteps {
		switch x := e.(type) {
		case *ast.Ident:
			if x.Name == "nil" {
				return exprNull
			}
			return x.Name + suffix
		case *ast.SelectorExpr:
			e, suffix = x.X, "."+x.Sel.Name+suffix
		case *ast.CallExpr:
			if id, ok := x.Fun.(*ast.Ident); ok && (id.Name == "new" || id.Name == "make") && len(x.Args) > 0 {
				if t := goType(x.Args[0]); t != "" {
					return "{" + t + "}" + suffix
				}
				return ""
			}
			switch fun := x.Fun.(type) {
			case *ast.IndexExpr: // f[T](x)
				e = fun.X
			case *ast.ParenExpr:
				t := goType(fun.X) // (*T)(x)
				if t == "" {
					return ""
				}
				return "{" + t + "}" + suffix
			default:
				e = x.Fun
			}
			suffix = "()" + suffix
		case *ast.IndexExpr:
			e, suffix = x.X, "[]"+suffix
		case *ast.SliceExpr:
			e = x.X
		case *ast.ParenExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		case *ast.UnaryExpr:
			switch x.Op {
			case gotoken.AND:
			case gotoken.ARROW:
				suffix = "[]" + suffix
			default:
				return ""
			}
			e = x.X
		case *ast.TypeAssertExpr:
			if x.Type == nil {
				return ""
			}
			if t := goType(x.Type); t != "" {
				return "{" + t + "}" + suffix
			}
			return ""
		case *ast.CompositeLit:
			if x.Type == nil {
				return ""
			}
			if t := goType(x.Type); t != "" {
				return "{" + t + "}" + suffix
			}
			return ""
		case *ast.BasicLit:
			return "{string}" + suffix
		default:
			return ""
		}
	}
	return ""
}

// result writes down the n-th value of an expression that has several.
func (g *goReader) result(e ast.Expr, n int) string {
	expr := g.expr(e)
	switch {
	case expr == "" || n == 0:
		return expr
	case strings.HasSuffix(expr, "()"):
		return expr + "#" + strconv.Itoa(n)
	}
	return "{bool}" // x, ok := m[k]
}

// walk reads the statements of a body. Its calls, those in a literal too, belong to the
// function that is around their place.
func (g *goReader) walk(body ast.Node) {
	type block struct {
		node ast.Node
		end  int32
	}
	var blocks []block // what declares names for what is in it
	var open []ast.Node
	end := func() int32 {
		if len(blocks) == 0 {
			return int32(g.at(body.End()))
		}
		return blocks[len(blocks)-1].end
	}
	ast.Inspect(body, func(n ast.Node) bool {
		if n == nil {
			last := open[len(open)-1]
			open = open[:len(open)-1]
			if len(blocks) > 0 && blocks[len(blocks)-1].node == last {
				blocks = blocks[:len(blocks)-1]
			}
			return true
		}
		if len(open) > 20*maxDepth {
			g.note("nesting")
			return false
		}
		switch n := n.(type) {
		case *ast.BlockStmt, *ast.CaseClause, *ast.CommClause, *ast.IfStmt, *ast.ForStmt, *ast.SwitchStmt:
			blocks = append(blocks, block{n, int32(g.at(n.End()))})
		case *ast.TypeSwitchStmt:
			blocks = append(blocks, block{n, int32(g.at(n.End()))})
			g.typeSwitch(n)
		case *ast.RangeStmt:
			blocks = append(blocks, block{n, int32(g.at(n.End()))})
			if n.Tok == gotoken.DEFINE {
				expr := g.expr(n.X)
				if expr != "" {
					expr += "[]"
				}
				g.define(n.Key, "", n.Body.Pos(), end())
				g.define(n.Value, expr, n.Body.Pos(), end())
			}
		case *ast.FuncLit:
			blocks = append(blocks, block{n, int32(g.at(n.End()))})
			g.signature(&Symbol{from: int32(g.at(n.Pos())), to: int32(g.at(n.End()))}, n.Type)
		case *ast.AssignStmt:
			if n.Tok == gotoken.DEFINE || n.Tok == gotoken.ASSIGN {
				for i, l := range n.Lhs {
					expr := ""
					if len(n.Lhs) == len(n.Rhs) {
						expr = g.expr(n.Rhs[i])
					} else if len(n.Rhs) == 1 {
						expr = g.result(n.Rhs[0], i)
					}
					if n.Tok == gotoken.ASSIGN {
						g.set(l, expr)
						continue
					}
					g.define(l, expr, n.End(), end())
				}
			}
		case *ast.DeclStmt:
			if d, ok := n.Decl.(*ast.GenDecl); ok {
				for _, spec := range d.Specs {
					if v, ok := spec.(*ast.ValueSpec); ok {
						g.values(v, end(), false)
					} else if t, ok := spec.(*ast.TypeSpec); ok { // it hides one of the package
						g.addVar(t.Name.Name, variable{from: int32(g.at(t.Pos())), to: end()})
					}
				}
			}
		case *ast.ArrayType, *ast.MapType, *ast.ChanType, *ast.StructType, *ast.InterfaceType, *ast.FuncType:
			return false // no call in a type
		case *ast.LabeledStmt:
			g.fun[n.Label] = true
		case *ast.BranchStmt:
			return false
		case *ast.CallExpr:
			g.callExpr(n)
		case *ast.KeyValueExpr:
			if id, ok := n.Key.(*ast.Ident); ok {
				g.fun[id] = true
			}
		case *ast.SelectorExpr:
			g.fun[n.Sel] = true
			g.fun[n.X] = true
			if !g.fun[n] {
				g.reference(n, n.Sel, n.X)
			}
		case *ast.Ident:
			if !g.fun[n] && !goBuiltin[n.Name] && !g.isVariable(n.Name, int32(g.at(n.Pos()))) {
				g.reference(n, n, nil)
			}
		}
		open = append(open, n)
		return true
	})
}

func (g *goReader) define(e ast.Expr, expr string, from gotoken.Pos, to int32) {
	if id, ok := e.(*ast.Ident); ok && id.Name != "_" {
		g.fun[id] = true
		g.addVar(id.Name, variable{expr: expr, from: int32(g.at(from)), to: to, at: int32(g.at(id.Pos()))})
	}
}

// set notes another value of a variable, where it is declared: in the function, or else in
// the package.
func (g *goReader) set(e ast.Expr, expr string) {
	id, ok := e.(*ast.Ident)
	if !ok || expr == exprNull {
		return
	}
	g.fun[id] = true
	at, vs := int32(g.at(id.Pos())), g.vars[id.Name]
	for n := len(vs) - 1; n >= max(len(vs)-200, 0); n-- {
		if v := &vs[n]; v.from > 0 && v.from <= at && at < v.to {
			if len(v.expr)+len(expr) >= maxNameBytes {
				expr = ""
			}
			if !slices.Contains(strings.Split(v.expr, "\n"), expr) {
				v.expr += "\n" + expr
			}
			return
		}
	}
	g.addField(field{name: id.Name, expr: expr, at: at})
}

// typeSwitch gives the variable of switch x := y.(type) its type in each case.
func (g *goReader) typeSwitch(n *ast.TypeSwitchStmt) {
	a, ok := n.Assign.(*ast.AssignStmt)
	if !ok || len(a.Lhs) != 1 {
		return
	}
	for _, c := range n.Body.List {
		if c, ok := c.(*ast.CaseClause); ok {
			expr := ""
			if len(c.List) == 1 {
				expr = typeExpr(goType(c.List[0]))
			}
			g.define(a.Lhs[0], expr, c.Colon, int32(g.at(c.End())))
		}
	}
}

func (g *goReader) callExpr(n *ast.CallExpr) {
	fun := n.Fun
	switch x := fun.(type) {
	case *ast.IndexExpr:
		fun = x.X
	case *ast.IndexListExpr:
		fun = x.X
	}
	g.inline(n)
	g.fun[fun] = true
	c := rawCall{kind: KindCall, pos: Span{g.at(n.Pos()), g.at(n.End())}, splat: n.Ellipsis.IsValid()}
	switch x := fun.(type) {
	case *ast.Ident:
		if goBuiltin[x.Name] {
			return
		}
		c.name, c.at = x.Name, int32(g.at(x.Pos()))
	case *ast.SelectorExpr:
		c.name, c.at = x.Sel.Name, int32(g.at(x.Sel.Pos()))
		c.recv, c.expr = g.f.Content[g.at(x.X.Pos()):g.at(x.X.End())], g.expr(x.X)
	default:
		return
	}
	for _, a := range n.Args {
		c.args = append(c.args, Span{g.at(a.Pos()), g.at(a.End())})
		if _, ok := a.(*ast.CallExpr); ok && len(n.Args) == 1 { // f(g()) with several results
			c.splat = true
		}
	}
	g.addCall(c)
}

// inline makes a function of the literal that a route is declared with.
func (g *goReader) inline(n *ast.CallExpr) {
	name := g.names[g.f.line(g.at(n.Lparen))]
	if name == "" || len(n.Args) == 0 {
		return
	}
	if lit := innerFunc(n.Args[len(n.Args)-1], 0); lit != nil && !g.fun[lit] {
		g.fun[lit] = true
		s := &Symbol{Kind: KindFunction, Name: name, inline: true}
		g.symbol(s, lit, lit.Body)
		g.signature(s, lit.Type)
	}
}

// innerFunc returns the function literal in an argument, as in login(http.HandlerFunc(func...)).
func innerFunc(x ast.Expr, depth int) *ast.FuncLit {
	if lit, ok := x.(*ast.FuncLit); ok {
		return lit
	}
	if call, ok := x.(*ast.CallExpr); ok && depth < 3 {
		for _, a := range call.Args {
			if lit := innerFunc(a, depth+1); lit != nil {
				return lit
			}
		}
	}
	return nil
}

func (g *goReader) reference(n ast.Node, name *ast.Ident, x ast.Expr) {
	c := rawCall{name: name.Name, kind: KindRef, at: int32(g.at(name.Pos())), pos: Span{g.at(n.Pos()), g.at(n.End())}, splat: true}
	if x != nil {
		if c.expr = g.expr(x); c.expr == "" {
			return
		}
		c.recv = g.f.Content[g.at(x.Pos()):g.at(x.End())]
	}
	g.addCall(c)
}
