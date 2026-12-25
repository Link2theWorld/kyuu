package remediation

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Every note names its sentence and fills every value of it, and no sentence is left over.
func TestNotesMatchTheirSentences(t *testing.T) {
	fset := token.NewFileSet()
	var files []*ast.File
	// The packages beside this one write plans for what is no host.
	for _, dir := range []string{".", "../ad", "../ci", "../cloud", "../cloudflare", "../k8s", "../zerotrust"} {
		pkgs, err := parser.ParseDir(fset, dir, func(f fs.FileInfo) bool { return !strings.HasSuffix(f.Name(), "_test.go") }, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range pkgs {
			files = slices.AppendSeq(files, maps.Values(p.Files))
		}
	}
	literal := func(e ast.Expr) string {
		if l, ok := e.(*ast.BasicLit); ok {
			s, _ := strconv.Unquote(l.Value)
			return s
		}
		return ""
	}
	used := map[string]bool{}
	inspect := func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		switch fn := call.Fun.(type) {
		case *ast.Ident:
			if fn.Name != "note" {
				return true
			}
		case *ast.SelectorExpr:
			if pkg, ok := fn.X.(*ast.Ident); !ok || pkg.Name != "remediation" || fn.Sel.Name != "Note" {
				return true
			}
		default:
			return true
		}
		at, code := fset.Position(call.Pos()), literal(call.Args[0])
		if code == "" {
			return true // Note itself
		}
		used[code] = true
		filled := map[string]bool{}
		for i := 1; i < len(call.Args); i += 2 {
			filled[literal(call.Args[i])] = true
		}
		text, ok := notes[code]
		if !ok {
			t.Errorf("%s: no sentence for %q", at, code)
		}
		for _, v := range regexp.MustCompile(`\{(\w+)\}`).FindAllStringSubmatch(text, -1) {
			if !filled[v[1]] {
				t.Errorf("%s: %s leaves {%s} empty", at, code, v[1])
			}
		}
		for name := range filled {
			if !strings.Contains(text, "{"+name+"}") {
				t.Errorf("%s: %s has no {%s}", at, code, name)
			}
		}
		return true
	}
	for _, f := range files {
		ast.Inspect(f, inspect)
	}
	for code := range notes {
		if !used[code] {
			t.Errorf("no plan uses %q", code)
		}
	}
}
