package remediation

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Every note names its sentence and fills every value of it, and no sentence is left over.
func TestNotesMatchTheirSentences(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(f fs.FileInfo) bool { return !strings.HasSuffix(f.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	literal := func(e ast.Expr) string {
		if l, ok := e.(*ast.BasicLit); ok {
			s, _ := strconv.Unquote(l.Value)
			return s
		}
		return ""
	}
	used := map[string]bool{}
	ast.Inspect(pkgs["remediation"], func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		if fn, ok := call.Fun.(*ast.Ident); !ok || fn.Name != "note" {
			return true
		}
		at, code := fset.Position(call.Pos()), literal(call.Args[0])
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
	})
	for code := range notes {
		if !used[code] {
			t.Errorf("no plan uses %q", code)
		}
	}
}
