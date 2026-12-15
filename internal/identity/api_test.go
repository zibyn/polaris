package identity

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ADR 0018: identity's exported API must not mention sqlc generated types.
func TestExportedAPINoSQLC(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(".", name), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || !fn.Name.IsExported() {
				continue
			}
			refs := sqlcRefs(fn.Type)
			if len(refs) > 0 {
				t.Errorf("%s: exported %s mentions sqlc: %v", fset.Position(fn.Pos()), fn.Name.Name, refs)
			}
		}
	}
}

func sqlcRefs(node ast.Node) []string {
	var refs []string
	ast.Inspect(node, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			if id, ok := n.X.(*ast.Ident); ok && id.Name == "sqlc" {
				refs = append(refs, n.Sel.Name)
			}
		case *ast.Ident:
			if n.Name == "sqlc" {
				refs = append(refs, "sqlc")
			}
		}
		return true
	})
	return refs
}
