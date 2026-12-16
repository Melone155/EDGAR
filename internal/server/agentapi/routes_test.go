package agentapi

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// TestAgentRoutesRequireDevice: Jede Route der Agent-Schnittstelle prüft das
// Gerätezertifikat (requireDevice), einzige Ausnahme ist die Registrierung
// (Einmal-Token). Neue Routen fallen automatisch unter diese Prüfung.
func TestAgentRoutesRequireDevice(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	fset := token.NewFileSet()
	routes := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) != 2 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "HandleFunc" && sel.Sel.Name != "Handle") {
				return true
			}
			routes++
			pattern := exprString(call.Args[0])
			if strings.Contains(pattern, "PathEnroll") {
				return true
			}
			h, ok := call.Args[1].(*ast.CallExpr)
			if !ok {
				t.Errorf("%s: %s ohne requireDevice", fset.Position(call.Pos()), pattern)
				return true
			}
			if hs, ok := h.Fun.(*ast.SelectorExpr); !ok || hs.Sel.Name != "requireDevice" {
				t.Errorf("%s: %s ohne requireDevice", fset.Position(call.Pos()), pattern)
			}
			return true
		})
	}
	if routes < 10 {
		t.Fatalf("nur %d Routen gefunden – Auslesen kaputt?", routes)
	}
}

func exprString(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.BasicLit:
		return v.Value
	case *ast.BinaryExpr:
		return exprString(v.X) + "+" + exprString(v.Y)
	case *ast.SelectorExpr:
		return exprString(v.X) + "." + v.Sel.Name
	case *ast.Ident:
		return v.Name
	}
	return "?"
}
