package db

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The Web audit catalog is the one list of events the console can name and
// group. Every event the backend writes to audit_log must be in it, or the
// audit page silently falls back to 其他操作.
func TestBackendAuditEventsAreInCatalog(t *testing.T) {
	catalogBytes, err := os.ReadFile(filepath.Join("..", "..", "web", "src", "lib", "audit-events.json"))
	if err != nil {
		t.Fatal(err)
	}
	var catalog []struct {
		Event    string `json:"event"`
		Name     string `json:"name"`
		Group    string `json:"group"`
		SelfOnly bool   `json:"selfOnly"`
	}
	if err := json.Unmarshal(catalogBytes, &catalog); err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	for _, e := range catalog {
		if e.Event == "" || e.Name == "" || e.Group == "" {
			t.Errorf("catalog entry %+v needs event, name and group", e)
		}
		if known[e.Event] {
			t.Errorf("catalog lists %q twice", e.Event)
		}
		known[e.Event] = true
	}

	// SQL: event names are the string literals in each INSERT INTO audit_log.
	sqlFiles, err := filepath.Glob(filepath.Join("queries", "*.sql"))
	if err != nil || len(sqlFiles) == 0 {
		t.Fatalf("no queries: %v", err)
	}
	insertAudit := regexp.MustCompile(`(?is)INSERT\s+INTO\s+audit_log\b[^;]*;`)
	eventLiteral := regexp.MustCompile(`'([a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+)'`)
	found := map[string]string{}
	for _, f := range sqlFiles {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, stmt := range insertAudit.FindAllString(string(b), -1) {
			for _, m := range eventLiteral.FindAllStringSubmatch(stmt, -1) {
				found[m[1]] = f
			}
		}
	}

	// Go: literal events passed as Event: in AuditParams, or as a string
	// literal argument to an audit-writing helper that takes the event name.
	eventRE := regexp.MustCompile(`^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$`)
	helpers := map[string]bool{
		"writeAudit": true,
		"Disable": true,
		"auditApplication": true,
		"replaceAvatar": true,
	}
	err = filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "sqlc" || d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, b, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.KeyValueExpr:
				key, ok := n.Key.(*ast.Ident)
				if !ok || key.Name != "Event" {
					return true
				}
				if lit, ok := n.Value.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					if v, err := strconv.Unquote(lit.Value); err == nil {
						found[v] = path
					}
				}
			case *ast.CallExpr:
				name := ""
				switch f := n.Fun.(type) {
				case *ast.Ident:
					name = f.Name
				case *ast.SelectorExpr:
					name = f.Sel.Name
				}
				if !helpers[name] {
					return true
				}
				for _, arg := range n.Args {
					lit, ok := arg.(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						continue
					}
					v, err := strconv.Unquote(lit.Value)
					if err == nil && eventRE.MatchString(v) {
						found[v] = path
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) == 0 {
		t.Fatal("scanned no audit events")
	}

	var missing []string
	for event, source := range found {
		if !known[event] {
			missing = append(missing, event+" ("+source+")")
		}
	}
	slices.Sort(missing)
	if len(missing) > 0 {
		t.Errorf("backend audit events missing from web/src/lib/audit-events.json: %s", strings.Join(missing, ", "))
	}
}
