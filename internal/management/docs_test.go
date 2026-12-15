package management_test

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/zibyn/polaris/internal/management"
)

type routeKey struct {
	method string
	path   string
}

func (r routeKey) String() string { return r.method + " " + r.path }

var permissionRe = regexp.MustCompile("^Needs `([a-z:-]+)`\\.$")

// registeredRoutes reads the OpenAPI document served by the registered
// Management API and returns each route's required Permission ("" for any
// Management API Role), as carried by the operation description from its
// route metadata.
func registeredRoutes(t *testing.T) map[routeKey]string {
	t.Helper()
	svc := management.New("https://polaris.example", management.Deps{})
	mux := http.NewServeMux()
	svc.Register(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, management.Prefix+"/openapi.json", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("openapi: %d", w.Code)
	}
	var doc struct {
		Paths map[string]map[string]struct {
			Description string `json:"description"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	routes := map[routeKey]string{}
	for path, ops := range doc.Paths {
		for method, op := range ops {
			m := strings.ToUpper(method)
			switch m {
			case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			default:
				continue
			}
			var permission string
			switch {
			case op.Description == "Needs any Management API Role.":
				permission = ""
			default:
				match := permissionRe.FindStringSubmatch(op.Description)
				if match == nil {
					t.Fatalf("%s %s: cannot read Permission from description %q", m, path, op.Description)
				}
				permission = match[1]
			}
			routes[routeKey{m, path}] = permission
		}
	}
	if len(routes) == 0 {
		t.Fatal("no routes registered")
	}
	return routes
}

var (
	methodRe = regexp.MustCompile(`\b(GET|POST|PUT|PATCH|DELETE)\b`)
	pathRe   = regexp.MustCompile(`/[A-Za-z0-9_{][^\s` + "`" + `、，,。；;]*`)
)

// parseDocPermissionTable reads the Permission table in docs/management-api.md
// into route -> Permission. "任一 Role" maps to "".
func parseDocPermissionTable(t *testing.T, doc string) map[routeKey]string {
	t.Helper()
	const heading = "## 各接口所需 Permission"
	start := strings.Index(doc, heading)
	if start < 0 {
		t.Fatalf("docs/management-api.md: missing %q", heading)
	}
	section := doc[start+len(heading):]
	if end := strings.Index(section, "\n## "); end >= 0 {
		section = section[:end]
	}
	routes := map[routeKey]string{}
	for _, line := range strings.Split(section, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "|") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		if len(cells) != 2 {
			continue
		}
		permission := strings.Trim(strings.TrimSpace(cells[0]), "`")
		endpoints := strings.TrimSpace(cells[1])
		if permission == "Permission" || strings.HasPrefix(permission, "---") {
			continue
		}
		if permission == "任一 Role" {
			permission = ""
		}
		for _, segment := range strings.Split(endpoints, "、") {
			paths := pathRe.FindAllString(segment, -1)
			methods := methodRe.FindAllString(segment, -1)
			if len(paths) != 1 || len(methods) == 0 {
				t.Fatalf("cannot parse Permission table entry %q", segment)
			}
			for _, method := range methods {
				r := routeKey{method, paths[0]}
				if prev, ok := routes[r]; ok {
					t.Fatalf("%s listed twice in Permission table (%q and %q)", r, prev, permission)
				}
				routes[r] = permission
			}
		}
	}
	if len(routes) == 0 {
		t.Fatal("docs/management-api.md: parsed no Permission table entries")
	}
	return routes
}

func TestManagementAPIPermissionTableMatchesRoutes(t *testing.T) {
	docBytes, err := os.ReadFile(filepath.Join("..", "..", "docs", "management-api.md"))
	if err != nil {
		t.Fatal(err)
	}
	want := registeredRoutes(t)
	got := parseDocPermissionTable(t, string(docBytes))

	var problems []string
	for r, permission := range want {
		docPermission, ok := got[r]
		switch {
		case !ok:
			problems = append(problems, "missing from doc: "+r.String()+" (needs "+permissionLabel(permission)+")")
		case docPermission != permission:
			problems = append(problems, r.String()+": doc says "+permissionLabel(docPermission)+", route needs "+permissionLabel(permission))
		}
	}
	for r := range got {
		if _, ok := want[r]; !ok {
			problems = append(problems, "listed in doc but not registered: "+r.String())
		}
	}
	slices.Sort(problems)
	if len(problems) > 0 {
		t.Fatalf("docs/management-api.md Permission table disagrees with registered Management API routes:\n  %s", strings.Join(problems, "\n  "))
	}
}

func permissionLabel(p string) string {
	if p == "" {
		return "any Management API Role"
	}
	return p
}

// mayManageRoutesFromSource maps each registered route to the Go handler
// method named in its huma registration, and finds every handler method that
// reaches mayManage directly, through helper methods/functions, or through
// closures. Every registered route must be mapped: an unrecognised
// registration shape is a test failure, not a silent skip.
func mayManageRoutesFromSource(t *testing.T) map[routeKey]bool {
	t.Helper()
	files, err := parseManagementFiles()
	if err != nil {
		t.Fatal(err)
	}
	routes, err := mayManageRoutes(files, registeredRoutes(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) == 0 {
		t.Fatal("found no Management API routes that reach mayManage")
	}
	return routes
}

func parseManagementFiles() (map[string]*ast.File, error) {
	entries, err := os.ReadDir(".")
	if err != nil {
		return nil, err
	}
	fset := token.NewFileSet()
	files := map[string]*ast.File{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			return nil, err
		}
		files[name] = f
	}
	return files, nil
}

// mayManageRoutes is the analysis behind mayManageRoutesFromSource. It takes
// the parsed sources and the full registered route set so tests can exercise
// its failure modes with synthetic sources.
func mayManageRoutes(files map[string]*ast.File, registered map[routeKey]string) (map[routeKey]bool, error) {
	mapped := map[routeKey]string{}
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			r, handler, ok := registeredCall(call)
			if ok {
				mapped[r] = handler
			}
			return true
		})
	}
	var unmapped []string
	for r := range registered {
		if _, ok := mapped[r]; !ok {
			unmapped = append(unmapped, r.String())
		}
	}
	for r := range mapped {
		if _, ok := registered[r]; !ok {
			unmapped = append(unmapped, r.String()+" (mapped but not registered)")
		}
	}
	slices.Sort(unmapped)
	if len(unmapped) > 0 {
		return nil, fmt.Errorf("cannot map Management API routes to handlers: %s", strings.Join(unmapped, ", "))
	}

	serviceMethods := map[string]bool{}
	for _, f := range files {
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if ok && fn.Recv != nil && serviceReceiver(fn.Recv) {
				serviceMethods[fn.Name.Name] = true
			}
		}
	}

	bodies := map[string][]ast.Node{}
	for _, f := range files {
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Body == nil {
					continue
				}
				key := "func:" + d.Name.Name
				if d.Recv != nil {
					key = "method:" + d.Name.Name
				}
				bodies[key] = append(bodies[key], d.Body)
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, value := range vs.Values {
						lit, ok := value.(*ast.FuncLit)
						if !ok || len(vs.Names) == 0 {
							continue
						}
						name := vs.Names[min(i, len(vs.Names)-1)].Name
						bodies["func:"+name] = append(bodies["func:"+name], lit.Body)
					}
				}
			}
		}
	}

	calls := map[string][]string{}
	direct := map[string]bool{}
	for key, nodes := range bodies {
		for _, body := range nodes {
			ast.Inspect(body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch fun := call.Fun.(type) {
				case *ast.Ident:
					calls[key] = append(calls[key], "func:"+fun.Name)
				case *ast.SelectorExpr:
					called := fun.Sel.Name
					if called == "mayManage" {
						direct[key] = true
					} else if serviceMethods[called] {
						calls[key] = append(calls[key], "method:"+called)
					}
				}
				return true
			})
		}
	}
	required := map[string]bool{}
	for key := range direct {
		required[key] = true
	}
	for changed := true; changed; {
		changed = false
		for key, callees := range calls {
			if required[key] {
				continue
			}
			for _, callee := range callees {
				if required[callee] {
					required[key] = true
					changed = true
					break
				}
			}
		}
	}

	routes := map[routeKey]bool{}
	for r, handler := range mapped {
		if required["method:"+handler] {
			routes[r] = true
		}
	}
	return routes, nil
}

// TestMayManageRoutesSyntheticSources checks that the analysis propagates
// mayManage through package helpers and closures, and fails on a registered
// route whose registration shape it cannot map.
func TestMayManageRoutesSyntheticSources(t *testing.T) {
	parse := func(t *testing.T, name, src string) map[string]*ast.File {
		t.Helper()
		f, err := parser.ParseFile(token.NewFileSet(), name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]*ast.File{name: f}
	}
	const route = "PUT /things/{id}"
	registered := map[routeKey]string{{http.MethodPut, "/things/{id}"}: "things:write"}

	t.Run("package helper", func(t *testing.T) {
		src := `package management
func (s *Service) register(api huma.API) {
	op(api, http.MethodPut, "put-thing", "things:write", "/things/{id}", "Set a thing", s.putThing)
}
func (s *Service) putThing(ctx context.Context, in *input) (*output, error) {
	return nil, checkSub(s, in.Sub)
}
func checkSub(s *Service, sub string) error {
	return s.mayManage(context.Background(), sub)
}
`
		routes, err := mayManageRoutes(parse(t, "synthetic.go", src), registered)
		if err != nil {
			t.Fatal(err)
		}
		if !routes[routeKey{http.MethodPut, "/things/{id}"}] {
			t.Fatalf("package helper call did not taint the route (%v)", route)
		}
	})

	t.Run("closure", func(t *testing.T) {
		src := `package management
func (s *Service) register(api huma.API) {
	op(api, http.MethodPut, "put-thing", "things:write", "/things/{id}", "Set a thing", s.putThing)
}
func (s *Service) putThing(ctx context.Context, in *input) (*output, error) {
	check := func() error { return s.mayManage(ctx, in.Sub) }
	return nil, check()
}
`
		routes, err := mayManageRoutes(parse(t, "synthetic.go", src), registered)
		if err != nil {
			t.Fatal(err)
		}
		if !routes[routeKey{http.MethodPut, "/things/{id}"}] {
			t.Fatalf("closure call did not taint the route (%v)", route)
		}
	})

	t.Run("unmapped registration", func(t *testing.T) {
		src := `package management
func (s *Service) register(api huma.API) {
	huma.Register(api, huma.Operation{Method: http.MethodPut, Path: "/things/{id}"}, s.putThing)
}
func (s *Service) putThing(ctx context.Context, in *input) (*output, error) {
	return nil, s.mayManage(ctx, in.Sub)
}
`
		_, err := mayManageRoutes(parse(t, "synthetic.go", src), registered)
		if err == nil || !strings.Contains(err.Error(), "PUT /things/{id}") {
			t.Fatalf("unmapped route error = %v, want mention of PUT /things/{id}", err)
		}
	})
}

func serviceReceiver(recv *ast.FieldList) bool {
	if len(recv.List) != 1 {
		return false
	}
	star, ok := recv.List[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	id, ok := star.X.(*ast.Ident)
	return ok && id.Name == "Service"
}

var httpMethodNames = map[string]string{
	"MethodGet": "GET", "MethodPost": "POST", "MethodPut": "PUT",
	"MethodPatch": "PATCH", "MethodDelete": "DELETE",
}

// registeredCall recognises op(...), get(...) and huma.Register(..., logoOp(...), ...).
func registeredCall(call *ast.CallExpr) (routeKey, string, bool) {
	if id, ok := call.Fun.(*ast.Ident); ok {
		switch id.Name {
		case "op":
			if len(call.Args) < 7 {
				return routeKey{}, "", false
			}
			method := httpMethod(call.Args[1])
			path := stringLit(call.Args[4])
			handler := serviceMethod(call.Args[6])
			if method != "" && path != "" && handler != "" {
				return routeKey{method, path}, handler, true
			}
		case "get":
			if len(call.Args) < 6 {
				return routeKey{}, "", false
			}
			path := stringLit(call.Args[3])
			handler := serviceMethod(call.Args[5])
			if path != "" && handler != "" {
				return routeKey{"GET", path}, handler, true
			}
		}
	}
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Register" && len(call.Args) >= 3 {
		if logo, ok := call.Args[1].(*ast.CallExpr); ok {
			if id, ok := logo.Fun.(*ast.Ident); ok && id.Name == "logoOp" && len(logo.Args) >= 3 {
				path := stringLit(logo.Args[2])
				handler := serviceMethod(call.Args[2])
				if path != "" && handler != "" {
					return routeKey{"PUT", path}, handler, true
				}
			}
		}
	}
	return routeKey{}, "", false
}

func httpMethod(expr ast.Expr) string {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	return httpMethodNames[sel.Sel.Name]
}

func stringLit(expr ast.Expr) string {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return ""
	}
	s, err := strconv.Unquote(lit.Value)
	if err != nil {
		return ""
	}
	return s
}

func serviceMethod(expr ast.Expr) string {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	if id, ok := sel.X.(*ast.Ident); ok && id.Name == "s" {
		return sel.Sel.Name
	}
	return ""
}

var routeTokenRe = regexp.MustCompile(`\b(GET|POST|PUT|PATCH|DELETE)\s+(/[A-Za-z0-9_{}/-]+)`)

func docBullet(t *testing.T, doc, prefix string) string {
	t.Helper()
	start := strings.Index(doc, prefix)
	if start < 0 {
		t.Fatalf("docs/management-api.md: missing bullet %q", prefix)
	}
	rest := doc[start:]
	end := len(rest)
	for _, stop := range []string{"\n- ", "\n\n", "\n## "} {
		if i := strings.Index(rest, stop); i >= 0 && i < end {
			end = i
		}
	}
	return rest[:end]
}

func routeTokens(t *testing.T, text string) map[routeKey]bool {
	t.Helper()
	routes := map[routeKey]bool{}
	for _, m := range routeTokenRe.FindAllStringSubmatch(text, -1) {
		routes[routeKey{m[1], m[2]}] = true
	}
	return routes
}

func TestManagementAPIAdminRuleListMatchesMayManage(t *testing.T) {
	docBytes, err := os.ReadFile(filepath.Join("..", "..", "docs", "management-api.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(docBytes)
	want := mayManageRoutesFromSource(t)
	got := routeTokens(t, docBullet(t, doc, "- **对管理员动手**"))

	var problems []string
	for r := range want {
		if !got[r] {
			problems = append(problems, "route reaches mayManage but is missing from 对管理员动手: "+r.String())
		}
	}
	for r := range got {
		if !want[r] {
			problems = append(problems, "listed in 对管理员动手 but does not reach mayManage: "+r.String())
		}
	}
	slices.Sort(problems)
	if len(problems) > 0 {
		t.Fatalf("docs/management-api.md 对管理员动手 list disagrees with mayManage call sites:\n  %s", strings.Join(problems, "\n  "))
	}
}

func TestManagementAPIAdminRuleExceptionsMatchMayManage(t *testing.T) {
	docBytes, err := os.ReadFile(filepath.Join("..", "..", "docs", "management-api.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(docBytes)
	registered := registeredRoutes(t)
	mayManage := mayManageRoutesFromSource(t)
	exceptions := routeTokens(t, docBullet(t, doc, "- **例外**"))
	if len(exceptions) == 0 {
		t.Fatal("docs/management-api.md: 对管理员的例外 bullet lists no routes")
	}
	var problems []string
	for r := range exceptions {
		if _, ok := registered[r]; !ok {
			problems = append(problems, "exception route is not registered: "+r.String())
		}
		if mayManage[r] {
			problems = append(problems, "exception route already reaches mayManage: "+r.String())
		}
	}
	slices.Sort(problems)
	if len(problems) > 0 {
		t.Fatalf("docs/management-api.md exception list disagrees with mayManage call sites:\n  %s", strings.Join(problems, "\n  "))
	}
}
