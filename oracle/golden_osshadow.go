package main

// runOSShadow builds the pure logic of another host's Go files on the oracle
// host. Files such as futex_windows.go mix portable bookkeeping with calls
// into golang.org/x/sys/windows that do not compile on Linux. The helper
// copies the chosen files whatever their GOOS, drops the named declarations
// that reach the host, removes the imports that become unused, renames the
// package to main, and runs the result with emitter files from an oracle
// directory. Emitters supply whatever the dropped declarations or uncopied
// files provided (often a type alias such as `type Mutex = sync.Mutex`).
//
// Copied files get a "_shadow.go" suffix, so a name like futex_windows.go no
// longer carries a GOOS constraint. Emitter files must start with
// `//go:build ignore` so the oracle build skips them.
//
// Host behavior (real Win32 or Darwin calls) cannot run here; oracle/hostgolden
// records it on each CI runner instead.

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/tools/go/ast/astutil"
)

// osShadow names the files of one shadow build.
type osShadow struct {
	src     string   // package directory under .references, e.g. "pkg/sync"
	pkg     string   // the package name in those files
	files   []string // files to copy, whatever their GOOS and GOARCH
	drop    []string // top-level names to delete: funcs, "Type.Method", vars, consts, types; "file.go:Name" limits a drop to one file
	emitDir string   // emitter directory under oracle/
	// rewrite holds exact source edits per file; each must apply once. Use
	// it only to point a call that the oracle host's GOARCH lacks at an
	// emitter copy of the other architecture's function.
	rewrite map[string][][2]string
	// replaceAll holds edits applied to every occurrence in every file,
	// before rewrite. It points host calls at an emitter seam, such as
	// unix.Fstat at a scripted fake (oracle/golden_ext4litedarwin.go).
	replaceAll [][2]string
	// module, when set, builds the copy as a nested module of that path
	// under z.gfire.dev/gvx, so it may import the tree's internal packages.
	module string
	// keep, when set, drops every top-level declaration it does not name
	// (imports aside), so a step can lift a few functions out of a large
	// package file. Each kept name must exist.
	keep []string
	// srcRoot, when set, is the absolute directory that src is relative to
	// instead of .references, such as a module in the module cache.
	srcRoot string
}

func runOSShadow(sh osShadow, out string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(oracleDir, "osshadow_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	drop := make(map[string]bool, len(sh.drop))
	for _, d := range sh.drop {
		drop[d] = true
	}
	dropped := make(map[string]bool)
	var keep map[string]bool
	if len(sh.keep) > 0 {
		keep = make(map[string]bool, len(sh.keep))
		for _, k := range sh.keep {
			keep[k] = false
		}
	}
	for _, name := range sh.files {
		srcDir := filepath.Join(oracleDir, "..", ".references", sh.src)
		if sh.srcRoot != "" {
			srcDir = filepath.Join(sh.srcRoot, sh.src)
		}
		b, err := os.ReadFile(filepath.Join(srcDir, name))
		if err != nil {
			return err
		}
		src := string(b)
		for _, e := range sh.replaceAll {
			src = strings.ReplaceAll(src, e[0], e[1])
		}
		for _, e := range sh.rewrite[name] {
			if strings.Count(src, e[0]) != 1 {
				return fmt.Errorf("%s: rewrite %q does not apply exactly once", name, e[0])
			}
			src = strings.Replace(src, e[0], e[1], 1)
		}
		s, err := osShadowRewriteKeep(name, buildLine.ReplaceAllString(src, ""), sh.pkg, drop, dropped, keep)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if err := os.WriteFile(filepath.Join(tmp, strings.TrimSuffix(name, ".go")+"_shadow.go"), s, 0o644); err != nil {
			return err
		}
	}
	for _, d := range sh.drop {
		if !dropped[d] {
			return fmt.Errorf("%s: no declaration %s to drop", sh.src, d)
		}
	}
	for k, seen := range keep {
		if !seen {
			return fmt.Errorf("%s: no declaration %s to keep", sh.src, k)
		}
	}
	emits, err := os.ReadDir(filepath.Join(oracleDir, sh.emitDir))
	if err != nil {
		return err
	}
	for _, e := range emits {
		b, err := os.ReadFile(filepath.Join(oracleDir, sh.emitDir, e.Name()))
		if err != nil {
			return err
		}
		s := buildLine.ReplaceAllString(string(b), "")
		if err := os.WriteFile(filepath.Join(tmp, "zz_"+e.Name()), []byte(s), 0o644); err != nil {
			return err
		}
	}
	abs, err := filepath.Abs(out)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "run", "./"+filepath.Base(tmp), abs)
	cmd.Dir = oracleDir
	if sh.module != "" {
		if err := osShadowModule(oracleDir, tmp, sh.module); err != nil {
			return err
		}
		cmd = exec.Command("go", "run", ".", abs)
		cmd.Dir = tmp
	}
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	var stderr bytes.Buffer
	cmd.Stdout = os.Stdout
	cmd.Stderr = &stderr
	if err := runNested(cmd); err != nil {
		return fmt.Errorf("%v: %s", err, stderr.String())
	}
	return nil
}

// osShadowModule writes the go.mod and go.sum of a nested module named
// module into tmp, with the oracle's requirements and replacements.
func osShadowModule(oracleDir, tmp, module string) error {
	mod, err := os.ReadFile(filepath.Join(oracleDir, "go.mod"))
	if err != nil {
		return err
	}
	refs := filepath.Join(oracleDir, "..", ".references")
	m := strings.Replace(string(mod), "module gvx.oracle\n", "module "+module+"\n", 1)
	m = strings.Replace(m, "=> ../.references", "=> "+refs, 1)
	if err := os.WriteFile(filepath.Join(tmp, "go.mod"), []byte(m), 0o644); err != nil {
		return err
	}
	sum, err := os.ReadFile(filepath.Join(oracleDir, "go.sum"))
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(tmp, "go.sum"), sum, 0o644)
}

// osShadowRewrite renames the package, deletes the dropped declarations, and
// removes imports that nothing uses any more.
func osShadowRewrite(name, src, pkg string, drop, dropped map[string]bool) ([]byte, error) {
	return osShadowRewriteKeep(name, src, pkg, drop, dropped, nil)
}

// osShadowRewriteKeep is osShadowRewrite that, with a non-nil keep map, also
// deletes every declaration whose name is not a key of keep and marks the
// kept ones true.
func osShadowRewriteKeep(name, src, pkg string, drop, dropped, keep map[string]bool) ([]byte, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, src, parser.ParseComments)
	if err != nil {
		return nil, err
	}
	if f.Name.Name != pkg {
		return nil, fmt.Errorf("package %s, want %s", f.Name.Name, pkg)
	}
	f.Name.Name = "main"
	var decls []ast.Decl
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			key := d.Name.Name
			if d.Recv != nil && len(d.Recv.List) == 1 {
				key = osShadowRecvName(d.Recv.List[0].Type) + "." + key
			}
			if k := osShadowDropKey(name, key, drop); k != "" {
				dropped[k] = true
				continue
			}
			if keep != nil {
				if _, ok := keep[key]; !ok {
					continue
				}
				keep[key] = true
			}
		case *ast.GenDecl:
			var specs []ast.Spec
			for _, sp := range d.Specs {
				var names []*ast.Ident
				switch sp := sp.(type) {
				case *ast.ValueSpec:
					names = sp.Names
				case *ast.TypeSpec:
					names = []*ast.Ident{sp.Name}
				}
				if keep != nil && len(names) > 0 {
					kept := false
					for _, id := range names {
						if _, ok := keep[id.Name]; ok {
							keep[id.Name] = true
							kept = true
						}
					}
					if !kept {
						continue
					}
				}
				n := 0
				for _, id := range names {
					if k := osShadowDropKey(name, id.Name, drop); k != "" {
						dropped[k] = true
						n++
					}
				}
				if n > 0 && n != len(names) {
					return nil, fmt.Errorf("drop %s: the spec declares other names too", names[0].Name)
				}
				if n == 0 {
					specs = append(specs, sp)
				}
			}
			if len(specs) == 0 && d.Tok != token.IMPORT {
				continue
			}
			d.Specs = specs
		}
		decls = append(decls, d)
	}
	f.Decls = decls
	// Comments of deleted declarations would otherwise float into the output.
	f.Comments = nil
	for _, imp := range append([]*ast.ImportSpec(nil), f.Imports...) {
		if imp.Name != nil && (imp.Name.Name == "_" || imp.Name.Name == ".") {
			continue
		}
		path, _ := strconv.Unquote(imp.Path.Value)
		if !astutil.UsesImport(f, path) {
			var local string
			if imp.Name != nil {
				local = imp.Name.Name
			}
			astutil.DeleteNamedImport(fset, f, local, path)
		}
	}
	var buf bytes.Buffer
	if err := format.Node(&buf, fset, f); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// osShadowDropKey returns the drop entry that deletes key in file name, or "".
func osShadowDropKey(name, key string, drop map[string]bool) string {
	if fk := name + ":" + key; drop[fk] {
		return fk
	}
	if drop[key] {
		return key
	}
	return ""
}

func osShadowRecvName(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.StarExpr:
		return osShadowRecvName(e.X)
	case *ast.IndexExpr:
		return osShadowRecvName(e.X)
	case *ast.IndexListExpr:
		return osShadowRecvName(e.X)
	case *ast.Ident:
		return e.Name
	}
	return ""
}
