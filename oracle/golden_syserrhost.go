package main

// Golden data for the host translation tables of pkg/syserr on macOS and
// Windows hosts. The oracle cannot run Go code for those hosts, so it
// type-checks internal/xsys/unix for each GOOS and reads the errno constants
// that syserr.go passes to newWithHost.
//
//	host <goos> <maxErrno> <winsockBase> <winsockMax>
//	errno <goos> <host errno name> <value>

import (
	"bufio"
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/tools/go/packages"
)

func init() { registerGolden("syserrhost", goldenSyserrhost) }

// syserrhostNames returns the host errno names that newWithHost receives in
// the portable syserr.go, in declaration order.
func syserrhostNames() ([]string, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join("..", ".references", "pkg", "syserr", "syserr.go"), nil, 0)
	if err != nil {
		return nil, err
	}
	var names []string
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "newWithHost" && len(call.Args) == 3 {
			if sel, ok := call.Args[2].(*ast.SelectorExpr); ok {
				names = append(names, sel.Sel.Name)
			}
		}
		return true
	})
	return names, nil
}

// syserrhostConsts type-checks pkg for goos and returns the named integer constants.
func syserrhostConsts(dir, pattern, goos string, names []string) (map[string]int64, error) {
	cfg := &packages.Config{
		Mode: packages.NeedTypes | packages.NeedName,
		Dir:  dir,
		Env:  append(os.Environ(), "GOOS="+goos, "GOARCH=amd64", "CGO_ENABLED=0"),
	}
	pkgs, err := packages.Load(cfg, pattern)
	if err != nil {
		return nil, err
	}
	if len(pkgs) != 1 || len(pkgs[0].Errors) > 0 {
		return nil, fmt.Errorf("load %s for %s: %v", pattern, goos, pkgs[0].Errors)
	}
	out := map[string]int64{}
	for _, n := range names {
		obj, ok := pkgs[0].Types.Scope().Lookup(n).(*types.Const)
		if !ok {
			return nil, fmt.Errorf("%s: %s is not a constant on %s", pattern, n, goos)
		}
		v, ok := constant.Int64Val(constant.ToInt(obj.Val()))
		if !ok {
			return nil, fmt.Errorf("%s: %s is not an integer", pattern, n)
		}
		out[n] = v
	}
	return out, nil
}

func goldenSyserrhost(dir string) error {
	names, err := syserrhostNames()
	if err != nil {
		return err
	}
	ref := filepath.Join("..", ".references")
	tables := map[string]map[string]int64{}
	for _, goos := range []string{"darwin", "windows"} {
		vals, err := syserrhostConsts(ref, "./internal/xsys/unix", goos, names)
		if err != nil {
			return err
		}
		tables[goos] = vals
	}
	// The table bounds are literal constants in the host files.
	bvals := map[string]map[string]int64{}
	for goos, file := range map[string]string{"darwin": "host_darwin.go", "windows": "host_windows.go"} {
		v, err := syserrhostBounds(filepath.Join(ref, "pkg", "syserr", file))
		if err != nil {
			return err
		}
		bvals[goos] = v
	}
	return createText(filepath.Join(dir, "hosttables.txt"), func(w *bufio.Writer) {
		fmt.Fprintf(w, "host darwin %d 0 0\n", bvals["darwin"]["maxErrno"])
		fmt.Fprintf(w, "host windows %d %d %d\n", bvals["windows"]["maxErrno"], bvals["windows"]["winsockBase"], bvals["windows"]["winsockMax"])
		for _, goos := range []string{"darwin", "windows"} {
			for _, n := range names {
				fmt.Fprintf(w, "errno %s %s %d\n", goos, n, tables[goos][n])
			}
		}
	})
}

// syserrhostBounds returns the integer literal constants of a file.
func syserrhostBounds(path string) (map[string]int64, error) {
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		return nil, err
	}
	out := map[string]int64{}
	for _, d := range f.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.CONST {
			continue
		}
		for _, sp := range g.Specs {
			vs := sp.(*ast.ValueSpec)
			for i, id := range vs.Names {
				if lit, ok := vs.Values[i].(*ast.BasicLit); ok {
					v, err := strconv.ParseInt(lit.Value, 0, 64)
					if err != nil {
						return nil, err
					}
					out[id.Name] = v
				}
			}
		}
	}
	return out, nil
}
