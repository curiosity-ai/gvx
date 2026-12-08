package main

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// lockdownWinPathTables writes winpath.jsonl: the Windows cases of the test
// tables in Go's own path/filepath/path_test.go, combined as TestClean,
// TestDir, TestJoin, TestRel, and TestVolumeName combine them on Windows.
// The Windows lockdown resolves and compares mount paths with these rules,
// and path/filepath runs them only on Windows, so the tables are the oracle.
// Shared tables whose Windows form needs Windows code (dirtests) are left out.
func lockdownWinPathTables(out string) error {
	src := filepath.Join(build.Default.GOROOT, "src", "path", "filepath", "path_test.go")
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, src, nil, 0)
	if err != nil {
		return err
	}
	tables := map[string][][]any{}
	for _, d := range f.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.VAR {
			continue
		}
		for _, s := range g.Specs {
			vs := s.(*ast.ValueSpec)
			if len(vs.Names) != 1 || len(vs.Values) != 1 {
				continue
			}
			lit, ok := vs.Values[0].(*ast.CompositeLit)
			if !ok {
				continue
			}
			var rows [][]any
			for _, e := range lit.Elts {
				row, ok := lockdownLitRow(e)
				if !ok {
					rows = nil
					break
				}
				rows = append(rows, row)
			}
			if rows != nil {
				tables[vs.Names[0].Name] = rows
			}
		}
	}
	fromSlash := func(s string) string { return strings.ReplaceAll(s, "/", `\`) }
	str := func(v any) string { return v.(string) }
	steps := []struct {
		op, table string
		fix       func(row []any) map[string]any
	}{
		{"clean", "cleantests", func(r []any) map[string]any { return map[string]any{"in": r[0], "out": fromSlash(str(r[1]))} }},
		{"clean", "wincleantests", func(r []any) map[string]any { return map[string]any{"in": r[0], "out": r[1]} }},
		{"dir", "windirtests", func(r []any) map[string]any { return map[string]any{"in": r[0], "out": r[1]} }},
		{"join", "jointests", func(r []any) map[string]any { return map[string]any{"in": r[0], "out": fromSlash(str(r[1]))} }},
		{"join", "winjointests", func(r []any) map[string]any { return map[string]any{"in": r[0], "out": fromSlash(str(r[1]))} }},
		{"rel", "reltests", func(r []any) map[string]any {
			want := str(r[2])
			if want != "err" {
				want = fromSlash(want)
			}
			return map[string]any{"base": r[0], "targ": r[1], "out": want}
		}},
		{"rel", "winreltests", func(r []any) map[string]any { return map[string]any{"base": r[0], "targ": r[1], "out": r[2]} }},
		{"volume", "volumenametests", func(r []any) map[string]any { return map[string]any{"in": r[0], "out": r[1]} }},
	}
	var b strings.Builder
	for _, s := range steps {
		rows := tables[s.table]
		if len(rows) == 0 {
			return fmt.Errorf("%s: no table %s", src, s.table)
		}
		for _, r := range rows {
			v := s.fix(r)
			v["op"] = s.op
			j, err := json.Marshal(v)
			if err != nil {
				return err
			}
			b.Write(j)
			b.WriteByte('\n')
		}
	}
	return os.WriteFile(out, []byte(b.String()), 0o644)
}

// lockdownLitRow returns the fields of one table row: string literals, and
// string slice literals for JoinTest.elem.
func lockdownLitRow(e ast.Expr) ([]any, bool) {
	cl, ok := e.(*ast.CompositeLit)
	if !ok {
		return nil, false
	}
	var row []any
	for _, f := range cl.Elts {
		if kv, ok := f.(*ast.KeyValueExpr); ok {
			f = kv.Value
		}
		switch v := f.(type) {
		case *ast.BasicLit:
			if v.Kind != token.STRING {
				return nil, false
			}
			s, err := strconv.Unquote(v.Value)
			if err != nil {
				return nil, false
			}
			row = append(row, s)
		case *ast.CompositeLit:
			elems := []string{}
			for _, x := range v.Elts {
				bl, ok := x.(*ast.BasicLit)
				if !ok || bl.Kind != token.STRING {
					return nil, false
				}
				s, err := strconv.Unquote(bl.Value)
				if err != nil {
					return nil, false
				}
				elems = append(elems, s)
			}
			row = append(row, elems)
		case *ast.Ident:
			if v.Name != "nil" {
				return nil, false
			}
			row = append(row, []string{})
		default:
			return nil, false
		}
	}
	return row, true
}
