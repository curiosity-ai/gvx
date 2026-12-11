package main

// Shadow builds of pkg/sentry/platform/systrap. Most of the pure logic of the
// package builds only for darwin and windows, and the rest keeps its helpers
// unexported. systrapShadowRun copies chosen files of the package, without
// their build constraints, into a main package of the oracle module, drops
// declarations that need another architecture or host, and runs them with an
// emitter of oracle/systrapshadow.

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/tools/imports"
)

// systrapShadowSpec describes one shadow program.
type systrapShadowSpec struct {
	// name names the temporary directory.
	name string
	// files are the source files of the systrap package to copy.
	files []string
	// drop names top-level functions, methods, types, variables, and
	// constants to remove from the copies.
	drop map[string]bool
	// emitters are files of oracle/systrapshadow to add.
	emitters []string
	// extra holds additional files by name, such as stubs of dropped code.
	extra map[string]string
	// replace maps text of the copies to its replacement, such as a type
	// that exists only for another architecture.
	replace map[string]string
}

// systrapSourceDir is the systrap package of the reference tree.
func systrapSourceDir() string {
	return filepath.Join("..", ".references", "pkg", "sentry", "platform", "systrap")
}

// systrapShadowFile returns the copy of one source file as package main.
func systrapShadowFile(path string, drop map[string]bool, replace map[string]string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s := "\n" + buildLine.ReplaceAllString(string(b), "")
	// The oracle module cannot import the internal packages of the tree;
	// the x/sys package has the same API.
	s = strings.ReplaceAll(s, `"z.gfire.dev/gvx/internal/xsys/unix"`, `"golang.org/x/sys/unix"`)
	keys := make([]string, 0, len(replace))
	for k := range replace {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		s = strings.ReplaceAll(s, k, replace[k])
	}
	for _, pkg := range []string{"systrap", "sysmsg", "usertrap", "stubfilter"} {
		s = strings.Replace(s, "\npackage "+pkg+"\n", "\npackage main\n", 1)
	}
	if !strings.Contains(s, "\npackage main\n") {
		return nil, fmt.Errorf("%s: no package clause", path)
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, s, parser.ParseComments)
	if err != nil {
		return nil, err
	}
	if len(drop) > 0 {
		var decls []ast.Decl
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				name := d.Name.Name
				if d.Recv != nil && len(d.Recv.List) > 0 {
					t := d.Recv.List[0].Type
					if st, ok := t.(*ast.StarExpr); ok {
						t = st.X
					}
					if id, ok := t.(*ast.Ident); ok {
						name = id.Name + "." + name
					}
				}
				if drop[name] {
					continue
				}
			case *ast.GenDecl:
				var specs []ast.Spec
				for _, sp := range d.Specs {
					keep := true
					switch sp := sp.(type) {
					case *ast.TypeSpec:
						keep = !drop[sp.Name.Name]
					case *ast.ValueSpec:
						for _, n := range sp.Names {
							if drop[n.Name] {
								keep = false
							}
						}
					}
					if keep {
						specs = append(specs, sp)
					}
				}
				if len(specs) == 0 && len(d.Specs) > 0 {
					continue
				}
				d.Specs = specs
			}
			decls = append(decls, d)
		}
		f.Decls = decls
		// Comments of dropped declarations would float; drop them all.
		f.Comments = nil
	}
	var buf bytes.Buffer
	if err := printer.Fprint(&buf, fset, f); err != nil {
		return nil, err
	}
	return imports.Process(filepath.Base(path), buf.Bytes(), nil)
}

// systrapShadowRun builds and runs one shadow program with out as its
// argument.
func systrapShadowRun(spec systrapShadowSpec, out string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(oracleDir, "systrapshadow_tmp_"+spec.name+"_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for _, name := range spec.files {
		b, err := systrapShadowFile(filepath.Join(systrapSourceDir(), name), spec.drop, spec.replace)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(tmp, systrapShadowName(name)), b, 0o644); err != nil {
			return err
		}
	}
	for _, e := range spec.emitters {
		b, err := os.ReadFile(filepath.Join(oracleDir, "systrapshadow", e))
		if err != nil {
			return err
		}
		s := buildLine.ReplaceAllString(string(b), "")
		if err := os.WriteFile(filepath.Join(tmp, "zz_"+systrapShadowName(e)), []byte(s), 0o644); err != nil {
			return err
		}
	}
	for name, content := range spec.extra {
		if err := os.WriteFile(filepath.Join(tmp, name), []byte(content), 0o644); err != nil {
			return err
		}
	}
	abs, err := filepath.Abs(out)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "run", "./"+filepath.Base(tmp), abs)
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Dir = oracleDir
	var stderr bytes.Buffer
	cmd.Stdout = os.Stdout
	cmd.Stderr = &stderr
	if err := runNested(cmd); err != nil {
		return fmt.Errorf("%s shadow: %v: %s", spec.name, err, stderr.String())
	}
	return nil
}

// systrapShadowName renames a file so that its name carries no GOOS or
// GOARCH constraint.
func systrapShadowName(name string) string {
	for _, suf := range []string{"_amd64", "_arm64", "_windows", "_darwin", "_linux", "_android"} {
		name = strings.ReplaceAll(name, suf+".", "_x"+suf[1:]+".")
		name = strings.ReplaceAll(name, suf+"_", "_x"+suf[1:]+"_")
	}
	return name
}

// systrapShadow writes the golden files of the shadow programs.
func systrapShadow(dir string) error {
	if err := systrapShadowRun(systrapAmd64Spec(), dir); err != nil {
		return err
	}
	if err := systrapShadowRun(systrapArm64Spec(), dir); err != nil {
		return err
	}
	if err := systrapShadowRun(systrapStoreSpec(), dir); err != nil {
		return err
	}
	return systrapShadowRun(systrapUnmapSpec(), dir)
}

// systrapStoreSpec is the shadow of the arm64 store emulator. It replaces
// the arm64 register type with a stand-in that has the same fields.
func systrapStoreSpec() systrapShadowSpec {
	return systrapShadowSpec{
		name:     "store",
		files:    []string{"substore_xplat_arm64.go"},
		drop:     map[string]bool{"emulateGuestStore": true, "dcZvaBlockSize": true},
		replace:  map[string]string{"*arch.Registers": "*storeFakeRegs"},
		extra:    map[string]string{"zz_regs.go": "package main\n\ntype storeFakeRegs struct {\n\tRegs [31]uint64\n\tSp   uint64\n}\n\nvar dcZvaBlockSize = 64\n"},
		emitters: []string{"emit_store.go"},
	}
}

// systrapUnmapSpec is the shadow of the range logic of unmap_regions_xplat.go.
func systrapUnmapSpec() systrapShadowSpec {
	return systrapShadowSpec{
		name:  "unmap",
		files: []string{"unmap_regions_xplat.go"},
		drop: map[string]bool{
			"sealedHoles":             true,
			"subprocess.unmapRange":   true,
			"subprocess.unmapSegment": true,
			"isForkStubSealedSweep":   true,
		},
		extra: map[string]string{
			"zz_stub.go": "package main\n\nimport \"errors\"\n\ntype mapsRegion struct {\n\tstart, end uintptr\n}\n\nvar errDeadSubprocess = errors.New(\"dead\")\n",
		},
		emitters: []string{"emit_unmap.go"},
	}
}

// systrapArm64Spec is the shadow of the arm64 cross-platform files. It
// compiles on the amd64 host, so it drops the declarations that need the
// arm64 sentry/arch package or the arm64 assembly.
func systrapArm64Spec() systrapShadowSpec {
	return systrapShadowSpec{
		name: "arm",
		files: []string{
			"patcher_arm64_xplat.go",
			"stubcode_arm64_xplat.go",
			"winsysmsg_xplat.go",
			"winsysmsg_arm64_xplat.go",
		},
		drop: map[string]bool{
			"probeSyscallNumber":    true,
			"winRegs.loadFrom":      true,
			"winRegs.storeTo":       true,
			"winSysmsg.storeVector": true,
			"winSysmsg.loadVector":  true,
			"winTrap.resumeState":   true,
		},
		emitters: []string{"emit_armx.go"},
		extra:    map[string]string{"zz_spin.go": "package main\n\nfunc winSpinPause() {}\n"},
	}
}

// systrapAmd64Spec is the shadow of the amd64 cross-platform files.
func systrapAmd64Spec() systrapShadowSpec {
	return systrapShadowSpec{
		name: "amd",
		files: []string{
			"x86decode_xplat.go",
			"patcher_amd64_xplat.go",
			"sites_amd64_xplat.go",
			"islandarena_xplat.go",
			"islandslot_xplat.go",
			"viewmap_xplat.go",
			"windowlayout_xplat.go",
			"stubimage_xplat.go",
			"fault_access_xplat.go",
			"sysmsg_budget_xplat.go",
			"sysmsg_limit_xplat.go",
			"stubcode_amd64_xplat.go",
			"winsysmsg_xplat.go",
			"winsysmsg_amd64_xplat.go",
			"code_image_xplat.go",
		},
		drop: map[string]bool{
			"Platform.scopeOf":      true,
			"winSysmsg.loadVector":  true,
			"winSysmsg.loadXsave":   true,
			"winSysmsg.storeVector": true,
			"winSysmsg.storeXsave":  true,
		},
		emitters: []string{"emit_amd.go", "emit_small.go", "emit_stub.go"},
		extra: map[string]string{
			"zz_spin.go":  "package main\n\nfunc winSpinPause() {}\n",
			"zz_block.go": "package main\n\nconst blockSize = 0x1000\n",
		},
	}
}

// systrapBenchFiles are the files that oracle/systrapbench copies for the
// benchmarks of bench_systrap_test.go.
var systrapBenchFiles = []string{"x86decode_xplat.go", "patcher_amd64_xplat.go", "islandarena_xplat.go", "islandslot_xplat.go"}

// genSystrapBenchGo writes copies of systrapBenchFiles without build
// constraints into dir as package systrapbench.
func genSystrapBenchGo(dir string) error {
	for _, name := range systrapBenchFiles {
		b, err := systrapShadowFile(filepath.Join(systrapSourceDir(), name), nil, nil)
		if err != nil {
			return err
		}
		b = bytes.Replace(b, []byte("\npackage main\n"), []byte("\npackage systrapbench\n"), 1)
		header := "// Code generated by \"go run . systrap-bench-go\" from .references/pkg/sentry/platform/systrap/" + name + "; DO NOT EDIT.\n"
		out := filepath.Join(dir, strings.TrimSuffix(systrapShadowName(name), ".go")+"_gen.go")
		if err := os.WriteFile(out, append([]byte(header), b...), 0o644); err != nil {
			return err
		}
	}
	return nil
}
