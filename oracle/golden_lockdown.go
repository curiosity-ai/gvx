package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"go/types"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/imports"
)

func init() { registerGolden("hostlockdown", goldenLockdown) }

// lockdownPortable lists the files of .references/pkg/hostlockdown that build
// on every host. lockdown_other.go supplies applyOSLockdown, so Apply runs its
// validation and then fails with ErrUnsupported.
var lockdownPortable = []string{
	"lockdown.go", "mountpaths.go", "dial.go", "dial_other.go",
	"bind_other.go", "extension_other.go", "lockdown_other.go",
}

// lockdownExtracts names the declarations that the shadow build copies out
// of the OS-specific files. They are pure functions and constants; the rest
// of each file needs the real OS.
var lockdownExtracts = []struct {
	file  string
	names []string
}{
	{"landlock_linux.go", []string{
		"landlockABIV1AccessFS", "landlockDirReadAccessFS", "landlockDirWriteAccessFS",
		"landlockFileReadAccessFS", "landlockFileWriteAccessFS",
		"landlockHandledAccessFS", "landlockMountAccessFS",
	}},
	{"lockdown_darwin.go", []string{
		"mountParam", "BuildSeatbeltProfile", "allowOutboundIP", "denyNewBind",
		"allowLoopbackBind", "allowAnyIPBind", "hasNonLoopbackBindAddr",
	}},
	{"workspace_windows.go", []string{
		"brokerShareAll", "finalPathVolumeNT", "fileIDKey",
		"validateBrokerName", "isReservedWindowsDevice", "ntPathAtOrBelow", "foldPrefixBoundary",
	}},
	{"broker_windows.go", []string{
		"fileDeleteChild", "fileLinkInformationClass", "fileRenameInformationExClass",
		"brokerDispositionInfoExSize", "extendedFileIDType", "forbiddenBrokerAccess",
		"writeBrokerAccess", "allowedBrokerOpenOptions", "allowedBrokerFileAttrs",
		"allowedBrokerTargetAccess", "allowedBrokerRenameFlags",
		"classifyBrokerAccess", "validateBrokerOpenParams", "validateBrokerTargetParams", "sameDirIdentity",
	}},
	{"netbroker_windows.go", []string{"defaultNetDialWorkers", "minNetAcceptWorkers", "isAllowedNetBrokerNetwork"}},
	{"job_windows.go", []string{
		"jobLimitFlags", "jobUILimits", "processSystemCallDisablePolicy",
		"jobObjectCPURateControlInformation", "jobCPURateControlEnable",
		"jobCPURateControlHardCap", "disallowWin32kSystemCalls",
	}},
	{"lockdown_windows.go", []string{"tlsOutOfIndexes", "minPrewarmedThreads", "prewarmThreadsPerCPU"}},
	{"token_windows.go", []string{
		"untrustedIntegritySID", "untrustedIntegrityRID", "lowIntegritySID", "lowIntegrityRID",
		"nullSIDString", "everyoneSIDString", "localSystemSIDString", "disableMaxPrivilege",
	}},
}

// goldenLockdown writes hostlockdown.jsonl. The package splits its pure logic
// across files for Linux, macOS, and Windows, and keeps it unexported. The
// step copies the portable files into a temporary main package, extracts the
// pure declarations of the OS files with go/parser, and runs
// oracle/lockdownshadow/emit.go there. The Windows declarations reference
// golang.org/x/sys/windows, which builds only for Windows; the step replaces
// it with a generated package that holds the same constants, read with
// go/types from a GOOS=windows load of x/sys/windows.
func goldenLockdown(dir string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	src := filepath.Join(oracleDir, "..", ".references", "pkg", "hostlockdown")
	tmp, err := os.MkdirTemp(oracleDir, "lockdownshadow_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	winPath := "gvx.oracle/" + filepath.Base(tmp) + "/windows"

	for _, name := range lockdownPortable {
		b, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			return err
		}
		s := buildLine.ReplaceAllString(string(b), "")
		if !strings.Contains(s, "\npackage hostlockdown\n") {
			return fmt.Errorf("%s: no package clause", name)
		}
		s = strings.Replace(s, "\npackage hostlockdown\n", "\npackage main\n", 1)
		if err := os.WriteFile(filepath.Join(tmp, name), []byte(s), 0o644); err != nil {
			return err
		}
	}

	winNames := map[string]bool{}
	for _, ex := range lockdownExtracts {
		out, used, err := lockdownExtract(filepath.Join(src, ex.file), ex.names, winPath)
		if err != nil {
			return err
		}
		for n := range used {
			winNames[n] = true
		}
		to := filepath.Join(tmp, "x_"+strings.TrimSuffix(ex.file, ".go")+"_x.go")
		if err := os.WriteFile(to, out, 0o644); err != nil {
			return err
		}
	}
	winSrc, err := lockdownWindowsConsts(winNames)
	if err != nil {
		return err
	}
	if err := os.Mkdir(filepath.Join(tmp, "windows"), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, "windows", "consts.go"), winSrc, 0o644); err != nil {
		return err
	}

	emit, err := os.ReadFile(filepath.Join(oracleDir, "lockdownshadow", "emit.go"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, "zz_emit.go"), []byte(buildLine.ReplaceAllString(string(emit), "")), 0o644); err != nil {
		return err
	}

	if err := lockdownWinPathTables(filepath.Join(dir, "winpath.jsonl")); err != nil {
		return err
	}

	// internal/lockdownprobe holds only the JSON report of the e2e probe.
	if err := runPackageShadow("internal/lockdownprobe", "lockdownprobe", "lockdownprobeshadow", filepath.Join(dir, "lockdownprobe.txt")); err != nil {
		return err
	}

	out, err := filepath.Abs(filepath.Join(dir, "hostlockdown.jsonl"))
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "run", "./"+filepath.Base(tmp), out)
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Dir = oracleDir
	var stderr bytes.Buffer
	cmd.Stdout = os.Stdout
	cmd.Stderr = &stderr
	if err := runNested(cmd); err != nil {
		return fmt.Errorf("%v: %s", err, stderr.String())
	}
	return nil
}

// lockdownExtract returns a main-package file holding the named top-level
// declarations of file, and the windows.X names they reference. The copies
// keep their code unchanged; only the x/sys/windows import moves to winPath
// and the tree's internal unix package becomes golang.org/x/sys/unix, whose
// Landlock constants carry the same kernel values.
func lockdownExtract(file string, names []string, winPath string) ([]byte, map[string]bool, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, file, nil, 0)
	if err != nil {
		return nil, nil, err
	}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	found := map[string]bool{}
	var b strings.Builder
	b.WriteString("package main\n\n")
	for _, imp := range f.Imports {
		p := imp.Path.Value
		switch p {
		case `"golang.org/x/sys/windows"`:
			p = `"` + winPath + `"`
		case `"z.gfire.dev/gvx/internal/xsys/unix"`:
			p = `"golang.org/x/sys/unix"`
		}
		fmt.Fprintf(&b, "import %s\n", p)
	}
	emit := func(n ast.Node) error {
		b.WriteString("\n")
		return printer.Fprint(&b, fset, n)
	}
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil && want[d.Name.Name] {
				found[d.Name.Name] = true
				if err := emit(d); err != nil {
					return nil, nil, err
				}
			}
		case *ast.GenDecl:
			var keep []ast.Spec
			for _, s := range d.Specs {
				switch s := s.(type) {
				case *ast.ValueSpec:
					if len(s.Names) == 1 && want[s.Names[0].Name] {
						if s.Values == nil {
							return nil, nil, fmt.Errorf("%s: %s has no explicit value", file, s.Names[0].Name)
						}
						found[s.Names[0].Name] = true
						keep = append(keep, s)
					}
				case *ast.TypeSpec:
					if want[s.Name.Name] {
						found[s.Name.Name] = true
						keep = append(keep, s)
					}
				}
			}
			if len(keep) > 0 {
				g := *d
				g.Specs = keep
				g.Lparen = 1
				if err := emit(&g); err != nil {
					return nil, nil, err
				}
				b.WriteString("\n")
			}
		}
	}
	for _, n := range names {
		if !found[n] {
			return nil, nil, fmt.Errorf("%s: no declaration %s", file, n)
		}
	}
	used := map[string]bool{}
	src := b.String()
	ef, err := parser.ParseFile(token.NewFileSet(), "x.go", src, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", file, err)
	}
	ast.Inspect(ef, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "windows" {
				used[sel.Sel.Name] = true
			}
		}
		return true
	})
	out, err := imports.Process(file, []byte(src), &imports.Options{Comments: true, TabIndent: true, TabWidth: 8, FormatOnly: false})
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", file, err)
	}
	return out, used, nil
}

// lockdownWindowsConsts returns a package windows that declares each named
// constant of golang.org/x/sys/windows with the value go/types computes for
// GOOS=windows. Constants of type syscall.Errno keep that type, so they
// still satisfy error.
func lockdownWindowsConsts(names map[string]bool) ([]byte, error) {
	cfg := &packages.Config{
		Mode: packages.NeedTypes | packages.NeedName,
		Env:  append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0"),
	}
	pkgs, err := packages.Load(cfg, "golang.org/x/sys/windows")
	if err != nil {
		return nil, err
	}
	if len(pkgs) != 1 || len(pkgs[0].Errors) > 0 {
		return nil, fmt.Errorf("load x/sys/windows: %v", pkgs[0].Errors)
	}
	scope := pkgs[0].Types.Scope()
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	sort.Strings(sorted)
	var b strings.Builder
	b.WriteString("// Code generated by oracle/golden_lockdown.go. DO NOT EDIT.\n\npackage windows\n\nimport \"syscall\"\n\nvar _ syscall.Errno\n\nconst (\n")
	for _, n := range sorted {
		c, ok := scope.Lookup(n).(*types.Const)
		if !ok {
			return nil, fmt.Errorf("x/sys/windows: %s is not a constant", n)
		}
		typ := ""
		switch t := c.Type().(type) {
		case *types.Named:
			if t.Obj().Pkg() != nil && t.Obj().Pkg().Path() == "syscall" && t.Obj().Name() == "Errno" {
				typ = "syscall.Errno"
			} else {
				typ = t.Underlying().String()
			}
		case *types.Basic:
			if t.Info()&types.IsUntyped == 0 {
				typ = t.Name()
			}
		}
		fmt.Fprintf(&b, "\t%s %s = %s\n", n, typ, c.Val().ExactString())
	}
	b.WriteString(")\n")
	return []byte(b.String()), nil
}
