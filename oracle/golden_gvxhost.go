package main

// Golden data for the Windows and macOS host files of pkg/gvx, which the
// oracle host cannot run. Each part runs the real Go code through runOSShadow
// over scripted host calls:
//
//	platform.txt     openPlatform, probeExecutionBackends, and
//	                 installHostLockdownBridges per GOOS (oracle/gvxplatshadow)
//	ttydarwin.txt    tty_darwin.go over scripted termios ioctls (oracle/gvxttydarwinshadow)
//	ttywindows.txt   tty_windows.go over scripted consoles (oracle/gvxttywinshadow)
//	junction.txt     buildMountPointReparseData of volume_dir_link_windows.go
//	                 (oracle/gvxjunctionshadow)
//	helperwin.txt    the environment block, command line, and constants of
//	                 helper_proc_windows.go (oracle/gvxhelperwinshadow)
//	hostabi.txt      the darwin termios, winsize, and libSystem stat layouts and the
//	                 constants the C# port hard-codes, read by type-checking
//	                 internal/xsys/unix and golang.org/x/sys/windows:
//	                 field <goos> <goarch> <type> <field> <offset> <size>
//	                 size <goos> <goarch> <type> <size>
//	                 const <goos> <goarch> <name> <value>
//
// tests/Gvx.Tests/GvxHostShadowTests.cs replays every file.

import (
	"bufio"
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"
)

func init() { registerGolden("gvxhost", goldenGvxHost) }

var gvxhostDarwinConsts = []string{
	"TIOCGETA", "TIOCSETA", "TIOCGWINSZ", "F_GETPATH", "SYS_FCNTL", "PathMax",
	"IGNBRK", "BRKINT", "PARMRK", "ISTRIP", "INLCR", "IGNCR", "ICRNL", "IXON", "OPOST",
	"ECHO", "ECHONL", "ICANON", "ISIG", "IEXTEN", "CSIZE", "PARENB", "CS8", "VMIN", "VTIME",
	"O_RDONLY", "O_RDWR", "O_CREAT", "O_EXCL", "O_DIRECTORY", "O_CLOEXEC", "O_NOFOLLOW",
	"AT_FDCWD", "AT_SYMLINK_NOFOLLOW", "LOCK_EX", "LOCK_NB", "LOCK_UN", "EINTR", "EEXIST", "EWOULDBLOCK",
}

var gvxhostDarwinTypes = []string{"Termios", "Winsize", "darwinRawStat_t"}

var gvxhostWindowsConsts = []string{
	"ENABLE_ECHO_INPUT", "ENABLE_LINE_INPUT", "ENABLE_PROCESSED_INPUT", "ENABLE_VIRTUAL_TERMINAL_INPUT",
	"ENABLE_PROCESSED_OUTPUT", "ENABLE_VIRTUAL_TERMINAL_PROCESSING",
	"IO_REPARSE_TAG_MOUNT_POINT", "MAXIMUM_REPARSE_DATA_BUFFER_SIZE", "FSCTL_SET_REPARSE_POINT",
	"GENERIC_READ", "GENERIC_WRITE", "DELETE", "FILE_SHARE_READ", "FILE_SHARE_WRITE", "FILE_SHARE_DELETE",
	"OPEN_EXISTING", "CREATE_NEW", "FILE_ATTRIBUTE_NORMAL", "FILE_FLAG_DELETE_ON_CLOSE",
	"FILE_FLAG_BACKUP_SEMANTICS", "FILE_FLAG_OPEN_REPARSE_POINT", "ERROR_FILE_EXISTS",
	"JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE", "JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION",
	"JOB_OBJECT_UILIMIT_HANDLES", "JOB_OBJECT_UILIMIT_READCLIPBOARD", "JOB_OBJECT_UILIMIT_WRITECLIPBOARD",
	"CREATE_SUSPENDED", "CREATE_NO_WINDOW", "CREATE_UNICODE_ENVIRONMENT",
	"JobObjectBasicUIRestrictions", "JobObjectExtendedLimitInformation",
	"TOKEN_DUPLICATE", "TOKEN_ASSIGN_PRIMARY", "TOKEN_QUERY", "TOKEN_ADJUST_DEFAULT", "SE_GROUP_INTEGRITY", "TokenIntegrityLevel",
}

// gvxhostLoad type-checks pattern for goos and goarch.
func gvxhostLoad(pattern, goos, goarch string) (*types.Package, error) {
	cfg := &packages.Config{
		Mode: packages.NeedTypes | packages.NeedName | packages.NeedTypesSizes | packages.NeedSyntax,
		Dir:  filepath.Join("..", ".references"),
		Env:  append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0"),
	}
	pkgs, err := packages.Load(cfg, pattern)
	if err != nil {
		return nil, err
	}
	if len(pkgs) != 1 || len(pkgs[0].Errors) > 0 {
		return nil, fmt.Errorf("load %s for %s/%s: %v", pattern, goos, goarch, pkgs[0].Errors)
	}
	return pkgs[0].Types, nil
}

// gvxhostConsts returns the named constants of pkg as Go source values.
func gvxhostConsts(pkg *types.Package, names []string) (map[string]string, error) {
	out := map[string]string{}
	for _, n := range names {
		v, err := hostfsDarwinConst(pkg, n)
		if err != nil {
			return nil, err
		}
		out[n] = v
	}
	return out, nil
}

// gvxhostEmitDir copies the emitter directory src into a temporary emitter
// directory of the oracle module and adds a file that declares each constant
// as prefix+name. It returns the directory name relative to oracle/.
func gvxhostEmitDir(src, prefix string, consts map[string]string) (string, error) {
	tmp, err := os.MkdirTemp(".", "gvxhost_emit_")
	if err != nil {
		return "", err
	}
	ents, err := os.ReadDir(src)
	if err != nil {
		return "", err
	}
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			return "", err
		}
		if err := os.WriteFile(filepath.Join(tmp, e.Name()), b, 0o644); err != nil {
			return "", err
		}
	}
	names := make([]string, 0, len(consts))
	for n := range consts {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString("//go:build ignore\n\npackage main\n\nconst (\n")
	for _, n := range names {
		fmt.Fprintf(&b, "\t%s%s = %s\n", prefix, n, consts[n])
	}
	b.WriteString(")\n")
	if err := os.WriteFile(filepath.Join(tmp, "consts.go"), []byte(b.String()), 0o644); err != nil {
		return "", err
	}
	return filepath.Base(tmp), nil
}

func goldenGvxHost(dir string) error {
	if err := runOSShadow(osShadow{
		src:   "pkg/gvx",
		pkg:   "gvx",
		files: []string{"sandbox.go", "system_info.go", "lockdown_bridge_windows.go", "config.go"},
		keep: []string{
			"openPlatform", "openPlatformAuto", "openAutoForOS", "openAutoForOSWithHint", "openWHPX", "openHVF",
			"ErrPlatformUnavailable", "opener", "openedPlatform", "ErrInvalidConfig", "PlatformType",
			"PlatformAuto", "PlatformWHPX", "PlatformHVF", "PlatformSystrap", "PlatformKVM",
			"SystemInfo", "probeExecutionBackends", "installHostLockdownBridges",
		},
		replaceAll: [][2]string{
			{"runtime.GOOS", "shadowGOOS"},
			{"whpx.", "fakewhpx_"},
			{"hvf.", "fakehvf_"},
			{"hostlockdown.", "fakehostlockdown_"},
		},
		rewrite: map[string][][2]string{
			"lockdown_bridge_windows.go": {
				{"fd.InstallWindowsFileBroker(b)", "fakefd_InstallWindowsFileBroker(b)"},
				{"fd.RegisterThreadBinder(", "fakefd_RegisterThreadBinder("},
			},
		},
		emitDir: "gvxplatshadow",
	}, filepath.Join(dir, "platform.txt")); err != nil {
		return fmt.Errorf("platform: %w", err)
	}

	var abi []string
	darwin := map[string]map[string]string{}
	for _, goarch := range []string{"amd64", "arm64"} {
		pkg, err := gvxhostLoad("./internal/xsys/unix", "darwin", goarch)
		if err != nil {
			return err
		}
		sizes := types.SizesFor("gc", goarch)
		for _, tn := range gvxhostDarwinTypes {
			obj, ok := pkg.Scope().Lookup(tn).(*types.TypeName)
			if !ok {
				return fmt.Errorf("unix: no type %s", tn)
			}
			st, ok := obj.Type().Underlying().(*types.Struct)
			if !ok {
				return fmt.Errorf("unix: %s is not a struct", tn)
			}
			fields := make([]*types.Var, st.NumFields())
			for i := range fields {
				fields[i] = st.Field(i)
			}
			offs := sizes.Offsetsof(fields)
			for i, f := range fields {
				abi = append(abi, fmt.Sprintf("field darwin %s %s %s %d %d", goarch, tn, f.Name(), offs[i], sizes.Sizeof(f.Type())))
			}
			abi = append(abi, fmt.Sprintf("size darwin %s %s %d", goarch, tn, sizes.Sizeof(st)))
		}
		c, err := gvxhostConsts(pkg, gvxhostDarwinConsts)
		if err != nil {
			return err
		}
		for _, n := range gvxhostDarwinConsts {
			abi = append(abi, fmt.Sprintf("const darwin %s %s %s", goarch, n, c[n]))
		}
		darwin[goarch] = c
	}
	for k, v := range darwin["amd64"] {
		if darwin["arm64"][k] != v {
			return fmt.Errorf("darwin constant %s differs by architecture", k)
		}
	}
	wpkg, err := gvxhostLoad("golang.org/x/sys/windows", "windows", "amd64")
	if err != nil {
		return err
	}
	win, err := gvxhostConsts(wpkg, gvxhostWindowsConsts)
	if err != nil {
		return err
	}
	for _, n := range gvxhostWindowsConsts {
		abi = append(abi, fmt.Sprintf("const windows amd64 %s %s", n, win[n]))
	}
	if err := createText(filepath.Join(dir, "hostabi.txt"), func(w *bufio.Writer) {
		for _, l := range abi {
			fmt.Fprintln(w, l)
		}
	}); err != nil {
		return err
	}

	ed, err := gvxhostEmitDir("gvxttydarwinshadow", "dunix_", darwin["amd64"])
	if err != nil {
		return err
	}
	defer os.RemoveAll(ed)
	if err := runOSShadow(osShadow{
		src:        "pkg/gvx",
		pkg:        "gvx",
		files:      []string{"tty_darwin.go"},
		replaceAll: [][2]string{{"unix.", "dunix_"}},
		emitDir:    ed,
	}, filepath.Join(dir, "ttydarwin.txt")); err != nil {
		return fmt.Errorf("ttydarwin: %w", err)
	}

	ew, err := gvxhostEmitDir("gvxttywinshadow", "fwin_", win)
	if err != nil {
		return err
	}
	defer os.RemoveAll(ew)
	if err := runOSShadow(osShadow{
		src:        "pkg/gvx",
		pkg:        "gvx",
		files:      []string{"tty_windows.go"},
		replaceAll: [][2]string{{"windows.", "fwin_"}},
		emitDir:    ew,
	}, filepath.Join(dir, "ttywindows.txt")); err != nil {
		return fmt.Errorf("ttywindows: %w", err)
	}

	ej, err := gvxhostEmitDir("gvxjunctionshadow", "fwin_", win)
	if err != nil {
		return err
	}
	defer os.RemoveAll(ej)
	if err := runOSShadow(osShadow{
		src:        "pkg/gvx",
		pkg:        "gvx",
		files:      []string{"volume_dir_link_windows.go"},
		keep:       []string{"buildMountPointReparseData"},
		replaceAll: [][2]string{{"windows.", "fwin_"}},
		rewrite: map[string][][2]string{
			"volume_dir_link_windows.go": {
				{"filepath.Abs(target)", "shadowAbs(target)"},
				{"filepath.Clean(abs)", "shadowClean(abs)"},
			},
		},
		emitDir: ej,
	}, filepath.Join(dir, "junction.txt")); err != nil {
		return fmt.Errorf("junction: %w", err)
	}

	eh, err := gvxhostEmitDir("gvxhelperwinshadow", "fwin_", win)
	if err != nil {
		return err
	}
	defer os.RemoveAll(eh)
	xsys, err := gvxhostXsysWindowsFuncs([]string{"EscapeArg", "ComposeCommandLine"})
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(eh, "xsys.go"), []byte(xsys), 0o644); err != nil {
		return err
	}
	if err := runOSShadow(osShadow{
		src:        "pkg/gvx",
		pkg:        "gvx",
		files:      []string{"helper_proc_windows.go"},
		keep:       []string{"buildUTF16EnvBlock", "helperDisableMaxPrivilege", "helperLowIntegritySID", "helperJobLimitFlags", "helperJobUILimits"},
		replaceAll: [][2]string{{"windows.", "fwin_"}},
		emitDir:    eh,
	}, filepath.Join(dir, "helperwin.txt")); err != nil {
		return fmt.Errorf("helperwin: %w", err)
	}
	return nil
}

// gvxhostXsysWindowsFuncs returns the named functions of
// golang.org/x/sys/windows/exec_windows.go as an emitter file of package
// main, each renamed with the fwin_ prefix. They are pure Go, but the file
// builds only on Windows.
func gvxhostXsysWindowsFuncs(names []string) (string, error) {
	cfg := &packages.Config{
		Mode: packages.NeedName | packages.NeedFiles,
		Dir:  filepath.Join("..", ".references"),
		Env:  append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0"),
	}
	pkgs, err := packages.Load(cfg, "golang.org/x/sys/windows")
	if err != nil {
		return "", err
	}
	var file string
	for _, f := range pkgs[0].GoFiles {
		if filepath.Base(f) == "exec_windows.go" {
			file = f
		}
	}
	if file == "" {
		return "", fmt.Errorf("x/sys/windows: no exec_windows.go")
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, file, nil, 0)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("//go:build ignore\n\npackage main\n")
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Recv != nil || !slices.Contains(names, fd.Name.Name) {
			continue
		}
		var src bytes.Buffer
		if err := format.Node(&src, fset, fd); err != nil {
			return "", err
		}
		b.WriteString("\n" + src.String() + "\n")
	}
	out := b.String()
	for _, n := range names {
		out = regexp.MustCompile(`\b`+n+`\(`).ReplaceAllString(out, "fwin_"+n+"(")
	}
	return out, nil
}
