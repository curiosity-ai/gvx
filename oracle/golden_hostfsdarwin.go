package main

// Golden data for the macOS host ABI of pkg/sentry/fsimpl/hostfs. The oracle
// cannot run darwin code, so it type-checks internal/xsys/unix and the hostfs
// package for darwin/amd64 and darwin/arm64 and records what the backend
// relies on: the layouts of the raw stat record (darwinRawStat_t, which
// libSystem fills), of Statfs_t, Dirent, Fstore_t, and Kevent_t, the
// constants of the calls, and the hostfs constants of the darwin files.
// tests/Gvx.Tests/HostfsDarwinTests.cs compares Gvx's DarwinLayout with it.
//
//	field <goarch> <type> <field> <offset> <size>
//	size <goarch> <type> <size>
//	const <goarch> <name> <value>

import (
	"bufio"
	"fmt"
	"go/constant"
	"go/types"
	"os"
	"path/filepath"

	"golang.org/x/tools/go/packages"
)

func init() { registerGolden("hostfsdarwin", goldenHostfsDarwin) }

var hostfsDarwinTypes = []string{"darwinRawStat_t", "Statfs_t", "Dirent", "Fstore_t", "Timespec", "Kevent_t"}

var hostfsDarwinUnixConsts = []string{
	"O_RDONLY", "O_WRONLY", "O_RDWR", "O_ACCMODE", "O_NONBLOCK", "O_APPEND", "O_CREAT", "O_TRUNC", "O_EXCL",
	"O_NOFOLLOW", "O_DIRECTORY", "O_CLOEXEC", "O_SYMLINK", "O_EVTONLY",
	"AT_FDCWD", "AT_SYMLINK_NOFOLLOW", "AT_REMOVEDIR", "UTIME_OMIT", "RENAME_SWAP", "RENAME_EXCL",
	"F_SETFL", "F_FULLFSYNC", "F_PREALLOCATE", "F_ALLOCATECONTIG", "F_ALLOCATEALL", "F_PEOFPOSMODE", "F_PUNCHHOLE",
	"RLIMIT_NOFILE", "LOCK_SH", "LOCK_EX", "LOCK_NB", "LOCK_UN",
	"DT_UNKNOWN", "DT_REG", "DT_DIR", "DT_LNK", "S_IFMT", "S_IFREG", "S_IFDIR", "S_IFLNK",
	"EINTR", "ENOTSUP", "EOPNOTSUPP", "ELOOP", "ENOTDIR", "EINVAL",
	"EVFILT_VNODE", "EVFILT_USER", "EV_ADD", "EV_ENABLE", "EV_CLEAR", "NOTE_TRIGGER",
	"NOTE_DELETE", "NOTE_WRITE", "NOTE_EXTEND", "NOTE_ATTRIB", "NOTE_LINK", "NOTE_RENAME", "NOTE_REVOKE",
	"F_SETFD", "FD_CLOEXEC",
}

var hostfsDarwinPkgConsts = []string{"pcCaseSensitive", "darwinMaxSymlinkTargetLen", "direntBufferSize", "keysCarryBirthTime", "tmpfileUnlinkAtOnce",
	"kqueueMaxChildren", "kqueueMaxRegistrations", "watchBackendDescriptors", "vnodeNotes", "wakeIdent"}

func hostfsDarwinLoad(ref, pattern, goarch string) (*types.Package, error) {
	cfg := &packages.Config{
		Mode: packages.NeedTypes | packages.NeedName | packages.NeedTypesSizes | packages.NeedSyntax,
		Dir:  ref,
		Env:  append(os.Environ(), "GOOS=darwin", "GOARCH="+goarch, "CGO_ENABLED=0"),
	}
	pkgs, err := packages.Load(cfg, pattern)
	if err != nil {
		return nil, err
	}
	if len(pkgs) != 1 || len(pkgs[0].Errors) > 0 {
		return nil, fmt.Errorf("load %s for darwin/%s: %v", pattern, goarch, pkgs[0].Errors)
	}
	return pkgs[0].Types, nil
}

func hostfsDarwinConst(pkg *types.Package, name string) (string, error) {
	obj, ok := pkg.Scope().Lookup(name).(*types.Const)
	if !ok {
		return "", fmt.Errorf("%s: %s is not a constant", pkg.Path(), name)
	}
	if obj.Val().Kind() == constant.Bool {
		return obj.Val().String(), nil
	}
	v, ok := constant.Int64Val(constant.ToInt(obj.Val()))
	if !ok {
		return "", fmt.Errorf("%s: %s is not an integer", pkg.Path(), name)
	}
	return fmt.Sprint(v), nil
}

func goldenHostfsDarwin(dir string) error {
	ref := filepath.Join("..", ".references")
	var lines []string
	for _, goarch := range []string{"amd64", "arm64"} {
		unixPkg, err := hostfsDarwinLoad(ref, "./internal/xsys/unix", goarch)
		if err != nil {
			return err
		}
		sizes := types.SizesFor("gc", goarch)
		for _, tn := range hostfsDarwinTypes {
			obj, ok := unixPkg.Scope().Lookup(tn).(*types.TypeName)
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
				lines = append(lines, fmt.Sprintf("field %s %s %s %d %d", goarch, tn, f.Name(), offs[i], sizes.Sizeof(f.Type())))
			}
			lines = append(lines, fmt.Sprintf("size %s %s %d", goarch, tn, sizes.Sizeof(st)))
		}
		for _, n := range hostfsDarwinUnixConsts {
			v, err := hostfsDarwinConst(unixPkg, n)
			if err != nil {
				return err
			}
			lines = append(lines, fmt.Sprintf("const %s %s %s", goarch, n, v))
		}
		hostfsPkg, err := hostfsDarwinLoad(ref, "./pkg/sentry/fsimpl/hostfs", goarch)
		if err != nil {
			return err
		}
		for _, n := range hostfsDarwinPkgConsts {
			v, err := hostfsDarwinConst(hostfsPkg, n)
			if err != nil {
				return err
			}
			lines = append(lines, fmt.Sprintf("const %s hostfs.%s %s", goarch, n, v))
		}
	}
	return createText(filepath.Join(dir, "layout.txt"), func(w *bufio.Writer) {
		for _, l := range lines {
			fmt.Fprintln(w, l)
		}
	})
}
