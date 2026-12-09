package main

// Golden data for the macOS host ABI of internal/gvxshim (platform_unix.go
// and platform_darwin.go). The oracle cannot run darwin code, so it
// type-checks syscall and internal/xsys/unix for darwin/amd64 and
// darwin/arm64 and records what the shim relies on: the stat record that
// os.FileInfo carries, the xucred record of LOCAL_PEERCRED, and the
// constants of the calls. The open flags of os.OpenFile come from syscall.
// tests/Gvx.Tests/GvxshimDarwinTests.cs compares Gvx's ShimAbi with it.
//
//	field <goarch> <type> <field> <offset> <size>
//	size <goarch> <type> <size>
//	const <goarch> <pkg>.<name> <value>

import (
	"bufio"
	"fmt"
	"go/types"
	"path/filepath"
)

func init() { registerGolden("gvxshimdarwin", goldenGvxshimDarwin) }

var gvxshimDarwinTypes = map[string][]string{
	"syscall":              {"Stat_t"},
	"./internal/xsys/unix": {"Xucred"},
}

var gvxshimDarwinConsts = map[string][]string{
	"syscall": {"O_RDONLY", "O_WRONLY", "O_RDWR", "O_CREAT", "O_EXCL", "O_TRUNC", "O_APPEND", "O_NONBLOCK", "O_CLOEXEC", "O_NOFOLLOW", "O_DIRECTORY"},
	"./internal/xsys/unix": {
		"AT_FDCWD", "AT_REMOVEDIR", "AT_SYMLINK_NOFOLLOW", "F_DUPFD_CLOEXEC", "F_GETFL", "F_SETFL", "LOCAL_PEERCRED",
		"LOCK_EX", "LOCK_NB", "LOCK_UN", "SOL_LOCAL", "SOL_SOCKET", "SOCK_STREAM", "S_IFMT", "S_IFSOCK", "S_IFDIR", "S_IFREG", "S_IFLNK",
		"S_IFIFO", "EWOULDBLOCK", "EINTR",
	},
}

func goldenGvxshimDarwin(dir string) error {
	ref := filepath.Join("..", ".references")
	var lines []string
	for _, goarch := range []string{"amd64", "arm64"} {
		sizes := types.SizesFor("gc", goarch)
		for _, pkgPath := range []string{"syscall", "./internal/xsys/unix"} {
			pkg, err := hostfsDarwinLoad(ref, pkgPath, goarch)
			if err != nil {
				return err
			}
			short := pkg.Name()
			for _, tn := range gvxshimDarwinTypes[pkgPath] {
				obj, ok := pkg.Scope().Lookup(tn).(*types.TypeName)
				if !ok {
					return fmt.Errorf("%s: no type %s", pkgPath, tn)
				}
				st, ok := obj.Type().Underlying().(*types.Struct)
				if !ok {
					return fmt.Errorf("%s: %s is not a struct", pkgPath, tn)
				}
				fields := make([]*types.Var, st.NumFields())
				for i := range fields {
					fields[i] = st.Field(i)
				}
				offs := sizes.Offsetsof(fields)
				for i, f := range fields {
					lines = append(lines, fmt.Sprintf("field %s %s.%s %s %d %d", goarch, short, tn, f.Name(), offs[i], sizes.Sizeof(f.Type())))
				}
				lines = append(lines, fmt.Sprintf("size %s %s.%s %d", goarch, short, tn, sizes.Sizeof(st)))
			}
			for _, n := range gvxshimDarwinConsts[pkgPath] {
				v, err := hostfsDarwinConst(pkg, n)
				if err != nil {
					return err
				}
				lines = append(lines, fmt.Sprintf("const %s %s.%s %s", goarch, short, n, v))
			}
		}
	}
	return createText(filepath.Join(dir, "layout.txt"), func(w *bufio.Writer) {
		for _, l := range lines {
			fmt.Fprintln(w, l)
		}
	})
}
