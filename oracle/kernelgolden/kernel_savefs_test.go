package kernelgolden

// File system operations of the kernelsave scenarios ("fs <op>" lines of
// kernel_save_test.go). They run on task 1 and print their results.
//
//	fs mount <type> [<data>]                  mount a disconnected filesystem; print its index
//	fs open <mnt> <path> <flags>              open a path below a mount's root; print the fd
//	fs mknod <mnt> <path> <mode> <maj> <min>  create a device file below a mount's root
//	fs symlink <mnt> <path> <target>          create a symbolic link below a mount's root
//	fs stat <dirfd> <path>                    stat a path relative to a directory fd (no follow)
//	fs readlink <dirfd> <path>                read a symbolic link relative to a directory fd
//	fs getdents <fd>                          list a directory fd from its offset

import (
	"fmt"
	"reflect"
	"strconv"
	"strings"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/devtmpfs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/ext4lite"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/proc"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sys"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// kernelMounts holds the disconnected mounts of each fixture, in "fs mount"
// order.
var kernelMounts = map[*kernelFixture][]*vfs.Mount{}

// kernelFSTypes holds the file system types each fixture has registered.
var kernelFSTypes = map[*kernelFixture]map[string]bool{}

// kernelRegisterFS registers a file system type on first use, as runsc's
// boot code registers it (by pointer or by value).
func kernelRegisterFS(f *kernelFixture, name string) {
	vfsObj := f.k.VFS()
	if kernelFSTypes[f][name] {
		return
	}
	if kernelFSTypes[f] == nil {
		kernelFSTypes[f] = map[string]bool{}
	}
	kernelFSTypes[f][name] = true
	opts := &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true}
	switch name {
	case devtmpfs.Name:
		vfsObj.MustRegisterFilesystemType(name, &devtmpfs.FilesystemType{}, opts)
	case proc.Name:
		vfsObj.MustRegisterFilesystemType(name, &proc.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true})
	case sys.Name:
		vfsObj.MustRegisterFilesystemType(name, &sys.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true})
	case ext4lite.Name:
		// By value, as pkg/gvx's boot code registers it.
		vfsObj.MustRegisterFilesystemType(name, ext4lite.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true})
	default:
		f.t.Fatalf("unknown file system type %q", name)
	}
}

// kernelFsOp runs one "fs" operation.
func kernelFsOp(f *kernelFixture, line string) {
	fmt.Fprintf(f.w, "> fs %s\n", line)
	fs := strings.Fields(line)
	n := func(i int) int64 {
		v, err := strconv.ParseInt(fs[i], 0, 64)
		if err != nil {
			f.t.Fatalf("bad number in %q", line)
		}
		return v
	}
	vfsObj := f.k.VFS()
	mountRoot := func(i int) vfs.VirtualDentry {
		mnt := kernelMounts[f][n(i)]
		return vfs.MakeVirtualDentry(mnt, mnt.Root())
	}
	var out string
	f.run(1, func(t *kernel.Task) {
		creds := t.Credentials()
		// at returns the path operation of fs[i+1] relative to the fd fs[i].
		at := func(i int) (*vfs.PathOperation, func()) {
			file := t.GetFile(int32(n(i)))
			if file == nil {
				f.t.Fatalf("no fd %s in %q", fs[i], line)
			}
			start := file.VirtualDentry()
			root := t.FSContext().RootDirectory()
			return &vfs.PathOperation{Root: root, Start: start, Path: fspath.Parse(fs[i+1])}, func() {
				root.DecRef(t)
				file.DecRef(t)
			}
		}
		switch fs[0] {
		case "mount":
			kernelRegisterFS(f, fs[1])
			data := ""
			if len(fs) > 2 {
				data = fs[2]
			}
			mnt, err := vfsObj.MountDisconnected(t, creds, "", fs[1], &vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{Data: data}})
			if err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			kernelMounts[f] = append(kernelMounts[f], mnt)
			out = strconv.Itoa(len(kernelMounts[f]) - 1)
		case "open":
			root := mountRoot(1)
			pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(fs[2])}
			file, err := vfsObj.OpenAt(t, creds, &pop, &vfs.OpenOptions{Flags: uint32(n(3))})
			if err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			defer file.DecRef(t)
			fd, err := t.NewFDFrom(0, file, kernel.FDFlags{})
			if err != nil {
				f.t.Fatalf("NewFDFrom: %v", err)
			}
			out = strconv.Itoa(int(fd))
		case "mknod":
			root := mountRoot(1)
			pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(fs[2])}
			err := vfsObj.MknodAt(t, creds, &pop, &vfs.MknodOptions{Mode: linux.FileMode(n(3)), DevMajor: uint32(n(4)), DevMinor: uint32(n(5))})
			out = strconv.FormatInt(kernelErrno(err), 10)
		case "symlink":
			root := mountRoot(1)
			pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(fs[2])}
			err := vfsObj.SymlinkAt(t, creds, &pop, fs[3])
			out = strconv.FormatInt(kernelErrno(err), 10)
		case "stat":
			pop, done := at(1)
			defer done()
			st, err := vfsObj.StatAt(t, creds, pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
			if err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			out = fmt.Sprintf("mode=%#o nlink=%d uid=%d gid=%d ino=%d size=%d rdev=%d:%d dev=%d:%d",
				st.Mode, st.Nlink, st.UID, st.GID, st.Ino, st.Size, st.RdevMajor, st.RdevMinor, st.DevMajor, st.DevMinor)
		case "readlink":
			pop, done := at(1)
			defer done()
			target, err := vfsObj.ReadlinkAt(t, creds, pop)
			if err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			out = strconv.Quote(target)
		case "getdents":
			file := t.GetFile(int32(n(1)))
			if file == nil {
				f.t.Fatalf("no fd %s in %q", fs[1], line)
			}
			defer file.DecRef(t)
			var names []string
			err := file.IterDirents(t, vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
				names = append(names, fmt.Sprintf("%s:%d:%d", d.Name, d.Type, d.NextOff))
				return nil
			}))
			out = strings.Join(names, " ")
			if err != nil {
				out += " " + strconv.FormatInt(kernelErrno(err), 10)
			}
		default:
			f.t.Fatalf("unknown fs op %q", line)
		}
		kernelSortKernfs(f, t)
	})
	fmt.Fprintf(f.w, "= %s\n", out)
}

// kernelSortKernfs relinks the children of every kernfs directory below the
// roots of the fixture's mounts and of task 1's descriptors in inode number
// order: the static children of directories and the inodes of cached
// dentries (procfs task directories). kernfs.OrderedChildren.Populate
// inserts the children of a map in Go's random iteration order; the port
// inserts them in creation order, which is inode number order.
func kernelSortKernfs(f *kernelFixture, t *kernel.Task) {
	seen := map[any]bool{}
	var walk func(i kernfs.Inode)
	walk = func(i kernfs.Inode) {
		if i == nil || seen[i] {
			return
		}
		seen[i] = true
		v := reflect.ValueOf(i)
		if v.Kind() != reflect.Pointer || v.Elem().Kind() != reflect.Struct {
			return
		}
		// procfs's taskOwnedInode wraps another inode.
		if sf, ok := v.Elem().Type().FieldByName("Inode"); ok && sf.Type.Kind() == reflect.Interface {
			if inner, ok := kernelField(v.Elem(), "Inode").Interface().(kernfs.Inode); ok {
				walk(inner)
			}
		}
		if _, ok := v.Elem().Type().FieldByName("OrderedChildren"); !ok {
			return
		}
		oc := kernelField(v.Elem(), "OrderedChildren")
		kernelSortSlots(oc)
		order := kernelField(oc, "order")
		for s := kernelField(order, "head"); !s.IsNil(); s = kernelField(kernelField(s.Elem(), "slotEntry"), "next") {
			walk(kernelField(s.Elem(), "inode").Interface().(kernfs.Inode))
		}
	}
	var walkDentry func(d *kernfs.Dentry)
	walkDentry = func(d *kernfs.Dentry) {
		if seen[d] {
			return
		}
		seen[d] = true
		walk(d.Inode())
		children := kernelField(reflect.ValueOf(d).Elem(), "children")
		iter := children.MapRange()
		for iter.Next() {
			walkDentry(iter.Value().Interface().(*kernfs.Dentry))
		}
	}
	root := func(mnt *vfs.Mount) {
		if d, ok := mnt.Root().Impl().(*kernfs.Dentry); ok {
			walkDentry(d)
		}
	}
	for _, mnt := range kernelMounts[f] {
		root(mnt)
	}
	t.FDTable().ForEach(t, func(_ int32, file *vfs.FileDescription, _ kernel.FDFlags) bool {
		root(file.VirtualDentry().Mount())
		if d, ok := file.VirtualDentry().Dentry().Impl().(*kernfs.Dentry); ok {
			walkDentry(d)
		}
		return true
	})
}
