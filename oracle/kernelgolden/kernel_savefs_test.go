package kernelgolden

// File system operations of the kernelsave scenarios ("fs <op>" lines of
// kernel_save_test.go). They run on task 1 and print their results.
//
//	fs memdev                                 register the memory devices (/dev/null and friends)
//	fs mount <type> [<data>]                  mount a disconnected filesystem; print its index
//	fs open <mnt> <path> <flags>              open a path below a mount's root; print the fd
//	fs mknod <mnt> <path> <mode> <maj> <min>  create a device file below a mount's root
//	fs symlink <mnt> <path> <target>          create a symbolic link below a mount's root
//	fs stat <dirfd> <path>                    stat a path relative to a directory fd (no follow)
//	fs readlink <dirfd> <path>                read a symbolic link relative to a directory fd
//	fs getdents <fd>                          list a directory fd from its offset
//	fs mkdir <mnt> <path> <mode>              create a directory below a mount's root
//	fs openat <dirfd> <path> <flags>          open a path relative to a directory fd; print the fd
//	fs mkdirat <dirfd> <path> <mode>          create a directory relative to a directory fd
//	fs unlink <mnt> <path>                    unlink a file below a mount's root
//	fs mknodat <dirfd> <path> <mode> <maj> <min>  create a device file relative to a directory fd
//	fs overlay <upper> <lower>...             mount an overlay of mounts' roots; print its index
//	fs pmount <path>                          mount a tmpfs on a private MemoryFile; print its index
//	fs ckptmount <path>                       mount the tmpfs of c1:<path> from a filesystem checkpoint

import (
	"encoding/hex"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"z.gfire.dev/gvx/pkg/context"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/blockdev"
	"z.gfire.dev/gvx/pkg/sentry/checkpoint"
	"z.gfire.dev/gvx/pkg/sentry/devices/memdev"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroup2fs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroupfs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/devtmpfs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/ext4lite"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/overlay"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/proc"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sys"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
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
	case cgroupfs.Name:
		vfsObj.MustRegisterFilesystemType(name, &cgroupfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true})
	case sys.BPFName:
		// By value, as pkg/gvx's boot code registers it.
		vfsObj.MustRegisterFilesystemType(name, sys.BPFFilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true})
	case cgroup2fs.Name:
		vfsObj.MustRegisterFilesystemType(name, &cgroup2fs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true})
	case tmpfs.Name:
		// The fixture registers tmpfs.
	case overlay.Name:
		vfsObj.MustRegisterFilesystemType(name, &overlay.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true})
	default:
		f.t.Fatalf("unknown file system type %q", name)
	}
}

// kernelPrivateMFs holds the paths of each fixture's "fs pmount" lines.
var kernelPrivateMFs = map[*kernelFixture][]string{}

// kernelNewPrivateMF returns a private MemoryFile on a new memfd, with the
// options of runsc's createPrivateMemoryFile and the resource ID of a
// filestore of container "c1" mounted at path.
func kernelNewPrivateMF(f *kernelFixture, path string) *pgalloc.MemoryFile {
	fd, err := memutil.CreateMemFD("kernel-golden-private", 0)
	if err != nil {
		f.t.Fatalf("CreateMemFD: %v", err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "kernel-golden-private"), pgalloc.MemoryFileOpts{
		DiskBackedFile:          true,
		DecommitOnDestroy:       true,
		DisableMemoryAccounting: true,
		DisableIMAWorkAround:    true,
		ResourceID:              checkpoint.ResourceID{ContainerName: "c1", Path: path},
	})
	if err != nil {
		f.t.Fatalf("NewMemoryFile: %v", err)
	}
	return mf
}

// kernelPrivateRestoreContext returns ctx with the CtxMemoryFileMap of
// f's private MemoryFiles: new empty ones that the restore loads, as
// runsc's restore creates them before Kernel.LoadFrom.
func kernelPrivateRestoreContext(f *kernelFixture, ctx context.Context) context.Context {
	paths := kernelPrivateMFs[f]
	if len(paths) == 0 {
		return ctx
	}
	mfmap := make(map[checkpoint.ResourceID]*pgalloc.MemoryFile)
	var fsr map[checkpoint.ResourceID]struct{}
	for _, p := range paths {
		mf := kernelNewPrivateMF(f, p)
		mfmap[mf.ResourceID()] = mf
		if kernelFSCkptSplit {
			// A split restore loads the MemoryFiles of the filesystem
			// checkpoint first, as runsc's createPrivateMemoryFile does.
			if fsr == nil {
				fsr = make(map[checkpoint.ResourceID]struct{})
			}
			ok, err := kernelFSCkptLoadMF(ctx, mf, p)
			if err != nil {
				f.t.Fatalf("loading %s: %v", p, err)
			}
			if ok {
				fsr[mf.ResourceID()] = struct{}{}
			}
		}
	}
	ctx = context.WithValue(ctx, pgalloc.CtxMemoryFileMap, mfmap)
	if fsr != nil {
		ctx = kernel.WithFSRestore(ctx, fsr)
	}
	return ctx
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
		case "memdev":
			// Register the memory devices (/dev/null and friends).
			if err := memdev.Register(vfsObj); err != nil {
				f.t.Fatalf("memdev.Register: %v", err)
			}
			out = "0"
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
		case "mountprocckpt":
			// A procfs mount whose /proc/gvisor holds both checkpoint
			// files, as runsc mounts it with the checkpoint annotations.
			kernelRegisterFS(f, proc.Name)
			mnt, err := vfsObj.MountDisconnected(t, creds, "", proc.Name, &vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{
				InternalData: &proc.InternalData{SaveTriggerEnabled: true, FSCheckpointEnabled: true},
			}})
			if err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			kernelMounts[f] = append(kernelMounts[f], mnt)
			out = strconv.Itoa(len(kernelMounts[f]) - 1)
		case "pmount":
			// As runsc's configureOverlay with a filestore: a tmpfs on a
			// private MemoryFile named by the mount's path.
			kernelPrivateMFs[f] = append(kernelPrivateMFs[f], fs[1])
			mnt, err := vfsObj.MountDisconnected(t, creds, "", tmpfs.Name, &vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{
				InternalMount: true,
				InternalData: tmpfs.FilesystemOpts{
					RootFileType:            linux.S_IFDIR,
					DisableDefaultSizeLimit: true,
					MemoryFile:              kernelNewPrivateMF(f, fs[1]),
				},
			}})
			if err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			kernelMounts[f] = append(kernelMounts[f], mnt)
			out = strconv.Itoa(len(kernelMounts[f]) - 1)
		case "ckptmount":
			// A tmpfs restored from a filesystem checkpoint
			// (kernel_savezfsckpt_test.go).
			mnt, err := kernelFSCkptMount(f, t, creds, fs[1])
			if err != nil {
				f.t.Fatalf("ckptmount: %v", err)
			}
			kernelMounts[f] = append(kernelMounts[f], mnt)
			out = strconv.Itoa(len(kernelMounts[f]) - 1)
		case "overlay":
			// As runsc's configureOverlay: an internal mount whose layers are
			// disconnected mounts.
			kernelRegisterFS(f, overlay.Name)
			var lowers []vfs.VirtualDentry
			for i := 2; i < len(fs); i++ {
				lowers = append(lowers, mountRoot(i))
			}
			lowers = lowers[:len(lowers):len(lowers)]
			mnt, err := vfsObj.MountDisconnected(t, creds, "", overlay.Name, &vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{
				InternalMount: true,
				InternalData:  overlay.FilesystemOptions{UpperRoot: mountRoot(1), LowerRoots: lowers},
			}})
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
		case "mknod", "mknodat":
			var pop *vfs.PathOperation
			if fs[0] == "mknod" {
				root := mountRoot(1)
				pop = &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(fs[2])}
			} else {
				var done func()
				pop, done = at(1)
				defer done()
			}
			err := vfsObj.MknodAt(t, creds, pop, &vfs.MknodOptions{Mode: linux.FileMode(n(3)), DevMajor: uint32(n(4)), DevMinor: uint32(n(5))})
			out = strconv.FormatInt(kernelErrno(err), 10)
		case "unlink":
			root := mountRoot(1)
			pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(fs[2])}
			err := vfsObj.UnlinkAt(t, creds, &pop)
			out = strconv.FormatInt(kernelErrno(err), 10)
		case "mkdir", "mkdirat":
			var pop *vfs.PathOperation
			if fs[0] == "mkdir" {
				root := mountRoot(1)
				pop = &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(fs[2])}
			} else {
				var done func()
				pop, done = at(1)
				defer done()
			}
			err := vfsObj.MkdirAt(t, creds, pop, &vfs.MkdirOptions{Mode: linux.FileMode(n(3))})
			out = strconv.FormatInt(kernelErrno(err), 10)
			if err == nil {
				kernelRenumberCgroup(f, t, pop.Start, fs[2])
			}
		case "openat":
			pop, done := at(1)
			defer done()
			file, err := vfsObj.OpenAt(t, creds, pop, &vfs.OpenOptions{Flags: uint32(n(3))})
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
		case "setxattr":
			// "setxattr <fd> <path> <name> <hex>" sets an extended attribute.
			pop, done := at(1)
			defer done()
			v, _ := hex.DecodeString(fs[4])
			err := vfsObj.SetXattrAt(t, creds, pop, &vfs.SetXattrOptions{Name: fs[3], Value: string(v)})
			out = strconv.FormatInt(kernelErrno(err), 10)
		case "getxattr":
			// "getxattr <fd> <path> <name>" prints an extended attribute.
			pop, done := at(1)
			defer done()
			v, err := vfsObj.GetXattrAt(t, creds, pop, &vfs.GetXattrOptions{Name: fs[3], Size: 4096})
			if err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			out = hex.EncodeToString([]byte(v))
		case "readlink":
			pop, done := at(1)
			defer done()
			target, err := vfsObj.ReadlinkAt(t, creds, pop)
			if err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			out = strconv.Quote(target)
		case "disk":
			// "disk <sectors> <ro>" adds a disk to the kernel's block device
			// registry and prints its name.
			d, err := blockdev.Of(vfsObj).Add(blockdev.Options{SectorsCount: uint64(n(1)), ReadOnly: n(2) != 0})
			if err != nil {
				f.t.Fatalf("blockdev Add: %v", err)
			}
			out = d.Name
		case "renumber":
			// "renumber <mount> <dir> <a,b,...>" gives the named children of
			// dir their inode numbers in the listed order. Go creates them
			// while it walks a map, so their numbers come in random order;
			// the port creates them in the listed order.
			sd := mountRoot(1).Dentry().Impl().(*kernfs.Dentry)
			d, err := sd.WalkDentryTree(t, vfsObj, fspath.Parse("/"+fs[2]))
			if err != nil {
				f.t.Fatalf("WalkDentryTree(%q): %v", fs[2], err)
			}
			defer d.DecRef(t)
			oc := kernelField(reflect.ValueOf(d.Inode()).Elem(), "OrderedChildren")
			byName := map[string]*atomicbitops.Uint64{}
			for sl := kernelField(kernelField(oc, "order"), "head"); !sl.IsNil(); sl = kernelField(kernelField(sl.Elem(), "slotEntry"), "next") {
				attrs := kernelField(reflect.ValueOf(kernelField(sl.Elem(), "inode").Interface()).Elem(), "InodeAttrs")
				byName[kernelField(sl.Elem(), "name").String()] = kernelField(attrs, "ino").Addr().Interface().(*atomicbitops.Uint64)
			}
			names := strings.Split(fs[3], ",")
			var inos []uint64
			for _, name := range names {
				inos = append(inos, byName[name].Load())
			}
			sort.Slice(inos, func(i, j int) bool { return inos[i] < inos[j] })
			for i, name := range names {
				byName[name].Store(inos[i])
			}
			out = "0"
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
		// Anonymous mounts (pipefs, anonfs) have no root dentry.
		if mnt.Root() == nil {
			return
		}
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

// kernelRenumberCgroup gives the control files of a new cgroup v1 directory
// the inode numbers of the port's creation order. Go's newCgroupInode
// clones the parent's controllers in map order, so each controller's block
// of control files takes a random place in the inode number range. The
// port creates the blocks in controller type order, which is one of Go's
// orders: the files of each controller keep their numbers' order, and the
// blocks are ordered by controller (the name before the first '.', with
// cgroup.procs and tasks first). Other directories are left alone.
func kernelRenumberCgroup(f *kernelFixture, t *kernel.Task, start vfs.VirtualDentry, path string) {
	sd, ok := start.Dentry().Impl().(*kernfs.Dentry)
	if !ok {
		return
	}
	d, err := sd.WalkDentryTree(t, f.k.VFS(), fspath.Parse("/"+path))
	if err != nil {
		f.t.Fatalf("WalkDentryTree(%q): %v", path, err)
	}
	defer d.DecRef(t)
	if reflect.TypeOf(d.Inode()).String() != "*cgroupfs.cgroupInode" {
		return
	}
	oc := kernelField(reflect.ValueOf(d.Inode()).Elem(), "OrderedChildren")
	type file struct {
		group string
		ino   *atomicbitops.Uint64
	}
	var files []file
	var inos []uint64
	for s := kernelField(kernelField(oc, "order"), "head"); !s.IsNil(); s = kernelField(kernelField(s.Elem(), "slotEntry"), "next") {
		name := kernelField(s.Elem(), "name").String()
		group := ""
		if name != "cgroup.procs" && name != "tasks" {
			group, _, _ = strings.Cut(name, ".")
		}
		attrs := kernelField(reflect.ValueOf(kernelField(s.Elem(), "inode").Interface()).Elem(), "InodeAttrs")
		ino := kernelField(attrs, "ino").Addr().Interface().(*atomicbitops.Uint64)
		files = append(files, file{group, ino})
		inos = append(inos, ino.Load())
	}
	sort.Slice(inos, func(i, j int) bool { return inos[i] < inos[j] })
	sort.SliceStable(files, func(i, j int) bool {
		if files[i].group != files[j].group {
			return files[i].group < files[j].group
		}
		return files[i].ino.Load() < files[j].ino.Load()
	})
	want := make([]uint64, len(files))
	copy(want, inos)
	for i, fl := range files {
		fl.ino.Store(want[i])
	}
}
