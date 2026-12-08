package main

// Golden data for pkg/sentry/fsimpl/kernfs. ktfs is a small filesystem built
// from kernfs's own building blocks: static directories, dynamic bytes
// files, static and magic symlinks, a writable directory over
// OrderedChildren, and a directory with dynamic children like /proc. The
// scripts mount it inside the vfs golden interpreter (golden_vfs.go) and
// drive it through the real VFS. Extra commands dump the kernfs dentry tree
// with reference counts and the dentry cache, so the C# replay
// (tests/Gvx.Tests/KernfsGoldenTests.cs) checks refcounting as well as
// results. Static children are populated one at a time, because
// OrderedChildren.Populate visits a Go map in random order.

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unsafe"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func init() { registerGolden("kernfs", goldenKernfs) }

// ktClock is a manual realtime clock; the "tick" command advances it.
type ktClock struct{ now int64 }

func (c *ktClock) Now() ktime.Time                     { return ktime.FromNanoseconds(c.now) }
func (c *ktClock) NewTimer(ktime.Listener) ktime.Timer { panic("ktClock.NewTimer") }

type ktCtx struct {
	context.Context
	clock *ktClock
}

func (c *ktCtx) Value(key any) any {
	if key == ktime.CtxRealtimeClock {
		return c.clock
	}
	return c.Context.Value(key)
}

type ktState struct {
	vt    *vtState
	clock *ktClock
	fss   []*ktFilesystem
}

type ktFSType struct{ kt *ktState }

func (*ktFSType) Name() string                { return "ktfs" }
func (*ktFSType) Release(ctx context.Context) {}

type ktFilesystem struct {
	kernfs.Filesystem
	devMinor  uint32
	data      string
	pids      []int
	poller    vfs.DynamicBytesPoller
	destroyed int
	gens      int
	provs     int
}

func (fs *ktFilesystem) Release(ctx context.Context) {
	fs.VFSFilesystem().VirtualFilesystem().PutAnonBlockDevMinor(fs.devMinor)
	fs.Filesystem.Release(ctx)
}

func (fs *ktFilesystem) MountOptions() string { return fs.data }

func (fs *ktFilesystem) hasPid(p int) bool {
	for _, q := range fs.pids {
		if q == p {
			return true
		}
	}
	return false
}

func (t *ktFSType) GetFilesystem(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, source string, opts vfs.GetFilesystemOptions) (*vfs.Filesystem, *vfs.Dentry, error) {
	minor, err := vfsObj.GetAnonBlockDevMinor()
	if err != nil {
		return nil, nil, err
	}
	fs := &ktFilesystem{devMinor: minor, data: opts.Data}
	for _, o := range strings.Split(opts.Data, ",") {
		switch {
		case strings.HasPrefix(o, "cache="):
			fs.MaxCachedDentries = uint64(vtInt(o[6:]))
		case o == "noneg":
			fs.NoNegativeDentries = true
		}
	}
	fs.VFSFilesystem().Init(vfsObj, t, fs)
	root := fs.newRoot(ctx, creds)
	rootD := &kernfs.Dentry{}
	rootD.InitRoot(&fs.Filesystem, root)
	t.kt.fss = append(t.kt.fss, fs)
	return fs.VFSFilesystem(), rootD.VFSDentry(), nil
}

// ktPopulate inserts children one at a time so that their order is fixed.
func ktPopulate(dir *kernfs.StaticDirectory, names []string, inodes []kernfs.Inode) {
	for i, n := range names {
		dir.IncLinks(dir.Populate(map[string]kernfs.Inode{n: inodes[i]}))
	}
}

func (fs *ktFilesystem) newDBF(ctx context.Context, creds *auth.Credentials, data vfs.DynamicBytesSource, perm linux.FileMode) *kernfs.DynamicBytesFile {
	f := &kernfs.DynamicBytesFile{}
	f.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), data, perm)
	return f
}

func (fs *ktFilesystem) newAttrFile(ctx context.Context, creds *auth.Credentials, data vfs.DynamicBytesSource, perm linux.FileMode) *ktAttrFile {
	f := &ktAttrFile{}
	f.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), data, perm)
	return f
}

func (fs *ktFilesystem) newStaticDir(ctx context.Context, creds *auth.Credentials, perm linux.FileMode, seekEnd kernfs.SeekEndConfig) *kernfs.StaticDirectory {
	return kernfs.NewStaticDir(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), perm, nil, kernfs.GenericDirectoryFDOptions{SeekEnd: seekEnd}).(*kernfs.StaticDirectory)
}

func (fs *ktFilesystem) newRoot(ctx context.Context, creds *auth.Credentials) kernfs.Inode {
	deep := fs.newDBF(ctx, creds, &vfs.StaticData{Data: "deep\n"}, 0400)
	sub := fs.newStaticDir(ctx, creds, 0700, kernfs.SeekEndStaticEntries)
	ktPopulate(sub, []string{"deep"}, []kernfs.Inode{deep})
	a := fs.newDBF(ctx, creds, &vfs.StaticData{Data: "alpha\n"}, 0444)
	b := fs.newAttrFile(ctx, creds, &ktData{data: []byte("beta\n")}, 0644)
	static := fs.newStaticDir(ctx, creds, 0755, kernfs.SeekEndStaticEntries)
	ktPopulate(static, []string{"a", "b", "sub"}, []kernfs.Inode{a, b, sub})
	dyn := fs.newDBF(ctx, creds, &ktGen{fs: fs}, 0444)
	poll := fs.newDBF(ctx, creds, &ktPollData{fs: fs}, 0444)
	prov := fs.newDBF(ctx, creds, nil, 0444)
	prov.SetDataSourceProvider(&ktProv{fs: fs})
	link := kernfs.NewStaticSymlink(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), "static/a")
	abs := kernfs.NewStaticSymlink(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), "/k/static/sub")
	loop := kernfs.NewStaticSymlink(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), "loop")
	magic := &ktMagic{fs: fs}
	magic.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), "magic-root")
	w := fs.newWDir(ctx, creds, 01777)
	self := kernfs.NewStaticSymlink(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), "1")
	pids := &ktPidDir{fs: fs}
	pids.InodeAttrs.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), linux.ModeDirectory|0555)
	pids.InitRefs()
	pids.OrderedChildren.Init(kernfs.OrderedChildrenOptions{})
	pids.IncLinks(pids.OrderedChildren.Populate(map[string]kernfs.Inode{"self": self}))
	root := fs.newStaticDir(ctx, creds, 0555, kernfs.SeekEndStaticEntries)
	ktPopulate(root, []string{"static", "dyn", "poll", "prov", "link", "abs", "loop", "magic", "w", "pids"},
		[]kernfs.Inode{static, dyn, poll, prov, link, abs, loop, magic, w, pids})
	return root
}

// ktData is a writable source; writes append to its content.
type ktData struct {
	data []byte
}

func (d *ktData) Generate(ctx context.Context, buf *bytes.Buffer) error {
	buf.Write(d.data)
	return nil
}

func (d *ktData) Write(ctx context.Context, fd *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	b := make([]byte, src.NumBytes())
	n, err := src.CopyIn(ctx, b)
	d.data = append(d.data, b[:n]...)
	return int64(n), err
}

// ktGen counts generations.
type ktGen struct{ fs *ktFilesystem }

func (g *ktGen) Generate(ctx context.Context, buf *bytes.Buffer) error {
	g.fs.gens++
	fmt.Fprintf(buf, "gen %d\n", g.fs.gens)
	return nil
}

// ktPollData is pollable through the filesystem's poller.
type ktPollData struct{ fs *ktFilesystem }

func (p *ktPollData) Generate(ctx context.Context, buf *bytes.Buffer) error {
	fmt.Fprintf(buf, "seq %d\n", p.fs.poller.Seq())
	return nil
}

func (p *ktPollData) GetDynamicBytesPoller(ctx context.Context) *vfs.DynamicBytesPoller {
	return &p.fs.poller
}

// ktProv hands out a new source on each open.
type ktProv struct{ fs *ktFilesystem }

func (p *ktProv) DataSource(ctx context.Context) (vfs.DynamicBytesSource, error) {
	p.fs.provs++
	return &vfs.StaticData{Data: fmt.Sprintf("prov %d\n", p.fs.provs)}, nil
}

// ktAttrFile is a DynamicBytesFile whose attributes may be changed.
type ktAttrFile struct {
	kernfs.DynamicBytesFile
}

func (f *ktAttrFile) SetStat(ctx context.Context, fs *vfs.Filesystem, creds *auth.Credentials, opts vfs.SetStatOptions) error {
	return f.InodeAttrs.SetStat(ctx, fs, creds, opts)
}

// ktMagic is a magic link to the root of its filesystem.
type ktMagic struct {
	kernfs.StaticSymlink
	fs *ktFilesystem
}

func (m *ktMagic) Getlink(ctx context.Context, mnt *vfs.Mount) (vfs.VirtualDentry, string, error) {
	vd := vfs.MakeVirtualDentry(mnt, m.fs.RootDentry().VFSDentry())
	vd.IncRef()
	return vd, "", nil
}

// ktWDir is a writable directory over OrderedChildren whose dentries stay
// in the tree (Keep).
type ktWDir struct {
	kernfs.InodeAlwaysValid
	kernfs.InodeAttrs
	kernfs.InodeNoStatFS
	kernfs.InodeNotAnonymous
	kernfs.InodeNotSymlink
	kernfs.InodeWatches
	kernfs.OrderedChildren
	kernfs.StaticDirectoryRefs
	kernfs.InodeFSOwned

	fs    *ktFilesystem
	locks vfs.FileLocks
}

func (fs *ktFilesystem) newWDir(ctx context.Context, creds *auth.Credentials, perm linux.FileMode) *ktWDir {
	d := &ktWDir{fs: fs}
	d.InodeAttrs.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), linux.ModeDirectory|perm)
	d.InitRefs()
	d.OrderedChildren.Init(kernfs.OrderedChildrenOptions{Writable: true})
	return d
}

func (d *ktWDir) Keep() bool { return true }

func (d *ktWDir) Open(ctx context.Context, rp *vfs.ResolvingPath, kd *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd, err := kernfs.NewGenericDirectoryFD(rp.Mount(), kd, rp.Credentials(), &d.OrderedChildren, &d.locks, &opts, kernfs.GenericDirectoryFDOptions{SeekEnd: kernfs.SeekEndZero})
	if err != nil {
		return nil, err
	}
	return fd.VFSFileDescription(), nil
}

func (d *ktWDir) NewFile(ctx context.Context, name string, opts vfs.OpenOptions) (kernfs.Inode, error) {
	f := d.fs.newAttrFile(ctx, auth.CredentialsFromContext(ctx), &ktData{}, opts.Mode&linux.PermissionsMask)
	if err := d.OrderedChildren.Insert(name, f); err != nil {
		return nil, err
	}
	d.TouchCMtime(ctx)
	return f, nil
}

func (d *ktWDir) NewDir(ctx context.Context, name string, opts vfs.MkdirOptions) (kernfs.Inode, error) {
	sub := d.fs.newWDir(ctx, auth.CredentialsFromContext(ctx), opts.Mode&linux.PermissionsMask)
	if err := d.OrderedChildren.Insert(name, sub); err != nil {
		sub.DecRef(ctx)
		return nil, err
	}
	d.IncLinks(1)
	d.TouchCMtime(ctx)
	return sub, nil
}

func (d *ktWDir) NewLink(ctx context.Context, name string, target kernfs.Inode) (kernfs.Inode, error) {
	if err := d.OrderedChildren.Insert(name, target); err != nil {
		return nil, err
	}
	if l, ok := target.(interface{ IncLinks(uint32) }); ok {
		l.IncLinks(1)
	}
	return target, nil
}

func (d *ktWDir) NewSymlink(ctx context.Context, name, target string) (kernfs.Inode, error) {
	s := kernfs.NewStaticSymlink(ctx, auth.CredentialsFromContext(ctx), linux.UNNAMED_MAJOR, d.fs.devMinor, d.fs.NextIno(), target)
	if err := d.OrderedChildren.Insert(name, s); err != nil {
		return nil, err
	}
	d.TouchCMtime(ctx)
	return s, nil
}

func (d *ktWDir) NewNode(ctx context.Context, name string, opts vfs.MknodOptions) (kernfs.Inode, error) {
	return nil, linuxerr.EPERM
}

func (d *ktWDir) Unlink(ctx context.Context, name string, child kernfs.Inode) error {
	if err := d.OrderedChildren.Unlink(ctx, name, child); err != nil {
		return err
	}
	if l, ok := child.(interface{ DecLinks() }); ok {
		l.DecLinks()
	}
	return nil
}

func (d *ktWDir) RmDir(ctx context.Context, name string, child kernfs.Inode) error {
	if err := d.OrderedChildren.RmDir(ctx, name, child); err != nil {
		return err
	}
	d.DecLinks()
	return nil
}

func (d *ktWDir) DecRef(ctx context.Context) {
	d.StaticDirectoryRefs.DecRef(func() {
		d.Destroy(ctx)
		d.fs.destroyed++
	})
}

// ktPidDir lists dynamic children like /proc's task directories.
type ktPidDir struct {
	kernfs.InodeAlwaysValid
	kernfs.InodeAttrs
	kernfs.InodeDirectoryNoNewChildren
	kernfs.InodeNoStatFS
	kernfs.InodeNotAnonymous
	kernfs.InodeNotSymlink
	kernfs.InodeTemporary
	kernfs.InodeWatches
	kernfs.OrderedChildren
	kernfs.StaticDirectoryRefs
	kernfs.InodeFSOwned

	fs    *ktFilesystem
	locks vfs.FileLocks
}

func (d *ktPidDir) Open(ctx context.Context, rp *vfs.ResolvingPath, kd *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd, err := kernfs.NewGenericDirectoryFD(rp.Mount(), kd, rp.Credentials(), &d.OrderedChildren, &d.locks, &opts, kernfs.GenericDirectoryFDOptions{SeekEnd: kernfs.SeekEndZero})
	if err != nil {
		return nil, err
	}
	return fd.VFSFileDescription(), nil
}

// ktPidName parses a canonical decimal name.
func ktPidName(name string) (int, bool) {
	if len(name) == 0 || len(name) > 9 || (name[0] == '0' && len(name) > 1) {
		return 0, false
	}
	p := 0
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		p = p*10 + int(c-'0')
	}
	return p, true
}

func (d *ktPidDir) Lookup(ctx context.Context, name string) (kernfs.Inode, error) {
	if p, ok := ktPidName(name); ok && d.fs.hasPid(p) {
		f := &ktPidFile{fs: d.fs, pid: p}
		f.Init(ctx, auth.CredentialsFromContext(ctx), linux.UNNAMED_MAJOR, d.fs.devMinor, uint64(1000+p), &vfs.StaticData{Data: fmt.Sprintf("pid %d\n", p)}, 0444)
		return f, nil
	}
	return d.OrderedChildren.Lookup(ctx, name)
}

func (d *ktPidDir) IterDirents(ctx context.Context, mnt *vfs.Mount, cb vfs.IterDirentsCallback, offset, relOffset int64) (int64, error) {
	for i := relOffset; i < int64(len(d.fs.pids)); i++ {
		if i < 0 {
			continue
		}
		p := d.fs.pids[i]
		if err := cb.Handle(vfs.Dirent{Name: strconv.Itoa(p), Type: linux.DT_REG, Ino: uint64(1000 + p), NextOff: offset + 1}); err != nil {
			return offset, err
		}
		offset++
	}
	return offset, nil
}

func (d *ktPidDir) DecRef(ctx context.Context) {
	d.StaticDirectoryRefs.DecRef(func() { d.Destroy(ctx) })
}

// ktPidFile is valid while its pid exists.
type ktPidFile struct {
	kernfs.DynamicBytesFile
	fs  *ktFilesystem
	pid int
}

func (f *ktPidFile) Valid(ctx context.Context, parent *kernfs.Dentry, name string) bool {
	return f.fs.hasPid(f.pid)
}

// ktField reads an unexported field.
func ktField(p any, name string) reflect.Value {
	v := reflect.ValueOf(p).Elem().FieldByName(name)
	return reflect.NewAt(v.Type(), unsafe.Pointer(v.UnsafeAddr())).Elem()
}

func ktDentryRefs(d *kernfs.Dentry) int64 {
	return ktField(d, "refs").Addr().Interface().(*atomicbitops.Int64).Load()
}

func ktDumpDentry(b *strings.Builder, d *kernfs.Dentry, name string) {
	fmt.Fprintf(b, "%s{%d", name, ktDentryRefs(d))
	if r, ok := d.Inode().(interface{ ReadRefs() int64 }); ok {
		fmt.Fprintf(b, " i%d", r.ReadRefs())
	}
	if ktField(d, "cached").Bool() {
		b.WriteString(" c")
	}
	if ktField(d, "deleted").Addr().Interface().(*atomicbitops.Uint32).Load() != 0 {
		b.WriteString(" x")
	}
	if d.VFSDentry().IsDead() {
		b.WriteString(" dead")
	}
	b.WriteString("}")
	children := ktField(d, "children").Interface().(map[string]*kernfs.Dentry)
	if len(children) == 0 {
		return
	}
	names := make([]string, 0, len(children))
	for n := range children {
		names = append(names, n)
	}
	sort.Strings(names)
	b.WriteString("[")
	for i, n := range names {
		if i > 0 {
			b.WriteString(" ")
		}
		ktDumpDentry(b, children[n], n)
	}
	b.WriteString("]")
}

func (fs *ktFilesystem) dump() string {
	var b strings.Builder
	cached := ktField(&fs.Filesystem, "cachedDentriesLen").Uint()
	fmt.Fprintf(&b, "cached=%d lru=[", cached)
	list := ktField(&fs.Filesystem, "cachedDentries")
	d := (*kernfs.Dentry)(unsafe.Pointer(list.FieldByName("head").Pointer()))
	for first := true; d != nil; first = false {
		if !first {
			b.WriteString(" ")
		}
		b.WriteString(d.FSLocalPath())
		e := ktField(d, "dentryEntry")
		d = (*kernfs.Dentry)(unsafe.Pointer(e.FieldByName("next").Pointer()))
	}
	fmt.Fprintf(&b, "] destroyed=%d tree=", fs.destroyed)
	ktDumpDentry(&b, fs.RootDentry(), "/")
	return b.String()
}

// ktVdString describes a kernfs VirtualDentry for vtState.vdString.
func ktVdString(vd vfs.VirtualDentry, p string) (string, bool) {
	kd, ok := vd.Dentry().Impl().(*kernfs.Dentry)
	if !ok {
		return "", false
	}
	stat, _ := kd.Inode().Stat(context.Background(), vd.Mount().Filesystem(), vfs.StatOptions{})
	return fmt.Sprintf("mnt=%d kino=%d path=%s", vd.Mount().ID, stat.Ino, p), true
}

func ktTime(s string) linux.StatxTimestamp {
	if s == "now" {
		return linux.StatxTimestamp{Nsec: linux.UTIME_NOW}
	}
	return linux.NsecToStatxTimestamp(vtInt(s))
}

func (kt *ktState) walk(i int, p string) (*kernfs.Dentry, error) {
	fs := kt.fss[i]
	return fs.RootDentry().WalkDentryTree(kt.vt.ctx, kt.vt.vfs, fspath.Parse(p))
}

// run executes one command. Commands that kernfs does not add go to the
// vfs interpreter.
func (kt *ktState) run(line string) string {
	f := strings.Fields(line)
	st := kt.vt
	switch f[0] {
	case "newkt":
		kt.vt = &vtState{}
		kt.vt.reset()
		kt.clock = &ktClock{now: 1_000_000_000}
		kt.fss = nil
		kt.vt.ctx = &ktCtx{Context: kt.vt.ctx, clock: kt.clock}
		kt.vt.vfs.MustRegisterFilesystemType("ktfs", &ktFSType{kt: kt}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true})
		return "ok"
	case "tick":
		kt.clock.now += vtInt(f[1])
		return "ok"
	case "kdump":
		return kt.fss[vtInt(f[1])].dump()
	case "kevict":
		kt.fss[vtInt(f[1])].EvictCachedDentries(st.ctx)
		return "ok"
	case "kpid":
		fs := kt.fss[vtInt(f[1])]
		p := int(vtInt(f[3]))
		if f[2] == "add" {
			fs.pids = append(fs.pids, p)
			sort.Ints(fs.pids)
		} else {
			for i, q := range fs.pids {
				if q == p {
					fs.pids = append(fs.pids[:i], fs.pids[i+1:]...)
					break
				}
			}
		}
		return "ok"
	case "kpoll":
		kt.fss[vtInt(f[1])].poller.Notify()
		return "ok"
	case "kpath":
		d, err := kt.walk(int(vtInt(f[1])), vtPathArg(f[2]))
		if err != nil {
			return vtErr(err)
		}
		defer d.DecRef(st.ctx)
		return "ok " + d.FSLocalPath()
	case "kinval":
		d, err := kt.walk(int(vtInt(f[1])), vtPathArg(f[2]))
		if err != nil {
			return vtErr(err)
		}
		d.Invalidate(st.ctx)
		d.DecRef(st.ctx)
		return "ok"
	case "kinvchild":
		d, err := kt.walk(int(vtInt(f[1])), vtPathArg(f[2]))
		if err != nil {
			return vtErr(err)
		}
		d.InvalidateChild(st.ctx, f[3])
		d.DecRef(st.ctx)
		return "ok"
	case "kremove":
		root := kt.fss[vtInt(f[1])].RootDentry().Inode().(*kernfs.StaticDirectory)
		return vtErr(root.RemoveStatic(st.ctx, f[2]))
	case "ktimes":
		stat, err := st.vfs.StatAt(st.ctx, st.creds, st.vtPop(f[1], true, f[2:]), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
		if err != nil {
			return vtErr(err)
		}
		return fmt.Sprintf("ok atime=%d mtime=%d ctime=%d blksize=%d mask=%x", stat.Atime.ToNsec(), stat.Mtime.ToNsec(), stat.Ctime.ToNsec(), stat.Blksize, stat.Mask)
	case "kutime":
		opts := &vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_ATIME | linux.STATX_MTIME, Atime: ktTime(f[2]), Mtime: ktTime(f[3])}}
		return vtErr(st.vfs.SetStatAt(st.ctx, st.creds, st.vtPop(f[1], true, f[4:]), opts))
	case "ksetmask":
		opts := &vfs.SetStatOptions{Stat: linux.Statx{Mask: uint32(vtHex(f[2]))}}
		return vtErr(st.vfs.SetStatAt(st.ctx, st.creds, st.vtPop(f[1], true, f[3:]), opts))
	case "ksize":
		opts := &vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: uint64(vtInt(f[2]))}}
		return vtErr(st.vfs.SetStatAt(st.ctx, st.creds, st.vtPop(f[1], true, f[3:]), opts))
	}
	return st.run(line)
}

// ktScripts are the command scripts. Each starts with newkt.
var ktScripts = []string{
	// Lookups, symlinks, magic links, stat, and dentry pruning without a cache.
	`newkt
mkdir /k 0755
mount kt0 /k type=ktfs
kdump 0
stat /k
stat /k/static
stat /k/static/a
stat /k/static/sub/deep
kdump 0
stat /k/nope
stat /k/static/a/x
stat /k/static/a/
stat /k/static/./sub/../a
stat /k/..
stat /k/link
stat /k/link nofollow
stat /k/link/
readlink /k/link
readlink /k/static
readlink /k/pids/self
stat /k/abs
stat /k/abs/deep
stat /k/abs/deep nosym
stat /k/loop
stat /k/magic
stat /k/magic nofollow
stat /k/magic/static
readlink /k/magic
get /k/magic/static/sub
get /k/magic nofollow
get /k/magic nomagic
get /k/magic/static beneath
kdump 0
get /k/static search
get /k/static/a search
cd /k/static
stat a
stat ../link
stat ../..
cd /
access /k/static/a 4
access /k/static/a 2
access /k/static/sub/deep 4
statfs /k
statfs /k/static
xattr /k/static/a
xattr /k/nope
pathname /k/static/sub/deep
pathname /k/magic/static
kpath 0 /static/sub/deep
kpath 0 static/../static/./a
kpath 0 /..
kpath 0 /nope
kdump 0
as user
stat /k/static/sub/deep
access /k/static/sub 1
get /k/static/sub search
open f /k/static/sub/deep rdonly 0
as root
numfiles
umount /k
kdump 0
stat /k
`,
	// Directory reads, offsets, and seeks.
	`newkt
mkdir /k 0755
mount kt0 /k type=ktfs
open d /k rdonly|directory 0
dirents d
dirents d
seek d 0 0
dirents d 3
dirents d
seek d 4 0
dirents d
seek d 0 2
seek d -3 2
dirents d
seek d 1 1
seek d -100 1
seek d 0 9
seek d 100 0
dirents d
fstat d
fstatfs d
read d 4
pread d 0 4
write d x
fdops d 0
mappedname d
close d
open d /k rdwr 0
open d /k wronly|directory 0
open d /k creat|rdonly 0644
open d /k/static/sub rdonly 0
dirents d
close d
open d /k/static rdonly 0
seek d 0 2
dirents d 1
kdump 0
dirents d
close d
kpid 0 add 3
kpid 0 add 12
kpid 0 add 7
open d /k/pids rdonly|directory 0
dirents d
seek d 0 2
dirents d
seek d 4 0
dirents d
seek d 2 0
dirents d 2
kpid 0 del 7
dirents d
fstat d
close d
open d /k/w rdonly 0
dirents d
mkdir /k/w/x 0755
mknod /k/w/y 0100644
dirents d
seek d 0 0
dirents d
seek d -1 2
seek d 5 2
close d
kdump 0
numfiles
`,
	// Dynamic bytes files, pollable files, and data source providers.
	`newkt
mkdir /k 0755
mount kt0 /k type=ktfs
open f /k/static/a rdonly 0
read f 3
read f 100
read f 100
fstat f
fchmod f 0600
fstat f
write f x
pwrite f 0 x
seek f 0 0
seek f 2 1
seek f 0 2
read f 100
fdops f 0
fstatfs f
mappedname f
readiness f 0xff
close f
open f /k/dyn rdonly 0
read f 100
pread f 0 100
pread f 2 100
pread f 2 100
seek f 0 0
read f 100
seek f 0 1
read f 100
close f
open f /k/dyn rdwr 0
open f /k/static/a wronly 0
open f /k/static/b rdwr 0
read f 100
write f more
pread f 0 100
write f 0123456789012345678901234567890123456789012345678901234567890123456789
pread f 0 100
fchmod f 0600
fstat f
close f
open f /k/static/a rdonly|exec 0
open f /k/static rdonly|exec 0
open f /k/link rdonly 0
read f 100
close f
open f /k/link path|nofollow 0
fstat f
close f
open f /k/loop rdonly 0
open f /k/loop rdonly|nofollow 0
open f /k/magic rdonly|directory 0
dirents f 2
close f
open f /k/poll rdonly 0
fdops f 0
read f 100
readiness f 0xff
readiness f 0xff
kpoll 0
readiness f 0x41
readiness f 0xff
seek f 0 0
read f 100
epoll e
ectl e add f 1 0x1 7
ewait e 10
kpoll 0
ewait e 10
close e
close f
open f /k/prov rdonly 0
read f 100
close f
open f /k/prov rdonly 0
read f 100
pread f 0 100
close f
numfiles
`,
	// Creation in static and writable directories, links, renames, deletions.
	`newkt
mkdir /k 0755
mount kt0 /k type=ktfs
mkdir /k/x 0755
mkdir /k/static 0755
mkdir /k/. 0755
mkdir /k/.. 0755
mknod /k/n 0100644
symlink t /k/s
link /k/static/a /k/l
unlink /k/static/a
unlink /k/static
unlink /k/nope
rmdir /k/static/sub
rmdir /k/static/a
rmdir /k/static/sub/.
rmdir /k/static/sub/..
rename /k/static/a /k/static/z
rename /k/static/a /k/static/b
rename /k/static/a /k/static/a
rename /k/static/a /k/static/.
rename /k/static/a /k/static/b noreplace
open f /k/new creat|rdwr 0644
open f /k/static creat|rdonly 0644
open f /k/static/ creat|rdonly 0644
open f /k/static/a creat|excl|rdonly 0644
open f /k/static/a creat|rdonly 0644
close f
open f /k/link creat|rdonly 0644
read f 100
close f
open f /k/link creat|excl|rdonly 0644
open f /k/static/sub/new creat|rdonly 0644
open f /k/static/sub/. creat|rdonly 0644
kdump 0
mkdir /k/w/d 0755
mkdir /k/w/d 0755
mknod /k/w/n 0100644
open f /k/w/f creat|rdwr 0640
fstat f
write f hello
pread f 0 100
close f
open f /k/w/f creat|excl|rdwr 0640
open f /k/w/f creat|rdwr 0640
read f 100
close f
symlink f /k/w/s
symlink f /k/w/s
link /k/w/f /k/w/h
link /k/w/d /k/w/dl
link /k/static/a /k/w/xa
stat /k/w/f
stat /k/w/h
stat /k/w/s
stat /k/w
readlink /k/w/s
kdump 0
rename /k/w/f /k/w/d/g
rename /k/w/h /k/w/d/g
rename /k/w/h /k/w/d/g noreplace
rename /k/w/d /k/w/d2
rename /k/w/d2 /k/static/d
rename /k/w/s /k/pids/s
rename /k/w/s /k/w/s
rename /k/w/s /k/w/s noreplace
rename /k/w/d2 /k/w/d2/sub
rename /k/w/nope /k/w/x
rename /k/w/s /k/w/t
stat /k/w/d2/g
stat /k/w
kdump 0
unlink /k/w/d2/g
rmdir /k/w/d2
rmdir /k/w/h
unlink /k/w/d2
stat /k/w/h
kdump 0
mkdir /k/w/e 0700
mkdir /k/w/e/f 0700
rmdir /k/w/e
as user
mkdir /k/w/u 0700
unlink /k/w/h
rmdir /k/w/e/f
open f /k/w/uf creat|rdwr 0600
close f
rename /k/w/uf /k/w/u/uf
stat /k/w/u/uf
as root
stat /k/w
kdump 0
umount /k
kdump 0
`,
	// Attributes, permissions, and timestamps.
	`newkt
mkdir /k 0755
mount kt0 /k type=ktfs
ktimes /k
ktimes /k/static/b
tick 1000
chmod /k/static 0777
chmod /k/static/a 0600
chmod /k/static/b 0600
stat /k/static/b
ktimes /k/static/b
chown /k/static/b 5 6
stat /k/static/b
kutime /k/static/b 7 8
ktimes /k/static/b
tick 50
kutime /k/static/b now 9
ktimes /k/static/b
kutime /k/static/b 10 now
ktimes /k/static/b
ksetmask /k/static/b 0
ksetmask /k/static/b 0x100
ksetmask /k/static/b 0x80
ksize /k/static/b 0
ksize /k/w 0
chmod /k/w 0755
stat /k/w
chmod /k/pids 0700
stat /k/pids
chmod /k/link 0600
chmod /k/static/b 04755
stat /k/static/b
as user
chmod /k/static/b 0644
chown /k/w 1000 1000
access /k/static/b 2
access /k/static/b 4
open f /k/static/b rdwr 0
open f /k/static/b rdonly 0
fchmod f 0600
close f
stat /k/pids
open f /k/pids rdonly 0
as root
chown /k/static/b 1000 1000
as user
chmod /k/static/b 06755
stat /k/static/b
as root
tick 7
mkdir /k/w/t 0755
ktimes /k/w
open f /k/w/nf creat|rdwr 0644
ktimes /k/w/nf
close f
open f /k/w/nf rdonly|noatime 0
close f
`,
	// Dynamic children, revalidation, and invalidation.
	`newkt
mkdir /k 0755
mount kt0 /k type=ktfs
kpid 0 add 3
kpid 0 add 12
stat /k/pids/3
stat /k/pids/12
stat /k/pids/4
stat /k/pids/03
stat /k/pids/self
stat /k/pids/self nofollow
kdump 0
kpid 0 add 1
stat /k/pids/self
open p /k/pids/3 rdonly 0
read p 100
kdump 0
kpid 0 del 3
stat /k/pids/3
kdump 0
read p 100
fstat p
close p
kdump 0
kpid 0 add 3
open p /k/pids/3 rdonly 0
cd /k/pids
stat 3
kinval 0 /pids/3
kdump 0
stat 3
close p
kdump 0
cd /
mkdir /k/w/a 0755
mkdir /k/w/a/b 0755
open q /k/w/a/b rdonly 0
kdump 0
kinvchild 0 /w a
kdump 0
stat /k/w/a
fstat q
pathname /k/w
close q
kdump 0
kinvchild 0 /w nope
kinval 0 /
kremove 0 dyn
kremove 0 dyn
stat /k/dyn
kdump 0
umount /k
kdump 0
`,
	// The dentry cache, eviction, and filesystem release.
	`newkt
mkdir /c 0755
mount kt0 /c type=ktfs data=cache=3
kpid 0 add 5
stat /c/static/a
kdump 0
stat /c/static/b
stat /c/dyn
kdump 0
stat /c/static/sub/deep
kdump 0
stat /c/static/a
kdump 0
stat /c/pids/5
kdump 0
kpid 0 del 5
stat /c/pids/5
kdump 0
open f /c/static/b rdonly 0
kdump 0
kevict 0
kdump 0
inotify i
iwatch i /c/static/a 0xfff
kevict 0
kdump 0
close f
kdump 0
mkdir /c/w/x 0755
stat /c/w/x
kdump 0
kevict 0
kdump 0
open g /c/w/x rdonly 0
umount /c
umount /c detach
kdump 0
close g
kdump 0
close i
numfiles
`,
	// NoNegativeDentries and synthetic mountpoints.
	`newkt
mkdir /n 0755
mount kt0 /n type=ktfs data=noneg
mkdir /n/static/x 0755
mkdir /n/static/a 0755
mkdir /n/w/x 0755
mknod /n/w/y 0100644
symlink t /n/w/z
link /n/static/a /n/w/l
link /n/static/a /n/static/b
open f /n/w/new creat|rdwr 0644
open f /n/static/a creat|rdonly 0644
close f
rename /n/static/a /n/static/b
rename /n/static/a /n/static/a
rename /n/static/a /n/static/x
rename /n/static/nope /n/static/x
rename /n/static/a /n/w/a
kdump 0
synthmp /n/static/mp
stat /n/static/mp
open d /n/static/mp rdonly 0
dirents d
close d
mkdir /n/static/mp/sub 0755
synthmp /n/static/mp/a/b
stat /n/static/mp/a/b
mount kt1 /n/static/mp/a/b type=ktfs
stat /n/static/mp/a/b/static/a
rmdir /n/static/mp/a/b
umount /n/static/mp/a/b
rmdir /n/static/mp/a/b
rmdir /n/static/mp/a
kdump 0
mkdir /k 0755
mount kt2 /k type=ktfs
mkdir /k/static/x 0755
synthmp /k/static/sp
stat /k/static/sp
mountinfo
umount /k
umount /n
kdump 0
kdump 1
kdump 2
`,
	// Inotify events on kernfs inodes, and bind mounts of kernfs subtrees.
	`newkt
mkdir /k 0755
mount kt0 /k type=ktfs
inotify i
iwatch i /k/w 0xfff
iwatch i /k/static/b 0xfff
mkdir /k/w/d 0755
iwatch i /k/w/d 0xfff
open f /k/w/f creat|rdwr 0644
write f hi
close f
iread i 4096
chmod /k/static/b 0600
kutime /k/static/b 1 2
open f /k/static/b rdonly 0
read f 100
close f
iread i 4096
rename /k/w/f /k/w/d/g
symlink g /k/w/s
link /k/w/d/g /k/w/h
unlink /k/w/s
iread i 4096
rmdir /k/w/d
unlink /k/w/d/g
rmdir /k/w/d
iread i 4096
close i
kdump 0
mkdir /b 0755
bind /k/static /b
stat /b/sub
stat /b/sub/..
stat /b/..
pathname /b/sub/deep
get /b/sub/.. beneath
cd /b
get .. beneath
get sub/../a beneath
get /k/magic
cd /
mountinfo
umount /b
numfiles
kdump 0
`,
}

func goldenKernfs(dir string) error {
	var outs []string
	for run := 0; run < 8; run++ {
		var b strings.Builder
		for _, script := range ktScripts {
			kt := &ktState{}
			for _, line := range strings.Split(strings.TrimSpace(script), "\n") {
				line = strings.TrimSpace(line)
				if os.Getenv("VT_TRACE") != "" {
					fmt.Fprintln(os.Stderr, line)
				}
				fmt.Fprintf(&b, "%s => %s\n", line, kt.run(line))
			}
		}
		outs = append(outs, b.String())
		if outs[run] != outs[0] {
			return fmt.Errorf("kernfs scripts are not deterministic: run %d differs", run)
		}
	}
	return createText(filepath.Join(dir, "scripts.txt"), func(w *bufio.Writer) {
		w.WriteString(outs[0])
	})
}
