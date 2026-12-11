package main

// Golden data for pkg/sentry/fsimpl/tmpfs. tfState adds commands to the vfs
// golden interpreter (golden_vfs.go), so the scripts drive the real VFS
// with tmpfs mounted over a memfd-backed pgalloc.MemoryFile. The interpreter
// waits for the memory file's releaser after every command, so freed pages
// are reusable at fixed points and file offsets do not depend on timing.
// The step runs every script several times and fails unless the runs
// agree. The C# replay lives in tests/Gvx.Tests/TmpfsTestState.cs.

import (
	"archive/tar"
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/dev"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/socket/unix/transport"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func init() { registerGolden("tmpfs", goldenTmpfs) }

// tmpfsClock is a manual realtime clock.
type tmpfsClock struct{ now int64 }

func (c *tmpfsClock) Now() ktime.Time                     { return ktime.FromNanoseconds(c.now) }
func (c *tmpfsClock) NewTimer(ktime.Listener) ktime.Timer { panic("tmpfsClock.NewTimer") }

type tmpfsCtx struct {
	context.Context
	tf *tmpfsState
}

func (c *tmpfsCtx) Value(key any) any {
	switch key {
	case ktime.CtxRealtimeClock:
		return c.tf.clock
	case pgalloc.CtxMemoryFile:
		return c.tf.mf
	}
	return c.Context.Value(key)
}

// tmpfsEP is a bound endpoint that only has a name.
type tmpfsEP struct {
	transport.BoundEndpoint
	name string
}

// tmpfsMS is a mapping space that logs invalidations.
type tmpfsMS struct {
	tf   *tmpfsState
	name string
}

func (ms *tmpfsMS) Invalidate(ar hostarch.AddrRange, opts memmap.InvalidateOpts) {
	ms.tf.log = append(ms.tf.log, fmt.Sprintf("inval:%s:%#x-%#x:%t", ms.name, ar.Start, ar.End, opts.InvalidatePrivate))
}

type tmpfsMapping struct {
	m        memmap.Mappable
	ms       *tmpfsMS
	ar       hostarch.AddrRange
	off      uint64
	writable bool
}

// tmpfsState is the interpreter state.
type tmpfsState struct {
	vt     *vtState
	clock  *tmpfsClock
	mf     *pgalloc.MemoryFile
	acct   *usage.MemoryLocked
	maps   map[string]*tmpfsMapping
	log    []string
	devReg bool
}

func (tf *tmpfsState) reset(hostMem uint64) {
	if tf.mf != nil {
		tf.mf.Destroy()
	}
	fd, err := memutil.CreateMemFD("tmpfs-golden", 0)
	if err != nil {
		panic(err)
	}
	tf.acct = usage.NewMemoryLocked()
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "tmpfs-golden"), pgalloc.MemoryFileOpts{
		DelayedEviction:      pgalloc.DelayedEvictionManual,
		DisableIMAWorkAround: true,
		Accounting:           tf.acct,
	})
	if err != nil {
		panic(err)
	}
	tf.mf = mf
	tf.clock = &tmpfsClock{now: 1_700_000_000_000_000_000}
	tf.maps = map[string]*tmpfsMapping{}
	tf.log = nil
	tf.devReg = false
	tmpfs.SetTotalHostMem(hostMem)
	tf.vt = &vtState{}
	tf.vt.reset()
	tf.vt.ctx = &tmpfsCtx{Context: tf.vt.ctx, tf: tf}
	tf.vt.limits.SetUnchecked(limits.FileSize, limits.Limit{Cur: limits.Infinity, Max: limits.Infinity})
	tf.vt.vfs.MustRegisterFilesystemType(tmpfs.Name, &tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true})
}

func (tf *tmpfsState) idle() {
	if tf.mf == nil {
		return
	}
	if err := tf.mf.WaitReleaserIdle(context.Background()); err != nil {
		panic(err)
	}
}

func (tf *tmpfsState) flushLog() string {
	l := tf.log
	tf.log = nil
	sort.Strings(l)
	return "[" + strings.Join(l, " ") + "]"
}

func tmpfsTime(ts linux.StatxTimestamp) int64 { return ts.ToNsecCapped() - 1_700_000_000_000_000_000 }

func tmpfsStatString(s linux.Statx) string {
	return fmt.Sprintf("ino=%d mode=%o nlink=%d uid=%d gid=%d size=%d blocks=%d blksize=%d dev=%d:%d rdev=%d:%d a=%d m=%d c=%d b=%d mask=%x",
		s.Ino, s.Mode, s.Nlink, s.UID, s.GID, s.Size, s.Blocks, s.Blksize, s.DevMajor, s.DevMinor, s.RdevMajor, s.RdevMinor,
		tmpfsTime(s.Atime), tmpfsTime(s.Mtime), tmpfsTime(s.Ctime), tmpfsTime(s.Btime), s.Mask)
}

func tmpfsStatfsString(s linux.Statfs) string {
	return fmt.Sprintf("type=%x bsize=%d blocks=%d bfree=%d bavail=%d files=%d ffree=%d namelen=%d frsize=%d",
		s.Type, s.BlockSize, s.Blocks, s.BlocksFree, s.BlocksAvailable, s.Files, s.FilesFree, s.NameLength, s.FragmentSize)
}

// tmpfsSetStat parses key=value tokens into SetStatOptions.
func tmpfsSetStat(toks []string) (*vfs.SetStatOptions, []string) {
	opts := &vfs.SetStatOptions{}
	var rest []string
	ts := func(v string) linux.StatxTimestamp {
		if v == "now" {
			return linux.StatxTimestamp{Nsec: linux.UTIME_NOW}
		}
		return linux.NsecToStatxTimestamp(1_700_000_000_000_000_000 + vtInt(v))
	}
	for _, t := range toks {
		k, v, _ := strings.Cut(t, "=")
		switch k {
		case "mode":
			opts.Stat.Mask |= linux.STATX_MODE
			opts.Stat.Mode = uint16(vtOct(v))
		case "uid":
			opts.Stat.Mask |= linux.STATX_UID
			opts.Stat.UID = uint32(vtInt(v))
		case "gid":
			opts.Stat.Mask |= linux.STATX_GID
			opts.Stat.GID = uint32(vtInt(v))
		case "size":
			opts.Stat.Mask |= linux.STATX_SIZE
			opts.Stat.Size = uint64(vtInt(v))
		case "atime":
			opts.Stat.Mask |= linux.STATX_ATIME
			opts.Stat.Atime = ts(v)
		case "mtime":
			opts.Stat.Mask |= linux.STATX_MTIME
			opts.Stat.Mtime = ts(v)
		case "ctime":
			opts.Stat.Mask |= linux.STATX_CTIME
			opts.Stat.Ctime = ts(v)
		case "mask":
			opts.Stat.Mask |= uint32(vtHex(v))
		case "clearprivs":
			opts.ClearPrivs = true
		case "needwrite":
			opts.NeedWritePerm = true
		default:
			rest = append(rest, t)
		}
	}
	return opts, rest
}

func tmpfsValue(s string) string {
	if s == "-" {
		return ""
	}
	if strings.HasPrefix(s, "hex:") {
		b, err := hex.DecodeString(s[4:])
		if err != nil {
			panic(err)
		}
		return string(b)
	}
	return s
}

func tmpfsNames(names []string) string {
	if len(names) == 0 {
		return "-"
	}
	return strings.Join(names, ",")
}

// run executes one command and waits for the releaser. Commands it does
// not add go to the vfs interpreter.
func (tf *tmpfsState) run(line string) string {
	res := tf.run1(line)
	tf.idle()
	return res
}

func (tf *tmpfsState) run1(line string) (res string) {
	f := strings.Fields(line)
	if f[0] == "newtf" {
		tf.reset(uint64(vtInt(f[1])))
		return "ok"
	}
	st := tf.vt
	ctx := st.ctx
	fdOf := func(name string) (*vfs.FileDescription, bool) {
		fd, ok := st.fds[name]
		return fd, ok
	}
	switch f[0] {
	case "tick":
		tf.clock.now += vtInt(f[1])
		return "ok"
	case "fsize":
		st.limits.SetUnchecked(limits.FileSize, limits.Limit{Cur: tmpfsU64(f[1]), Max: tmpfsU64(f[1])})
		return "ok"
	case "tmount":
		// tmount <path> <data> [ro]
		opts := &vfs.MountOptions{}
		opts.GetFilesystemOptions.Data = vtPathArg(f[2])
		if vtHas(f[3:], "ro") {
			opts.ReadOnly = true
		}
		if vtHas(f[3:], "noatime") {
			opts.Flags.NoATime = true
		}
		if vtHas(f[3:], "tarns") {
			opts.GetFilesystemOptions.InternalData = tmpfs.FilesystemOpts{TarNanosecondTimestamps: true}
		}
		_, err := st.vfs.MountAt(ctx, st.creds, "none", st.vtPop(f[1], true, nil), tmpfs.Name, opts)
		return vtErr(err)
	case "ttar":
		// ttar <path>: vfs.TarSerializer.TarUpperLayer of the filesystem
		// at path. Go writes directory children in map order. The step
		// retries until every directory lists its children in ascending
		// name order; the scripts create children in that order, which is
		// the port's ChildMap order.
		vd, err := st.vfs.GetDentryAt(ctx, st.creds, st.vtPop(f[1], true, nil), &vfs.GetDentryOptions{})
		if err != nil {
			return vtErr(err)
		}
		defer vd.DecRef(ctx)
		ts, ok := vd.Mount().Filesystem().Impl().(vfs.TarSerializer)
		if !ok {
			return "notar"
		}
		for range 100000 {
			b, err := tmpfsTar(ctx, ts)
			if err != nil {
				return "err " + err.Error()
			}
			if tmpfsTarSorted(b) {
				return "ok " + tmpfsTarText(b)
			}
		}
		panic("ttar: no run wrote children in ascending name order")
	case "mopts":
		vd, err := st.vfs.GetDentryAt(ctx, st.creds, st.vtPop(f[1], true, nil), &vfs.GetDentryOptions{})
		if err != nil {
			return vtErr(err)
		}
		defer vd.DecRef(ctx)
		fs := vd.Mount().Filesystem()
		return fmt.Sprintf("ok type=%s opts=%q", fs.FilesystemType().Name(), fs.Impl().MountOptions())
	case "tstat":
		stat, err := st.vfs.StatAt(ctx, st.creds, st.vtPop(f[1], true, f[2:]), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS | linux.STATX_BTIME})
		if err != nil {
			return vtErr(err)
		}
		return "ok " + tmpfsStatString(stat)
	case "tfstat":
		fd, ok := fdOf(f[1])
		if !ok {
			return "nofd"
		}
		stat, err := fd.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_BASIC_STATS | linux.STATX_BTIME})
		if err != nil {
			return vtErr(err)
		}
		return "ok " + tmpfsStatString(stat)
	case "tstatfs":
		s, err := st.vfs.StatFSAt(ctx, st.creds, st.vtPop(f[1], true, nil))
		if err != nil {
			return vtErr(err)
		}
		return "ok " + tmpfsStatfsString(s)
	case "tfstatfs":
		fd, ok := fdOf(f[1])
		if !ok {
			return "nofd"
		}
		s, err := fd.StatFS(ctx)
		if err != nil {
			return vtErr(err)
		}
		return "ok " + tmpfsStatfsString(s)
	case "rename2":
		var flags uint32
		mustBeDir := false
		for _, t := range f[3:] {
			switch t {
			case "noreplace":
				flags |= linux.RENAME_NOREPLACE
			case "exchange":
				flags |= linux.RENAME_EXCHANGE
			case "whiteout":
				flags |= linux.RENAME_WHITEOUT
			case "mustbedir":
				mustBeDir = true
			}
		}
		return vtErr(st.vfs.RenameAt(ctx, st.creds, st.vtPop(f[1], false, nil), st.vtPop(f[2], false, nil), &vfs.RenameOptions{Flags: flags, MustBeDir: mustBeDir}))
	case "mknoddev":
		// mknoddev <path> <mode> <major> <minor>
		return vtErr(st.vfs.MknodAt(ctx, st.creds, st.vtPop(f[1], false, nil), &vfs.MknodOptions{Mode: linux.FileMode(vtOct(f[2])), DevMajor: uint32(vtInt(f[3])), DevMinor: uint32(vtInt(f[4]))}))
	case "bindsock":
		// bindsock <path> <name>
		return vtErr(st.vfs.MknodAt(ctx, st.creds, st.vtPop(f[1], false, nil), &vfs.MknodOptions{Mode: linux.S_IFSOCK | 0777, Endpoint: &tmpfsEP{name: f[2]}}))
	case "bep":
		ep, err := st.vfs.BoundEndpointAt(ctx, st.creds, st.vtPop(f[1], true, nil), &vfs.BoundEndpointOptions{})
		if err != nil {
			return vtErr(err)
		}
		return "ok " + ep.(*tmpfsEP).name
	case "setstat":
		opts, rest := tmpfsSetStat(f[2:])
		return vtErr(st.vfs.SetStatAt(ctx, st.creds, st.vtPop(f[1], true, rest), opts))
	case "fsetstat":
		fd, ok := fdOf(f[1])
		if !ok {
			return "nofd"
		}
		opts, _ := tmpfsSetStat(f[2:])
		return vtErr(fd.SetStat(ctx, *opts))
	case "fallocate":
		fd, ok := fdOf(f[1])
		if !ok {
			return "nofd"
		}
		return vtErr(fd.Allocate(ctx, tmpfsU64(f[2]), tmpfsU64(f[3]), tmpfsU64(f[4])))
	case "wbytes", "pwbytes":
		// wbytes <fd> <n> <byte>; pwbytes <fd> <off> <n> <byte>
		fd, ok := fdOf(f[1])
		if !ok {
			return "nofd"
		}
		var n int64
		var err error
		if f[0] == "wbytes" {
			buf := []byte(strings.Repeat(f[3], int(vtInt(f[2]))))
			n, err = fd.Write(ctx, usermem.BytesIOSequence(buf), vfs.WriteOptions{})
		} else {
			buf := []byte(strings.Repeat(f[4], int(vtInt(f[3]))))
			n, err = fd.PWrite(ctx, usermem.BytesIOSequence(buf), vtInt(f[2]), vfs.WriteOptions{})
		}
		return fmt.Sprintf("%s n=%d", vtErr(err), n)
	case "rsum":
		// rsum <fd> <off> <n>: reads and summarizes runs of equal bytes.
		fd, ok := fdOf(f[1])
		if !ok {
			return "nofd"
		}
		buf := make([]byte, vtInt(f[3]))
		n, err := fd.PRead(ctx, usermem.BytesIOSequence(buf), vtInt(f[2]), vfs.ReadOptions{})
		return fmt.Sprintf("%s n=%d data=%s", vtErr(err), n, tmpfsRuns(buf[:n]))
	case "rwflags":
		fd, ok := fdOf(f[1])
		if !ok {
			return "nofd"
		}
		buf := make([]byte, 4)
		_, err1 := fd.PRead(ctx, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{Flags: uint32(vtHex(f[2]))})
		_, err2 := fd.PWrite(ctx, usermem.BytesIOSequence(buf), 0, vfs.WriteOptions{Flags: uint32(vtHex(f[2]))})
		_, err3 := fd.PRead(ctx, usermem.BytesIOSequence(buf), -1, vfs.ReadOptions{})
		_, err4 := fd.PWrite(ctx, usermem.BytesIOSequence(buf), -1, vfs.WriteOptions{})
		return fmt.Sprintf("r=%s w=%s rneg=%s wneg=%s", vtErr(err1), vtErr(err2), vtErr(err3), vtErr(err4))
	case "getx":
		v, err := st.vfs.GetXattrAt(ctx, st.creds, st.vtPop(f[1], true, nil), &vfs.GetXattrOptions{Name: f[2], Size: uint64(vtInt(f[3]))})
		if err != nil {
			return vtErr(err)
		}
		return "ok " + hex.EncodeToString([]byte(v))
	case "setx":
		// setx <path> <name> <value> <flags>
		return vtErr(st.vfs.SetXattrAt(ctx, st.creds, st.vtPop(f[1], true, nil), &vfs.SetXattrOptions{Name: f[2], Value: tmpfsValue(f[3]), Flags: uint32(vtInt(f[4]))}))
	case "listx":
		names, err := st.vfs.ListXattrAt(ctx, st.creds, st.vtPop(f[1], true, nil), uint64(vtInt(f[2])))
		if err != nil {
			return vtErr(err)
		}
		sort.Strings(names)
		return "ok " + tmpfsNames(names)
	case "rmx":
		return vtErr(st.vfs.RemoveXattrAt(ctx, st.creds, st.vtPop(f[1], true, nil), f[2]))
	case "fxattr":
		// fxattr <fd> <name> <value>: the xattr methods of a file description.
		fd, ok := fdOf(f[1])
		if !ok {
			return "nofd"
		}
		err1 := fd.SetXattr(ctx, &vfs.SetXattrOptions{Name: f[2], Value: tmpfsValue(f[3])})
		v, err2 := fd.GetXattr(ctx, &vfs.GetXattrOptions{Name: f[2], Size: 256})
		names, err3 := fd.ListXattr(ctx, 256)
		sort.Strings(names)
		err4 := fd.RemoveXattr(ctx, f[2])
		names2, err5 := fd.ListXattr(ctx, 256)
		sort.Strings(names2)
		return fmt.Sprintf("set=%s get=%s/%s list=%s/%s rm=%s list=%s/%s", vtErr(err1), vtErr(err2), hex.EncodeToString([]byte(v)), vtErr(err3), tmpfsNames(names), vtErr(err4), vtErr(err5), tmpfsNames(names2))
	case "acl":
		// acl <path> access|default
		t := vfs.AccessACL
		if f[2] == "default" {
			t = vfs.DefaultACL
		}
		acl, err := st.vfs.GetPosixACLAt(ctx, st.creds, st.vtPop(f[1], true, nil), t)
		if err != nil {
			return vtErr(err)
		}
		if acl == nil {
			return "ok nil"
		}
		return "ok " + acl.String()
	case "facl":
		fd, ok := fdOf(f[1])
		if !ok {
			return "nofd"
		}
		a1, err1 := fd.GetPosixACL(ctx, vfs.AccessACL)
		a2, err2 := fd.GetPosixACL(ctx, vfs.DefaultACL)
		s := func(a *vfs.PosixACL) string {
			if a == nil {
				return "nil"
			}
			return a.String()
		}
		return fmt.Sprintf("access=%s/%s default=%s/%s", vtErr(err1), s(a1), vtErr(err2), s(a2))
	case "mem":
		stats, total := tf.acct.Copy()
		as := tf.mf.AllocationStats()
		return fmt.Sprintf("ok tmpfs=%d anon=%d total=%d alloc=%d pending=%d", stats.Tmpfs, stats.Anonymous, total, as.AllocatedBytes, as.PendingReleaseBytes)
	case "memfd":
		// memfd <fd> <mntpath> <name> <allowseals>
		vd, err := st.vfs.GetDentryAt(ctx, st.creds, st.vtPop(f[2], true, nil), &vfs.GetDentryOptions{})
		if err != nil {
			return vtErr(err)
		}
		defer vd.DecRef(ctx)
		fd, err := tmpfs.NewMemfd(ctx, st.creds, vd.Mount(), f[4] == "1", f[3])
		if err != nil {
			return vtErr(err)
		}
		st.fds[f[1]] = fd
		return fmt.Sprintf("ok memfd=%t", tmpfs.IsMemfd(fd))
	case "zerofile":
		// zerofile <fd> <mntpath> <size>
		vd, err := st.vfs.GetDentryAt(ctx, st.creds, st.vtPop(f[2], true, nil), &vfs.GetDentryOptions{})
		if err != nil {
			return vtErr(err)
		}
		defer vd.DecRef(ctx)
		fd, err := tmpfs.NewZeroFile(ctx, st.creds, vd.Mount(), uint64(vtInt(f[3])))
		if err != nil {
			return vtErr(err)
		}
		st.fds[f[1]] = fd
		return fmt.Sprintf("ok memfd=%t", tmpfs.IsMemfd(fd))
	case "ismemfd":
		fd, ok := fdOf(f[1])
		if !ok {
			return "nofd"
		}
		return fmt.Sprintf("ok %t", tmpfs.IsMemfd(fd))
	case "seals":
		fd, ok := fdOf(f[1])
		if !ok {
			return "nofd"
		}
		s, err := tmpfs.GetSeals(fd)
		return fmt.Sprintf("%s seals=%x", vtErr(err), s)
	case "addseals":
		fd, ok := fdOf(f[1])
		if !ok {
			return "nofd"
		}
		return vtErr(tmpfs.AddSeals(fd, uint32(vtHex(f[2]))))
	case "fdpath":
		fd, ok := fdOf(f[1])
		if !ok {
			return "nofd"
		}
		p, err := st.vfs.PathnameWithDeleted(ctx, st.roots[st.cur], fd.VirtualDentry())
		return fmt.Sprintf("%s %s", vtErr(err), p)
	case "mmap":
		// mmap <map> <fd> <ms> <addr> <len> <off> <writable>: ConfigureMMap,
		// then AddMapping as the memory manager does.
		fd, ok := fdOf(f[2])
		if !ok {
			return "nofd"
		}
		opts := &memmap.MMapOpts{Length: uint64(vtHex(f[5])), Offset: uint64(vtHex(f[6])), Perms: hostarch.ReadWrite, MaxPerms: hostarch.AnyAccess}
		if err := fd.ConfigureMMap(ctx, opts); err != nil {
			return vtErr(err)
		}
		if opts.MappingIdentity != nil {
			opts.MappingIdentity.DecRef(ctx)
		}
		ar := hostarch.AddrRange{Start: hostarch.Addr(vtHex(f[4])), End: hostarch.Addr(vtHex(f[4]) + vtHex(f[5]))}
		ms := &tmpfsMS{tf: tf, name: f[3]}
		w := f[7] == "1"
		if err := opts.Mappable.AddMapping(ctx, ms, ar, opts.Offset, w); err != nil {
			return vtErr(err)
		}
		tf.maps[f[1]] = &tmpfsMapping{m: opts.Mappable, ms: ms, ar: ar, off: opts.Offset, writable: w}
		return fmt.Sprintf("ok sentryowned=%t namemut=%d huge=%t", opts.SentryOwnedContent, opts.NameMut, opts.Mappable.MayUseHugepages())
	case "munmap":
		m := tf.maps[f[1]]
		m.m.RemoveMapping(ctx, m.ms, m.ar, m.off, m.writable)
		delete(tf.maps, f[1])
		return "ok"
	case "translate":
		// translate <map> <reqstart> <reqend> <optstart> <optend>
		m := tf.maps[f[1]]
		ts, err := m.m.Translate(ctx, memmap.MappableRange{Start: vtHex(f[2]), End: vtHex(f[3])}, memmap.MappableRange{Start: vtHex(f[4]), End: vtHex(f[5])}, hostarch.ReadWrite)
		var parts []string
		for _, t := range ts {
			parts = append(parts, fmt.Sprintf("%#x-%#x@%#x:%s", t.Source.Start, t.Source.End, t.Offset, t.Perms))
		}
		es := vtErr(err)
		if be, ok := err.(*memmap.BusError); ok {
			es = "bus:" + vtErr(be.Err)
		}
		return fmt.Sprintf("%s [%s]", es, strings.Join(parts, " "))
	case "log":
		return "ok " + tf.flushLog()
	case "devmount":
		// devmount <path>: mounts the dev filesystem, which is a tmpfs.
		if !tf.devReg {
			st.vfs.MustRegisterFilesystemType(dev.Name, &dev.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
			tf.devReg = true
		}
		_, err := st.vfs.MountAt(ctx, st.creds, "dev", st.vtPop(f[1], true, nil), dev.Name, &vfs.MountOptions{})
		return vtErr(err)
	case "devfile":
		// devfile <root> <path> <major> <minor> <mode>
		root, err := st.vfs.GetDentryAt(ctx, st.creds, st.vtPop(f[1], true, nil), &vfs.GetDentryOptions{})
		if err != nil {
			return vtErr(err)
		}
		defer root.DecRef(ctx)
		return vtErr(dev.CreateDeviceFile(ctx, st.vfs, st.creds, root, f[2], uint32(vtInt(f[3])), uint32(vtInt(f[4])), linux.FileMode(vtOct(f[5])), nil, nil))
	}
	return st.run(line)
}

func tmpfsU64(s string) uint64 {
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		panic(err)
	}
	return v
}

// tmpfsRuns summarizes data as runs: "<hex byte>x<count>,...".
func tmpfsRuns(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	var parts []string
	for i := 0; i < len(b); {
		j := i
		for j < len(b) && b[j] == b[i] {
			j++
		}
		parts = append(parts, fmt.Sprintf("%02xx%d", b[i], j-i))
		i = j
	}
	return strings.Join(parts, ",")
}

// tmpfsTar returns the archive that ts.TarUpperLayer writes to a file.
func tmpfsTar(ctx context.Context, ts vfs.TarSerializer) ([]byte, error) {
	f, err := os.CreateTemp("", "nt-ttar-")
	if err != nil {
		panic(err)
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := ts.TarUpperLayer(ctx, f); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(f.Name())
	if err != nil {
		panic(err)
	}
	return b, nil
}

// tmpfsTarSorted reports whether every directory in the archive lists its
// children in ascending name order.
func tmpfsTarSorted(b []byte) bool {
	tr := tar.NewReader(bytes.NewReader(b))
	last := map[string]string{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return true
		}
		if err != nil {
			panic(err)
		}
		name := strings.TrimSuffix(hdr.Name, "/")
		dir, base := path.Dir(name), path.Base(name)
		if l, ok := last[dir]; ok && base <= l {
			return false
		}
		last[dir] = base
	}
}

// tmpfsTarText prints an archive in hex, with each run of 8 or more zero
// bytes as "(<count>)".
func tmpfsTarText(b []byte) string {
	var sb strings.Builder
	for i := 0; i < len(b); {
		j := i
		for j < len(b) && b[j] == 0 {
			j++
		}
		if j-i >= 8 {
			fmt.Fprintf(&sb, "(%d)", j-i)
			i = j
			continue
		}
		sb.WriteString(hex.EncodeToString(b[i : i+1]))
		i++
	}
	return sb.String()
}

func goldenTmpfs(dir string) error {
	if hostarch.PageSize != 4096 {
		return fmt.Errorf("tmpfs golden needs 4 KiB pages")
	}
	var outs []string
	for run := 0; run < 4; run++ {
		var b strings.Builder
		tf := &tmpfsState{}
		for _, script := range tmpfsScripts {
			for _, line := range strings.Split(strings.TrimSpace(script), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				if os.Getenv("VT_TRACE") != "" {
					fmt.Fprintln(os.Stderr, line)
				}
				fmt.Fprintf(&b, "%s => %s\n", line, tf.run(line))
			}
		}
		if tf.mf != nil {
			tf.mf.Destroy()
		}
		outs = append(outs, b.String())
		if outs[run] != outs[0] {
			return fmt.Errorf("tmpfs scripts are not deterministic: run %d differs", run)
		}
	}
	return createText(filepath.Join(dir, "scripts.txt"), func(w *bufio.Writer) {
		w.WriteString(outs[0])
	})
}
