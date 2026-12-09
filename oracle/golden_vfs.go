package main

// Golden data for the core of pkg/sentry/vfs: path resolution, mounts and
// propagation, file descriptions, epoll, inotify, and dynamic files. A small
// command language drives the real VFS over vtfs (golden_vfs_fs.go). The
// golden file records each command and its result; the C# test
// (tests/Gvx.Tests/VfsGoldenTests.cs) replays the commands through its own
// interpreter and compares results.
//
// Go iterates maps in random order, and some VFS results (mount IDs and
// peer group IDs after cloning trees) depend on it. The step runs every
// script several times and fails unless all runs agree; the "mountinfo"
// command prints a canonical form of /proc/self/mountinfo that numbers
// mounts and peer groups by sorted mount point rather than by allocation.

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/refs"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/lock"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/uniqueid"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

func init() { registerGolden("vfs", goldenVfs) }

// vtNsRefs is the nsfs inode of a mount namespace in the scripts.
type vtNsRefs struct {
	n  atomic.Int64
	ns vfs.Namespace
}

func (r *vtNsRefs) IncRef()         { r.n.Add(1) }
func (r *vtNsRefs) TryIncRef() bool { r.n.Add(1); return true }
func (r *vtNsRefs) DecRef(ctx context.Context) {
	if r.n.Add(-1) == 0 {
		r.ns.Destroy(ctx)
	}
}

type vtNsfs struct{}

func (vtNsfs) GetNamespaceInode(ctx context.Context, ns vfs.Namespace) refs.TryRefCounter {
	r := &vtNsRefs{ns: ns}
	r.n.Store(1)
	return r
}

type vtState struct {
	vfs       *vfs.VirtualFilesystem
	creds     *auth.Credentials
	rootCreds *auth.Credentials
	userCreds *auth.Credentials
	nss       []*vfs.MountNamespace
	roots     []vfs.VirtualDentry
	cur       int
	cwd       vfs.VirtualDentry
	fds       map[string]*vfs.FileDescription
	uid       uint64
	cookie    uint32
	limits    *limits.LimitSet
	ctx       context.Context
}

type vtCtx struct {
	context.Context
	st *vtState
}

func (c *vtCtx) Value(key any) any {
	st := c.st
	switch key {
	case auth.CtxCredentials:
		return st.creds
	case vfs.CtxMountNamespace:
		ns := st.nss[st.cur]
		ns.IncRef()
		return ns
	case vfs.CtxRoot:
		r := st.roots[st.cur]
		r.IncRef()
		return r
	case uniqueid.CtxGlobalUniqueID:
		st.uid++
		return st.uid
	case uniqueid.CtxInotifyCookie:
		st.cookie++
		return st.cookie
	case limits.CtxLimits:
		return st.limits
	}
	return c.Context.Value(key)
}

func vtErr(err error) string {
	if err == nil {
		return "ok"
	}
	if e, ok := err.(*errors.Error); ok {
		return fmt.Sprintf("err=%d", e.Errno())
	}
	if err.Error() == "EOF" {
		return "EOF"
	}
	return "error: " + err.Error()
}

func vtOct(s string) uint32 {
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil {
		panic(err)
	}
	return uint32(v)
}

func vtHex(s string) uint64 {
	v, err := strconv.ParseUint(strings.TrimPrefix(s, "0x"), 16, 64)
	if err != nil {
		panic(err)
	}
	return v
}

func vtInt(s string) int64 {
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		panic(err)
	}
	return v
}

func vtPathArg(s string) string {
	if s == "''" {
		return ""
	}
	return s
}

var vtOpenFlags = map[string]uint32{
	"rdonly": linux.O_RDONLY, "wronly": linux.O_WRONLY, "rdwr": linux.O_RDWR, "creat": linux.O_CREAT, "excl": linux.O_EXCL,
	"trunc": linux.O_TRUNC, "directory": linux.O_DIRECTORY, "nofollow": linux.O_NOFOLLOW, "path": linux.O_PATH,
	"append": linux.O_APPEND, "tmpfile": linux.O_TMPFILE, "cloexec": linux.O_CLOEXEC, "nonblock": linux.O_NONBLOCK,
	"direct": linux.O_DIRECT, "noatime": linux.O_NOATIME, "sync": linux.O_SYNC,
}

func vtParseOpenFlags(s string) (uint32, bool) {
	var f uint32
	exec := false
	for _, n := range strings.Split(s, "|") {
		if n == "exec" {
			exec = true
			continue
		}
		v, ok := vtOpenFlags[n]
		if !ok {
			panic("bad open flag " + n)
		}
		f |= v
	}
	return f, exec
}

// vtPop builds a PathOperation from a path argument and option tokens.
func (st *vtState) vtPop(p string, follow bool, toks []string) *vfs.PathOperation {
	p = vtPathArg(p)
	pop := &vfs.PathOperation{Root: st.roots[st.cur], Path: fspath.Parse(p), FollowFinalSymlink: follow}
	for _, t := range toks {
		switch t {
		case "nofollow":
			pop.FollowFinalSymlink = false
		case "follow":
			pop.FollowFinalSymlink = true
		case "beneath":
			pop.ResolveFlags |= linux.RESOLVE_BENEATH
		case "inroot":
			pop.ResolveFlags |= linux.RESOLVE_IN_ROOT
		case "nosym":
			pop.ResolveFlags |= linux.RESOLVE_NO_SYMLINKS
		case "noxdev":
			pop.ResolveFlags |= linux.RESOLVE_NO_XDEV
		case "nomagic":
			pop.ResolveFlags |= linux.RESOLVE_NO_MAGICLINKS
		}
	}
	if pop.Path.Absolute && pop.ResolveFlags&linux.RESOLVE_IN_ROOT == 0 {
		pop.Start = pop.Root
	} else {
		pop.Start = st.cwd
	}
	return pop
}

func vtHas(toks []string, t string) bool {
	for _, x := range toks {
		if x == t {
			return true
		}
	}
	return false
}

func (st *vtState) reset() {
	st.vfs = &vfs.VirtualFilesystem{}
	st.fds = map[string]*vfs.FileDescription{}
	ns := auth.NewRootUserNamespace()
	st.rootCreds = auth.NewRootCredentials(ns)
	st.userCreds = auth.NewUserCredentials(1000, 1000, nil, nil, ns)
	st.creds = st.rootCreds
	st.uid = 0
	st.cookie = 0
	st.limits = limits.NewLimitSet()
	st.limits.SetUnchecked(limits.FileSize, limits.Limit{Cur: 64, Max: 64})
	st.ctx = &vtCtx{Context: context.Background(), st: st}
	if err := st.vfs.Init(st.ctx); err != nil {
		panic(err)
	}
	st.vfs.MustRegisterFilesystemType("vtfs", vtFSType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true})
	mntns, err := st.vfs.NewMountNamespace(st.ctx, st.creds, "rootfs", "vtfs", &vfs.MountOptions{}, vtNsfs{})
	if err != nil {
		panic(err)
	}
	st.nss = []*vfs.MountNamespace{mntns}
	st.roots = []vfs.VirtualDentry{{}}
	st.cur = 0
	st.roots[0] = mntns.Root(st.ctx)
	st.cwd = st.roots[0]
}

func vtStatString(stat linux.Statx) string {
	return fmt.Sprintf("ino=%d mode=%o nlink=%d uid=%d gid=%d size=%d mnt=%d dev=%d:%d attr=%x/%x mask=%x",
		stat.Ino, stat.Mode, stat.Nlink, stat.UID, stat.GID, stat.Size, stat.MntID, stat.DevMajor, stat.DevMinor, stat.Attributes, stat.AttributesMask, stat.Mask)
}

func (st *vtState) vdString(vd vfs.VirtualDentry) string {
	p, err := st.vfs.PathnameWithDeleted(st.ctx, st.roots[st.cur], vd)
	if err != nil {
		p = vtErr(err)
	}
	fs, ok := vd.Mount().Filesystem().Impl().(*vtFilesystem)
	if !ok {
		if s, ok := ktVdString(vd, p); ok {
			return s
		}
		return fmt.Sprintf("mnt=%d anon path=%s", vd.Mount().ID, p)
	}
	stat, err := fs.statOf(vd)
	return fmt.Sprintf("mnt=%d ino=%d path=%s%s", vd.Mount().ID, stat.Ino, p, vtErrSuffix(err))
}

func vtErrSuffix(err error) string {
	if err == nil {
		return ""
	}
	return " " + vtErr(err)
}

func (fs *vtFilesystem) statOf(vd vfs.VirtualDentry) (linux.Statx, error) {
	var stat linux.Statx
	fs.mu.Lock()
	vd.Dentry().Impl().(*vtDentry).inode.statTo(&stat)
	fs.mu.Unlock()
	return stat, nil
}

// vtCanonMountinfo rewrites mountinfo with mounts and peer groups numbered
// by sorted mount point, so that the result does not depend on the order in
// which Go's map iteration allocated IDs.
func vtCanonMountinfo(raw string) string {
	type mi struct {
		id, parent string
		rest       []string
		tags       []string
		mp         string
		depth      int
	}
	var ms []*mi
	byID := map[string]*mi{}
	for _, line := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		if line == "" {
			continue
		}
		f := strings.Fields(line)
		m := &mi{id: f[0], parent: f[1], mp: f[4]}
		i := 6
		for ; f[i] != "-"; i++ {
			m.tags = append(m.tags, f[i])
		}
		m.rest = append([]string{f[2], f[3], f[5]}, f[i+1:]...)
		ms = append(ms, m)
		byID[m.id] = m
	}
	for _, m := range ms {
		for p := m; p.parent != p.id; {
			q, ok := byID[p.parent]
			if !ok {
				break
			}
			m.depth++
			p = q
		}
	}
	sort.SliceStable(ms, func(i, j int) bool {
		if ms[i].mp != ms[j].mp {
			return ms[i].mp < ms[j].mp
		}
		return ms[i].depth < ms[j].depth
	})
	idx := map[string]int{}
	for i, m := range ms {
		idx[m.id] = i
	}
	groups := map[string]int{}
	var out []string
	for i, m := range ms {
		var tags []string
		for _, t := range m.tags {
			k, v, _ := strings.Cut(t, ":")
			g, ok := groups[v]
			if !ok {
				g = len(groups) + 1
				groups[v] = g
			}
			tags = append(tags, fmt.Sprintf("%s:g%d", k, g))
		}
		parent := "-"
		if p, ok := idx[m.parent]; ok && m.parent != m.id {
			parent = strconv.Itoa(p)
		}
		out = append(out, fmt.Sprintf("%d %s %s [%s] %s", i, parent, m.mp, strings.Join(tags, ","), strings.Join(m.rest, " ")))
	}
	return strings.Join(out, " ; ")
}

func vtHexBytes(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return hex.EncodeToString(b)
}

type vtNoFD struct{}

// run executes one command and returns its result. Commands on a missing
// file description report "nofd".
func (st *vtState) run(line string) (res string) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(vtNoFD); !ok {
				panic(r)
			}
			res = "nofd"
		}
	}()
	f := strings.Fields(line)
	ctx := st.ctx
	creds := func() *auth.Credentials { return st.creds }
	fd := func(name string) *vfs.FileDescription {
		fd, ok := st.fds[name]
		if !ok {
			panic(vtNoFD{})
		}
		return fd
	}
	switch f[0] {
	case "newvfs":
		st.reset()
		return "ok"
	case "as":
		switch f[1] {
		case "root":
			st.creds = st.rootCreds
		case "user":
			st.creds = st.userCreds
		}
		return "ok"
	case "newns", "newuserns":
		uns := st.nss[st.cur].Owner
		if f[0] == "newuserns" {
			uns = auth.NewRootUserNamespace()
		}
		root, cwd := st.roots[st.cur], st.cwd
		root.IncRef()
		cwd.IncRef()
		ns, err := st.vfs.CloneMountNamespace(ctx, uns, st.nss[st.cur], &root, &cwd, vtNsfs{})
		if err != nil {
			return vtErr(err)
		}
		st.nss = append(st.nss, ns)
		st.roots = append(st.roots, root)
		st.cur = len(st.nss) - 1
		st.cwd = cwd
		return fmt.Sprintf("ok ns=%d", st.cur)
	case "usens":
		st.cur = int(vtInt(f[1]))
		st.cwd = st.roots[st.cur]
		return "ok"
	case "cd":
		vd, err := st.vfs.GetDentryAt(ctx, creds(), st.vtPop(f[1], true, f[2:]), &vfs.GetDentryOptions{CheckSearchable: true})
		if err != nil {
			return vtErr(err)
		}
		st.cwd = vd
		return "ok " + st.vdString(vd)
	case "stat":
		stat, err := st.vfs.StatAt(ctx, creds(), st.vtPop(f[1], true, f[2:]), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS | linux.STATX_MNT_ID})
		if err != nil {
			return vtErr(err)
		}
		return "ok " + vtStatString(stat)
	case "get":
		vd, err := st.vfs.GetDentryAt(ctx, creds(), st.vtPop(f[1], true, f[2:]), &vfs.GetDentryOptions{CheckSearchable: vtHas(f[2:], "search")})
		if err != nil {
			return vtErr(err)
		}
		defer vd.DecRef(ctx)
		return "ok " + st.vdString(vd)
	case "access":
		return vtErr(st.vfs.AccessAt(ctx, creds(), vfs.AccessTypes(vtInt(f[2])), st.vtPop(f[1], true, f[3:])))
	case "statfs":
		s, err := st.vfs.StatFSAt(ctx, creds(), st.vtPop(f[1], true, f[2:]))
		if err != nil {
			return vtErr(err)
		}
		return fmt.Sprintf("ok type=%x flags=%x namelen=%d", s.Type, s.Flags, s.NameLength)
	case "readlink":
		t, err := st.vfs.ReadlinkAt(ctx, creds(), st.vtPop(f[1], false, f[2:]))
		if err != nil {
			return vtErr(err)
		}
		return "ok " + t
	case "mkdir":
		return vtErr(st.vfs.MkdirAt(ctx, creds(), st.vtPop(f[1], false, f[3:]), &vfs.MkdirOptions{Mode: linux.FileMode(vtOct(f[2]))}))
	case "mknod":
		return vtErr(st.vfs.MknodAt(ctx, creds(), st.vtPop(f[1], false, f[3:]), &vfs.MknodOptions{Mode: linux.FileMode(vtOct(f[2]))}))
	case "symlink":
		return vtErr(st.vfs.SymlinkAt(ctx, creds(), st.vtPop(f[2], false, f[3:]), vtPathArg(f[1])))
	case "link":
		return vtErr(st.vfs.LinkAt(ctx, creds(), st.vtPop(f[1], false, f[3:]), st.vtPop(f[2], false, f[3:])))
	case "unlink":
		return vtErr(st.vfs.UnlinkAt(ctx, creds(), st.vtPop(f[1], false, f[2:])))
	case "rmdir":
		return vtErr(st.vfs.RmdirAt(ctx, creds(), st.vtPop(f[1], false, f[2:])))
	case "rename":
		var flags uint32
		if vtHas(f[3:], "noreplace") {
			flags = linux.RENAME_NOREPLACE
		}
		if vtHas(f[3:], "exchange") {
			flags |= linux.RENAME_EXCHANGE
		}
		if vtHas(f[3:], "whiteout") {
			flags |= linux.RENAME_WHITEOUT
		}
		return vtErr(st.vfs.RenameAt(ctx, creds(), st.vtPop(f[1], false, f[3:]), st.vtPop(f[2], false, f[3:]), &vfs.RenameOptions{Flags: flags}))
	case "chmod":
		return vtErr(st.vfs.SetStatAt(ctx, creds(), st.vtPop(f[1], true, f[3:]), &vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: uint16(vtOct(f[2]))}}))
	case "chown":
		return vtErr(st.vfs.SetStatAt(ctx, creds(), st.vtPop(f[1], true, f[4:]), &vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_UID | linux.STATX_GID, UID: uint32(vtInt(f[2])), GID: uint32(vtInt(f[3]))}}))
	case "xattr":
		_, err1 := st.vfs.GetXattrAt(ctx, creds(), st.vtPop(f[1], true, f[2:]), &vfs.GetXattrOptions{Name: "user.a", Size: 64})
		names, err2 := st.vfs.ListXattrAt(ctx, creds(), st.vtPop(f[1], true, f[2:]), 64)
		err3 := st.vfs.SetXattrAt(ctx, creds(), st.vtPop(f[1], true, f[2:]), &vfs.SetXattrOptions{Name: "user.a", Value: "v"})
		err4 := st.vfs.RemoveXattrAt(ctx, creds(), st.vtPop(f[1], true, f[2:]), "user.a")
		acl, err5 := st.vfs.GetPosixACLAt(ctx, creds(), st.vtPop(f[1], true, f[2:]), vfs.AccessACL)
		_, err6 := st.vfs.BoundEndpointAt(ctx, creds(), st.vtPop(f[1], true, f[2:]), &vfs.BoundEndpointOptions{})
		return fmt.Sprintf("get=%s list=%s/%d set=%s rm=%s acl=%s/%t bep=%s", vtErr(err1), vtErr(err2), len(names), vtErr(err3), vtErr(err4), vtErr(err5), acl == nil, vtErr(err6))
	case "pathname":
		vd, err := st.vfs.GetDentryAt(ctx, creds(), st.vtPop(f[1], false, f[2:]), &vfs.GetDentryOptions{})
		if err != nil {
			return vtErr(err)
		}
		defer vd.DecRef(ctx)
		return st.pathnames(vd)
	case "mkdirall":
		return vtErr(st.vfs.MkdirAllAt(ctx, vtPathArg(f[1]), st.roots[st.cur], creds(), &vfs.MkdirOptions{Mode: 0755}, vtHas(f[2:], "mustbedir")))
	case "synthmp":
		return vtErr(st.vfs.MakeSyntheticMountpoint(ctx, vtPathArg(f[1]), st.roots[st.cur], creds()))
	case "drain":
		return vtErr(st.vfs.DrainDentryCache(ctx, creds(), st.vtPop(f[1], true, f[2:])))
	case "syncall":
		return vtErr(st.vfs.SyncAllFilesystems(ctx))
	case "open":
		flags, exec := vtParseOpenFlags(f[3])
		opts := &vfs.OpenOptions{Flags: flags, Mode: linux.FileMode(vtOct(f[4])), FileExec: exec}
		pop := st.vtPop(f[2], true, f[5:])
		nfd, err := st.vfs.OpenAt(ctx, creds(), pop, opts)
		if err != nil {
			return fmt.Sprintf("%s follow=%t", vtErr(err), pop.FollowFinalSymlink)
		}
		st.fds[f[1]] = nfd
		return fmt.Sprintf("ok created=%t r=%t w=%t flags=%x %s", nfd.IsCreated(), nfd.IsReadable(), nfd.IsWritable(), nfd.StatusFlags(), st.vdString(nfd.VirtualDentry()))
	case "close":
		fd(f[1]).DecRef(ctx)
		delete(st.fds, f[1])
		return "ok"
	case "read", "pread":
		file := fd(f[1])
		var n int64
		var err error
		var buf []byte
		if f[0] == "read" {
			buf = make([]byte, vtInt(f[2]))
			n, err = file.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
		} else {
			buf = make([]byte, vtInt(f[3]))
			n, err = file.PRead(ctx, usermem.BytesIOSequence(buf), vtInt(f[2]), vfs.ReadOptions{})
		}
		return fmt.Sprintf("%s n=%d data=%s", vtErr(err), n, vtHexBytes(buf[:n]))
	case "readfull":
		buf := make([]byte, vtInt(f[3]))
		n, err := fd(f[1]).ReadFull(ctx, usermem.BytesIOSequence(buf), vtInt(f[2]))
		return fmt.Sprintf("%s n=%d data=%s", vtErr(err), n, vtHexBytes(buf[:n]))
	case "write", "pwrite":
		file := fd(f[1])
		var n int64
		var err error
		if f[0] == "write" {
			n, err = file.Write(ctx, usermem.BytesIOSequence([]byte(f[2])), vfs.WriteOptions{})
		} else {
			n, err = file.PWrite(ctx, usermem.BytesIOSequence([]byte(f[3])), vtInt(f[2]), vfs.WriteOptions{})
		}
		return fmt.Sprintf("%s n=%d", vtErr(err), n)
	case "seek":
		off, err := fd(f[1]).Seek(ctx, vtInt(f[2]), int32(vtInt(f[3])))
		return fmt.Sprintf("%s off=%d", vtErr(err), off)
	case "fstat":
		stat, err := fd(f[1]).Stat(ctx, vfs.StatOptions{Mask: linux.STATX_BASIC_STATS | linux.STATX_MNT_ID})
		if err != nil {
			return vtErr(err)
		}
		return "ok " + vtStatString(stat)
	case "fstatfs":
		s, err := fd(f[1]).StatFS(ctx)
		return fmt.Sprintf("%s type=%x", vtErr(err), s.Type)
	case "fchmod":
		return vtErr(fd(f[1]).SetStat(ctx, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: uint16(vtOct(f[2]))}}))
	case "dirents":
		var ents []string
		err := fd(f[1]).IterDirents(ctx, vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
			ents = append(ents, fmt.Sprintf("%s:%d:%d:%d", d.Name, d.Type, d.Ino, d.NextOff))
			if len(f) > 2 && len(ents) == int(vtInt(f[2])) {
				return linuxerr.EINVAL
			}
			return nil
		}))
		return fmt.Sprintf("%s %s", vtErr(err), strings.Join(ents, ","))
	case "setfl":
		flags, _ := vtParseOpenFlags(f[2])
		err := fd(f[1]).SetStatusFlags(ctx, creds(), flags)
		return fmt.Sprintf("%s flags=%x", vtErr(err), fd(f[1]).StatusFlags())
	case "fdops":
		file := fd(f[1])
		err1 := file.Allocate(ctx, 0, 0, 10)
		err2 := file.Sync(ctx)
		err3 := file.SyncData(ctx)
		_, err4 := file.ListXattr(ctx, 64)
		_, err5 := file.GetXattr(ctx, &vfs.GetXattrOptions{Name: "user.a"})
		err6 := file.SetXattr(ctx, &vfs.SetXattrOptions{Name: "user.a"})
		err7 := file.RemoveXattr(ctx, "user.a")
		var args arch.SyscallArguments
		args[1].Value = uintptr(vtHex(f[2]))
		_, err8 := file.Ioctl(ctx, &usermem.BytesIO{Bytes: make([]byte, 8)}, 16, args)
		acl, err9 := file.GetPosixACL(ctx, vfs.AccessACL)
		err10 := file.SyncFS(ctx)
		return fmt.Sprintf("alloc=%s sync=%s syncdata=%s list=%s get=%s set=%s rm=%s ioctl=%s acl=%s/%t syncfs=%s epollable=%t locks=%t dev=%d ino=%d",
			vtErr(err1), vtErr(err2), vtErr(err3), vtErr(err4), vtErr(err5), vtErr(err6), vtErr(err7), vtErr(err8), vtErr(err9), acl == nil, vtErr(err10),
			file.Epollable(), file.SupportsLocks(), file.DeviceID(), file.InodeID())
	case "mappedname":
		return fd(f[1]).MappedName(ctx)
	case "lockp", "testp", "unlockp":
		file := fd(f[1])
		uid := lock.UniqueID(vtInt(f[2]))
		r, err := file.ComputeLockRange(ctx, uint64(vtInt(f[len(f)-2])), uint64(vtInt(f[len(f)-1])), linux.SEEK_SET)
		if err != nil {
			return vtErr(err)
		}
		switch f[0] {
		case "lockp":
			return vtErr(file.LockPOSIX(ctx, uid, int32(vtInt(f[2])), lock.LockType(vtInt(f[3])), r, false))
		case "unlockp":
			return vtErr(file.UnlockPOSIX(ctx, uid, r))
		default:
			fl, err := file.TestPOSIX(ctx, uid, lock.LockType(vtInt(f[3])), r)
			return fmt.Sprintf("%s type=%d pid=%d start=%d len=%d", vtErr(err), fl.Type, fl.PID, fl.Start, fl.Len)
		}
	case "flock":
		return vtErr(fd(f[1]).LockBSD(ctx, int32(vtInt(f[2])), lock.LockType(vtInt(f[3])), false))
	case "funlock":
		return vtErr(fd(f[1]).UnlockBSD(ctx))
	case "numfiles":
		return fmt.Sprintf("ok %d", st.vfs.NumFiles())
	case "mount":
		opts := &vfs.MountOptions{}
		for _, t := range f[3:] {
			switch {
			case t == "ro":
				opts.ReadOnly = true
			case t == "noexec":
				opts.Flags.NoExec = true
			case t == "nosuid":
				opts.Flags.NoSUID = true
			case t == "nodev":
				opts.Flags.NoDev = true
			case t == "noatime":
				opts.Flags.NoATime = true
			case strings.HasPrefix(t, "data="):
				opts.GetFilesystemOptions.Data = t[5:]
			case strings.HasPrefix(t, "type="):
			}
		}
		fsType := "vtfs"
		for _, t := range f[3:] {
			if strings.HasPrefix(t, "type=") {
				fsType = t[5:]
			}
		}
		_, err := st.vfs.MountAt(ctx, creds(), f[1], st.vtPop(f[2], true, nil), fsType, opts)
		return vtErr(err)
	case "bind":
		return vtErr(st.vfs.BindAt(ctx, creds(), st.vtPop(f[1], true, nil), st.vtPop(f[2], true, nil), vtHas(f[3:], "rec")))
	case "umount":
		var flags uint32
		if vtHas(f[2:], "detach") {
			flags |= linux.MNT_DETACH
		}
		if vtHas(f[2:], "force") {
			flags |= linux.MNT_FORCE
		}
		if vtHas(f[2:], "bad") {
			flags |= 0x100
		}
		return vtErr(st.vfs.UmountAt(ctx, creds(), st.vtPop(f[1], true, nil), &vfs.UmountOptions{Flags: flags}))
	case "prop":
		var flag uint32
		for _, t := range strings.Split(f[2], "|") {
			switch t {
			case "shared":
				flag |= linux.MS_SHARED
			case "private":
				flag |= linux.MS_PRIVATE
			case "slave":
				flag |= linux.MS_SLAVE
			case "unbindable":
				flag |= linux.MS_UNBINDABLE
			case "rec":
				flag |= linux.MS_REC
			}
		}
		return vtErr(st.vfs.SetMountPropagationAt(ctx, creds(), st.vtPop(f[1], true, nil), flag))
	case "move":
		return vtErr(st.vfs.MoveMountAt(ctx, creds(), st.nss[st.cur], st.vtPop(f[1], true, nil), st.vtPop(f[2], true, nil)))
	case "remount":
		opts := &vfs.MountOptions{}
		for _, t := range f[2:] {
			switch t {
			case "ro":
				opts.ReadOnly = true
			case "noexec":
				opts.Flags.NoExec = true
			case "nosuid":
				opts.Flags.NoSUID = true
			}
		}
		return vtErr(st.vfs.RemountAt(ctx, creds(), st.vtPop(f[1], true, nil), opts))
	case "pivot":
		newRoot, oldRoot, err := st.vfs.PivotRoot(ctx, creds(), st.vtPop(f[1], true, nil), st.vtPop(f[2], true, nil))
		if err != nil {
			return vtErr(err)
		}
		st.roots[st.cur] = newRoot
		st.cwd = newRoot
		_ = oldRoot
		return "ok"
	case "mountmax":
		st.vfs.MountMax.Store(int32(vtInt(f[1])))
		return "ok"
	case "mountinfo", "rawinfo", "rawmounts":
		var buf bytes.Buffer
		var err error
		if f[0] == "rawmounts" {
			err = st.vfs.GenerateProcMounts(ctx, st.roots[st.cur], &buf)
		} else {
			err = st.vfs.GenerateProcMountInfo(ctx, st.roots[st.cur], &buf)
		}
		if err != nil {
			return vtErr(err)
		}
		if f[0] == "mountinfo" {
			return vtCanonMountinfo(buf.String())
		}
		return strings.ReplaceAll(strings.TrimSuffix(buf.String(), "\n"), "\n", " ; ")
	case "procfs":
		var buf bytes.Buffer
		st.vfs.GenerateProcFilesystems(&buf)
		return strings.ReplaceAll(strings.TrimSuffix(buf.String(), "\n"), "\n", " ; ")
	case "epoll":
		nfd, err := st.vfs.NewEpollInstanceFD(ctx)
		if err != nil {
			return vtErr(err)
		}
		st.fds[f[1]] = nfd
		return "ok " + st.vdString(nfd.VirtualDentry())
	case "evfd":
		vd := st.vfs.NewAnonVirtualDentry("[vtevent]")
		defer vd.DecRef(ctx)
		e := &vtEventFD{}
		if err := e.vfsfd.Init(e, linux.O_RDWR, creds(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{UseDentryMetadata: true}); err != nil {
			return vtErr(err)
		}
		st.fds[f[1]] = &e.vfsfd
		return "ok"
	case "ready":
		fd(f[1]).Impl().(*vtEventFD).setReady(waiter.EventMask(vtHex(f[2])))
		return "ok"
	case "ectl":
		ep := fd(f[1]).Impl().(*vfs.EpollInstance)
		target := fd(f[3])
		num := int32(vtInt(f[4]))
		switch f[2] {
		case "add", "mod":
			ev := linux.EpollEvent{Events: uint32(vtHex(f[5])), Data: [2]int32{int32(vtInt(f[6])), int32(vtInt(f[6]) + 1)}}
			if f[2] == "add" {
				return vtErr(ep.AddInterest(target, num, ev))
			}
			return vtErr(ep.ModifyInterest(target, num, ev))
		default:
			return vtErr(ep.DeleteInterest(target, num))
		}
	case "ewait":
		ep := fd(f[1]).Impl().(*vfs.EpollInstance)
		evs := ep.ReadEvents(nil, int(vtInt(f[2])))
		var s []string
		for _, e := range evs {
			s = append(s, fmt.Sprintf("%x/%d/%d", e.Events, e.Data[0], e.Data[1]))
		}
		return fmt.Sprintf("ok %d [%s]", len(evs), strings.Join(s, " "))
	case "readiness":
		return fmt.Sprintf("ok %x", fd(f[1]).Readiness(waiter.EventMask(vtHex(f[2]))))
	case "inotify":
		var flags uint32
		if vtHas(f[2:], "nonblock") {
			flags |= linux.O_NONBLOCK
		}
		if vtHas(f[2:], "bad") {
			flags |= linux.O_APPEND
		}
		nfd, err := vfs.NewInotifyFD(ctx, st.vfs, flags)
		if err != nil {
			return vtErr(err)
		}
		st.fds[f[1]] = nfd
		return "ok " + st.vdString(nfd.VirtualDentry())
	case "iwatch":
		vd, err := st.vfs.GetDentryAt(ctx, creds(), st.vtPop(f[2], true, f[4:]), &vfs.GetDentryOptions{})
		if err != nil {
			return vtErr(err)
		}
		defer vd.DecRef(ctx)
		wd := fd(f[1]).Impl().(*vfs.Inotify).AddWatch(vd.Dentry(), uint32(vtHex(f[3])))
		return fmt.Sprintf("ok wd=%d", wd)
	case "irm":
		return vtErr(fd(f[1]).Impl().(*vfs.Inotify).RmWatch(ctx, int32(vtInt(f[2]))))
	case "iread":
		buf := make([]byte, vtInt(f[2]))
		n, err := fd(f[1]).Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
		return fmt.Sprintf("%s n=%d data=%s", vtErr(err), n, vtHexBytes(buf[:n]))
	case "ifionread":
		var args arch.SyscallArguments
		args[1].Value = linux.FIONREAD
		io := &usermem.BytesIO{Bytes: make([]byte, 8)}
		_, err := fd(f[1]).Ioctl(ctx, io, 16, args)
		return fmt.Sprintf("%s %s", vtErr(err), hex.EncodeToString(io.Bytes[:4]))
	case "dyn":
		vd := st.vfs.NewAnonVirtualDentry("[vtdyn]")
		defer vd.DecRef(ctx)
		d := &vtDynFD{}
		d.Init(&d.vfsfd, &vtGen{data: f[2]})
		if err := d.vfsfd.Init(d, linux.O_RDWR, creds(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{UseDentryMetadata: true}); err != nil {
			return vtErr(err)
		}
		st.fds[f[1]] = &d.vfsfd
		return "ok"
	case "static":
		vd := st.vfs.NewAnonVirtualDentry("[vtstatic]")
		defer vd.DecRef(ctx)
		d := &vtDynFD{}
		d.Init(&d.vfsfd, &vfs.StaticData{Data: f[2]})
		if err := d.vfsfd.Init(d, linux.O_RDONLY, creds(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{UseDentryMetadata: true}); err != nil {
			return vtErr(err)
		}
		st.fds[f[1]] = &d.vfsfd
		return "ok"
	}
	panic("unknown command " + f[0])
}

func (st *vtState) pathnames(vd vfs.VirtualDentry) string {
	root := st.roots[st.cur]
	wd, err1 := st.vfs.PathnameWithDeleted(st.ctx, root, vd)
	r, err2 := st.vfs.PathnameReachable(st.ctx, root, vd)
	cwd, err3 := st.vfs.PathnameForGetcwd(st.ctx, root, vd)
	infs, err4 := st.vfs.PathnameInFilesystem(st.ctx, vd)
	return fmt.Sprintf("wd=%s/%s r=%s/%s cwd=%s/%s fs=%s/%s", wd, vtErr(err1), r, vtErr(err2), cwd, vtErr(err3), infs, vtErr(err4))
}

// vtScripts are the command scripts. Each starts with newvfs.
var vtScripts = []string{
	// Path resolution: symlinks, "..", trailing slashes, empty paths.
	`newvfs
mkdir /a 0755
mkdir /a/b 0755
mkdir /a/b/c 0700
mknod /a/f 0100644
symlink b /a/lb
symlink /a/b/c /a/abs
symlink ../f /a/b/up
symlink loop1 /a/loop2
symlink loop2 /a/loop1
symlink '' /a/empty
symlink f/ /a/tdir
symlink nonexist /a/dangle
symlink /a/b/ /a/absdir
stat /a
stat /a/
stat /a/f
stat /a/f/
stat /a/f/.
stat /a/f/..
stat /a/b/c/../../f
stat /a/lb
stat /a/lb nofollow
stat /a/lb/
stat /a/lb/c
stat /a/abs
stat /a/abs/..
stat /a/b/up
stat /a/b/up/
stat /a/loop1
stat /a/loop1 nofollow
stat /a/loop1/x
stat /a/empty
stat /a/empty nofollow
stat /a/tdir
stat /a/dangle
stat /a/dangle nofollow
stat /a/absdir
stat /a/absdir nofollow
stat ''
stat /
stat //
stat /..
stat /../../a
stat ///a///b//
stat /a/./b/./c/.
stat /nonexist
stat /nonexist/x
stat /a/f/x
stat a
stat a/b/../lb/c
readlink /a/lb
readlink /a/abs
readlink /a/f
readlink /a/lb/
readlink /a/empty
readlink ''
get /a/b
get /a/lb
get /a/lb nofollow
get /a/b search
get /a/f search
get /a/abs/../..
cd /a/b
stat ..
stat ../f
stat up
stat ../lb/c
get .
get ..
get ''
cd /a/f
cd /a/lb
get .
cd /
stat a/b nosym
stat a/lb nosym
stat a/lb nofollow nosym
stat a/b beneath
get a/b beneath
get a/b/../.. beneath
get a/abs beneath
get a/lb beneath
get a/b inroot
get /a/b inroot
get a/b noxdev
get a/abs noxdev
cd /a
get .. inroot
get ../.. inroot
get /b inroot
get abs inroot
get /lb inroot
get lb beneath
get ../a beneath
access /a/f 4
access /a/f 1
access /a/b/c 7
statfs /a
as user
stat /a/b/c/x
access /a/b/c 1
access /a/f 2
mkdir /a/u 0755
as root
chmod /a/b/c 0755
as user
stat /a/b/c
as root
stat /a/b/c/../../../a/./lb/../b/c
xattr /a/f
xattr /a/missing
pathname /a/b/c
pathname /a/lb
pathname /
mkdirall /x/y/z
stat /x/y/z
mkdirall /x/y/z mustbedir
mkdirall /a/f/g
mkdirall /a/f mustbedir
mkdirall /a/lb/n/o
stat /a/b/n/o
mkdirall /q/r/..
synthmp /m/n/o
synthmp /a/f
synthmp /a/f/g
`,
	// Creation and deletion edge cases.
	`newvfs
mkdir '' 0755
mkdir / 0755
mkdir /d 0755 follow
mkdir /d 01777
stat /d
mkdir /d 0755
mkdir /d/. 0755
mkdir /d/.. 0755
mkdir /nonexist/x 0755
mknod /d/f 0100600
mknod /d/f/x 0100600
mknod /d/p 010644
mknod /d/bad 0644
symlink t ''
symlink t /
symlink f /d/s
symlink t /d/s
link /d/f /d/g
stat /d/g
link /d/f ''
link /d/f /
link /d /d/dl
link /d/missing /d/x
link /d/f /d/s
unlink ''
unlink /
unlink /d
unlink /d/missing
unlink /d/.
unlink /d/f/
unlink /d/g
stat /d/f
rmdir ''
rmdir /
rmdir /d
rmdir /d/.
rmdir /d/..
rmdir /d/f
mkdir /d/e 0755
mkdir /d/e/sub 0755
rmdir /d/e
rmdir /d/e/sub
rmdir /d/e
rename '' /d/x
rename / /d/x
rename /d/f ''
rename /d/f /
rename /d/f /d/.
rename /d/. /d/x
rename /d/.. /d/x
rename /d/f /d/h
stat /d/h
stat /d/f
rename /d/h /d/s noreplace
rename /d/h /d/h
mkdir /d/e 0755
rename /d/h /d/e
rename /d/e /d/h
rename /d/e /d/e/x
rename /d/h /d/e/h
rename /d/missing /d/x
rename /d/h/ /d/x
rename /d/e /d/x/
stat /d/x
link /d/e/h /d/x/l
as user
mkdir /d/user 0700
stat /d/user
unlink /d/e/h
chown /d/user 0 0
as root
chown /d/user 5 6
stat /d/user
`,
	// Open flags and file descriptions.
	`newvfs
mkdir /d 0755
open f1 /d/f creat|rdwr 0644
write f1 hello
write f1 -world
seek f1 0 0
read f1 3
read f1 100
read f1 10
pread f1 6 5
pread f1 100 5
seek f1 -1 0
seek f1 2 1
seek f1 -2 2
seek f1 0 7
fstat f1
fstatfs f1
fchmod f1 0600
fstat f1
setfl f1 append|nonblock
write f1 !
pread f1 0 100
setfl f1 direct
setfl f1 rdonly
fdops f1 0x5401
fdops f1 0x40049409
mappedname f1
lockp f1 1 1 0 10
lockp f1 2 0 5 10
testp f1 2 1 0 0
testp f1 1 1 0 0
unlockp f1 1 0 10
testp f1 2 1 0 0
flock f1 7 1
funlock f1
numfiles
open f2 /d/f creat|excl|wronly 0644
open f2 /d/f wronly|trunc 0644
fstat f2
read f2 10
pread f2 0 4
write f2 abc
close f2
readfull f1 0 3
readfull f1 1 10
close f1
numfiles
open f3 /d/f rdonly 0
write f3 x
pwrite f3 0 x
close f3
open d1 /d rdonly|directory 0
dirents d1
dirents d1
seek d1 1 0
dirents d1 2
dirents d1
read d1 4
write d1 x
fdops d1 0
close d1
open d2 /d rdwr 0
open d2 /d/f directory 0
open d2 /d/f/ rdonly 0
open d2 /d/ creat|rdwr 0644
open d2 /d/new/ creat|rdwr 0644
open d2 /d creat|rdonly 0644
open d2 /d tmpfile 0644
open d2 /d tmpfile|rdwr 0644
open d2 /d tmpfile|rdwr|directory 0644
open d2 /d tmpfile|rdwr|directory|creat 0644
symlink f /d/s
symlink /d/nonexist /d/dangle
symlink f/ /d/sdir
open s1 /d/s rdonly 0
close s1
open s1 /d/s rdonly|nofollow 0
open s1 /d/s rdonly 0 nofollow
open s1 /d/s path|nofollow 0
fstat s1
fdops s1 0
read s1 1
dirents s1
seek s1 0 0
close s1
open s1 /d/dangle creat|rdwr 0644
stat /d/nonexist
close s1
open s1 /d/dangle creat|excl|rdwr 0644
open s1 /d/sdir rdonly 0
open s1 /d/s rdonly|directory 0
open s1 /d path|directory 0
close s1
open s1 /d/f path|directory 0
open s1 /d/f rdonly|exec 0
mknod /d/fifo 010644
open s1 /d/fifo rdonly 0
open s1 /d/f rdonly|cloexec|sync 0
close s1
open s1 /d/f rdonly|noatime 0
close s1
as user
open u1 /d/f rdwr 0
open u1 /d/f rdonly 0
setfl u1 noatime
close u1
open u1 /d/new creat|rdwr 0644
as root
numfiles
`,
	// Mounts, bind mounts, mount traversal, and "..".
	`newvfs
mkdir /a 0755
mkdir /b 0755
mkdir /c 0755
mknod /a/f 0100644
mount src1 /a
stat /a
stat /a/f
mkdir /a/sub 0755
stat /a/sub/..
stat /a/..
stat /a/sub/../..
get /a/sub/../../a
pathname /a/sub
mountinfo
rawinfo
rawmounts
mount src2 /a data=x=1,y nosuid
stat /a/sub
mountinfo
umount /a
stat /a/sub
umount /a
stat /a/f
umount /a
umount /
umount /c
umount /a/f
umount /a bad
mount src3 /a ro noexec
mkdir /a/x 0755
open f /a/y creat|rdwr 0644
remount /a
mkdir /a/x 0755
remount /a ro
open f /a/x rdonly|directory 0
remount /a nosuid
statfs /a
mount src4 /a/x
stat /a/x/..
stat /a/x/../..
symlink /b /a/x/tob
mkdir /b/inb 0755
stat /a/x/tob/inb
symlink ../../c /a/x/toc
stat /a/x/toc
get /a/x/toc
get /a/x/tob noxdev
get /a/x/inner noxdev
mkdir /a/x/m 0755
get /a/x/m/.. noxdev
get /a/x/.. noxdev
mountinfo
bind /a/x /b
stat /b/m
stat /b/..
mountinfo
bind /a/x/m /c
pathname /c
get /c/..
mountinfo
bind /a/x /a/x/m
bind /a/x /a/f
bind /missing /c
mountinfo
umount /a/x
umount /a/x detach
stat /a/x/m
mountinfo
mkdir /a/q 0755
unlink /a/q
rmdir /c
umount /c
rmdir /c
mountmax 4
mkdir /p 0755
mount s5 /p
mount s6 /p
mount s7 /p
mountinfo
mountmax 10000
mount s8 /p type=nope
umount /p detach
umount /p detach
mountinfo
`,
	// Propagation: shared, slave, private, unbindable, and namespaces.
	`newvfs
mkdir /a 0755
mkdir /b 0755
mount s1 /a
prop /a shared
mkdir /a/x 0755
mkdir /a/y 0755
bind /a /b
mountinfo
mount s2 /a/x
stat /b/x/..
mountinfo
umount /b/x
mountinfo
mount s3 /b/x
mountinfo
prop /b slave
mount s4 /a/y
mount s5 /b/y
mountinfo
umount /a/y
mountinfo
prop /b private
mountinfo
prop /a private
prop /a shared|slave
prop /a bogus
prop /a unbindable
mountinfo
prop / shared|rec
mountinfo
newns
mountinfo
mkdir /a/z 0755
mount s6 /a/z
mountinfo
usens 0
mountinfo
umount /a/z
mountinfo
usens 1
mountinfo
usens 0
newuserns
mountinfo
mount s7 /b/y
umount /a
mountinfo
usens 0
mountinfo
`,
	// More propagation: slave chains, recursive binds, moves, pivot_root.
	`newvfs
mkdir /m 0755
mount s0 /m
mkdir /m/a 0755
mkdir /m/b 0755
mkdir /m/c 0755
mount s1 /m/a
mkdir /m/a/x 0755
prop /m/a shared
bind /m/a /m/b
bind /m/a /m/c
prop /m/c slave
mountinfo
mount s2 /m/a/x
mountinfo
mount s3 /m/c/x
mountinfo
umount /m/a/x
mountinfo
prop /m/b slave
prop /m/b shared
mountinfo
mount s4 /m/b/x
mountinfo
umount /m/b/x detach
mountinfo
mkdir /n 0755
mount s5 /n
mkdir /n/one 0755
mount s6 /n/one
bind /n /m/a/x rec
mountinfo
mkdir /o 0755
move /n /o
move /m /o
move /n/one /o
mount s7 /o
move /n/one /o
mountinfo
mkdir /pr 0755
mount newroot /pr
mkdir /pr/old 0755
pivot /pr /pr/old
pivot / /old
mkdir /old/pr2 0755
pivot /pr/old /pr/old
mountinfo
stat /old/m
`,
	// Epoll.
	`newvfs
epoll e
evfd a
evfd b
evfd c
ewait e 10
readiness e 0x1
ectl e add a 3 0x1 100
ectl e add a 3 0x1 100
ectl e mod a 4 0x1 1
ectl e del a 4
ectl e add b 4 0x4 200
ectl e add c 5 0x80000001 300
ewait e 10
ready a 0x1
readiness e 0x1
readiness e 0x4
ewait e 10
ewait e 10
ready a 0x0
ewait e 10
ready b 0x4
ready c 0x1
ewait e 1
ewait e 10
ewait e 10
ready c 0x1
ewait e 10
ectl e mod a 3 0x4 7
ready a 0x5
ewait e 10
ectl e mod a 3 0x40000001 8
ewait e 10
ewait e 10
ectl e mod a 3 0x1 9
ewait e 10
ectl e add a 6 0x10000001 10
ectl e mod a 6 0x10000001 10
ectl e add a 7 0x10000400 10
ectl e del a 6
ectl e del a 6
ready a 0x8
ewait e 10
epoll e2
ectl e2 add e 1 0x1 50
ewait e2 10
ectl e add e2 1 0x1 60
ectl e2 add e 2 0x10000001 50
epoll e3
epoll e4
epoll e5
epoll e6
ectl e3 add e2 1 0x1 0
ectl e4 add e3 1 0x1 0
ectl e5 add e4 1 0x1 0
ectl e6 add e5 1 0x1 0
close b
ewait e 10
close a
ewait e 10
ectl e del c 5
ewait e 10
close e2
close e
numfiles
`,
	// Inotify.
	`newvfs
mkdir /d 0755
mkdir /d/s 0755
inotify i
inotify bad bad
iwatch i /d 0xfff
iwatch i /d/s 0x100
iwatch i /d 0x2
iwatch i /d 0x20000100
iread i 16
iread i 1
open f /d/new creat|rdwr 0644
iread i 4096
write f abc
pread f 0 3
fchmod f 0600
close f
iread i 4096
iwatch i /d 0xfff
ifionread i
readiness i 0x1
mkdir /d/s/x 0755
iread i 4096
readiness i 0x1
mkdir /d/sub 0755
rename /d/new /d/s/moved
iread i 4096
iread i 40
iread i 4096
iread i 4096
iwatch i /d/s/moved 0x80000004
chmod /d/s/moved 0700
chmod /d/s/moved 0700
iread i 4096
open g /d/s/moved rdonly 0
close g
iread i 4096
unlink /d/s/moved
iread i 4096
iwatch i /d/sub 0x4000400
rmdir /d/sub
iread i 4096
irm i 1
irm i 1
irm i 99
iread i 4096
iread i 4096
inotify j nonblock
iwatch j /d 0x100
iwatch i /d 0x100
open f /d/a creat|rdwr 0644
close f
iread j 4096
iread i 4096
open f /d/a rdwr|trunc 0
close f
iread i 4096
close j
epoll e
ectl e add i 1 0x1 5
ewait e 10
open f /d/b creat|rdwr 0644
ewait e 10
iread i 4096
ewait e 10
close f
close i
numfiles
`,
	// Dynamic bytes files.
	`newvfs
dyn d hello
read d 4
read d 100
read d 100
pread d 0 5
pread d 2 100
seek d 0 1
seek d 3 0
read d 3
seek d -1 0
seek d 0 2
seek d 2 1
read d 100
write d ABC
pread d 0 100
pwrite d 60 0123456789
pwrite d 70 x
read d 100
fstat d
fstatfs d
fdops d 0
mappedname d
static s fixed
read s 3
read s 100
pread s 1 2
write s x
close d
close s
numfiles
`,
}

func goldenVfs(dir string) error {
	var outs []string
	for run := 0; run < 8; run++ {
		var b strings.Builder
		for _, script := range vtScripts {
			st := &vtState{}
			for _, line := range strings.Split(strings.TrimSpace(script), "\n") {
				if os.Getenv("VT_TRACE") != "" {
					fmt.Fprintln(os.Stderr, line)
				}
				fmt.Fprintf(&b, "%s => %s\n", line, st.run(line))
			}
		}
		outs = append(outs, b.String())
		if outs[run] != outs[0] {
			return fmt.Errorf("vfs scripts are not deterministic: run %d differs", run)
		}
	}
	return createText(filepath.Join(dir, "scripts.txt"), func(w *bufio.Writer) {
		w.WriteString(outs[0])
	})
}
