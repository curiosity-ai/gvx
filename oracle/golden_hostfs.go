package main

// Golden data for pkg/sentry/fsimpl/hostfs. Each script builds a fixed host
// directory tree in a temporary directory, mounts it with the real Go hostfs,
// and drives it through the vfs interpreter (golden_vfs.go) plus the
// commands below. Output that depends on the host is normalized: inode
// numbers print as the order of first appearance, times print as the fixed
// values the tree sets or as "new", and block counts and access times (which
// follow the host's atime mount option) are left out. The
// commands that read the host tree (hostls) skip .gvx_meta files, which only
// Go writes. tests/Gvx.Tests/HostfsGoldenTests.cs replays the scripts over an
// identical tree.

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/hostfs"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/socket/unix/transport"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func init() { registerGolden("hostfs", goldenHostfs) }

// hostfsFixedTime is the base of the fixed host times in seconds.
const hostfsFixedTime = 1_000_000_000

type hostfsState struct {
	vt    *vtState
	base  string
	wss   []*hostfs.Workspace
	inos  map[uint64]int
	eps   map[string]transport.Endpoint
	maps  map[string]*hostfsMapping
	inval []string
}

type hostfsMapping struct {
	fd    *vfs.FileDescription
	opts  *memmap.MMapOpts
	ms    *hostfsSpace
	ar    hostarch.AddrRange
	off   uint64
	write bool
}

// hostfsSpace is a MappingSpace that logs invalidations.
type hostfsSpace struct {
	hs   *hostfsState
	name string
}

func (s *hostfsSpace) Invalidate(ar hostarch.AddrRange, opts memmap.InvalidateOpts) {
	s.hs.inval = append(s.hs.inval, fmt.Sprintf("%s:%x-%x", s.name, ar.Start, ar.End))
}

// hostfsTreeFile describes one entry of the fixed host tree.
type hostfsTreeFile struct {
	path, kind, data string
	mode             os.FileMode
}

func hostfsBigData() string {
	b := make([]byte, 200000)
	for i := range b {
		b[i] = byte(i * 7 % 251)
	}
	return string(b)
}

var hostfsTree = []hostfsTreeFile{
	{"a.txt", "file", "hello world\n", 0o644},
	{"big.bin", "file", hostfsBigData(), 0o600},
	{"sub", "dir", "", 0o755},
	{"sub/b.txt", "file", "bee", 0o640},
	{"sub/deep", "dir", "", 0o700},
	{"sub/deep/c.txt", "file", "sea", 0o444},
	{"sub/up", "link", "../a.txt", 0},
	{"empty", "dir", "", 0o755},
	{"link-in", "link", "a.txt", 0},
	{"link-out", "link", "../outside", 0},
	{"link-abs", "link", "/etc/passwd", 0},
	{"~gvx~tmp.stale", "file", "stale", 0o600},
	{"hostfifo", "fifo", "", 0o644},
	{"exec.sh", "file", "#!/bin/sh\n", 0o755},
}

// hostfsMakeTree creates the fixed tree under dir and sets fixed times.
func hostfsMakeTree(dir string) {
	for i, e := range hostfsTree {
		p := filepath.Join(dir, e.path)
		switch e.kind {
		case "file":
			if err := os.WriteFile(p, []byte(e.data), 0o600); err != nil {
				panic(err)
			}
			if err := os.Chmod(p, e.mode); err != nil {
				panic(err)
			}
		case "dir":
			if err := os.Mkdir(p, 0o700); err != nil {
				panic(err)
			}
		case "link":
			if err := os.Symlink(e.data, p); err != nil {
				panic(err)
			}
		case "fifo":
			if err := unix.Mkfifo(p, uint32(e.mode)); err != nil {
				panic(err)
			}
		}
		ts := []unix.Timespec{{Sec: hostfsFixedTime + int64(i)}, {Sec: hostfsFixedTime + 100 + int64(i)}}
		if err := unix.UtimesNanoAt(unix.AT_FDCWD, p, ts, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			panic(err)
		}
	}
	// Directory modes last, so that the fixed times of their entries stick.
	for i := len(hostfsTree) - 1; i >= 0; i-- {
		e := hostfsTree[i]
		if e.kind != "dir" {
			continue
		}
		p := filepath.Join(dir, e.path)
		if err := os.Chmod(p, e.mode); err != nil {
			panic(err)
		}
		ts := []unix.Timespec{{Sec: hostfsFixedTime + int64(i)}, {Sec: hostfsFixedTime + 100 + int64(i)}}
		if err := unix.UtimesNanoAt(unix.AT_FDCWD, p, ts, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			panic(err)
		}
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		panic(err)
	}
	ts := []unix.Timespec{{Sec: hostfsFixedTime - 1}, {Sec: hostfsFixedTime + 99}}
	if err := unix.UtimesNanoAt(unix.AT_FDCWD, dir, ts, 0); err != nil {
		panic(err)
	}
}

// hostfsTime prints a time as its fixed second or "new".
func hostfsTime(ts linux.StatxTimestamp) string {
	if ts.Sec >= hostfsFixedTime-10 && ts.Sec < hostfsFixedTime+1000 && ts.Nsec == 0 {
		return strconv.FormatInt(ts.Sec-hostfsFixedTime, 10)
	}
	if ts.Sec >= 1_600_000_000 {
		return "new"
	}
	return fmt.Sprintf("odd%d.%d", ts.Sec, ts.Nsec)
}

func (hs *hostfsState) ino(n uint64) string {
	if id, ok := hs.inos[n]; ok {
		return fmt.Sprintf("i%d", id)
	}
	id := len(hs.inos) + 1
	hs.inos[n] = id
	return fmt.Sprintf("i%d", id)
}

func (hs *hostfsState) statString(s linux.Statx) string {
	return fmt.Sprintf("mask=%x ino=%s mode=%o nlink=%d uid=%d gid=%d size=%d rdev=%d:%d mtime=%s ctime=%s btime=%s blksize=%d",
		s.Mask, hs.ino(s.Ino), s.Mode, s.Nlink, s.UID, s.GID, s.Size, s.RdevMajor, s.RdevMinor,
		hostfsTime(s.Mtime), hostfsTime(s.Ctime), hostfsTime(s.Btime), s.Blksize)
}

func hostfsHash(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:6])
}

// hostfsHostLs lists the host tree below the workspace, without .gvx_meta
// files: path, type, host permission bits, size, content hash or target, and
// the user xattrs.
func (hs *hostfsState) hostLs() string {
	root := filepath.Join(hs.base, "ws")
	var lines []string
	filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			lines = append(lines, "err "+err.Error())
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		if strings.HasPrefix(rel, ".gvx_meta") {
			return nil
		}
		var desc string
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			t, _ := os.Readlink(p)
			desc = "link " + strconv.Quote(t)
		case fi.IsDir():
			desc = fmt.Sprintf("dir %o", fi.Mode().Perm())
		case fi.Mode()&os.ModeNamedPipe != 0:
			desc = "fifo"
		default:
			data, _ := os.ReadFile(p)
			desc = fmt.Sprintf("file %o size=%d sha=%s", fi.Mode().Perm()|hostfsSpecialBits(fi.Mode()), fi.Size(), hostfsHash(data))
		}
		if fi.Mode()&os.ModeSymlink == 0 && fi.Mode()&os.ModeNamedPipe == 0 {
			sz, _ := unix.Llistxattr(p, nil)
			if sz > 0 {
				buf := make([]byte, sz)
				n, _ := unix.Llistxattr(p, buf)
				var names []string
				for _, name := range strings.Split(string(buf[:n]), "\x00") {
					if strings.HasPrefix(name, "user.") {
						v := make([]byte, 256)
						vn, _ := unix.Lgetxattr(p, name, v)
						names = append(names, name+"="+strconv.Quote(string(v[:max(vn, 0)])))
					}
				}
				sort.Strings(names)
				if len(names) > 0 {
					desc += " x[" + strings.Join(names, ",") + "]"
				}
			}
		}
		lines = append(lines, rel+" "+desc)
		return nil
	})
	return strings.Join(lines, "; ")
}

func hostfsSpecialBits(m os.FileMode) os.FileMode {
	var b os.FileMode
	if m&os.ModeSetuid != 0 {
		b |= 0o4000
	}
	if m&os.ModeSetgid != 0 {
		b |= 0o2000
	}
	if m&os.ModeSticky != 0 {
		b |= 0o1000
	}
	return b
}

func (hs *hostfsState) fd(name string) *vfs.FileDescription {
	fd, ok := hs.vt.fds[name]
	if !ok {
		panic(vtNoFD{})
	}
	return fd
}

func (hs *hostfsState) close() {
	for _, ws := range hs.wss {
		ws.Close()
	}
	hs.wss = nil
	if hs.base != "" {
		os.RemoveAll(hs.base)
		hs.base = ""
	}
}

func (hs *hostfsState) run(line string) (res string) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(vtNoFD); !ok {
				panic(r)
			}
			res = "nofd"
		}
	}()
	f := strings.Fields(line)
	st := hs.vt
	ctx := st.ctx
	switch f[0] {
	case "newvfs":
		hs.close()
		hs.inos = map[uint64]int{}
		hs.eps = map[string]transport.Endpoint{}
		hs.maps = map[string]*hostfsMapping{}
		r := st.run(line)
		st.vfs.MustRegisterFilesystemType("hostfs", hostfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true})
		return r
	case "tree":
		base, err := os.MkdirTemp("", "hostfs-golden-")
		if err != nil {
			panic(err)
		}
		hs.base = base
		ws := filepath.Join(base, "ws")
		if err := os.Mkdir(ws, 0o700); err != nil {
			panic(err)
		}
		hostfsMakeTree(ws)
		return "ok"
	case "hostmount":
		ro := vtHas(f[2:], "ro")
		ws, err := hostfs.OpenWorkspace(filepath.Join(hs.base, "ws"), ro)
		if err != nil {
			return "error " + err.Error()
		}
		hs.wss = append(hs.wss, ws)
		opts := &vfs.MountOptions{ReadOnly: ro}
		opts.GetFilesystemOptions.InternalData = hostfs.InternalFilesystemOptions{Workspace: ws}
		_, err = st.vfs.MountAt(ctx, st.creds, "none", st.vtPop(f[1], true, nil), "hostfs", opts)
		return vtErr(err)
	case "hstat":
		stat, err := st.vfs.StatAt(ctx, st.creds, st.vtPop(f[1], !vtHas(f[2:], "nofollow"), nil), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS | linux.STATX_BTIME})
		if err != nil {
			return vtErr(err)
		}
		return "ok " + hs.statString(stat)
	case "hfstat":
		stat, err := hs.fd(f[1]).Stat(ctx, vfs.StatOptions{Mask: linux.STATX_BASIC_STATS | linux.STATX_BTIME})
		if err != nil {
			return vtErr(err)
		}
		return "ok " + hs.statString(stat)
	case "hdents":
		var ents []string
		err := hs.fd(f[1]).IterDirents(ctx, vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
			ents = append(ents, fmt.Sprintf("%s:%d:%s:%d", d.Name, d.Type, hs.ino(d.Ino), d.NextOff))
			return nil
		}))
		return fmt.Sprintf("%s %s", vtErr(err), strings.Join(ents, ","))
	case "hostls":
		return hs.hostLs()
	case "hostcreate":
		p := filepath.Join(hs.base, "ws", f[1])
		return vtErr(os.WriteFile(p, []byte(f[2]), 0o644))
	case "hostread":
		data, err := os.ReadFile(filepath.Join(hs.base, "ws", f[1]))
		if err != nil {
			return "error"
		}
		if len(data) > 64 {
			return fmt.Sprintf("len=%d sha=%s", len(data), hostfsHash(data))
		}
		return strconv.Quote(string(data))
	case "truncate":
		return vtErr(st.vfs.SetStatAt(ctx, st.creds, st.vtPop(f[1], true, nil), &vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: uint64(vtInt(f[2]))}}))
	case "ftruncate":
		return vtErr(hs.fd(f[1]).SetStat(ctx, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: uint64(vtInt(f[2]))}}))
	case "utimes":
		at := linux.StatxTimestamp{Nsec: linux.UTIME_NOW}
		if f[2] != "now" {
			at = linux.StatxTimestamp{Sec: hostfsFixedTime + vtInt(f[2])}
		}
		mt := linux.StatxTimestamp{Sec: hostfsFixedTime + vtInt(f[3])}
		return vtErr(st.vfs.SetStatAt(ctx, st.creds, st.vtPop(f[1], !vtHas(f[4:], "nofollow"), nil), &vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_ATIME | linux.STATX_MTIME, Atime: at, Mtime: mt}}))
	case "xset":
		var flags uint32
		if vtHas(f[4:], "create") {
			flags = linux.XATTR_CREATE
		}
		if vtHas(f[4:], "replace") {
			flags = linux.XATTR_REPLACE
		}
		return vtErr(st.vfs.SetXattrAt(ctx, st.creds, st.vtPop(f[1], true, nil), &vfs.SetXattrOptions{Name: f[2], Value: f[3], Flags: flags}))
	case "xget":
		v, err := st.vfs.GetXattrAt(ctx, st.creds, st.vtPop(f[1], true, nil), &vfs.GetXattrOptions{Name: f[2], Size: 256})
		if err != nil {
			return vtErr(err)
		}
		return "ok " + strconv.Quote(v)
	case "xlist":
		names, err := st.vfs.ListXattrAt(ctx, st.creds, st.vtPop(f[1], true, nil), 4096)
		if err != nil {
			return vtErr(err)
		}
		sort.Strings(names)
		return "ok [" + strings.Join(names, ",") + "]"
	case "xrm":
		return vtErr(st.vfs.RemoveXattrAt(ctx, st.creds, st.vtPop(f[1], true, nil), f[2]))
	case "fxset":
		return vtErr(hs.fd(f[1]).SetXattr(ctx, &vfs.SetXattrOptions{Name: f[2], Value: f[3]}))
	case "fxget":
		v, err := hs.fd(f[1]).GetXattr(ctx, &vfs.GetXattrOptions{Name: f[2], Size: 256})
		if err != nil {
			return vtErr(err)
		}
		return "ok " + strconv.Quote(v)
	case "sockbind":
		ep := transport.NewConnectioned(ctx, linux.SOCK_STREAM, &utIDs{})
		hs.eps[f[1]] = ep
		return vtErr(st.vfs.MknodAt(ctx, st.creds, st.vtPop(f[1], false, nil), &vfs.MknodOptions{Mode: linux.ModeSocket | 0o755, Endpoint: ep.(transport.BoundEndpoint)}))
	case "bep":
		bep, err := st.vfs.BoundEndpointAt(ctx, st.creds, st.vtPop(f[1], true, nil), &vfs.BoundEndpointOptions{})
		if err != nil {
			return vtErr(err)
		}
		for name, ep := range hs.eps {
			if b, ok := ep.(transport.BoundEndpoint); ok && b == bep {
				return "ok " + name
			}
		}
		return "ok other"
	case "fdops2":
		file := hs.fd(f[1])
		err1 := file.Sync(ctx)
		s, err2 := file.StatFS(ctx)
		return fmt.Sprintf("sync=%s statfs=%s type=%x namelen=%d", vtErr(err1), vtErr(err2), s.Type, s.NameLength)
	case "falloc":
		return vtErr(hs.fd(f[1]).Allocate(ctx, uint64(vtInt(f[2])), uint64(vtInt(f[3])), uint64(vtInt(f[4]))))
	case "mmap":
		file := hs.fd(f[2])
		off := uint64(vtInt(f[3]))
		length := uint64(vtInt(f[4]))
		write := f[5] == "w"
		perms := hostarch.Read
		if write {
			perms = hostarch.ReadWrite
		}
		opts := &memmap.MMapOpts{Length: length, Offset: off, Perms: perms, MaxPerms: hostarch.AnyAccess, Private: vtHas(f[6:], "private")}
		if err := file.ConfigureMMap(ctx, opts); err != nil {
			return vtErr(err)
		}
		ms := &hostfsSpace{hs: hs, name: f[1]}
		ar := hostarch.AddrRange{Start: 0x100000, End: hostarch.Addr(0x100000 + length)}
		if err := opts.Mappable.AddMapping(ctx, ms, ar, off, write && !opts.Private); err != nil {
			opts.MappingIdentity.DecRef(ctx)
			return vtErr(err)
		}
		hs.maps[f[1]] = &hostfsMapping{fd: file, opts: opts, ms: ms, ar: ar, off: off, write: write && !opts.Private}
		return "ok sentryowned=" + strconv.FormatBool(opts.SentryOwnedContent)
	case "mtrans":
		m := hs.maps[f[1]]
		if m == nil {
			return "nomap"
		}
		start := uint64(vtInt(f[2]))
		end := start + uint64(vtInt(f[3]))
		at := hostarch.Read
		if f[4] == "w" {
			at = hostarch.ReadWrite
		}
		ts, err := m.opts.Mappable.Translate(ctx, memmap.MappableRange{Start: start, End: end}, memmap.MappableRange{Start: start, End: end}, at)
		var parts []string
		for _, t := range ts {
			bs, merr := t.File.MapInternal(t.FileRange(), hostarch.Read)
			var hb []byte
			for !bs.IsEmpty() {
				hb = append(hb, bs.Head().ToSlice()...)
				bs = bs.Tail()
			}
			parts = append(parts, fmt.Sprintf("%d-%d:%d:%s:%s:%s", t.Source.Start, t.Source.End, t.Offset, t.Perms, vtErr(merr), hostfsHash(hb)))
		}
		return fmt.Sprintf("%s [%s]", chunkcacheErr(err), strings.Join(parts, " "))
	case "mpoke":
		m := hs.maps[f[1]]
		if m == nil {
			return "nomap"
		}
		off := uint64(vtInt(f[2]))
		data := []byte(f[3])
		page := hostarch.Addr(off).RoundDown()
		ts, err := m.opts.Mappable.Translate(ctx, memmap.MappableRange{Start: uint64(page), End: uint64(page) + hostarch.PageSize}, memmap.MappableRange{Start: uint64(page), End: uint64(page) + hostarch.PageSize}, hostarch.ReadWrite)
		if err != nil {
			return chunkcacheErr(err)
		}
		t := ts[0]
		fr := memmap.FileRange{Start: t.Offset + (off - t.Source.Start), End: t.Offset + (off - t.Source.Start) + uint64(len(data))}
		bs, err := t.File.MapInternal(fr, hostarch.Write)
		if err != nil {
			return vtErr(err)
		}
		n, err := safemem.CopySeq(bs, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(data)))
		return fmt.Sprintf("%d %s", n, vtErr(err))
	case "munmap":
		m := hs.maps[f[1]]
		if m == nil {
			return "nomap"
		}
		m.opts.Mappable.RemoveMapping(ctx, m.ms, m.ar, m.off, m.write)
		m.opts.MappingIdentity.DecRef(ctx)
		delete(hs.maps, f[1])
		return "ok"
	case "inval":
		out := strings.Join(hs.inval, ",")
		hs.inval = nil
		if out == "" {
			return "-"
		}
		return out
	case "end":
		for _, fd := range st.fds {
			fd.DecRef(ctx)
		}
		st.fds = map[string]*vfs.FileDescription{}
		hs.close()
		return "ok"
	}
	return st.run(line)
}

// hostfsScripts are the scenarios. Each starts with newvfs, tree, a mount,
// and ends with end.
var hostfsScripts = []string{
	`newvfs
tree
mkdir /h 755
hostmount /h
hstat /h
hstat /h/a.txt
hstat /h/sub
hstat /h/sub/deep
hstat /h/sub/deep/c.txt
hstat /h/link-in nofollow
hstat /h/link-in
readlink /h/link-in
readlink /h/sub/up
hstat /h/sub/up
hstat /h/link-out nofollow
hstat /h/link-abs nofollow
hstat /h/~gvx~tmp.stale
hstat /h/hostfifo
hstat /h/missing
hstat /h/a.txt/x
hstat /h/.gvx_meta
hstat /h/exec.sh
open d1 /h rdonly|directory 0
hdents d1
close d1
open d2 /h/sub rdonly|directory 0
hdents d2
close d2
open d3 /h/empty rdonly|directory 0
hdents d3
seek d3 0 0
hdents d3
close d3
access /h/sub/deep/c.txt 4
access /h/sub/deep/c.txt 2
statfs /h
end`,
	`newvfs
tree
mkdir /h 755
hostmount /h
open f /h/a.txt rdonly 0
read f 5
read f 100
read f 10
pread f 6 5
hfstat f
seek f 0 2
seek f -3 1
fdops2 f
close f
open g /h/new.txt rdwr|creat 640
hfstat g
write g abcdef
pwrite g 10 XY
hfstat g
close g
hostread new.txt
hstat /h/new.txt
open g2 /h/new.txt rdwr 0
seek g2 0 2
write g2 tail
close g2
hostread new.txt
open g3 /h/new.txt wronly|trunc 0
close g3
hstat /h/new.txt
open ex /h/new.txt wronly|creat|excl 644
open ap /h/a.txt wronly|append 0
write ap more
close ap
hostread a.txt
truncate /h/a.txt 4
hostread a.txt
hstat /h/a.txt
open bf /h/big.bin rdonly 0
pread bf 65530 12
pread bf 199990 100
pread bf 200000 1
close bf
open r1 /h/sub rdonly 0
read r1 1
close r1
open r2 /h/sub wronly 0
open r3 /h/missing rdonly 0
open r4 /h/hostfifo rdonly 0
open r5 /h/link-out rdonly 0
hostls
end`,
	`newvfs
tree
mkdir /h 755
hostmount /h
chmod /h/a.txt 600
hstat /h/a.txt
chown /h/a.txt 1000 1000
hstat /h/a.txt
chmod /h/sub 700
hstat /h/sub
utimes /h/a.txt 5 7
hstat /h/a.txt
utimes /h/sub/b.txt now 9
hstat /h/sub/b.txt
mkdir /h/nd 750
hstat /h/nd
chmod /h/nd 2775
mkdir /h/nd/kid 700
hstat /h/nd/kid
open k /h/nd/kid/f rdwr|creat 666
close k
hstat /h/nd/kid/f
chmod /h/exec.sh 6755
hstat /h/exec.sh
open w /h/exec.sh wronly 0
write w x
close w
hstat /h/exec.sh
as user
open u /h/sub/deep/c.txt rdonly 0
chmod /h/a.txt 644
mkdir /h/sub/deep/nope 755
as root
hostls
end`,
	`newvfs
tree
mkdir /h 755
hostmount /h
symlink b.txt /h/sub/vlink
hstat /h/sub/vlink nofollow
readlink /h/sub/vlink
open v /h/sub/vlink rdonly 0
read v 10
close v
symlink ../../etc /h/esc
readlink /h/esc
symlink /abs/target /h/abs
readlink /h/abs
open d /h/sub rdonly|directory 0
hdents d
close d
chown /h/sub/vlink 7 8 nofollow
hstat /h/sub/vlink nofollow
rename /h/sub/vlink /h/moved
readlink /h/moved
hstat /h/sub/vlink nofollow
rename /h/link-in /h/sub/link-moved
readlink /h/sub/link-moved
hstat /h/sub/link-moved nofollow
hstat /h/link-in nofollow
rename /h/sub/up /h/up-moved
hstat /h/up-moved nofollow
readlink /h/up-moved
unlink /h/moved
hstat /h/moved nofollow
unlink /h/abs
symlink x /h/a.txt
open d2 /h rdonly|directory 0
hdents d2
close d2
hostls
end`,
	`newvfs
tree
mkdir /h 755
hostmount /h
rename /h/a.txt /h/sub/a2.txt
hstat /h/sub/a2.txt
hstat /h/a.txt
chmod /h/sub/a2.txt 604
rename /h/sub/a2.txt /h/empty/a3.txt
hstat /h/empty/a3.txt
rename /h/sub /h/sub2
hstat /h/sub2/b.txt
hstat /h/sub2/deep/c.txt
rename /h/sub2 /h/sub2/deep/x
rename /h/empty /h/sub2
rename /h/sub2 /h/empty
rename /h/big.bin /h/sub2
mkdir /h/e2 700
rename /h/e2 /h/empty
rename /h/sub2/b.txt /h/exec.sh noreplace
rename /h/sub2/b.txt /h/exec.sh
hstat /h/exec.sh
hstat /h/sub2/b.txt
link /h/exec.sh /h/hard
hstat /h/hard
chmod /h/hard 600
hstat /h/exec.sh
link /h/sub2 /h/dirlink
link /h/link-in /h/hl2
unlink /h/exec.sh
hstat /h/hard
unlink /h/sub2
rmdir /h/sub2
rmdir /h/sub2/deep
unlink /h/sub2/deep/c.txt
rmdir /h/sub2/deep
rmdir /h/missing
rmdir /h/.
unlink /h/hostfifo
hostls
end`,
	`newvfs
tree
mkdir /h 755
hostmount /h
xlist /h/a.txt
xset /h/a.txt user.color blue
xget /h/a.txt user.color
xset /h/a.txt user.color red create
xset /h/a.txt user.color red replace
xget /h/a.txt user.color
xset /h/a.txt trusted.t secret
xget /h/a.txt trusted.t
xset /h/a.txt security.s sec
xlist /h/a.txt
xrm /h/a.txt user.color
xrm /h/a.txt user.color
xrm /h/a.txt trusted.t
xlist /h/a.txt
xset /h/sub user.d dirval
xget /h/sub user.d
xset /h/link-in user.l v
xset /h/a.txt bogus.x v
xget /h/a.txt user.none
symlink t /h/vl
xset /h/vl trusted.v vv
xlist /h/vl
open xf /h/sub/b.txt rdonly 0
fxset xf user.fd fdval
fxget xf user.fd
close xf
as user
xget /h/a.txt user.color
xset /h/a.txt user.u v
as root
hostls
end`,
	`newvfs
tree
mkdir /h 755
hostmount /h
mknod /h/fifo 10644
hstat /h/fifo
open fr /h/fifo rdonly|nonblock 0
open fw /h/fifo wronly|nonblock 0
write fw pipe-data
read fr 100
close fw
close fr
open fx /h/fifo wronly|nonblock 0
mknod /h/chr 20600
mknod /h/badchr 0
sockbind /h/sock
hstat /h/sock
bep /h/sock
bep /h/a.txt
open so /h/sock rdonly 0
open d /h rdonly|directory 0
hdents d
close d
rename /h/fifo /h/sub/fifo2
hstat /h/sub/fifo2
unlink /h/sub/fifo2
hstat /h/sub/fifo2
hostls
end`,
	`newvfs
tree
mkdir /h 755
hostmount /h
open m /h/big.bin rdwr 0
mmap mp m 0 131072 w
mtrans mp 0 4096 r
mtrans mp 65536 8192 r
mpoke mp 100 MAPPED
mtrans mp 0 4096 r
pread m 100 6
hostread big.bin
fdops2 m
hostread big.bin
write m 0123456789
mtrans mp 0 4096 r
ftruncate m 70000
inval
mtrans mp 65536 8192 r
hfstat m
munmap mp
close m
open ro /h/a.txt rdonly 0
mmap mr ro 0 4096 r
mtrans mr 0 4096 r
mtrans mr 0 4096 w
mtrans mr 4096 4096 r
munmap mr
close ro
open pv /h/a.txt rdonly 0
mmap mpv pv 0 4096 w private
munmap mpv
close pv
open fa /h/sub/b.txt rdwr 0
falloc fa 0 0 10000
hfstat fa
falloc fa 1 0 20000
hfstat fa
falloc fa 3 2 4
hostread sub/b.txt
falloc fa 8 0 1
close fa
hostls
end`,
	`newvfs
tree
mkdir /h 755
hostmount /h ro
hstat /h/a.txt
open f /h/a.txt rdonly 0
read f 100
close f
open g /h/a.txt wronly 0
open n /h/new rdwr|creat 644
mkdir /h/d 755
unlink /h/a.txt
chmod /h/a.txt 600
xset /h/a.txt user.x y
symlink a /h/sl
access /h/a.txt 2
statfs /h
hostcreate ext.txt external
hstat /h/ext.txt
open e /h/ext.txt rdonly 0
read e 100
close e
hostls
end`,
}

func goldenHostfs(dir string) error {
	var outs []string
	for run := 0; run < 2; run++ {
		var b strings.Builder
		for _, script := range hostfsScripts {
			hs := &hostfsState{vt: &vtState{}}
			for _, line := range strings.Split(strings.TrimSpace(script), "\n") {
				line = strings.TrimSpace(line)
				if os.Getenv("VT_TRACE") != "" {
					fmt.Fprintln(os.Stderr, line)
				}
				fmt.Fprintf(&b, "%s => %s\n", line, hs.run(line))
			}
			hs.close()
		}
		outs = append(outs, b.String())
		if outs[run] != outs[0] {
			return fmt.Errorf("hostfs scripts are not deterministic: run %d differs", run)
		}
	}
	return createText(filepath.Join(dir, "scripts.txt"), func(w *bufio.Writer) {
		w.WriteString(outs[0])
	})
}

var _ = context.Background
