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
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/hostfs"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/socket/unix/transport"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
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
	// cookies numbers the cookies of host moves.
	cookies map[uint32]int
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

// hostfsScanMark is the last scan of a watched directory: a scan pass
// commits a new snapshot map, so the map's address changes on every pass.
type hostfsScanMark struct {
	entry reflect.Value // *watchEntry
	snap  uintptr
	seen  int
}

// hostfsField returns the field name of v, which may be unexported.
func hostfsField(v reflect.Value, name string) reflect.Value {
	f := v.FieldByName(name)
	return reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem()
}

// hostfsSnap returns the address of the snapshot map of the watch entry e,
// read under the entry's scan lock, and whether the entry is dead.
func hostfsSnap(e reflect.Value) (uintptr, bool) {
	ev := e.Elem()
	mu := hostfsField(ev, "scanMu").Addr().Interface().(*sync.Mutex)
	mu.Lock()
	defer mu.Unlock()
	dead := hostfsField(ev, "dead").Addr().Interface().(*atomic.Bool).Load()
	return hostfsField(ev, "snap").Pointer(), dead
}

// scanMarks returns the watched directories of the open workspaces with
// their last scans.
func (hs *hostfsState) scanMarks() []hostfsScanMark {
	var marks []hostfsScanMark
	for _, ws := range hs.wss {
		hw := hostfsField(reflect.ValueOf(ws).Elem(), "watch")
		mu := hostfsField(hw, "mu").Addr().Interface().(*sync.Mutex)
		mu.Lock()
		var entries []reflect.Value
		it := hostfsField(hw, "entries").MapRange()
		for it.Next() {
			entries = append(entries, it.Value())
		}
		mu.Unlock()
		for _, e := range entries {
			if !hostfsField(e.Elem(), "isDir").Bool() {
				continue
			}
			if snap, dead := hostfsSnap(e); !dead {
				marks = append(marks, hostfsScanMark{entry: e, snap: snap})
			}
		}
	}
	return marks
}

// waitForScans waits until each directory in marks was scanned twice more,
// so one whole scan began after every earlier host change. An entry that
// died, or whose scans fail, stops counting; the wait ends after 5 s.
func (hs *hostfsState) waitForScans(marks []hostfsScanMark) {
	deadline := time.Now().Add(5 * time.Second)
	for i := range marks {
		m := &marks[i]
		for m.seen < 2 && time.Now().Before(deadline) {
			snap, dead := hostfsSnap(m.entry)
			if dead {
				break
			}
			if snap != m.snap {
				m.snap = snap
				m.seen++
				continue
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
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

// statPString is statString with the owner ids of the process as "me".
func (hs *hostfsState) statPString(s linux.Statx) string {
	id := func(v uint32, own int) string {
		if int(v) == own {
			return "me"
		}
		return strconv.FormatUint(uint64(v), 10)
	}
	return fmt.Sprintf("mask=%x ino=%s mode=%o nlink=%d uid=%s gid=%s size=%d mtime=%s",
		s.Mask, hs.ino(s.Ino), s.Mode, s.Nlink, id(s.UID, os.Geteuid()), id(s.GID, os.Getegid()), s.Size, hostfsTime(s.Mtime))
}

// events prints inotify events. Cookies of host moves print in the order of
// first appearance, as h1, h2, and so on.
func (hs *hostfsState) events(b []byte) string {
	var out []string
	for len(b) >= 16 {
		wd := int32(binary.LittleEndian.Uint32(b))
		mask := binary.LittleEndian.Uint32(b[4:])
		cookie := binary.LittleEndian.Uint32(b[8:])
		nl := binary.LittleEndian.Uint32(b[12:])
		name := strings.TrimRight(string(b[16:16+nl]), "\x00")
		b = b[16+nl:]
		c := strconv.FormatUint(uint64(cookie), 10)
		if cookie >= 1<<31 {
			if hs.cookies == nil {
				hs.cookies = map[uint32]int{}
			}
			id, ok := hs.cookies[cookie]
			if !ok {
				id = len(hs.cookies) + 1
				hs.cookies[cookie] = id
			}
			c = fmt.Sprintf("h%d", id)
		}
		out = append(out, fmt.Sprintf("wd=%d mask=%x cookie=%s name=%q", wd, mask, c, name))
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, "; ")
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

// msg prints an error of the hostfs API with the temporary base path
// replaced, so the text does not depend on the run.
func (hs *hostfsState) msg(err error) string {
	if err == nil {
		return "ok"
	}
	return "error " + strings.ReplaceAll(err.Error(), hs.base, "$B")
}

// hostfsMetaTime prints a time of a record in nanoseconds: 0, a fixed tree
// time, or "new".
func hostfsMetaTime(ns int64) string {
	if ns == 0 {
		return "0"
	}
	return hostfsTime(linux.NsecToStatxTimestamp(ns))
}

// hostfsMetaString prints the records that ReadMeta returns, sorted by path.
func hostfsMetaString(m map[string]hostfs.POSIXAttr) string {
	paths := make([]string, 0, len(m))
	for p := range m {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var parts []string
	for _, p := range paths {
		a := m[p]
		var xs []string
		for k, v := range a.Xattrs {
			xs = append(xs, k+"="+strconv.Quote(string(v)))
		}
		sort.Strings(xs)
		parts = append(parts, fmt.Sprintf("%s{mode=%o uid=%d gid=%d sym=%s x=[%s] a=%s m=%s c=%s rdev=%d}",
			strconv.Quote(p), a.Mode, a.UID, a.GID, strconv.Quote(a.Symlink), strings.Join(xs, ","),
			hostfsMetaTime(a.Atime), hostfsMetaTime(a.Mtime), hostfsMetaTime(a.Ctime), a.Rdev))
	}
	return fmt.Sprintf("%d [%s]", len(m), strings.Join(parts, " "))
}

// metaLs lists the metadata files of dir: the header of .gvx_meta, the size
// of .gvx_meta.lock, and the number of staging files.
func (hs *hostfsState) metaLs(dir string) string {
	var out []string
	if b, err := os.ReadFile(filepath.Join(dir, hostfs.MetaFileName)); err == nil {
		out = append(out, "meta="+strconv.Quote(string(b[:min(len(b), 8)])))
	} else {
		out = append(out, "meta=-")
	}
	if fi, err := os.Stat(filepath.Join(dir, hostfs.MetaLockFileName)); err == nil {
		out = append(out, fmt.Sprintf("lock=%d", fi.Size()))
	} else {
		out = append(out, "lock=-")
	}
	ents, _ := os.ReadDir(dir)
	tmps := 0
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".gvx_meta.tmp") {
			tmps++
		}
	}
	out = append(out, fmt.Sprintf("tmp=%d", tmps))
	return strings.Join(out, " ")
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
	case "hstatp":
		// hstat with the host user and group of the process printed as "me",
		// for the host-permission modes, whose owners come from the host.
		stat, err := st.vfs.StatAt(ctx, st.creds, st.vtPop(f[1], !vtHas(f[2:], "nofollow"), nil), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS | linux.STATX_BTIME})
		if err != nil {
			return vtErr(err)
		}
		return "ok " + hs.statPString(stat)
	case "linkfd":
		vd := hs.fd(f[1]).VirtualDentry()
		return vtErr(st.vfs.LinkAt(ctx, st.creds, &vfs.PathOperation{Root: vd, Start: vd}, st.vtPop(f[2], false, nil)))
	case "hosttmps":
		n := 0
		filepath.Walk(filepath.Join(hs.base, "ws"), func(p string, fi os.FileInfo, err error) error {
			if err == nil && strings.HasPrefix(fi.Name(), "~gvx~tmp.") && fi.Name() != "~gvx~tmp.stale" {
				n++
			}
			return nil
		})
		return strconv.Itoa(n)
	case "hostmv":
		return vtErr(os.Rename(filepath.Join(hs.base, "ws", f[1]), filepath.Join(hs.base, "ws", f[2])))
	case "hevents":
		// The poll backend scans every 200 ms. Three intervals let every
		// pending scan run before the queue is read. A pass that a loaded
		// host stretches delays the next one by three times its length, so
		// the driver also waits until each watched directory was scanned
		// twice more (tests/Gvx.Tests/HostfsTestState.cs waits for two more
		// passes of each poll backend).
		marks := hs.scanMarks()
		time.Sleep(700 * time.Millisecond)
		hs.waitForScans(marks)
		buf := make([]byte, 4096)
		n, err := hs.fd(f[1]).Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
		if err != nil {
			return vtErr(err)
		}
		return hs.events(buf[:n])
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
	case "hsync":
		var out []string
		for i, ws := range hs.wss {
			if len(f) > 1 && strconv.Itoa(i) != f[1] {
				continue
			}
			out = append(out, hs.msg(ws.Sync()))
		}
		return strings.Join(out, ",")
	case "readmeta", "readmetaat":
		metaPath := filepath.Join(hs.base, "ws", hostfs.MetaFileName)
		var m map[string]hostfs.POSIXAttr
		var err error
		if f[0] == "readmetaat" {
			metaPath = filepath.Join(hs.base, f[1], hostfs.MetaFileName)
			m, err = hostfs.ReadMetaAt(metaPath, filepath.Join(hs.base, "ws"))
		} else {
			m, err = hostfs.ReadMeta(metaPath)
		}
		if err != nil {
			return hs.msg(err)
		}
		return hostfsMetaString(m)
	case "hostmetals":
		return hs.metaLs(filepath.Join(hs.base, "ws"))
	case "basels":
		return hs.metaLs(filepath.Join(hs.base, f[1]))
	case "basemkdir":
		return vtErr(os.Mkdir(filepath.Join(hs.base, f[1]), 0o755))
	case "remount":
		for _, fd := range st.fds {
			fd.DecRef(ctx)
		}
		st.fds = map[string]*vfs.FileDescription{}
		for _, ws := range hs.wss {
			ws.Close()
		}
		hs.wss = nil
		hs.maps = map[string]*hostfsMapping{}
		r := st.run("newvfs")
		st.vfs.MustRegisterFilesystemType("hostfs", hostfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true})
		return r
	case "hostwritestr":
		data := strings.Join(f[2:], " ")
		return vtErr(os.WriteFile(filepath.Join(hs.base, "ws", f[1]), []byte(data), 0o644))
	case "hostappend":
		fl, err := os.OpenFile(filepath.Join(hs.base, "ws", f[1]), os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			return vtErr(err)
		}
		_, err = fl.WriteString(f[2])
		fl.Close()
		return vtErr(err)
	case "hostrm":
		return vtErr(os.Remove(filepath.Join(hs.base, "ws", f[1])))
	case "hostmountopt":
		var opts hostfs.OpenOptions
		target := filepath.Join(hs.base, "ws")
		for _, o := range strings.Split(f[2], ",") {
			k, v, _ := strings.Cut(o, "=")
			switch k {
			case "ro":
				opts.ReadOnly = true
			case "ignoremeta":
				opts.IgnoreMeta = true
			case "metadir":
				opts.MetaDir = filepath.Join(hs.base, v)
			case "perm":
				opts.PermMode = hostfs.PermMode(v)
			case "symlink":
				opts.SymlinkMode = hostfs.SymlinkMode(v)
			case "file":
				target = filepath.Join(hs.base, "ws", v)
			case "path":
				target = filepath.Join(hs.base, v)
			}
		}
		ws, err := hostfs.OpenWorkspaceWithOptions(target, opts)
		if err != nil {
			return hs.msg(err)
		}
		hs.wss = append(hs.wss, ws)
		mopts := &vfs.MountOptions{ReadOnly: opts.ReadOnly}
		mopts.GetFilesystemOptions.InternalData = hostfs.InternalFilesystemOptions{Workspace: ws}
		_, err = st.vfs.MountAt(ctx, st.creds, "none", st.vtPop(f[1], true, nil), "hostfs", mopts)
		return fmt.Sprintf("mode=%s/%s ro=%t ignore=%t single=%t metadir=%t %s", ws.PermMode(), ws.SymlinkMode(), ws.ReadOnly(), ws.IgnoreMeta(), ws.SingleFile(), ws.MetaDir() != "", vtErr(err))
	case "ws":
		return hs.ws(f[1:])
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

// ws drives the exported path API of the last opened Workspace, which the
// local rpcfs client of pkg/gvx uses (rpcfs_local.go). Errors print as the
// errno TranslateError gives. Directory sizes depend on the host file
// system, so only non-directories print a size.
func (hs *hostfsState) ws(f []string) string {
	w := hs.wss[len(hs.wss)-1]
	werr := func(err error) string { return vtErr(hostfs.TranslateError(err)) }
	attrText := func(a hostfs.POSIXAttr, size int64) string {
		t := fmt.Sprintf("mode=%o uid=%d gid=%d", a.Mode, a.UID, a.GID)
		if a.Mode&linux.S_IFMT != linux.S_IFDIR {
			t += fmt.Sprintf(" size=%d", size)
		}
		if a.Symlink != "" {
			t += fmt.Sprintf(" link=%q", a.Symlink)
		}
		return t
	}
	tm := func(s string) *time.Time {
		if s == "-" {
			return nil
		}
		t := time.Unix(hostfsFixedTime+vtInt(s), 0)
		return &t
	}
	switch f[0] {
	case "stat":
		a, size, err := w.Stat(f[1])
		if err != nil {
			return werr(err)
		}
		return "ok " + attrText(a, size)
	case "readlink":
		t, err := w.Readlink(f[1])
		if err != nil {
			return werr(err)
		}
		return strconv.Quote(t)
	case "ls":
		ch, err := w.ReadDirChildren(f[1])
		if err != nil {
			return werr(err)
		}
		var out []string
		for _, c := range ch {
			out = append(out, c.Name+"{"+attrText(c.Attr, c.Size)+"}")
		}
		return "ok " + strings.Join(out, " ")
	case "entries":
		ents, err := w.ListEntries()
		if err != nil {
			return werr(err)
		}
		return "ok " + strings.Join(ents, ",")
	case "read":
		b, err := w.ReadFile(f[1])
		if err != nil {
			return werr(err)
		}
		return strconv.Quote(string(b))
	case "write":
		return werr(w.WriteFile(f[1], []byte(f[2]), vtOct(f[3])))
	case "open":
		flags := 0
		for _, fl := range strings.Split(f[2], ",") {
			flags |= map[string]int{"rdonly": os.O_RDONLY, "wronly": os.O_WRONLY, "rdwr": os.O_RDWR, "creat": os.O_CREATE,
				"excl": os.O_EXCL, "trunc": os.O_TRUNC, "append": os.O_APPEND}[fl]
		}
		file, err := w.OpenFile(f[1], flags, vtOct(f[3]))
		if err != nil {
			return werr(err)
		}
		return werr(file.Close())
	case "mkdir":
		return werr(w.Mkdir(f[1], vtOct(f[2])))
	case "mkdirall":
		return werr(w.MkdirAll(f[1], vtOct(f[2])))
	case "chmod":
		return werr(w.Chmod(f[1], vtOct(f[2])))
	case "chown":
		return werr(w.Chown(f[1], uint32(vtInt(f[2])), uint32(vtInt(f[3]))))
	case "symlink":
		return werr(w.Symlink(f[1], f[2]))
	case "rename":
		return werr(w.Rename(f[1], f[2]))
	case "unlink":
		return werr(w.Unlink(f[1]))
	case "rmdir":
		return werr(w.Rmdir(f[1]))
	case "truncate":
		return werr(w.Truncate(f[1], vtInt(f[2])))
	case "chtimes":
		return werr(w.Chtimes(f[1], tm(f[2]), tm(f[3])))
	}
	panic("unknown ws op " + f[0])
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
	`newvfs
tree
mkdir /h 755
hostmount /h
hostmetals
chmod /h/a.txt 600
chown /h/sub/b.txt 1000 1001
symlink target/x /h/sub/vl
mkdir /h/nd 750
xset /h/a.txt trusted.t secret
mknod /h/fifo 10644
hsync
readmeta
hostmetals
remount
mkdir /h 755
hostmount /h
hstat /h/a.txt
hstat /h/sub/b.txt
hstat /h/sub/vl nofollow
readlink /h/sub/vl
hstat /h/nd
xget /h/a.txt trusted.t
hstat /h/fifo
unlink /h/sub/vl
rename /h/a.txt /h/sub/a2.txt
link /h/sub/a2.txt /h/hard
chmod /h/hard 604
hsync
readmeta
remount
mkdir /h 755
hostmount /h
hstat /h/sub/a2.txt
hstat /h/hard
hstat /h/sub/vl nofollow
rmdir /h/nd
hsync
readmeta
end`,
	`newvfs
tree
mkdir /h 755
mkdir /p 755
hostmount /h
hostmount /p
hstat /p/a.txt
chmod /h/a.txt 600
symlink a.txt /h/peer-link
hsync 0
hstat /p/a.txt
readlink /p/peer-link
chown /p/sub/b.txt 7 8
xset /p/sub trusted.k v
hsync 1
hstat /h/sub/b.txt
xget /h/sub trusted.k
chmod /h/a.txt 640
chmod /p/exec.sh 700
hsync
hstat /p/a.txt
hstat /h/exec.sh
unlink /p/peer-link
hsync 1
hstat /h/peer-link nofollow
hostmetals
readmeta
end`,
	`newvfs
tree
hostwritestr .gvx_meta {"version":2,"entries":{"a.txt":{"mode":33216,"uid":5,"gid":6,"ctime":1000000003000000000},"sub/ln":{"mode":41471,"symlink":"b.txt","uid":3,"gid":4},"../esc":{"mode":33188},".gvx_meta":{"mode":33188},"sub/b.txt":{"Mode":33152,"xattrs":{"trusted.k":"dmFs"}},"gone.txt":{"mode":33188}}}
mkdir /h 755
hostmount /h
hstat /h/a.txt
hstat /h/sub/ln nofollow
readlink /h/sub/ln
hstat /h/sub/b.txt
xget /h/sub/b.txt trusted.k
readmeta
hostmetals
chmod /h/empty 700
hsync
readmeta
hostmetals
end`,
	`newvfs
tree
mkdir /h 755
hostmount /h
chmod /h/a.txt 640
hsync
remount
hostappend .gvx_meta garbage-tail
mkdir /h 755
hostmount /h
hstat /h/a.txt
hostmetals
chmod /h/sub 711
hsync
hostmetals
readmeta
remount
hostwritestr .gvx_meta GVXMETA9
mkdir /h 755
hostmount /h
hostmountopt /h ro
hostwritestr .gvx_meta xyz
hostmount /h
hostwritestr .gvx_meta {"version":7,"entries":{}}
hostmount /h
hostwritestr .gvx_meta GVXM
hostmount /h
hstat /h/a.txt
readmeta
hostwritestr .gvx_meta
remount
mkdir /h 755
hostmount /h
hstat /h/a.txt
end`,
	`newvfs
tree
basemkdir md
mkdir /h 755
hostmountopt /h ignoremeta
hostmountopt /h perm=bogus
hostmountopt /h symlink=bogus
hostmountopt /h perm=host,metadir=md
hostmountopt /h perm=host,symlink=virtual
hostmountopt /h ro,ignoremeta,metadir=md
hostmountopt /h metadir=missing
hostmountopt /h metadir=ws/sub
hostmountopt /h metadir=.
hostmountopt /h metadir=ws/a.txt
hostmountopt /h path=missing
hostmountopt /h metadir=ws
chmod /h/a.txt 600
hsync
hostmetals
readmeta
end`,
	`newvfs
tree
basemkdir md
mkdir /h 755
hostmountopt /h metadir=md
chmod /h/a.txt 600
symlink sub /h/ml
hsync
readmetaat md
basels md
hostmetals
hostwritestr .gvx_meta notmeta
hstat /h/.gvx_meta
open d /h rdonly|directory 0
hdents d
close d
remount
mkdir /h 755
hostmountopt /h metadir=md
hstat /h/a.txt
readlink /h/ml
end`,
	`newvfs
tree
mkdir /h 755
hostmount /h
chmod /h/a.txt 600
symlink a.txt /h/vl
hsync
remount
mkdir /h 755
hostmountopt /h ro,ignoremeta
hstat /h/a.txt
hstat /h/vl nofollow
hstat /h/.gvx_meta.lock
open d /h rdonly|directory 0
hdents d
close d
mkdir /r 755
hostmountopt /r ro
hstat /r/a.txt
hstat /r/vl nofollow
open f /r/a.txt rdonly 0
read f 100
hfstat f
seek f 0 2
pread f 0 5
close f
end`,
	`newvfs
tree
mkdir /h 755
hostmountopt /h perm=host
hstatp /h/a.txt
hstatp /h/sub/b.txt
chmod /h/a.txt 640
hstatp /h/a.txt
chmod /h/exec.sh 6755
hstatp /h/exec.sh
open n /h/new.txt rdwr|creat 664
close n
hstatp /h/new.txt
mkdir /h/nd 2775
hstatp /h/nd
mkdir /h/nx 111
hstatp /h/nx
chmod /h/sub 1777
hstatp /h/sub
symlink b.txt /h/sub/sl
readlink /h/sub/sl
hstatp /h/sub/sl nofollow
symlink ../../escape /h/sub/sl2
symlink /abs /h/abs
mknod /h/fifo 10644
xset /h/a.txt user.k v
xget /h/a.txt user.k
xset /h/a.txt trusted.k v
xrm /h/a.txt user.k
xrm /h/a.txt user.k
hstatp /h/link-out nofollow
rename /h/a.txt /h/sub/a2.txt
hstatp /h/sub/a2.txt
hostmetals
hostls
end`,
	`newvfs
tree
open x /f wronly|creat 644
close x
hostmountopt /f file=a.txt
hstat /f
open r /f rdonly 0
read r 100
close r
open w /f wronly|append 0
write w more
close w
hostread a.txt
chmod /f 600
hstat /f
utimes /f 5 7
hstat /f
xset /f trusted.k v
xget /f trusted.k
hsync
hostmetals
hostmountopt /f file=a.txt,metadir=md
hostmountopt /f file=a.txt,perm=host
hostmountopt /f file=a.txt,symlink=contained
open y /g wronly|creat 644
close y
hostmountopt /g file=link-in,ro
hstat /g
open r2 /g rdonly 0
read r2 100
close r2
open w2 /g wronly 0
end`,
	`newvfs
tree
mkdir /h 755
hostmountopt /h symlink=contained
symlink b.txt /h/sub/cl
readlink /h/sub/cl
hstat /h/sub/cl nofollow
symlink ../../out /h/sub/vl
readlink /h/sub/vl
symlink /abs /h/abs2
readlink /h/abs2
chown /h/sub/cl 5 6 nofollow
hstat /h/sub/cl nofollow
hsync
readmeta
rename /h/sub/cl /h/cl2
readlink /h/cl2
hstat /h/cl2 nofollow
symlink deep/c.txt /h/sub/dl
rename /h/sub /h/sub2
readlink /h/sub2/dl
open d /h/sub2 rdonly|directory 0
hdents d
close d
hostls
end`,
	`newvfs
tree
mkdir /h 755
hostmountopt /h symlink=host
hstat /h/link-out nofollow
readlink /h/link-out
readlink /h/link-abs
open d /h rdonly|directory 0
hdents d
close d
symlink /etc/x /h/abs3
readlink /h/abs3
symlink sub/b.txt /h/rel3
readlink /h/rel3
rename /h/link-abs /h/sub/la
readlink /h/sub/la
hostls
end`,
	`newvfs
tree
mkdir /h 755
hostmountopt /h perm=host,symlink=host
symlink /etc/x /h/abs4
readlink /h/abs4
hstatp /h/abs4 nofollow
symlink ../../esc /h/sub/esc
readlink /h/sub/esc
rename /h/link-abs /h/sub/la
readlink /h/sub/la
symlink x /h/.gvx_meta
hostls
end`,
	`newvfs
tree
mkdir /h 755
hostmount /h
hosttmps
cd /h
open t sub tmpfile|directory|rdwr 640
write t tmpdata
hfstat t
hosttmps
open d /h/sub rdonly|directory 0
hdents d
close d
linkfd t /h/sub/linked
hstat /h/sub/linked
hosttmps
pread t 0 7
close t
hostread sub/linked
open u . tmpfile|directory|rdwr|excl 600
write u x
hfstat u
linkfd u /h/nolink
hosttmps
close u
open v . tmpfile|directory|wronly 644
hosttmps
close v
hosttmps
open w . tmpfile|directory|rdonly 644
open x a.txt tmpfile|directory|rdwr 644
as user
open y sub/deep tmpfile|directory|rdwr 644
as root
cd /
hsync
readmeta
end`,
	`newvfs
tree
mkdir /h 755
hostmount /h
inotify i nonblock
iwatch i /h/sub fff
iwatch i /h/a.txt fff
hevents i
hostcreate sub/new.txt hello
hevents i
hostcreate a.txt changed
hevents i
hostmv sub/new.txt sub/moved.txt
hevents i
hostmv sub/moved.txt empty.txt
hevents i
hostrm sub/b.txt
hevents i
open f /h/sub/g.txt rdwr|creat 644
write f abc
close f
hevents i
mkdir /h/sub/dd 755
rename /h/sub/g.txt /h/sub/g2.txt
unlink /h/sub/g2.txt
hevents i
chmod /h/a.txt 600
open w /h/a.txt wronly|append 0
write w more
close w
hevents i
hostrm a.txt
hevents i
irm i 1
hostcreate sub/z.txt z
hevents i
end`,
	`newvfs
tree
mkdir /h 755
hostmount /h
rename /h/a.txt /h/exec.sh exchange noreplace
rename /h/a.txt /h/exec.sh exchange whiteout
rename /h/a.txt /h/missing exchange
rename /h/missing /h/a.txt exchange
rename /h/a.txt /h/a.txt exchange
chmod /h/a.txt 640
open f /h/a.txt rdonly 0
rename /h/a.txt /h/exec.sh exchange
hstat /h/a.txt
hstat /h/exec.sh
pread f 0 32
close f
hostread a.txt
hostread exec.sh
rename /h/sub /h/sub/deep exchange
rename /h/sub/deep /h/sub exchange
rename /h/sub /h/empty exchange
hstat /h/sub
hstat /h/empty/b.txt
hstat /h/empty/deep/c.txt
readlink /h/empty/up
rename /h/big.bin /h/empty/deep exchange
hstat /h/big.bin
hstat /h/empty/deep
hstat /h/empty/deep/c.txt nofollow
hstat /h/empty/big.bin
link /h/exec.sh /h/hard
rename /h/exec.sh /h/hard exchange
hstat /h/hard
symlink target-one /h/v1
symlink target-two /h/v2
rename /h/v1 /h/v2 exchange
readlink /h/v1
readlink /h/v2
rename /h/v1 /h/a.txt exchange
readlink /h/a.txt
hstat /h/v1
hostread v1
rename /h/link-in /h/sub2 exchange
rename /h/link-in /h/empty exchange
readlink /h/empty
hstat /h/link-in
as user
rename /h/v2 /h/hard exchange
rename /h/v2 /h/v3 whiteout
as root
rename /h/v2 /h/v3 whiteout
hstat /h/v2 nofollow
hstat /h/v3 nofollow
readlink /h/v3
rename /h/hard /h/sub-moved whiteout
hstat /h/hard
hstat /h/sub-moved
rename /h/sub-moved /h/v3 whiteout
hostls
hsync
readmeta
end`,
	`newvfs
tree
mkdir /h 755
hostmountopt /h perm=host,symlink=host
rename /h/a.txt /h/exec.sh exchange
hostread a.txt
hostread exec.sh
rename /h/link-in /h/sub/b.txt exchange
readlink /h/sub/b.txt
hstat /h/link-in
rename /h/a.txt /h/a2.txt whiteout
hostls
end`,
	// The exported path API of Workspace (workspace_lookup.go,
	// workspace_open.go, workspace_mutate.go), over a mounted workspace.
	`newvfs
tree
mkdir /h 755
hostmount /h
ws stat .
ws stat a.txt
ws stat /sub//b.txt
ws stat ../a.txt
ws stat nope
ws stat link-in
ws readlink link-in
ws readlink sub/up
ws readlink a.txt
ws ls .
ws ls sub
ws ls a.txt
ws entries
ws read a.txt
ws read sub
ws read link-in
ws write new.txt hello 640
ws stat new.txt
ws write new.txt replaced 600
ws read new.txt
ws stat new.txt
ws open new.txt rdonly 0
ws open new.txt wronly,append 0
ws open new.txt creat,excl,rdwr 644
ws open fresh.txt creat,rdwr 600
ws stat fresh.txt
ws open fresh.txt creat,trunc,wronly 600
ws mkdir d 750
ws mkdir d 750
ws mkdirall d/e/f 700
ws mkdirall a.txt/x 700
ws stat d/e
ws chmod a.txt 4600
ws stat a.txt
ws chown a.txt 12 34
ws stat a.txt
ws symlink ../a.txt d/up
ws readlink d/up
ws symlink /abs d/bad
ws rename new.txt d/moved.txt
ws read d/moved.txt
ws rename d ../x
ws unlink d/moved.txt
ws unlink sub
ws rmdir sub
ws rmdir d/e/f
ws truncate fresh.txt 5
ws stat fresh.txt
ws truncate sub 0
ws chtimes a.txt 7 9
hstat /h/a.txt
ws chtimes a.txt - 11
hstat /h/a.txt
ws entries
hstat /h/d/up nofollow
hostls
end`,
	`newvfs
tree
mkdir /h 755
hostmount /h ro
ws read a.txt
ws write a.txt x 644
ws open a.txt wronly 0
ws mkdirall q 755
ws truncate a.txt 0
ws unlink a.txt
end`,
}

func goldenHostfs(dir string) error {
	// The scripts make files that only root may open (mode 000) and other
	// owners; as another user the host answers differently.
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "hostfs: skipped, keeping the committed data: needs root")
		return copyDir(filepath.Join("..", "tests", "golden", "hostfs"), dir)
	}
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
