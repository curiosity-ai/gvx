//go:build ignore

// This file is not part of the oracle build. oracle/hostgolden/hostfswatch.go
// copies it, with oracle/golden_vfs_fs.go (vtfs), next to the sources of
// pkg/sentry/fsimpl/hostfs (renamed to package main) and runs it on the host,
// so the workspace uses the host's own watcher backend: the poll backend on
// Linux, kqueue on macOS, and ReadDirectoryChangesW on Windows.
//
// It is a reduced copy of the drivers of oracle/golden_vfs.go (vtState) and
// oracle/golden_hostfs.go (hostfsState): enough VFS and inotify to run the
// last script of hostfsScripts, the only one that covers the host watcher,
// over a tree that every host can build. The output formats are those of the
// two drivers. A host file that hostcreate creates is written under a
// reserved name and renamed into place, so an event-driven backend never
// scans it half written; tests/Gvx.Tests/HostfsTestState.cs does the same.
// tests/Gvx.Tests/HostfsWatchHostTests.cs replays the script on the same
// machine.

package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/refs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/uniqueid"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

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

type vtNoFD struct{}

type vtState struct {
	vfs    *vfs.VirtualFilesystem
	creds  *auth.Credentials
	nss    []*vfs.MountNamespace
	roots  []vfs.VirtualDentry
	cur    int
	cwd    vfs.VirtualDentry
	fds    map[string]*vfs.FileDescription
	uid    uint64
	cookie uint32
	limits *limits.LimitSet
	ctx    context.Context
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

var vtOpenFlags = map[string]uint32{
	"rdonly": linux.O_RDONLY, "wronly": linux.O_WRONLY, "rdwr": linux.O_RDWR, "creat": linux.O_CREAT, "excl": linux.O_EXCL,
	"trunc": linux.O_TRUNC, "directory": linux.O_DIRECTORY, "append": linux.O_APPEND,
}

func vtParseOpenFlags(s string) uint32 {
	var f uint32
	for _, n := range strings.Split(s, "|") {
		v, ok := vtOpenFlags[n]
		if !ok {
			panic("bad open flag " + n)
		}
		f |= v
	}
	return f
}

func (st *vtState) vtPop(p string, follow bool) *vfs.PathOperation {
	pop := &vfs.PathOperation{Root: st.roots[st.cur], Path: fspath.Parse(p), FollowFinalSymlink: follow}
	if pop.Path.Absolute {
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
	st.creds = auth.NewRootCredentials(ns)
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
	st.roots = []vfs.VirtualDentry{mntns.Root(st.ctx)}
	st.cur = 0
	st.cwd = st.roots[0]
}

func (fs *vtFilesystem) statOf(vd vfs.VirtualDentry) (linux.Statx, error) {
	var stat linux.Statx
	fs.mu.Lock()
	vd.Dentry().Impl().(*vtDentry).inode.statTo(&stat)
	fs.mu.Unlock()
	return stat, nil
}

func (st *vtState) vdString(vd vfs.VirtualDentry) string {
	p, err := st.vfs.PathnameWithDeleted(st.ctx, st.roots[st.cur], vd)
	if err != nil {
		p = vtErr(err)
	}
	fs, ok := vd.Mount().Filesystem().Impl().(*vtFilesystem)
	if !ok {
		return fmt.Sprintf("mnt=%d anon path=%s", vd.Mount().ID, p)
	}
	stat, _ := fs.statOf(vd)
	return fmt.Sprintf("mnt=%d ino=%d path=%s", vd.Mount().ID, stat.Ino, p)
}

// run is the part of vtState.run that the script uses.
func (st *vtState) run(line string) string {
	f := strings.Fields(line)
	ctx := st.ctx
	creds := st.creds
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
	case "mkdir":
		return vtErr(st.vfs.MkdirAt(ctx, creds, st.vtPop(f[1], false), &vfs.MkdirOptions{Mode: linux.FileMode(vtOct(f[2]))}))
	case "unlink":
		return vtErr(st.vfs.UnlinkAt(ctx, creds, st.vtPop(f[1], false)))
	case "rename":
		return vtErr(st.vfs.RenameAt(ctx, creds, st.vtPop(f[1], false), st.vtPop(f[2], false), &vfs.RenameOptions{}))
	case "chmod":
		return vtErr(st.vfs.SetStatAt(ctx, creds, st.vtPop(f[1], true), &vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: uint16(vtOct(f[2]))}}))
	case "open":
		flags := vtParseOpenFlags(f[3])
		pop := st.vtPop(f[2], true)
		nfd, err := st.vfs.OpenAt(ctx, creds, pop, &vfs.OpenOptions{Flags: flags, Mode: linux.FileMode(vtOct(f[4]))})
		if err != nil {
			return fmt.Sprintf("%s follow=%t", vtErr(err), pop.FollowFinalSymlink)
		}
		st.fds[f[1]] = nfd
		return fmt.Sprintf("ok created=%t r=%t w=%t flags=%x %s", nfd.IsCreated(), nfd.IsReadable(), nfd.IsWritable(), nfd.StatusFlags(), st.vdString(nfd.VirtualDentry()))
	case "close":
		fd(f[1]).DecRef(ctx)
		delete(st.fds, f[1])
		return "ok"
	case "write":
		n, err := fd(f[1]).Write(ctx, usermem.BytesIOSequence([]byte(f[2])), vfs.WriteOptions{})
		return fmt.Sprintf("%s n=%d", vtErr(err), n)
	case "inotify":
		var flags uint32
		if vtHas(f[2:], "nonblock") {
			flags |= linux.O_NONBLOCK
		}
		nfd, err := vfs.NewInotifyFD(ctx, st.vfs, flags)
		if err != nil {
			return vtErr(err)
		}
		st.fds[f[1]] = nfd
		return "ok " + st.vdString(nfd.VirtualDentry())
	case "iwatch":
		vd, err := st.vfs.GetDentryAt(ctx, creds, st.vtPop(f[2], true), &vfs.GetDentryOptions{})
		if err != nil {
			return vtErr(err)
		}
		defer vd.DecRef(ctx)
		wd := fd(f[1]).Impl().(*vfs.Inotify).AddWatch(vd.Dentry(), uint32(vtHex(f[3])))
		return fmt.Sprintf("ok wd=%d", wd)
	case "irm":
		return vtErr(fd(f[1]).Impl().(*vfs.Inotify).RmWatch(ctx, int32(vtInt(f[2]))))
	}
	panic("unknown command " + f[0])
}

type hostfsState struct {
	vt      *vtState
	base    string
	wss     []*Workspace
	cookies map[uint32]int
}

// porttree is the tree that every host can build: no special modes, no
// links, and no fixed times.
var porttree = []string{"a.txt=hello world\n", "sub/", "sub/b.txt=bee", "empty/"}

func (hs *hostfsState) host(rel string) string {
	return filepath.Join(hs.base, "ws", filepath.FromSlash(rel))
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

// hostgoldenPasses counts the completed passes of each poll backend. The
// rewritten pollBackend.run calls hostgoldenPollPass after each pass.
var hostgoldenPasses sync.Map // *pollBackend -> *atomic.Int64

func hostgoldenPollPass(b *pollBackend) {
	c, _ := hostgoldenPasses.LoadOrStore(b, new(atomic.Int64))
	c.(*atomic.Int64).Add(1)
}

func pollPassCount(b *pollBackend) int64 {
	if c, ok := hostgoldenPasses.Load(b); ok {
		return c.(*atomic.Int64).Load()
	}
	return 0
}

type pollMark struct {
	be     *pollBackend
	passes int64
}

// liveBackend returns the current watch backend of ws.
func liveBackend(ws *Workspace) watchBackend {
	ws.watch.mu.Lock()
	defer ws.watch.mu.Unlock()
	return ws.watch.backend
}

// pollPasses returns the poll backends of the open workspaces with their
// completed passes.
func (hs *hostfsState) pollPasses() []pollMark {
	var marks []pollMark
	for _, ws := range hs.wss {
		if be, ok := liveBackend(ws).(*pollBackend); ok {
			marks = append(marks, pollMark{be, pollPassCount(be)})
		}
	}
	return marks
}

// waitForPolls waits until each backend in marks completed two more passes,
// so one whole pass began after every earlier host change. A backend that
// stopped, or that a new one replaced, has no pass left.
func (hs *hostfsState) waitForPolls(marks []pollMark) {
	deadline := time.Now().Add(30 * time.Second)
	for _, m := range marks {
		for pollPassCount(m.be) < m.passes+2 && time.Now().Before(deadline) && hs.live(m.be) {
			time.Sleep(5 * time.Millisecond)
		}
	}
}

func (hs *hostfsState) live(be *pollBackend) bool {
	for _, ws := range hs.wss {
		if liveBackend(ws) == watchBackend(be) {
			return true
		}
	}
	return false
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
		r := st.run(line)
		st.vfs.MustRegisterFilesystemType("hostfs", FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true})
		return r
	case "porttree":
		base, err := os.MkdirTemp("", "hostfs-watch-")
		if err != nil {
			panic(err)
		}
		hs.base = base
		if err := os.Mkdir(filepath.Join(base, "ws"), 0o755); err != nil {
			panic(err)
		}
		for _, e := range porttree {
			if strings.HasSuffix(e, "/") {
				if err := os.Mkdir(hs.host(strings.TrimSuffix(e, "/")), 0o755); err != nil {
					panic(err)
				}
				continue
			}
			name, data, _ := strings.Cut(e, "=")
			if err := os.WriteFile(hs.host(name), []byte(data), 0o644); err != nil {
				panic(err)
			}
		}
		return "ok"
	case "hostmount":
		ws, err := OpenWorkspace(filepath.Join(hs.base, "ws"), false)
		if err != nil {
			return "error " + err.Error()
		}
		hs.wss = append(hs.wss, ws)
		opts := &vfs.MountOptions{}
		opts.GetFilesystemOptions.InternalData = InternalFilesystemOptions{Workspace: ws}
		_, err = st.vfs.MountAt(ctx, st.creds, "none", st.vtPop(f[1], true), "hostfs", opts)
		return vtErr(err)
	case "hevents":
		// The poll backend scans every 200 ms. Three intervals let every
		// pending scan run before the queue is read. A pass that a loaded
		// host stretches delays the next one by three times its length, so
		// the driver also waits until each poll backend completed two more
		// passes (tests/Gvx.Tests/HostfsTestState.cs does the same).
		polls := hs.pollPasses()
		time.Sleep(700 * time.Millisecond)
		hs.waitForPolls(polls)
		fd, ok := st.fds[f[1]]
		if !ok {
			return "nofd"
		}
		buf := make([]byte, 4096)
		n, err := fd.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
		if err != nil {
			return vtErr(err)
		}
		return hs.events(buf[:n])
	case "hostcreate":
		p := hs.host(f[1])
		if _, err := os.Lstat(p); err == nil {
			return vtErr(os.WriteFile(p, []byte(f[2]), 0o644))
		}
		tmp := filepath.Join(filepath.Dir(p), "~gvx~tmp.replay-create")
		if err := os.WriteFile(tmp, []byte(f[2]), 0o644); err != nil {
			return vtErr(err)
		}
		return vtErr(os.Rename(tmp, p))
	case "hostmv":
		return vtErr(os.Rename(hs.host(f[1]), hs.host(f[2])))
	case "hostrm":
		return vtErr(os.Remove(hs.host(f[1])))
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

// watchScript is the last script of hostfsScripts in oracle/golden_hostfs.go
// over porttree.
const watchScript = `newvfs
porttree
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
end`

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	hs := &hostfsState{vt: &vtState{}}
	for _, line := range strings.Split(watchScript, "\n") {
		fmt.Fprintf(w, "%s => %s\n", line, hs.run(line))
	}
	hs.close()
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
