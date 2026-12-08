package main

// Golden scripts for pkg/sentry/fsimpl/gofer. gcState adds gofer commands to
// the tmpfs interpreter (golden_tmpfs.go), which adds tmpfs commands to the
// vfs interpreter (golden_vfs.go). "gmount" mounts the real gofer client
// over a real lisafs connection to the memfs server fixture
// (lisafs_memfs_test.go), so every operation runs the Go client and server.
// Commands print results, attributes, and the client's dentry tree and
// cache, read through reflect and unsafe. "srv" commands change the server
// tree behind the client's back, to drive revalidation. The test runs every
// script several times and fails unless the runs agree. The C# replay
// lives in tests/Gvx.Tests/GoferClientTestState.cs.

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/lisafs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/gofer"
	"z.gfire.dev/gvx/pkg/sentry/socket/unix/transport"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/unet"
	"z.gfire.dev/gvx/runsc/config"
	fsgofer "z.gfire.dev/gvx/runsc/gofer/fs"
)

// gcState is the interpreter state.
type gcState struct {
	tf    *tmpfsState
	srvs  map[string]*memFS
	hosts map[string]*gcHostTree
	eps   map[string]*gcHostEP
	// hostMode normalizes host-dependent fields once a host tree is mounted.
	hostMode bool
}

// gcHostTree is a temporary host directory served by the real gofer
// server (runsc/gofer/fs).
type gcHostTree struct {
	root     string
	listener int
}

// gcHostEP is a host-bound endpoint for bind(2) through the gofer. Only
// Type and the BoundEndpoint and HostBoundEndpoint methods are called.
type gcHostEP struct {
	transport.Endpoint
	name string
	fail bool
	bsFD transport.BoundSocketFD
}

func (e *gcHostEP) Type() linux.SockType    { return linux.SOCK_STREAM }
func (e *gcHostEP) Passcred() bool          { return false }
func (e *gcHostEP) Release(context.Context) {}
func (e *gcHostEP) BidirectionalConnect(context.Context, transport.ConnectingEndpoint, func(transport.Receiver, transport.Sender)) *syserr.Error {
	return syserr.ErrConnectionRefused
}
func (e *gcHostEP) UnidirectionalConnect(context.Context) (transport.Sender, *syserr.Error) {
	return nil, syserr.ErrConnectionRefused
}
func (e *gcHostEP) SetBoundSocketFD(ctx context.Context, bsFD transport.BoundSocketFD) error {
	if e.fail {
		bsFD.Close(ctx)
		return linuxerr.EADDRINUSE
	}
	e.bsFD = bsFD
	return nil
}
func (e *gcHostEP) ResetBoundSocketFD(ctx context.Context) {
	if e.bsFD != nil {
		e.bsFD.Close(ctx)
		e.bsFD = nil
	}
}

func (gc *gcState) run(line string) string {
	res := gcErrnos(gc.run1(line))
	if gc.hostMode {
		res = gcHostNorm(res)
	}
	gc.tf.idle()
	return res
}

var (
	gcTimeRe    = regexp.MustCompile(`\b([amcb])=-?\d+`)
	gcBlkRe     = regexp.MustCompile(`blksize=\d+`)
	gcDirStatRe = regexp.MustCompile(`mode=(40\d+) nlink=\d+ (uid=\d+ gid=\d+) size=\d+ blocks=\d+`)
	gcDirTreeRe = regexp.MustCompile(`:(40\d+):\d+:\d+:`)
)

// gcHostNorm replaces host-dependent fields: times, block sizes, and the
// sizes and link counts of directories.
func gcHostNorm(res string) string {
	res = gcTimeRe.ReplaceAllString(res, "$1=T")
	res = gcBlkRe.ReplaceAllString(res, "blksize=B")
	res = gcDirStatRe.ReplaceAllString(res, "mode=$1 nlink=N $2 size=S blocks=K")
	return gcDirTreeRe.ReplaceAllString(res, ":$1:S:N:")
}

// gcHostBuild makes the host tree: hfile (8192 bytes of 'h', 0644), hdir
// (0755) with hdir/inner (0600), hfifo (0644), hlnk -> hfile, and hsock, a
// listening socket.
func gcHostBuild() *gcHostTree {
	root, err := os.MkdirTemp("", "gc")
	if err != nil {
		panic(err)
	}
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	must(os.Chmod(root, 0o755))
	must(os.WriteFile(filepath.Join(root, "hfile"), []byte(strings.Repeat("h", 8192)), 0o644))
	must(os.Chmod(filepath.Join(root, "hfile"), 0o644))
	must(os.Mkdir(filepath.Join(root, "hdir"), 0o755))
	must(os.Chmod(filepath.Join(root, "hdir"), 0o755))
	must(os.WriteFile(filepath.Join(root, "hdir", "inner"), []byte("inner"), 0o600))
	must(unix.Mkfifo(filepath.Join(root, "hfifo"), 0o644))
	must(os.Chmod(filepath.Join(root, "hfifo"), 0o644))
	must(os.Symlink("hfile", filepath.Join(root, "hlnk")))
	lfd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	must(err)
	must(unix.Bind(lfd, &unix.SockaddrUnix{Name: filepath.Join(root, "hsock")}))
	must(unix.Listen(lfd, 16))
	return &gcHostTree{root: root, listener: lfd}
}

func (gc *gcState) cleanupHosts() {
	for _, h := range gc.hosts {
		unix.Close(h.listener)
		os.RemoveAll(h.root)
	}
	gc.hosts = map[string]*gcHostTree{}
}

// gcErrnoMsgs lists host errno messages, longest first.
var gcErrnoMsgs = func() []unix.Errno {
	var es []unix.Errno
	for e := unix.Errno(1); e < 134; e++ {
		es = append(es, e)
	}
	sort.SliceStable(es, func(i, j int) bool { return len(es[i].Error()) > len(es[j].Error()) })
	return es
}()

// gcErrnos prints errors that the lisafs client returns as host errnos
// (unix.Errno, which vtErr prints by message) as errno numbers, as for
// linuxerr errors. The port has one errno type.
func gcErrnos(res string) string {
	if !strings.Contains(res, "error: ") {
		return res
	}
	for _, e := range gcErrnoMsgs {
		res = strings.ReplaceAll(res, "error: "+e.Error(), fmt.Sprintf("err=%d", int(e)))
	}
	return res
}

// gcField returns a settable view of an unexported field.
func gcField(v reflect.Value, name string) reflect.Value {
	f := v.FieldByName(name)
	if !f.IsValid() {
		panic("no field " + name)
	}
	return reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem()
}

func gcU32(v reflect.Value, name string) uint32 {
	return gcField(v, name).Addr().Interface().(*atomicbitops.Uint32).Load()
}

func gcU64(v reflect.Value, name string) uint64 {
	return gcField(v, name).Addr().Interface().(*atomicbitops.Uint64).Load()
}

func gcI32(v reflect.Value, name string) int32 {
	return gcField(v, name).Addr().Interface().(*atomicbitops.Int32).Load()
}

func gcI64(v reflect.Value, name string) int64 {
	return gcField(v, name).Addr().Interface().(*atomicbitops.Int64).Load()
}

// gcFS returns the gofer filesystem mounted at vd.
func gcFS(vd vfs.VirtualDentry) (reflect.Value, bool) {
	impl := reflect.ValueOf(vd.Mount().Filesystem().Impl())
	if impl.Type().String() != "*gofer.filesystem" {
		return reflect.Value{}, false
	}
	return impl.Elem(), true
}

// gcDentry describes one dentry: refs, inode number, mode, size, link
// count, and flags (c cached, d deleted, s synthetic, r read handle, w write
// handle, t cached symlink target, e endpoint).
func gcDentry(d reflect.Value) string {
	de := d.Elem()
	in := gcField(de, "inode").Elem()
	flags := ""
	if gcField(de, "cached").Bool() {
		flags += "c"
	}
	if gcU32(de, "deleted") != 0 {
		flags += "d"
	}
	impl := gcField(in, "impl")
	if impl.IsNil() {
		flags += "s"
	} else if impl.Elem().Type().String() == "*gofer.directfsInode" {
		// Directfs inodes keep their handles in host FDs; L marks a lisafs
		// control FD.
		di := impl.Elem().Elem()
		if gcI32(in, "readFD") >= 0 {
			flags += "r"
		}
		if gcI32(in, "writeFD") >= 0 {
			flags += "w"
		}
		if gcField(di, "controlFDLisa").Addr().Interface().(*lisafs.ClientFD).Ok() {
			flags += "L"
		}
	} else {
		li := impl.Elem().Elem()
		if gcField(li, "readFDLisa").Addr().Interface().(*lisafs.ClientFD).Ok() {
			flags += "r"
		}
		if gcField(li, "writeFDLisa").Addr().Interface().(*lisafs.ClientFD).Ok() {
			flags += "w"
		}
	}
	if gcField(in, "haveTarget").Bool() {
		flags += "t"
	}
	if !gcField(in, "endpoint").IsNil() {
		flags += "e"
	}
	if flags == "" {
		flags = "-"
	}
	return fmt.Sprintf("%d:%d:%o:%d:%d:%s", gcI64(de, "refs"), gcField(in, "ino").Uint(), gcU32(in, "mode"), gcU64(in, "size"), gcU32(in, "nlink"), flags)
}

// gcTree lists the dentry tree under d in name order: path=dentry, or
// path=neg for negative children.
func gcTree(d reflect.Value, path string, out *[]string) {
	*out = append(*out, path+"="+gcDentry(d))
	children := gcField(d.Elem(), "children")
	var names []string
	for _, k := range children.MapKeys() {
		names = append(names, k.String())
	}
	sort.Strings(names)
	for _, n := range names {
		c := children.MapIndex(reflect.ValueOf(n))
		p := path + "/" + n
		if path == "/" {
			p = "/" + n
		}
		if c.IsNil() {
			*out = append(*out, p+"=neg")
			continue
		}
		gcTree(c, p, out)
	}
}

// gcCache describes the dentry cache: its length, the names in LRU order
// from most recent, and the number of shared inodes.
func gcCache(fsv reflect.Value) string {
	cache := gcField(fsv, "dentryCache").Elem()
	var names []string
	list := gcField(cache, "dentries")
	for e := list.Addr().MethodByName("Front").Call(nil)[0]; !e.IsNil(); e = e.MethodByName("Next").Call(nil)[0] {
		d := gcField(e.Elem(), "d")
		names = append(names, gcField(d.Elem(), "name").String())
	}
	return fmt.Sprintf("len=%d lru=[%s] inodes=%d", gcField(cache, "dentriesLen").Uint(), strings.Join(names, ","), gcField(fsv, "inodeByKey").Len())
}

var gcFDRe = regexp.MustCompile(`([rw]fdno)=\d+`)

// gcMemPath returns the server inode at path and its parent.
func gcMemPath(fs *memFS, path string) (*memInode, *memInode, string) {
	parent := fs.root
	parts := strings.Split(path, "/")
	for _, p := range parts[:len(parts)-1] {
		parent = parent.children[p]
		if parent == nil {
			return nil, nil, ""
		}
	}
	name := parts[len(parts)-1]
	return parent.children[name], parent, name
}

func (gc *gcState) srv(f []string) string {
	fs := gc.srvs[f[1]]
	if fs == nil {
		return "nosrv"
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	switch f[2] {
	case "add":
		// srv <name> add <path> <mode> <data>
		fs.add(f[3], uint16(vtOct(f[4])), tmpfsValue(f[5]))
		return "ok"
	case "rm":
		i, parent, name := gcMemPath(fs, f[3])
		if i == nil {
			return "noent"
		}
		delete(parent.children, name)
		if i.isDir() {
			parent.nlink--
		}
		i.nlink--
		t := fs.tick()
		parent.mtime, parent.ctime = t, t
		return "ok"
	case "write":
		// srv <name> write <path> <data>
		i, _, _ := gcMemPath(fs, f[3])
		if i == nil {
			return "noent"
		}
		i.data = []byte(tmpfsValue(f[4]))
		i.mtime = fs.tick()
		return "ok"
	case "cat":
		i, _, _ := gcMemPath(fs, f[3])
		if i == nil {
			return "noent"
		}
		return fmt.Sprintf("ok len=%d data=%s mode=%o uid=%d gid=%d nlink=%d m=%d c=%d a=%d", len(i.data), tmpfsRuns(i.data), i.mode, i.uid, i.gid, i.nlink, i.mtime, i.ctime, i.atime)
	case "ls":
		i, _, _ := gcMemPath(fs, f[3])
		if f[3] == "." {
			i = fs.root
		}
		if i == nil {
			return "noent"
		}
		var names []string
		for n := range i.children {
			names = append(names, n)
		}
		sort.Strings(names)
		return "ok " + strings.Join(names, ",")
	}
	return "badsrv"
}

func (gc *gcState) run1(line string) string {
	f := strings.Fields(line)
	tf := gc.tf
	if f[0] == "newgc" {
		gc.cleanupHosts()
		gc.eps = map[string]*gcHostEP{}
		gc.hostMode = false
		tf.reset(uint64(vtInt(f[1])))
		tf.vt.vfs.MustRegisterFilesystemType(gofer.Name, &gofer.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
		gc.srvs = map[string]*memFS{}
		return "ok"
	}
	if f[0] == "srv" {
		return gc.srv(f)
	}
	st := tf.vt
	ctx := st.ctx
	getVD := func(p string) (vfs.VirtualDentry, error) {
		return st.vfs.GetDentryAt(ctx, st.creds, st.vtPop(p, true, nil), &vfs.GetDentryOptions{})
	}
	switch f[0] {
	case "gmount":
		// gmount <path> <server> <opts|-> [ro]: serves the memfs tree named
		// server (made on first use) and mounts the gofer client on it.
		fs := gc.srvs[f[2]]
		if fs == nil {
			fs = newMemServerFS()
			gc.srvs[f[2]] = fs
		}
		server := lisafs.NewServer()
		clientSock, serverSock, err := unet.SocketPair(false)
		if err != nil {
			panic(err)
		}
		conn, err := server.CreateConnection(serverSock, "/", lisafs.ConnectionOpts{}, &memConnImpl{fs: fs, maxSize: 1 << 20, supported: memAllMIDs()})
		if err != nil {
			panic(err)
		}
		server.StartConnection(conn)
		fd, err := clientSock.Release()
		if err != nil {
			panic(err)
		}
		data := fmt.Sprintf("trans=fd,rfdno=%d,wfdno=%d", fd, fd)
		if f[3] != "-" {
			data += "," + vtPathArg(f[3])
		}
		opts := &vfs.MountOptions{}
		opts.GetFilesystemOptions.Data = data
		if vtHas(f[4:], "ro") {
			opts.ReadOnly = true
		}
		// A failed mount may or may not own fd by now, so fd is left open.
		_, err = st.vfs.MountAt(ctx, st.creds, "none", st.vtPop(f[1], true, nil), gofer.Name, opts)
		return vtErr(err)
	case "hmount", "dmount":
		// hmount <path> <tree> <opts|->: serves the host tree named tree
		// (made on first use) with the real gofer server, and mounts the
		// gofer client on it with virtual inode numbers. dmount mounts it in
		// directfs mode: the server donates a host FD to the mount point and
		// the client makes host syscalls on it.
		directfs := f[0] == "dmount"
		h := gc.hosts[f[2]]
		if h == nil {
			h = gcHostBuild()
			gc.hosts[f[2]] = h
		}
		if fsgofer.ProcSelfFD() < 0 {
			if err := fsgofer.OpenProcSelfFD("/proc/self/fd"); err != nil {
				panic(err)
			}
		}
		server := lisafs.NewServer()
		clientSock, serverSock, err := unet.SocketPair(false)
		if err != nil {
			panic(err)
		}
		impl := fsgofer.NewConnectionImpl(&fsgofer.Config{
			HostUDS:  config.HostUDSAll,
			HostFifo: config.HostFifoOpen,
			RUID:     os.Getuid(),
			EUID:     os.Geteuid(),
			RGID:     os.Getgid(),
			EGID:     os.Getegid(),
			Groups:   []int{0},

			DonateMountPointFD: directfs,
		})
		conn, err := server.CreateConnection(serverSock, h.root, fsgofer.ConnectionOpts(false), impl)
		if err != nil {
			panic(err)
		}
		server.StartConnection(conn)
		fd, err := clientSock.Release()
		if err != nil {
			panic(err)
		}
		data := fmt.Sprintf("trans=fd,rfdno=%d,wfdno=%d,virtual_inode_numbers", fd, fd)
		if directfs {
			gofer.SetProcSelfFD(fsgofer.ProcSelfFD())
			data += ",directfs"
		}
		if f[3] != "-" {
			data += "," + vtPathArg(f[3])
		}
		opts := &vfs.MountOptions{}
		opts.GetFilesystemOptions.Data = data
		gc.hostMode = true
		_, err = st.vfs.MountAt(ctx, st.creds, "none", st.vtPop(f[1], true, nil), gofer.Name, opts)
		return vtErr(err)
	case "hcat":
		// hcat <tree> <path>: the host file's contents.
		b, err := os.ReadFile(filepath.Join(gc.hosts[f[1]].root, f[2]))
		if err != nil {
			return "error"
		}
		return fmt.Sprintf("ok len=%d data=%s", len(b), tmpfsRuns(b))
	case "hwrite":
		// hwrite <tree> <path> <off> <data>: writes the host file directly.
		hf, err := os.OpenFile(filepath.Join(gc.hosts[f[1]].root, f[2]), os.O_WRONLY, 0)
		if err != nil {
			return "error"
		}
		_, err = hf.WriteAt([]byte(f[4]), vtInt(f[3]))
		hf.Close()
		if err != nil {
			return "error"
		}
		return "ok"
	case "hrm":
		// hrm <tree> <path>: removes the host file or empty directory.
		if err := os.Remove(filepath.Join(gc.hosts[f[1]].root, f[2])); err != nil {
			return "error"
		}
		return "ok"
	case "hadd":
		// hadd <tree> <path> <data>: creates the host file (0644).
		p := filepath.Join(gc.hosts[f[1]].root, f[2])
		if err := os.WriteFile(p, []byte(f[3]), 0o644); err != nil {
			return "error"
		}
		if err := os.Chmod(p, 0o644); err != nil {
			return "error"
		}
		return "ok"
	case "sdirents":
		// sdirents <fd>: the dirents of fd sorted by name, as name:type:ino.
		// Host directories list entries in an order that depends on the
		// host filesystem.
		fd, ok := st.fds[f[1]]
		if !ok {
			return "nofd"
		}
		var ents []string
		err := fd.IterDirents(ctx, vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
			ents = append(ents, fmt.Sprintf("%s:%d:%d", d.Name, d.Type, d.Ino))
			return nil
		}))
		sort.Strings(ents)
		return fmt.Sprintf("%s %s", vtErr(err), strings.Join(ents, ","))
	case "hfifow":
		// hfifow <tree> <path> <data>: writes data to the host fifo, which
		// must have a reader.
		wfd, err := unix.Open(filepath.Join(gc.hosts[f[1]].root, f[2]), unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Sprintf("err=%d", int(err.(unix.Errno)))
		}
		n, err := unix.Write(wfd, []byte(f[3]))
		unix.Close(wfd)
		if err != nil {
			return fmt.Sprintf("err=%d", int(err.(unix.Errno)))
		}
		return fmt.Sprintf("ok n=%d", n)
	case "hbind":
		// hbind <path> <name> [fail]: mknod of a socket bound by a
		// host-bound endpoint, as unix bind(2) does.
		ep := &gcHostEP{name: f[2], fail: vtHas(f[3:], "fail")}
		gc.eps[f[2]] = ep
		err := st.vfs.MknodAt(ctx, st.creds, st.vtPop(f[1], false, nil), &vfs.MknodOptions{Mode: linux.S_IFSOCK | 0777, Endpoint: ep})
		return fmt.Sprintf("%s bound=%t", vtErr(err), ep.bsFD != nil)
	case "hep":
		// hep <name> listen <backlog> | accept | notify | close: the bound
		// socket FD of a host-bound endpoint.
		ep := gc.eps[f[1]]
		if ep == nil || ep.bsFD == nil {
			return "nobsfd"
		}
		switch f[2] {
		case "listen":
			return vtErr(ep.bsFD.Listen(ctx, int32(vtInt(f[3]))))
		case "accept":
			afd, err := ep.bsFD.Accept(ctx)
			if err == nil {
				unix.Close(afd)
			}
			return vtErr(err)
		case "notify":
			return fmt.Sprintf("ok %t", ep.bsFD.NotificationFD() >= 0)
		case "close":
			ep.ResetBoundSocketFD(ctx)
			return "ok"
		}
		return "badhep"
	case "gmopts":
		vd, err := getVD(f[1])
		if err != nil {
			return vtErr(err)
		}
		defer vd.DecRef(ctx)
		return "ok " + gcFDRe.ReplaceAllString(vd.Mount().Filesystem().Impl().MountOptions(), "$1=FD")
	case "gtree":
		// gtree <path>: the dentry tree of the gofer filesystem at path.
		vd, err := getVD(f[1])
		if err != nil {
			return vtErr(err)
		}
		fsv, ok := gcFS(vd)
		vd.DecRef(ctx)
		if !ok {
			return "notgofer"
		}
		var out []string
		gcTree(gcField(fsv, "root"), "/", &out)
		return "ok " + strings.Join(out, " ")
	case "gcache":
		vd, err := getVD(f[1])
		if err != nil {
			return vtErr(err)
		}
		fsv, ok := gcFS(vd)
		vd.DecRef(ctx)
		if !ok {
			return "notgofer"
		}
		return "ok " + gcCache(fsv)
	case "gsync":
		// gsync <path>: Sync of the filesystem at path.
		vd, err := getVD(f[1])
		if err != nil {
			return vtErr(err)
		}
		defer vd.DecRef(ctx)
		return vtErr(vd.Mount().Filesystem().Impl().Sync(ctx))
	case "fsync":
		fd, ok := st.fds[f[1]]
		if !ok {
			return "nofd"
		}
		return fmt.Sprintf("sync=%s data=%s", vtErr(fd.Sync(ctx)), vtErr(fd.SyncData(ctx)))
	case "fclose":
		fd, ok := st.fds[f[1]]
		if !ok {
			return "nofd"
		}
		err := fd.OnClose(ctx)
		fd.DecRef(ctx)
		delete(st.fds, f[1])
		return vtErr(err)
	case "fstatx":
		fd, ok := st.fds[f[1]]
		if !ok {
			return "nofd"
		}
		stat, err := fd.Stat(ctx, vfs.StatOptions{Mask: uint32(vtHex(f[2]))})
		if err != nil {
			return vtErr(err)
		}
		return "ok " + tmpfsStatString(stat)
	case "gbep":
		// gbep <path>: BoundEndpointAt, then a datagram connect.
		ep, err := st.vfs.BoundEndpointAt(ctx, st.creds, st.vtPop(f[1], true, nil), &vfs.BoundEndpointOptions{Addr: f[1]})
		if err != nil {
			return vtErr(err)
		}
		kind := "other"
		if _, ok := ep.(*tmpfsEP); ok {
			kind = "tmpfs"
		}
		if hep, ok := ep.(*gcHostEP); ok {
			kind = "host:" + hep.name
		}
		_, serr := ep.UnidirectionalConnect(ctx)
		cerr := "ok"
		if serr != nil {
			cerr = vtErr(serr.ToError())
		}
		if kind == "other" {
			ep.Release(ctx)
		}
		return fmt.Sprintf("ok %s connect=%s", kind, cerr)
	case "fready":
		fd, ok := st.fds[f[1]]
		if !ok {
			return "nofd"
		}
		return fmt.Sprintf("ok %x epollable=%t", fd.Readiness(0xffff), fd.Epollable())
	}
	return tf.run1(line)
}

// gcScripts runs every script and returns the transcript.
func gcScripts() string {
	var b strings.Builder
	gc := &gcState{tf: &tmpfsState{}, hosts: map[string]*gcHostTree{}}
	for _, script := range goferClientScripts {
		for _, line := range strings.Split(strings.TrimSpace(script), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if os.Getenv("VT_TRACE") != "" {
				fmt.Fprintln(os.Stderr, line)
			}
			res := gc.run(line)
			if os.Getenv("VT_TRACE") != "" {
				fmt.Fprintln(os.Stderr, "  =>", res)
			}
			fmt.Fprintf(&b, "%s => %s\n", line, res)
		}
	}
	gc.cleanupHosts()
	if gc.tf.mf != nil {
		gc.tf.mf.Destroy()
	}
	return b.String()
}

// TestGoldenGoferClient writes scripts.txt to GVX_GOLDEN_GOFERCLIENT.
func TestGoldenGoferClient(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_GOFERCLIENT")
	if dir == "" {
		t.Skip("GVX_GOLDEN_GOFERCLIENT not set")
	}
	if hostarch.PageSize != 4096 {
		t.Fatal("gofer client golden needs 4 KiB pages")
	}
	var outs []string
	for run := 0; run < 3; run++ {
		outs = append(outs, gcScripts())
		if outs[run] != outs[0] {
			t.Fatalf("gofer client scripts are not deterministic: run %d differs", run)
		}
	}
	if err := createText(filepath.Join(dir, "scripts.txt"), func(w *bufio.Writer) {
		w.WriteString(outs[0])
	}); err != nil {
		t.Fatal(err)
	}
}
