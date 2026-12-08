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

	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/lisafs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/gofer"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/unet"
)

// gcState is the interpreter state.
type gcState struct {
	tf   *tmpfsState
	srvs map[string]*memFS
}

func (gc *gcState) run(line string) string {
	res := gcErrnos(gc.run1(line))
	gc.tf.idle()
	return res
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
	gc := &gcState{tf: &tmpfsState{}}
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
