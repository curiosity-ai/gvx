package main

// Golden data for pkg/sentry/fsimpl/rpcfs. rpcState adds rpcfs commands to
// the vfs golden interpreter (golden_vfs.go): each rpcfs mount talks to a
// scripted in-memory peer (rpcMemTree) that records every Client call with
// its result, so the scripts pin the protocol between the sentry filesystem
// and its remote client as well as what the guest sees. The C# twin of the
// peer and the commands is tests/Gvx.Tests/RpcfsTestState.cs; keep them
// identical.
//
// Watch and Unwatch run partly on the filesystem's reconcile goroutine, so
// the call log leaves them out; rpcwatches prints the peer's watch set once
// it stops changing. The step runs the scripts twice and fails unless the
// runs agree.

import (
	"bufio"
	goContext "context"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/rpcfs"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func init() { registerGolden("rpcfs", goldenRpcfs) }

type rpcMemNode struct {
	mode                uint32
	uid, gid            uint32
	ino                 uint64
	data                []byte
	target              string
	kids                map[string]*rpcMemNode
	atime, mtime, ctime int64
}

func (n *rpcMemNode) isDir() bool { return n.mode&linux.S_IFMT == linux.S_IFDIR }

// rpcMemTree is the file tree of a scripted peer. Every client attached to
// it shares the tree and the log.
type rpcMemTree struct {
	mu         sync.Mutex
	root       *rpcMemNode
	ino        uint64
	clock      int64
	log        []string
	watches    map[string]bool
	watchErr   int
	fails      map[string]int
	shortRead  int64
	shortWrite int64
	notify     func(rpcfs.NotifyEvent)
}

func newRPCMemTree(single bool) *rpcMemTree {
	t := &rpcMemTree{ino: 100, clock: 1700000000000000000, watches: map[string]bool{}, fails: map[string]int{}}
	if single {
		t.root = t.newNode(linux.S_IFREG | 0o640)
		t.root.data = []byte("single file\n")
	} else {
		t.root = t.newNode(linux.S_IFDIR | 0o755)
	}
	return t
}

func (t *rpcMemTree) newNode(mode uint32) *rpcMemNode {
	t.ino++
	t.clock += 1000
	n := &rpcMemNode{mode: mode, ino: t.ino, atime: t.clock, mtime: t.clock, ctime: t.clock}
	if mode&linux.S_IFMT == linux.S_IFDIR {
		n.kids = map[string]*rpcMemNode{}
	}
	return n
}

func (t *rpcMemTree) touch(n *rpcMemNode) {
	t.clock += 1000
	n.mtime = t.clock
	n.ctime = t.clock
}

func rpcErrno(n int) error {
	if n == 0 {
		return nil
	}
	return linuxerr.ErrorFromUnix(unix.Errno(n))
}

func rpcSplit(rel string) []string {
	if rel == "." || rel == "" {
		return nil
	}
	return strings.Split(rel, "/")
}

func (t *rpcMemTree) walk(rel string) (*rpcMemNode, error) {
	n := t.root
	for _, c := range rpcSplit(rel) {
		if !n.isDir() {
			return nil, linuxerr.ENOTDIR
		}
		k, ok := n.kids[c]
		if !ok {
			return nil, linuxerr.ENOENT
		}
		n = k
	}
	return n, nil
}

// parentOf returns the directory that holds rel and the last component.
func (t *rpcMemTree) parentOf(rel string) (*rpcMemNode, string, error) {
	parts := rpcSplit(rel)
	if len(parts) == 0 {
		return nil, "", linuxerr.EBUSY
	}
	dir, err := t.walk(strings.Join(parts[:len(parts)-1], "/"))
	if err != nil {
		return nil, "", err
	}
	if !dir.isDir() {
		return nil, "", linuxerr.ENOTDIR
	}
	return dir, parts[len(parts)-1], nil
}

// entry describes n. Names starting with "z" report no inode number and no
// link count, so rpcfs synthesizes them; names starting with "e" carry the
// symlink target, so rpcfs needs no readlink call.
func rpcEntry(name string, n *rpcMemNode) rpcfs.Entry {
	e := rpcfs.Entry{
		Name: name, Ino: n.ino, Mode: n.mode, Size: int64(len(n.data)), UID: n.uid, GID: n.gid,
		AtimeNS: n.atime, MtimeNS: n.mtime, CtimeNS: n.ctime, Nlink: 1,
	}
	switch n.mode & linux.S_IFMT {
	case linux.S_IFDIR:
		e.Size = 4096
		e.Nlink = 2
	case linux.S_IFLNK:
		e.Size = int64(len(n.target))
		if strings.HasPrefix(name, "e") {
			e.LinkTarget = n.target
		}
	}
	if strings.HasPrefix(name, "z") {
		e.Ino = 0
		e.Nlink = 0
	}
	return e
}

func rpcBase(rel string) string {
	parts := rpcSplit(rel)
	if len(parts) == 0 {
		return ""
	}
	return parts[len(parts)-1]
}

// begin logs the call and returns the scripted failure for op, if any.
func (t *rpcMemTree) begin(op string) error {
	if e, ok := t.fails[op]; ok {
		delete(t.fails, op)
		return rpcErrno(e)
	}
	return nil
}

func (t *rpcMemTree) record(call string, err error) {
	t.log = append(t.log, call+" = "+vtErr(err))
}

type rpcMemClient struct {
	t      *rpcMemTree
	name   string
	closed bool
}

func (c *rpcMemClient) Stat(_ goContext.Context, rel string) (e rpcfs.Entry, err error) {
	t := c.t
	t.mu.Lock()
	defer t.mu.Unlock()
	defer func() {
		r := vtErr(err)
		if err == nil {
			r = fmt.Sprintf("ok ino=%d mode=%o size=%d link=%q", e.Ino, e.Mode, e.Size, e.LinkTarget)
		}
		t.log = append(t.log, "stat "+rel+" = "+r)
	}()
	if err = t.begin("stat"); err != nil {
		return
	}
	n, err := t.walk(rel)
	if err != nil {
		return
	}
	return rpcEntry(rpcBase(rel), n), nil
}

func (c *rpcMemClient) Readdir(_ goContext.Context, rel string) (out []rpcfs.Entry, err error) {
	t := c.t
	t.mu.Lock()
	defer t.mu.Unlock()
	defer func() {
		r := vtErr(err)
		if err == nil {
			r = fmt.Sprintf("ok %d", len(out))
		}
		t.log = append(t.log, "readdir "+rel+" = "+r)
	}()
	if err = t.begin("readdir"); err != nil {
		return
	}
	n, err := t.walk(rel)
	if err != nil {
		return
	}
	if !n.isDir() {
		return nil, linuxerr.ENOTDIR
	}
	names := make([]string, 0, len(n.kids))
	for k := range n.kids {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		out = append(out, rpcEntry(k, n.kids[k]))
	}
	return out, nil
}

func (c *rpcMemClient) Read(_ goContext.Context, rel string, offset, length int64) (data []byte, err error) {
	t := c.t
	t.mu.Lock()
	defer t.mu.Unlock()
	defer func() {
		t.log = append(t.log, fmt.Sprintf("read %s %d %d = %s n=%d", rel, offset, length, vtErr(err), len(data)))
	}()
	if err = t.begin("read"); err != nil {
		return
	}
	n, err := t.walk(rel)
	if err != nil {
		return
	}
	if n.isDir() {
		return nil, linuxerr.EISDIR
	}
	if offset >= int64(len(n.data)) {
		return nil, io.EOF
	}
	end := min(offset+length, int64(len(n.data)))
	if t.shortRead > 0 {
		end = min(end, offset+t.shortRead)
		t.shortRead = 0
	}
	return append([]byte(nil), n.data[offset:end]...), nil
}

func (c *rpcMemClient) Write(_ goContext.Context, rel string, offset int64, data []byte) (written int64, err error) {
	t := c.t
	t.mu.Lock()
	defer t.mu.Unlock()
	defer func() {
		t.log = append(t.log, fmt.Sprintf("write %s %d %q = %s n=%d", rel, offset, data, vtErr(err), written))
	}()
	if err = t.begin("write"); err != nil {
		return
	}
	n, err := t.walk(rel)
	if err != nil {
		return
	}
	if n.isDir() {
		return 0, linuxerr.EISDIR
	}
	w := int64(len(data))
	if t.shortWrite > 0 {
		w = min(w, t.shortWrite)
		t.shortWrite = 0
	}
	if end := offset + w; end > int64(len(n.data)) {
		n.data = append(n.data, make([]byte, end-int64(len(n.data)))...)
	}
	copy(n.data[offset:], data[:w])
	t.touch(n)
	return w, nil
}

func (c *rpcMemClient) Create(_ goContext.Context, rel string, mode, flags uint32) (e rpcfs.Entry, err error) {
	t := c.t
	t.mu.Lock()
	defer t.mu.Unlock()
	defer func() {
		r := vtErr(err)
		if err == nil {
			r = fmt.Sprintf("ok ino=%d mode=%o", e.Ino, e.Mode)
		}
		t.log = append(t.log, fmt.Sprintf("create %s %o %#x = %s", rel, mode, flags, r))
	}()
	if err = t.begin("create"); err != nil {
		return
	}
	dir, name, err := t.parentOf(rel)
	if err != nil {
		return
	}
	if n, ok := dir.kids[name]; ok {
		if flags&linux.O_EXCL != 0 {
			return rpcfs.Entry{}, linuxerr.EEXIST
		}
		if n.isDir() {
			return rpcfs.Entry{}, linuxerr.EISDIR
		}
		return rpcEntry(name, n), nil
	}
	n := t.newNode(linux.S_IFREG | mode&0o7777)
	dir.kids[name] = n
	t.touch(dir)
	e = rpcEntry(name, n)
	// Names starting with "m" answer without a file type, as some peers do.
	if strings.HasPrefix(name, "m") {
		e.Mode = 0
	}
	return e, nil
}

func (c *rpcMemClient) Mkdir(_ goContext.Context, rel string, mode uint32) (err error) {
	t := c.t
	t.mu.Lock()
	defer t.mu.Unlock()
	defer func() { t.record(fmt.Sprintf("mkdir %s %o", rel, mode), err) }()
	if err = t.begin("mkdir"); err != nil {
		return
	}
	dir, name, err := t.parentOf(rel)
	if err != nil {
		return
	}
	if _, ok := dir.kids[name]; ok {
		return linuxerr.EEXIST
	}
	dir.kids[name] = t.newNode(linux.S_IFDIR | mode&0o7777)
	t.touch(dir)
	return nil
}

func (c *rpcMemClient) Unlink(_ goContext.Context, rel string) (err error) {
	t := c.t
	t.mu.Lock()
	defer t.mu.Unlock()
	defer func() { t.record("unlink "+rel, err) }()
	if err = t.begin("unlink"); err != nil {
		return
	}
	dir, name, err := t.parentOf(rel)
	if err != nil {
		return
	}
	n, ok := dir.kids[name]
	if !ok {
		return linuxerr.ENOENT
	}
	if n.isDir() {
		return linuxerr.EISDIR
	}
	delete(dir.kids, name)
	t.touch(dir)
	return nil
}

func (c *rpcMemClient) Rmdir(_ goContext.Context, rel string) (err error) {
	t := c.t
	t.mu.Lock()
	defer t.mu.Unlock()
	defer func() { t.record("rmdir "+rel, err) }()
	if err = t.begin("rmdir"); err != nil {
		return
	}
	dir, name, err := t.parentOf(rel)
	if err != nil {
		return
	}
	n, ok := dir.kids[name]
	if !ok {
		return linuxerr.ENOENT
	}
	if !n.isDir() {
		return linuxerr.ENOTDIR
	}
	if len(n.kids) != 0 {
		return linuxerr.ENOTEMPTY
	}
	delete(dir.kids, name)
	t.touch(dir)
	return nil
}

func (c *rpcMemClient) Rename(_ goContext.Context, oldRel, newRel string) (err error) {
	t := c.t
	t.mu.Lock()
	defer t.mu.Unlock()
	defer func() { t.record("rename "+oldRel+" "+newRel, err) }()
	if err = t.begin("rename"); err != nil {
		return
	}
	odir, oname, err := t.parentOf(oldRel)
	if err != nil {
		return
	}
	n, ok := odir.kids[oname]
	if !ok {
		return linuxerr.ENOENT
	}
	ndir, nname, err := t.parentOf(newRel)
	if err != nil {
		return
	}
	if old, ok := ndir.kids[nname]; ok {
		switch {
		case old.isDir() && !n.isDir():
			return linuxerr.EISDIR
		case !old.isDir() && n.isDir():
			return linuxerr.ENOTDIR
		case old.isDir() && len(old.kids) != 0:
			return linuxerr.ENOTEMPTY
		}
	}
	delete(odir.kids, oname)
	ndir.kids[nname] = n
	t.touch(odir)
	t.touch(ndir)
	return nil
}

func (c *rpcMemClient) Truncate(_ goContext.Context, rel string, size int64) (err error) {
	t := c.t
	t.mu.Lock()
	defer t.mu.Unlock()
	defer func() { t.record(fmt.Sprintf("truncate %s %d", rel, size), err) }()
	if err = t.begin("truncate"); err != nil {
		return
	}
	n, err := t.walk(rel)
	if err != nil {
		return
	}
	if n.isDir() {
		return linuxerr.EISDIR
	}
	if size < int64(len(n.data)) {
		n.data = n.data[:size]
	} else {
		n.data = append(n.data, make([]byte, size-int64(len(n.data)))...)
	}
	t.touch(n)
	return nil
}

func (c *rpcMemClient) Chmod(_ goContext.Context, rel string, mode uint32) (err error) {
	t := c.t
	t.mu.Lock()
	defer t.mu.Unlock()
	defer func() { t.record(fmt.Sprintf("chmod %s %o", rel, mode), err) }()
	if err = t.begin("chmod"); err != nil {
		return
	}
	n, err := t.walk(rel)
	if err != nil {
		return
	}
	n.mode = n.mode&linux.S_IFMT | mode&0o7777
	t.clock += 1000
	n.ctime = t.clock
	return nil
}

func (c *rpcMemClient) Utimens(_ goContext.Context, rel string, atimeNS, mtimeNS int64, setAtime, setMtime bool) (err error) {
	t := c.t
	t.mu.Lock()
	defer t.mu.Unlock()
	defer func() {
		t.record(fmt.Sprintf("utimens %s %d %d %t %t", rel, atimeNS, mtimeNS, setAtime, setMtime), err)
	}()
	if err = t.begin("utimens"); err != nil {
		return
	}
	n, err := t.walk(rel)
	if err != nil {
		return
	}
	if setAtime {
		n.atime = atimeNS
	}
	if setMtime {
		n.mtime = mtimeNS
	}
	return nil
}

func (c *rpcMemClient) Readlink(_ goContext.Context, rel string) (target string, err error) {
	t := c.t
	t.mu.Lock()
	defer t.mu.Unlock()
	defer func() {
		r := vtErr(err)
		if err == nil {
			r = "ok " + target
		}
		t.log = append(t.log, "readlink "+rel+" = "+r)
	}()
	if err = t.begin("readlink"); err != nil {
		return
	}
	n, err := t.walk(rel)
	if err != nil {
		return
	}
	if n.mode&linux.S_IFMT != linux.S_IFLNK {
		return "", linuxerr.EINVAL
	}
	return n.target, nil
}

func (c *rpcMemClient) Symlink(_ goContext.Context, target, linkRel string) (err error) {
	t := c.t
	t.mu.Lock()
	defer t.mu.Unlock()
	defer func() { t.record("symlink "+target+" "+linkRel, err) }()
	if err = t.begin("symlink"); err != nil {
		return
	}
	dir, name, err := t.parentOf(linkRel)
	if err != nil {
		return
	}
	if _, ok := dir.kids[name]; ok {
		return linuxerr.EEXIST
	}
	n := t.newNode(linux.S_IFLNK | 0o777)
	n.target = target
	dir.kids[name] = n
	t.touch(dir)
	return nil
}

func (c *rpcMemClient) Close() error {
	t := c.t
	t.mu.Lock()
	defer t.mu.Unlock()
	t.log = append(t.log, "close "+c.name)
	c.closed = true
	return nil
}

// rpcMemFull adds the optional ChunkSizer and WatchClient interfaces.
type rpcMemFull struct {
	*rpcMemClient
	chunk int64
}

func (c *rpcMemFull) MaxChunkBytes() int64 { return c.chunk }

func (c *rpcMemFull) Watch(_ goContext.Context, rel string) error {
	t := c.t
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.watchErr != 0 {
		return rpcErrno(t.watchErr)
	}
	if _, err := t.walk(rel); err != nil {
		return err
	}
	t.watches[rel] = true
	return nil
}

func (c *rpcMemFull) Unwatch(_ goContext.Context, rel string) error {
	t := c.t
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.watches, rel)
	return nil
}

func (c *rpcMemFull) SetNotifyHandler(fn func(rpcfs.NotifyEvent)) {
	t := c.t
	t.mu.Lock()
	defer t.mu.Unlock()
	t.notify = fn
	state := "set"
	if fn == nil {
		state = "nil"
	}
	t.log = append(t.log, "notifyhandler "+c.name+" "+state)
}

type rpcMount struct {
	tree   *rpcMemTree
	handle *rpcfs.Handle
	fs     *vfs.Filesystem
	n      int
}

type rpcState struct {
	vt     *vtState
	mounts map[string]*rpcMount
}

// newClient makes a client of tree for toks: "plain" gives only the Client
// interface, "chunk=N" sets MaxChunkBytes.
func (s *rpcState) newClient(m *rpcMount, name string, toks []string) rpcfs.Client {
	m.n++
	c := &rpcMemClient{t: m.tree, name: fmt.Sprintf("%s#%d", name, m.n)}
	if vtHas(toks, "plain") {
		return c
	}
	full := &rpcMemFull{rpcMemClient: c}
	for _, t := range toks {
		if v, ok := strings.CutPrefix(t, "chunk="); ok {
			full.chunk = vtInt(v)
		}
	}
	return full
}

func rpcTok(toks []string, key string) string {
	for _, t := range toks {
		if v, ok := strings.CutPrefix(t, key+"="); ok {
			return v
		}
	}
	return ""
}

func (s *rpcState) run(line string) string {
	f := strings.Fields(line)
	switch f[0] {
	case "newvfs":
		s.mounts = map[string]*rpcMount{}
		return s.vt.run(line)
	case "rpcmount":
		// rpcmount <path> <name> [ro] [single] [plain] [chunk=N] [label=L]
		st := s.vt
		single := vtHas(f[3:], "single")
		m := &rpcMount{tree: newRPCMemTree(single)}
		client := s.newClient(m, f[2], f[3:])
		fs, root, err := rpcfs.NewFilesystemWithOptions(st.ctx, st.vfs, client, rpcfs.Options{
			Target: f[1], Label: rpcTok(f[3:], "label"), ReadOnly: vtHas(f[3:], "ro"), SingleFile: single,
		})
		if err != nil {
			return vtErr(err)
		}
		m.handle, _ = rpcfs.HandleOf(fs)
		m.fs = fs
		s.mounts[f[2]] = m
		mnt := st.vfs.NewDisconnectedMount(fs, root, &vfs.MountOptions{ReadOnly: vtHas(f[3:], "ro")})
		fs.DecRef(st.ctx)
		root.DecRef(st.ctx)
		pop := st.vtPop(f[1], true, nil)
		err = st.vfs.ConnectMountAt(st.ctx, st.creds, mnt, pop)
		mnt.DecRef(st.ctx)
		return vtErr(err)
	case "rpclog":
		m := s.mounts[f[1]]
		m.tree.mu.Lock()
		l := m.tree.log
		m.tree.log = nil
		m.tree.mu.Unlock()
		if len(l) == 0 {
			return "ok -"
		}
		return "ok " + strings.Join(l, "; ")
	case "rpcfail":
		m := s.mounts[f[1]]
		m.tree.mu.Lock()
		m.tree.fails[f[2]] = int(vtInt(f[3]))
		m.tree.mu.Unlock()
		return "ok"
	case "rpcshort":
		m := s.mounts[f[1]]
		m.tree.mu.Lock()
		if f[2] == "read" {
			m.tree.shortRead = vtInt(f[3])
		} else {
			m.tree.shortWrite = vtInt(f[3])
		}
		m.tree.mu.Unlock()
		return "ok"
	case "rpchost":
		return s.host(s.mounts[f[1]].tree, f[2:])
	case "rpcnotify":
		// rpcnotify <name> <path> <name|-> <mask> <cookie>
		m := s.mounts[f[1]]
		m.tree.mu.Lock()
		fn := m.tree.notify
		m.tree.mu.Unlock()
		if fn == nil {
			return "nohandler"
		}
		name := f[3]
		if name == "-" {
			name = ""
		}
		fn(rpcfs.NotifyEvent{Path: f[2], Name: name, Mask: uint32(vtHex(f[4])), Cookie: uint32(vtInt(f[5]))})
		return "ok"
	case "rpcwatches":
		m := s.mounts[f[1]]
		snap := func() string {
			m.tree.mu.Lock()
			defer m.tree.mu.Unlock()
			var w []string
			for k := range m.tree.watches {
				w = append(w, k)
			}
			sort.Strings(w)
			return strings.Join(w, ",")
		}
		last, same := snap(), 0
		for i := 0; i < 500 && same < 10; i++ {
			time.Sleep(2 * time.Millisecond)
			if cur := snap(); cur == last {
				same++
			} else {
				last, same = cur, 0
			}
		}
		if last == "" {
			last = "-"
		}
		return "ok " + last
	case "rpcwatchfail":
		m := s.mounts[f[1]]
		m.tree.mu.Lock()
		m.tree.watchErr = int(vtInt(f[2]))
		m.tree.mu.Unlock()
		return "ok"
	case "rpcadmit":
		st := s.vt
		vd, err := st.vfs.GetDentryAt(st.ctx, st.creds, st.vtPop(f[1], true, nil), &vfs.GetDentryOptions{})
		if err != nil {
			return vtErr(err)
		}
		defer vd.DecRef(st.ctx)
		a, ok := vd.Dentry().Impl().(interface{ AdmitInotifyWatch() error })
		if !ok {
			return "noadmit"
		}
		return vtErr(a.AdmitInotifyWatch())
	case "rpcdetach":
		s.mounts[f[1]].handle.DetachClient()
		return "ok"
	case "rpcattach":
		// rpcattach <name> [ro] [plain] [chunk=N] [label=L] [nil]
		m := s.mounts[f[1]]
		var client rpcfs.Client
		if !vtHas(f[2:], "nil") {
			client = s.newClient(m, f[1], f[2:])
		}
		return vtErr(m.handle.AttachClient(client, vtHas(f[2:], "ro"), rpcTok(f[2:], "label")))
	case "rpcquiesce":
		s.mounts[f[1]].handle.QuiesceForSave()
		return "ok"
	case "rpcresume":
		return vtErr(s.mounts[f[1]].handle.ResumeAfterSave())
	case "rpcmarkun":
		s.mounts[f[1]].handle.MarkUnmounted()
		return "ok"
	case "rpchandle":
		h := s.mounts[f[1]].handle
		return fmt.Sprintf("ok target=%q label=%q ro=%t backing_ro=%t single=%t detached=%t source=%s",
			h.Target(), h.Label(), h.ReadOnly(), h.BackingReadOnly(), h.SingleFile(), h.Detached(), s.mounts[f[1]].fs.Impl().(vfs.MountSourceProvider).MountSource())
	case "rpccomplete":
		// rpccomplete <name> none|empty|client [ro] [single] [plain] [label=L] [target=T] [dup]
		m := s.mounts[f[1]]
		ctx := s.vt.ctx
		restored := 0
		if f[2] != "none" {
			cfg := &rpcfs.RestoreConfig{
				Clients:    map[string]rpcfs.RestoreClient{},
				OnRestored: func(*rpcfs.Handle) { restored++ },
			}
			if f[2] == "client" {
				target := rpcTok(f[3:], "target")
				if target == "" {
					target = m.handle.Target()
				}
				cfg.Clients[target] = rpcfs.RestoreClient{
					Client: s.newClient(m, f[1], f[3:]), Label: rpcTok(f[3:], "label"),
					ReadOnly: vtHas(f[3:], "ro"), SingleFile: vtHas(f[3:], "single"),
				}
			}
			ctx = rpcfs.WithRestoreConfig(ctx, cfg)
			if vtHas(f[3:], "dup") {
				_ = m.fs.Impl().(vfs.FilesystemImplSaveRestoreExtension).CompleteRestore(ctx, vfs.CompleteRestoreOptions{})
			}
		}
		err := m.fs.Impl().(vfs.FilesystemImplSaveRestoreExtension).CompleteRestore(ctx, vfs.CompleteRestoreOptions{})
		return fmt.Sprintf("%s restored=%d", vtErr(err), restored)
	case "rpcstat":
		st := s.vt
		stat, err := st.vfs.StatAt(st.ctx, st.creds, st.vtPop(f[1], true, f[2:]), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
		if err != nil {
			return vtErr(err)
		}
		return fmt.Sprintf("ok %s blocks=%d blksize=%d atime=%d.%d mtime=%d.%d ctime=%d.%d", vtStatString(stat), stat.Blocks, stat.Blksize,
			stat.Atime.Sec, stat.Atime.Nsec, stat.Mtime.Sec, stat.Mtime.Nsec, stat.Ctime.Sec, stat.Ctime.Nsec)
	case "rpcfstat":
		st := s.vt
		fd, ok := st.fds[f[1]]
		if !ok {
			return "nofd"
		}
		stat, err := fd.Stat(st.ctx, vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
		if err != nil {
			return vtErr(err)
		}
		return fmt.Sprintf("ok %s blocks=%d", vtStatString(stat), stat.Blocks)
	case "rpcstatfs":
		st := s.vt
		sf, err := st.vfs.StatFSAt(st.ctx, st.creds, st.vtPop(f[1], true, nil))
		if err != nil {
			return vtErr(err)
		}
		return fmt.Sprintf("ok type=%x bsize=%d frsize=%d blocks=%d bfree=%d bavail=%d namelen=%d", sf.Type, sf.BlockSize, sf.FragmentSize, sf.Blocks, sf.BlocksFree, sf.BlocksAvailable, sf.NameLength)
	case "rpcutimes":
		// rpcutimes <path> <atime|-> <mtime|->
		st := s.vt
		var stat linux.Statx
		if f[2] != "-" {
			stat.Mask |= linux.STATX_ATIME
			stat.Atime = linux.NsecToStatxTimestamp(vtInt(f[2]))
		}
		if f[3] != "-" {
			stat.Mask |= linux.STATX_MTIME
			stat.Mtime = linux.NsecToStatxTimestamp(vtInt(f[3]))
		}
		return vtErr(st.vfs.SetStatAt(st.ctx, st.creds, st.vtPop(f[1], true, f[4:]), &vfs.SetStatOptions{Stat: stat}))
	case "rpctrunc":
		st := s.vt
		return vtErr(st.vfs.SetStatAt(st.ctx, st.creds, st.vtPop(f[1], true, f[3:]), &vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: uint64(vtInt(f[2]))}}))
	case "rpcftrunc":
		st := s.vt
		fd, ok := st.fds[f[1]]
		if !ok {
			return "nofd"
		}
		return vtErr(fd.SetStat(st.ctx, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: uint64(vtInt(f[2]))}}))
	case "rpcpath":
		// rpcpath <path>: the path of the dentry as the guest sees it.
		st := s.vt
		vd, err := st.vfs.GetDentryAt(st.ctx, st.creds, st.vtPop(f[1], true, nil), &vfs.GetDentryOptions{})
		if err != nil {
			return vtErr(err)
		}
		defer vd.DecRef(st.ctx)
		p, err := st.vfs.PathnameWithDeleted(st.ctx, st.roots[st.cur], vd)
		return fmt.Sprintf("%s %s", vtErr(err), p)
	case "rpcmkfile":
		// rpcmkfile <path>: an empty regular file in the vtfs root, as a mount point.
		st := s.vt
		fd, err := st.vfs.OpenAt(st.ctx, st.creds, &vfs.PathOperation{Root: st.roots[st.cur], Start: st.roots[st.cur], Path: fspath.Parse(f[1])}, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_WRONLY, Mode: 0o644})
		if err != nil {
			return vtErr(err)
		}
		fd.DecRef(st.ctx)
		return "ok"
	}
	return s.vt.run(line)
}

// host changes the peer's tree behind the filesystem's back.
func (s *rpcState) host(t *rpcMemTree, f []string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch f[0] {
	case "write":
		n, err := t.walk(f[1])
		if err == linuxerr.ENOENT {
			dir, name, perr := t.parentOf(f[1])
			if perr != nil {
				return vtErr(perr)
			}
			n = t.newNode(linux.S_IFREG | 0o644)
			dir.kids[name] = n
		} else if err != nil {
			return vtErr(err)
		}
		n.data = []byte(strings.Join(f[2:], " "))
		t.touch(n)
		return "ok"
	case "mkdir", "symlink":
		dir, name, err := t.parentOf(f[1])
		if err != nil {
			return vtErr(err)
		}
		if f[0] == "mkdir" {
			dir.kids[name] = t.newNode(linux.S_IFDIR | 0o755)
		} else {
			n := t.newNode(linux.S_IFLNK | 0o777)
			n.target = f[2]
			dir.kids[name] = n
		}
		return "ok"
	case "rm":
		dir, name, err := t.parentOf(f[1])
		if err != nil {
			return vtErr(err)
		}
		delete(dir.kids, name)
		return "ok"
	case "owner":
		n, err := t.walk(f[1])
		if err != nil {
			return vtErr(err)
		}
		n.uid = uint32(vtInt(f[2]))
		n.gid = uint32(vtInt(f[3]))
		n.mode = n.mode&linux.S_IFMT | vtOct(f[4])
		return "ok"
	case "rawname":
		// rawname <dir> <name>: an entry that a sane peer never lists.
		dir, err := t.walk(f[1])
		if err != nil {
			return vtErr(err)
		}
		dir.kids[f[2]] = t.newNode(linux.S_IFREG | 0o644)
		return "ok"
	case "fifo":
		dir, name, err := t.parentOf(f[1])
		if err != nil {
			return vtErr(err)
		}
		dir.kids[name] = t.newNode(linux.S_IFIFO | 0o644)
		return "ok"
	}
	return "badhost"
}

var rpcfsScripts = []string{`
# Lookup, stat, read, and directory listing through the peer.
newvfs
mkdir /m 0755
rpcmount /m p label=/host/p
rpclog p
rpchandle p
rpchost p mkdir d
rpchost p write d/hello.txt hello rpcfs
rpchost p write zfile synthetic inode
rpchost p symlink lnk d/hello.txt
rpchost p symlink elnk d/hello.txt
rpchost p symlink zabs /d
rpchost p fifo d/fifo
rpcstat /m
rpclog p
rpcstat /m/d
rpcstat /m/d/hello.txt
rpclog p
rpcstat /m/zfile
rpcstat /m/nope
rpclog p
stat /m/lnk
rpclog p
stat /m/elnk
rpclog p
readlink /m/lnk
readlink /m/elnk
readlink /m/d
rpclog p
stat /m/zabs
rpclog p
open f /m/d/hello.txt rdonly 0
rpclog p
read f 5
read f 100
read f 10
rpclog p
pread f 6 3
pread f 50 3
rpclog p
fstat f
rpcfstat f
rpclog p
seek f 0 2
seek f -3 1
seek f 0 5
seek f -100 0
rpclog p
close f
open dd /m/d rdonly|directory 0
rpclog p
dirents dd
rpclog p
dirents dd
seek dd 0 0
dirents dd 2
dirents dd
rpclog p
seek dd 3 0
dirents dd
seek dd -1 1
seek dd 0 2
close dd
open r /m rdonly 0
dirents r
rpclog p
close r
rpchost p rawname d a/b
rpchost p rawname d .
open dd /m/d rdonly 0
dirents dd
close dd
rpclog p
open x /m/d/fifo rdonly 0
open x /m/d/hello.txt rdonly|directory 0
open x /m/d/hello.txt/ rdonly 0
open x /m/lnk rdonly|nofollow 0
open x /m/d rdwr 0
open x /m/d/nope rdonly 0
rpclog p
statfs /m
rpcstatfs /m
xattr /m/d
rpclog p
link /m/d/hello.txt /m/l2
mknod /m/node 0644
open t /m/tmpf tmpfile|rdwr 0644
rpclog p
rpcpath /m/d/hello.txt
rpcpath /m/lnk
pathname /m/d/hello.txt
access /m/d/hello.txt 4
access /m/d/hello.txt 2
rpclog p
umount /m
rpclog p
`, `
# Creation, writes, truncation, and namespace changes.
newvfs
mkdir /m 0755
rpcmount /m w chunk=4
rpclog w
open f /m/new.txt creat|rdwr 0640
rpclog w
write f hello-world
rpclog w
pread f 0 100
rpclog w
fstat f
rpclog w
seek f 2 0
write f XY
pread f 0 11
rpclog w
close f
open f /m/new.txt creat|excl|rdwr 0640
open a /m/new.txt wronly|append 0
write a tail
rpclog w
close a
open g /m/new.txt rdwr|trunc 0
rpclog w
rpcstat /m/new.txt
close g
open mf /m/mfile creat|wronly 0600
rpclog w
rpcstat /m/mfile
close mf
open nf /m/sub/x creat|rdwr 0600
rpclog w
mkdir /m/sub 0750
mkdir /m/sub 0750
mkdir /m/. 0750
rpclog w
open nf /m/sub/./x creat|rdwr 0600
rpclog w
close nf
open dd /m/sub/.. creat|rdonly 0
open dd /m/sub/.. creat|excl|rdonly 0
rpclog w
close dd
symlink new.txt /m/sym
symlink x /m/sym
symlink y /m/..
rpclog w
open sf /m/sym creat|rdonly 0
rpclog w
close sf
rpchost w symlink dangle missing.txt
open df /m/dangle creat|rdwr 0644
rpclog w
close df
rename /m/new.txt /m/renamed.txt
rpclog w
stat /m/new.txt
rpcstat /m/renamed.txt
rpclog w
rename /m/sub /m/sub2
rename /m/sub2 /m/sub2/inner
rename /m/sub2/x /m/sub2/x
rename /m/renamed.txt /m/sub2 noreplace
rename /m/renamed.txt /m/..
rpclog w
unlink /m/sub2
rmdir /m/renamed.txt
rmdir /m/sub2
rmdir /m/sub2/.
rmdir /m/sub2/..
unlink /m/sub2/.
rpclog w
unlink /m/sub2/x
rmdir /m/sub2
rpclog w
rpctrunc /m/renamed.txt 3
rpcstat /m/renamed.txt
chmod /m/renamed.txt 0600
rpcstat /m/renamed.txt
rpcutimes /m/renamed.txt 5000000001 -
rpcutimes /m/renamed.txt - 7000000003
rpcutimes /m/renamed.txt 11 22
rpclog w
open h /m/renamed.txt rdwr 0
rpcftrunc h 1
fchmod h 0644
rpclog w
close h
chown /m/renamed.txt 5 5
rpclog w
umount /m
rpclog w
`, `
# Errors from the peer, short transfers, and read-only mounts.
newvfs
mkdir /m 0755
rpcmount /m e
rpchost e write f.txt 0123456789abcdef
rpclog e
rpcfail e stat 13
stat /m/f.txt
rpclog e
open f /m/f.txt rdwr 0
rpcshort e read 4
pread f 0 10
rpcfail e read 5
pread f 0 10
rpcfail e read 28
pread f 2 3
rpclog e
rpcshort e write 2
pwrite f 0 abcd
rpcfail e write 28
pwrite f 0 abcd
rpclog e
pread f 0 16
rpclog e
rpcfail e create 28
open g /m/g.txt creat|rdwr 0644
rpcfail e mkdir 17
mkdir /m/dd 0755
rpcfail e unlink 1
unlink /m/f.txt
rpcfail e rename 18
rename /m/f.txt /m/f2
rpcfail e readlink 5
rpchost e symlink sl f.txt
stat /m/sl
rpcfail e readdir 13
open d /m rdonly 0
dirents d
dirents d
rpclog e
close d
close f
mkdir /r 0755
rpcmount /r rd ro
rpchost rd write a.txt a
rpchost rd mkdir dir
open f /r/a.txt rdonly 0
read f 10
open g /r/a.txt rdwr 0
open g /r/b.txt creat|rdwr 0644
mkdir /r/x 0755
symlink a /r/y
unlink /r/a.txt
rmdir /r/dir
rename /r/a.txt /r/b.txt
chmod /r/a.txt 0600
access /r/a.txt 2
rpclog rd
rpchandle rd
close f
mkdir /s 0755
rpcmount /s s
rpchost s write f x
remount /s ro
open g /s/f rdwr 0
open g /s/f rdonly 0
write g y
rpclog s
close g
`, `
# Permissions as an unprivileged user.
newvfs
mkdir /m 0755
rpcmount /m u
rpchost u mkdir priv
rpchost u owner priv 0 0 700
rpchost u write priv/secret s
rpchost u mkdir pub
rpchost u owner pub 0 0 755
rpchost u write pub/r r
rpchost u owner pub/r 0 0 644
rpchost u write own
rpchost u owner own 1000 1000 600
rpclog u
as user
stat /m/priv/secret
open f /m/pub/r rdwr 0
open f /m/pub/r rdonly 0
close f
open f /m/pub/new creat|rdwr 0644
mkdir /m/pub/d 0755
chmod /m/pub/r 0666
rpcutimes /m/pub/r 1 1
rpctrunc /m/pub/r 0
chmod /m/own 0640
rpcutimes /m/own 1 1
rpclog u
as root
chmod /m/pub/r 0600
rpclog u
`, `
# Inotify: guest events, host notifications, and the watch set.
newvfs
mkdir /m 0755
rpcmount /m n
rpchost n mkdir d
rpchost n write d/f x
rpclog n
inotify in
iwatch in /m/d 0xfff
rpcwatches n
rpclog n
open f /m/d/g creat|rdwr 0644
close f
mkdir /m/d/sub 0755
iread in 4096
rpcnotify n d f 0x2 0
rpcnotify n ./d/ f 0x100 0
rpcnotify n x f 0x2 0
iread in 4096
rename /m/d/g /m/d/h
iread in 4096
unlink /m/d/h
rmdir /m/d/sub
iread in 4096
rpctrunc /m/d/f 0
iread in 4096
iwatch in /m/d/f 0xfff
rpcwatches n
rpcnotify n d/f - 0x2 0
iread in 4096
rpcnotify n d/f - 0x400 0
iread in 4096
irm in 1
rpcwatches n
iread in 4096
rpclog n
rpcwatchfail n 28
rpcadmit /m
rpcwatches n
rpcwatchfail n 2
rpcadmit /m
rpcwatchfail n 0
rpcadmit /m
rpcwatches n
rpcadmit /m
rpclog n
rpcdetach n
rpclog n
rpcwatches n
stat /m/d
rpcnotify n d f 0x2 0
rpcattach n label=again
rpclog n
rpcwatches n
rpchandle n
stat /m/d
rpclog n
close in
rpcwatches n
`, `
# Single-file mounts and the client lifecycle.
newvfs
rpcmkfile /one
rpcmount /one sf single plain label=/host/one.txt
rpclog sf
rpchandle sf
rpcstat /one
open f /one rdwr 0
read f 100
rpclog sf
write f X
rpclog sf
open d /one rdonly|directory 0
close f
mkdir /m 0755
rpcmount /m lc plain ro label=first
rpchost lc write a.txt alpha
rpchandle lc
rpcattach lc label=second
rpcattach lc ro label=second
rpchandle lc
rpclog lc
rpcdetach lc
rpchandle lc
stat /m/a.txt
stat /m
rpclog lc
rpcattach lc ro plain
stat /m/a.txt
rpclog lc
rpcquiesce lc
rpchandle lc
rpcresume lc
stat /m/a.txt
rpcquiesce lc
rpcdetach lc
rpchandle lc
rpcattach lc ro
stat /m/a.txt
rpcattach lc nil
rpchandle lc
rpclog lc
rpccomplete lc client ro
rpchandle lc
rpccomplete lc none
rpccomplete lc empty
rpccomplete lc client ro single
rpccomplete lc client
rpcmarkun lc
rpchandle lc
rpccomplete lc client ro
rpclog lc
mkdir /k 0755
rpcmount /k cr
rpccomplete cr client ro label=restored
rpchandle cr
rpccomplete cr empty dup
rpclog cr
mountinfo
umount /k
rpclog cr
rpcattach cr
rpclog cr
umount /m
rpclog lc
`}

func goldenRpcfs(dir string) error {
	var outs []string
	for run := range 2 {
		var b strings.Builder
		for _, script := range rpcfsScripts {
			s := &rpcState{vt: &vtState{}, mounts: map[string]*rpcMount{}}
			for _, line := range strings.Split(strings.TrimSpace(script), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				fmt.Fprintf(&b, "%s => %s\n", line, s.run(line))
			}
		}
		outs = append(outs, b.String())
		if outs[run] != outs[0] {
			return fmt.Errorf("rpcfs scripts are not deterministic: run %d differs", run)
		}
	}
	return createText(filepath.Join(dir, "scripts.txt"), func(w *bufio.Writer) {
		w.WriteString(outs[0])
	})
}

