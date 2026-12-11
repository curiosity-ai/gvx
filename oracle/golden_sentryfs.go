package main

// Golden data for small sentry filesystems and their users:
// pkg/sentry/fsimpl/eventfd, nsfs, sockfs, and dev, and pkg/sentry/inet.
// sfState adds commands to the vfs golden interpreter (golden_vfs.go), so
// the scripts drive the real VFS. Each step runs its scripts several times
// and fails unless the runs agree. The C# replay lives in
// tests/Gvx.Tests/SentryFsTestState.cs. timerfd has its own step
// (timerfd_golden_test.go), because its timers need a synctest bubble.

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/refs"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/dev"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/nsfs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sockfs"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/socket/unix/transport"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

func init() {
	registerGolden("eventfd", func(dir string) error { return sfGolden(dir, sfEventfdScripts) })
	registerGolden("nsfs", func(dir string) error { return sfGolden(dir, sfNsfsScripts) })
	registerGolden("sockfs", func(dir string) error { return sfGolden(dir, sfSockfsScripts) })
	registerGolden("devfs", func(dir string) error { return sfGolden(dir, sfDevScripts) })
	registerGolden("inet", func(dir string) error { return sfGolden(dir, sfInetScripts) })
	registerGolden("timerfd", goldenTimerfd)
}

// goldenTimerfd runs TestGoldenTimerfd (timerfd_golden_test.go) in a test
// binary, because its timers need a synctest bubble.
func goldenTimerfd(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenTimerfd$", ".")
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_TIMERFD="+abs)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}

// sfState is the interpreter state.
type sfState struct {
	vt      *vtState
	nsfsMnt *vfs.Mount
	sockMnt *vfs.Mount
	inodes  map[string]*nsfs.Inode
	fakeNss map[string]*sfNamespace
	sockDs  map[string]*vfs.Dentry
	entries map[string]*waiter.Entry
	log     []string
	logMu   sync.Mutex

	inets   map[string]*inet.Namespace
	stacks  []inet.Stack
	nextStk int
	cbs     map[int][3]func()
	socks   map[string]*sfSock
	nlsocks map[string]*sfNlSock
}

func (sf *sfState) logf(format string, args ...any) {
	sf.logMu.Lock()
	sf.log = append(sf.log, fmt.Sprintf(format, args...))
	sf.logMu.Unlock()
}

// flushLog returns the log entries since the last flush, sorted.
func (sf *sfState) flushLog() string {
	sf.logMu.Lock()
	l := sf.log
	sf.log = nil
	sf.logMu.Unlock()
	sort.Strings(l)
	return "[" + strings.Join(l, " ") + "]"
}

// sfListener logs waiter notifications.
type sfListener struct {
	sf   *sfState
	name string
}

func (l *sfListener) NotifyEvent(mask waiter.EventMask) { l.sf.logf("%s:%x", l.name, mask) }

// sfNamespace is a fake namespace for nsfs inodes.
type sfNamespace struct {
	sf        *sfState
	name, typ string
	userNS    *auth.UserNamespace
}

func (n *sfNamespace) Type() string                       { return n.typ }
func (n *sfNamespace) Destroy(ctx context.Context)        { n.sf.logf("destroy:%s", n.name) }
func (n *sfNamespace) UserNamespace() *auth.UserNamespace { return n.userNS }

// sfNsfsGetter makes nsfs inodes for mount namespaces, as the kernel does.
type sfNsfsGetter struct{ sf *sfState }

func (g sfNsfsGetter) GetNamespaceInode(ctx context.Context, ns vfs.Namespace) refs.TryRefCounter {
	i := nsfs.NewInode(ctx, g.sf.nsfsMnt, ns)
	g.sf.inodes["mntns"] = i
	return i
}

// sfSockFD is the file of a socket dentry.
type sfSockFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
}

func (fd *sfSockFD) Release(context.Context) {}

// sfDevice is a registered device.
type sfDevice struct{}

func (sfDevice) Open(ctx context.Context, mnt *vfs.Mount, d *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	return nil, unix.ENXIO
}

// sfSock is a socket reference counter for the abstract socket namespace.
type sfSock struct {
	sf   *sfState
	name string
	refs int64
}

func (s *sfSock) IncRef() { s.refs++ }
func (s *sfSock) TryIncRef() bool {
	if s.refs <= 0 {
		return false
	}
	s.refs++
	return true
}
func (s *sfSock) DecRef(ctx context.Context) { s.refs-- }

// sfBoundEP is a transport.BoundEndpoint that logs Release.
type sfBoundEP struct {
	transport.BoundEndpoint
	sf   *sfState
	name string
}

func (e *sfBoundEP) Release(ctx context.Context) { e.sf.logf("release:%s", e.name) }

// sfNlSock is a NetlinkSocket that logs events.
type sfNlSock struct {
	sf     *sfState
	name   string
	proto  int
	groups uint64
}

func (s *sfNlSock) Protocol() int  { return s.proto }
func (s *sfNlSock) Groups() uint64 { return s.groups }
func (s *sfNlSock) HandleInterfaceChangeEvent(ctx context.Context, idx int32, i inet.Interface) {
	s.sf.logf("%s:change:%d:%s", s.name, idx, i.Name)
}
func (s *sfNlSock) HandleInterfaceDeleteEvent(ctx context.Context, idx int32, i inet.Interface) {
	s.sf.logf("%s:delete:%d:%s", s.name, idx, i.Name)
}
func (s *sfNlSock) HandleAddressEvent(ctx context.Context, idx int32, i inet.Interface, a inet.InterfaceAddr, added bool) {
	s.sf.logf("%s:addr:%d:%d:%t", s.name, idx, a.Family, added)
}
func (s *sfNlSock) HandleRouteEvent(ctx context.Context, rt inet.Route, added bool, nlFlags uint16) {
	s.sf.logf("%s:route:%d:%t:%x", s.name, rt.Family, added, nlFlags)
}

// sfStack is a TestStack that logs lifecycle calls. Its kind picks which
// optional interfaces it has: plain (none), pub (InterfaceEventPublisher),
// cb (also child stack callbacks), full (also config replacement, child
// restore, and subscriber ensuring).
type sfStack struct {
	*inet.TestStack
	sf      *sfState
	id      int
	creator inet.NetworkStackCreator
}

func (s *sfStack) Pause()       { s.sf.logf("s%d.pause", s.id) }
func (s *sfStack) Resume()      { s.sf.logf("s%d.resume", s.id) }
func (s *sfStack) Restore()     { s.sf.logf("s%d.restore", s.id) }
func (s *sfStack) Destroy()     { s.sf.logf("s%d.destroy", s.id) }
func (s *sfStack) ResetConfig() { s.sf.logf("s%d.reset", s.id); s.TestStack.ResetConfig() }

func (s *sfStack) RestoreNetworkNamespaceCreator() inet.NetworkStackCreator { return s.creator }

type sfPubStack struct{ *sfStack }

func (s *sfPubStack) AddInterfaceEventSubscriber(sub inet.InterfaceEventSubscriber) {
	s.sf.logf("s%d.subscribe", s.id)
}

type sfCbStack struct{ *sfPubStack }

func (s *sfCbStack) SetChildStackCallbacks(pause, resume, restore func()) {
	s.sf.logf("s%d.callbacks", s.id)
	s.sf.cbs[s.id] = [3]func(){pause, resume, restore}
}

type sfFullStack struct{ *sfCbStack }

func (s *sfFullStack) ReplaceConfig(o inet.Stack) {
	s.sf.logf("s%d.replace:%s", s.id, sfStackName(o))
}
func (s *sfFullStack) RestoreChildStack(root inet.Stack) {
	s.sf.logf("s%d.restorechild:%s", s.id, sfStackName(root))
}
func (s *sfFullStack) EnsureInterfaceEventSubscriber(sub inet.InterfaceEventSubscriber) {
	s.sf.logf("s%d.ensure", s.id)
}

func sfStackID(s inet.Stack) int {
	switch v := s.(type) {
	case *sfStack:
		return v.id
	case *sfPubStack:
		return v.id
	case *sfCbStack:
		return v.id
	case *sfFullStack:
		return v.id
	}
	return -1
}

func sfStackName(s inet.Stack) string {
	if s == nil {
		return "nil"
	}
	if id := sfStackID(s); id >= 0 {
		return fmt.Sprintf("s%d", id)
	}
	if _, ok := s.(*inet.TestStack); ok {
		return "test"
	}
	return "?"
}

// newStack makes a stack of the given kind; "none" is nil. A kind may end
// in "+c<kind>" or "+r<kind>" to give the stack a creator (plain or for
// restore) for StackCreatorProvider.
func (sf *sfState) newStack(kind string) inet.Stack {
	if kind == "none" {
		return nil
	}
	var creator inet.NetworkStackCreator
	if i := strings.Index(kind, "+"); i >= 0 {
		creator = sf.newCreator(kind[i+1:])
		kind = kind[:i]
	}
	base := &sfStack{TestStack: inet.NewTestStack(), sf: sf, id: sf.nextStk, creator: creator}
	sf.nextStk++
	var s inet.Stack
	switch kind {
	case "plain":
		s = base
	case "pub":
		s = &sfPubStack{base}
	case "cb":
		s = &sfCbStack{&sfPubStack{base}}
	case "full":
		s = &sfFullStack{&sfCbStack{&sfPubStack{base}}}
	default:
		panic("bad stack kind " + kind)
	}
	sf.stacks = append(sf.stacks, s)
	return s
}

type sfCreator struct {
	sf   *sfState
	kind string
}

func (c *sfCreator) CreateStack() (inet.Stack, error) {
	c.sf.logf("create:%s", c.kind)
	return c.sf.newStack(c.kind), nil
}

type sfRestoreCreator struct{ sfCreator }

func (c *sfRestoreCreator) CreateStackForRestore() (inet.Stack, error) {
	c.sf.logf("createrestore:%s", c.kind)
	return c.sf.newStack(c.kind), nil
}

// newCreator parses "none", "c<kind>" (CreateStack only), or "r<kind>"
// (also CreateStackForRestore).
func (sf *sfState) newCreator(s string) inet.NetworkStackCreator {
	switch {
	case s == "none":
		return nil
	case s[0] == 'c':
		return &sfCreator{sf, s[1:]}
	case s[0] == 'r':
		return &sfRestoreCreator{sfCreator{sf, s[1:]}}
	}
	panic("bad creator " + s)
}

func sfCreatorName(c inet.NetworkStackCreator) string {
	switch v := c.(type) {
	case nil:
		return "nil"
	case *sfCreator:
		return "c" + v.kind
	case *sfRestoreCreator:
		return "r" + v.kind
	}
	return fmt.Sprintf("%T", c)
}

func (sf *sfState) inetInfo(n *inet.Namespace) string {
	var b strings.Builder
	fmt.Fprintf(&b, "type=%s root=%t stack=%s creator=%s", n.Type(), n.IsRoot(), sfStackName(n.Stack()), sfCreatorName(n.Creator()))
	return b.String()
}

func (sf *sfState) vdOf(p string) (vfs.VirtualDentry, error) {
	st := sf.vt
	return st.vfs.GetDentryAt(st.ctx, st.creds, st.vtPop(p, true, nil), &vfs.GetDentryOptions{})
}

// sfErr is vtErr, except that host errnos print as numbers too.
func sfErr(err error) string {
	if e, ok := err.(unix.Errno); ok {
		return fmt.Sprintf("err=%d", uint32(e))
	}
	return vtErr(err)
}

func sfU64(b []byte) uint64 { return binary.LittleEndian.Uint64(b) }

// sfDump lists the tree under vd: name, mode, owner, and link target.
func (sf *sfState) dump(vd vfs.VirtualDentry, prefix string, out *[]string) {
	st := sf.vt
	ctx := st.ctx
	fd, err := st.vfs.OpenAt(ctx, st.creds, &vfs.PathOperation{Root: vd, Start: vd}, &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
	if err != nil {
		*out = append(*out, prefix+":"+sfErr(err))
		return
	}
	var names []string
	fd.IterDirents(ctx, vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
		if d.Name != "." && d.Name != ".." {
			names = append(names, d.Name)
		}
		return nil
	}))
	fd.DecRef(ctx)
	sort.Strings(names)
	for _, n := range names {
		pop := &vfs.PathOperation{Root: vd, Start: vd, Path: fspath.Parse(n)}
		stat, err := st.vfs.StatAt(ctx, st.creds, pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
		if err != nil {
			*out = append(*out, prefix+n+":"+sfErr(err))
			continue
		}
		e := fmt.Sprintf("%s%s:%o:%d:%d", prefix, n, stat.Mode, stat.UID, stat.GID)
		switch linux.FileMode(stat.Mode).FileType() {
		case linux.ModeSymlink:
			t, err := st.vfs.ReadlinkAt(ctx, st.creds, pop)
			if err != nil {
				t = sfErr(err)
			}
			e += "->" + t
			*out = append(*out, e)
		case linux.ModeDirectory:
			*out = append(*out, e)
			sub, err := st.vfs.GetDentryAt(ctx, st.creds, pop, &vfs.GetDentryOptions{})
			if err != nil {
				*out = append(*out, prefix+n+"/:"+sfErr(err))
				continue
			}
			sf.dump(sub, prefix+n+"/", out)
			sub.DecRef(ctx)
		default:
			*out = append(*out, e)
		}
	}
}

func sfOptUint32(toks []string, key string) *uint32 {
	for _, t := range toks {
		if strings.HasPrefix(t, key+"=") {
			v := uint32(vtInt(t[len(key)+1:]))
			return &v
		}
	}
	return nil
}

func (sf *sfState) reset() {
	sf.vt = &vtState{}
	sf.vt.reset()
	sf.vt.ctx = &ktCtx{Context: sf.vt.ctx, clock: &ktClock{now: 1_000_000_000}}
	sf.nsfsMnt = nil
	sf.sockMnt = nil
	sf.inodes = map[string]*nsfs.Inode{}
	sf.fakeNss = map[string]*sfNamespace{}
	sf.sockDs = map[string]*vfs.Dentry{}
	sf.entries = map[string]*waiter.Entry{}
	sf.log = nil
	sf.inets = map[string]*inet.Namespace{}
	sf.stacks = nil
	sf.nextStk = 0
	sf.cbs = map[int][3]func(){}
	sf.socks = map[string]*sfSock{}
	sf.nlsocks = map[string]*sfNlSock{}
}

// run executes one command. Commands it does not add go to the vfs
// interpreter.
func (sf *sfState) run(line string) (res string) {
	f := strings.Fields(line)
	if f[0] == "newsf" {
		sf.reset()
		return "ok"
	}
	st := sf.vt
	ctx := st.ctx
	fdOf := func(name string) (*vfs.FileDescription, bool) {
		fd, ok := st.fds[name]
		return fd, ok
	}
	switch f[0] {
	// Waiter entries.
	case "watch":
		fd, ok := fdOf(f[1])
		if !ok {
			return "nofd"
		}
		e := &waiter.Entry{}
		e.Init(&sfListener{sf, f[2]}, waiter.EventMask(vtHex(f[3])))
		sf.entries[f[2]] = e
		return sfErr(fd.EventRegister(e))
	case "unwatch":
		fd, ok := fdOf(f[1])
		if !ok {
			return "nofd"
		}
		fd.EventUnregister(sf.entries[f[2]])
		delete(sf.entries, f[2])
		return "ok"
	case "log":
		return "ok " + sf.flushLog()

	// eventfd.
	case "efd":
		var flags uint32 = linux.O_RDWR
		sem := vtHas(f[3:], "sem")
		if vtHas(f[3:], "nonblock") {
			flags |= linux.O_NONBLOCK
		}
		if vtHas(f[3:], "rdonly") {
			flags = linux.O_RDONLY
		}
		nfd, err := eventfd.New(ctx, st.vfs, uint64(vtHex(f[2])), sem, flags)
		if err != nil {
			return sfErr(err)
		}
		st.fds[f[1]] = nfd
		return fmt.Sprintf("ok flags=%x %s", nfd.StatusFlags(), st.vdString(nfd.VirtualDentry()))
	case "efromhost":
		var hflags = unix.EFD_NONBLOCK
		flags := uint32(linux.O_RDWR)
		if vtHas(f[3:], "sem") {
			hflags |= unix.EFD_SEMAPHORE
			flags |= linux.EFD_SEMAPHORE
		}
		hfd, err := unix.Eventfd(uint(vtHex(f[2])), hflags)
		if err != nil {
			return sfErr(err)
		}
		nfd, err := eventfd.NewFromHost(ctx, st.vfs, hfd, flags)
		if err != nil {
			return sfErr(err)
		}
		st.fds[f[1]] = nfd
		return fmt.Sprintf("ok flags=%x r=%t w=%t", nfd.StatusFlags(), nfd.IsReadable(), nfd.IsWritable())
	case "esignal":
		fd, ok := fdOf(f[1])
		if !ok {
			return "nofd"
		}
		return sfErr(fd.Impl().(*eventfd.EventFileDescription).Signal(vtHex(f[2])))
	case "ewrite":
		fd, ok := fdOf(f[1])
		if !ok {
			return "nofd"
		}
		buf := make([]byte, 8)
		binary.LittleEndian.PutUint64(buf, vtHex(f[2]))
		n, err := fd.Write(ctx, usermem.BytesIOSequence(buf), vfs.WriteOptions{})
		return fmt.Sprintf("%s n=%d", sfErr(err), n)
	case "ewriten":
		fd, ok := fdOf(f[1])
		if !ok {
			return "nofd"
		}
		n, err := fd.Write(ctx, usermem.BytesIOSequence(make([]byte, vtInt(f[2]))), vfs.WriteOptions{})
		return fmt.Sprintf("%s n=%d", sfErr(err), n)
	case "eread":
		fd, ok := fdOf(f[1])
		if !ok {
			return "nofd"
		}
		size := int64(8)
		if len(f) > 2 {
			size = vtInt(f[2])
		}
		buf := make([]byte, size)
		n, err := fd.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
		if n == 8 {
			return fmt.Sprintf("%s n=%d val=%x", sfErr(err), n, sfU64(buf))
		}
		return fmt.Sprintf("%s n=%d", sfErr(err), n)
	case "ehost":
		fd, ok := fdOf(f[1])
		if !ok {
			return "nofd"
		}
		efd := fd.Impl().(*eventfd.EventFileDescription)
		h, err := efd.HostFD()
		if err != nil {
			return sfErr(err)
		}
		h2, err := efd.HostFD()
		return fmt.Sprintf("%s valid=%t same=%t", sfErr(err), h >= 0, h == h2)

	// nsfs.
	case "nsfs":
		fs, err := nsfs.NewFilesystem(st.vfs)
		if err != nil {
			return sfErr(err)
		}
		sf.nsfsMnt = st.vfs.NewDisconnectedMount(fs, nil, &vfs.MountOptions{Internal: true})
		fs.DecRef(ctx)
		return fmt.Sprintf("ok mnt=%d", sf.nsfsMnt.ID)
	case "nsnew":
		ns := &sfNamespace{sf: sf, name: f[1], typ: f[2], userNS: st.rootCreds.UserNamespace}
		sf.fakeNss[f[1]] = ns
		i := nsfs.NewInode(ctx, sf.nsfsMnt, ns)
		sf.inodes[f[1]] = i
		return fmt.Sprintf("ok %s mode=%o", i.Name(), i.Mode())
	case "nsinfo":
		i, ok := sf.inodes[f[1]]
		if !ok {
			return "noinode"
		}
		stat, err := i.Stat(ctx, sf.nsfsMnt.Filesystem(), vfs.StatOptions{})
		return fmt.Sprintf("%s name=%s refs=%d keep=%t ns=%s %s", sfErr(err), i.Name(), i.ReadRefs(), i.Keep(), i.Namespace().Type(), vtStatString(stat))
	case "nsref":
		i, ok := sf.inodes[f[1]]
		if !ok {
			return "noinode"
		}
		if f[2] == "inc" {
			i.IncRef()
		} else {
			i.DecRef(ctx)
		}
		return fmt.Sprintf("ok refs=%d %s", i.ReadRefs(), sf.flushLog())
	case "nsopen":
		i, ok := sf.inodes[f[2]]
		if !ok {
			return "noinode"
		}
		flags, _ := vtParseOpenFlags(f[3])
		vd := i.VirtualDentry()
		nfd, err := st.vfs.OpenAt(ctx, st.creds, &vfs.PathOperation{Root: vd, Start: vd}, &vfs.OpenOptions{Flags: flags})
		vd.DecRef(ctx)
		if err != nil {
			return fmt.Sprintf("%s refs=%d", sfErr(err), i.ReadRefs())
		}
		st.fds[f[1]] = nfd
		return fmt.Sprintf("ok refs=%d %s", i.ReadRefs(), st.vdString(nfd.VirtualDentry()))
	case "nsstat":
		i, ok := sf.inodes[f[1]]
		if !ok {
			return "noinode"
		}
		vd := i.VirtualDentry()
		defer vd.DecRef(ctx)
		pop := &vfs.PathOperation{Root: vd, Start: vd}
		stat, err := st.vfs.StatAt(ctx, st.creds, pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS | linux.STATX_MNT_ID})
		if err != nil {
			return sfErr(err)
		}
		sfs, err := st.vfs.StatFSAt(ctx, st.creds, pop)
		return fmt.Sprintf("%s %s fstype=%x path=%s", sfErr(err), vtStatString(stat), sfs.Type, st.vdString(vd))
	case "nschmod":
		i, ok := sf.inodes[f[1]]
		if !ok {
			return "noinode"
		}
		vd := i.VirtualDentry()
		defer vd.DecRef(ctx)
		return sfErr(st.vfs.SetStatAt(ctx, st.creds, &vfs.PathOperation{Root: vd, Start: vd}, &vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: uint16(vtOct(f[2]))}}))
	case "nsioctl":
		fd, ok := fdOf(f[1])
		if !ok {
			return "nofd"
		}
		var args arch.SyscallArguments
		args[1].Value = uintptr(vtHex(f[2]))
		r, err := fd.Ioctl(ctx, &usermem.BytesIO{Bytes: make([]byte, 8)}, 16, args)
		return fmt.Sprintf("%s r=%x", sfErr(err), r)
	case "nsdentry":
		fd, ok := fdOf(f[1])
		if !ok {
			return "nofd"
		}
		nsf, ok := fd.Mount().Filesystem().Impl().(vfs.NamespaceFilesystem)
		if !ok {
			return "ok notnsfs"
		}
		ns := nsf.DentryNamespace(fd.Dentry())
		if ns == nil {
			return "ok nil"
		}
		return "ok " + ns.Type()
	case "nsmntns":
		mntns, err := st.vfs.NewMountNamespace(ctx, st.creds, "nsroot", "vtfs", &vfs.MountOptions{}, sfNsfsGetter{sf})
		if err != nil {
			return sfErr(err)
		}
		i := sf.inodes["mntns"]
		root := mntns.Root(ctx)
		defer root.DecRef(ctx)
		return fmt.Sprintf("ok %s refs=%d root=%s", i.Name(), i.ReadRefs(), st.vdString(root))

	// sockfs.
	case "sockfs":
		fs, err := sockfs.NewFilesystem(st.vfs)
		if err != nil {
			return sfErr(err)
		}
		sf.sockMnt = st.vfs.NewDisconnectedMount(fs, nil, &vfs.MountOptions{Internal: true})
		fs.DecRef(ctx)
		return fmt.Sprintf("ok mnt=%d", sf.sockMnt.ID)
	case "sockd":
		d := sockfs.NewDentry(ctx, sf.sockMnt)
		sf.sockDs[f[1]] = d
		return "ok " + st.vdString(vfs.MakeVirtualDentry(sf.sockMnt, d))
	case "sockfd":
		d := sf.sockDs[f[2]]
		s := &sfSockFD{}
		if err := s.vfsfd.Init(s, linux.O_RDWR, st.creds, sf.sockMnt, d, &vfs.FileDescriptionOptions{UseDentryMetadata: true}); err != nil {
			return sfErr(err)
		}
		st.fds[f[1]] = &s.vfsfd
		return "ok " + st.vdString(s.vfsfd.VirtualDentry())
	case "sockput":
		sf.sockDs[f[1]].DecRef(ctx)
		return "ok"
	case "sockrefs":
		return fmt.Sprintf("ok %d", ktDentryRefs(sf.sockDs[f[1]].Impl().(*kernfs.Dentry)))
	case "sockopen":
		vd := vfs.MakeVirtualDentry(sf.sockMnt, sf.sockDs[f[1]])
		_, err := st.vfs.OpenAt(ctx, st.creds, &vfs.PathOperation{Root: vd, Start: vd}, &vfs.OpenOptions{Flags: linux.O_RDWR})
		return sfErr(err)
	case "sockstat":
		vd := vfs.MakeVirtualDentry(sf.sockMnt, sf.sockDs[f[1]])
		pop := &vfs.PathOperation{Root: vd, Start: vd}
		stat, err := st.vfs.StatAt(ctx, st.creds, pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS | linux.STATX_MNT_ID})
		if err != nil {
			return sfErr(err)
		}
		sfs, err := st.vfs.StatFSAt(ctx, st.creds, pop)
		return fmt.Sprintf("%s %s fstype=%x namelen=%d", sfErr(err), vtStatString(stat), sfs.Type, sfs.NameLength)
	case "sockpath":
		vd := vfs.MakeVirtualDentry(sf.sockMnt, sf.sockDs[f[1]])
		p, err := st.vfs.PathnameWithDeleted(ctx, st.roots[st.cur], vd)
		if err != nil {
			return sfErr(err)
		}
		p2, err := st.vfs.PathnameForGetcwd(ctx, st.roots[st.cur], vd)
		return fmt.Sprintf("ok %s getcwd=%s %s", p, sfErr(err), p2)

	// dev.
	case "devinit":
		st.vfs.MustRegisterFilesystemType("tmpfs", vtFSType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
		st.vfs.MustRegisterFilesystemType(dev.Name, &dev.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
		return "ok"
	case "devreg":
		kind := vfs.CharDevice
		if f[1] == "block" {
			kind = vfs.BlockDevice
		}
		path := f[4]
		if path == "-" {
			path = ""
		}
		err := st.vfs.RegisterDevice(kind, uint32(vtInt(f[2])), uint32(vtInt(f[3])), sfDevice{}, &vfs.RegisterDeviceOptions{Pathname: path, FilePerms: uint16(vtOct(f[5]))})
		return sfErr(err)
	case "devmount":
		opts := &vfs.MountOptions{}
		if m := sfOptUint32(f[3:], "shm"); m != nil {
			mode := uint16(*m)
			opts.GetFilesystemOptions.InternalData = dev.InternalData{ShmMode: &mode}
		}
		_, err := st.vfs.MountAt(ctx, st.creds, f[1], st.vtPop(f[2], true, nil), dev.Name, opts)
		return sfErr(err)
	case "devfile":
		root, err := sf.vdOf(f[1])
		if err != nil {
			return sfErr(err)
		}
		defer root.DecRef(ctx)
		mode := linux.FileMode(vtOct(f[5]))
		err = dev.CreateDeviceFile(ctx, st.vfs, st.creds, root, vtPathArg(f[2]), uint32(vtInt(f[3])), uint32(vtInt(f[4])), mode, sfOptUint32(f[6:], "uid"), sfOptUint32(f[6:], "gid"))
		return sfErr(err)
	case "tree":
		vd, err := sf.vdOf(f[1])
		if err != nil {
			return sfErr(err)
		}
		defer vd.DecRef(ctx)
		var out []string
		sf.dump(vd, "", &out)
		return "ok " + strings.Join(out, " ")

	// inet.
	case "inetroot":
		n := inet.NewRootNamespace(sf.newStack(f[2]), sf.newCreator(f[3]), st.rootCreds.UserNamespace)
		sf.inets[f[1]] = n
		return "ok " + sf.inetInfo(n) + " " + sf.flushLog()
	case "inetchild":
		parent := sf.inets[f[2]]
		var n *inet.Namespace
		if vtHas(f[3:], "newuser") {
			n = inet.NewNamespace(parent, auth.NewRootUserNamespace())
		} else {
			n = parent.NewNetworkNamespace(nil)
		}
		sf.inets[f[1]] = n
		return fmt.Sprintf("ok %s sameuser=%t %s", sf.inetInfo(n), n.UserNamespace() == parent.UserNamespace(), sf.flushLog())
	case "inetinfo":
		return "ok " + sf.inetInfo(sf.inets[f[1]])
	case "inetdestroy":
		sf.inets[f[1]].Destroy(ctx)
		return "ok " + sf.flushLog()
	case "inetpause":
		sf.inets[f[1]].PauseChildStacks()
		return "ok " + sf.flushLog()
	case "inetresume":
		sf.inets[f[1]].ResumeChildStacks()
		return "ok " + sf.flushLog()
	case "inetrestorechildren":
		sf.inets[f[1]].RestoreChildStacks()
		return "ok " + sf.flushLog()
	case "inetrestoreroot":
		n := sf.inets[f[1]]
		var s inet.Stack
		if f[2] == "same" {
			s = n.Stack()
		} else {
			s = sf.newStack(f[2])
		}
		n.RestoreRootStack(s)
		return "ok " + sf.inetInfo(n) + " " + sf.flushLog()
	case "inetresetstack":
		sf.inets[f[1]].ResetStack()
		return "ok " + sf.inetInfo(sf.inets[f[1]])
	case "inetcb":
		cbs, ok := sf.cbs[int(vtInt(f[1]))]
		if !ok {
			return "nocb"
		}
		cbs[map[string]int{"pause": 0, "resume": 1, "restore": 2}[f[2]]]()
		return "ok " + sf.flushLog()
	case "inetcap":
		n := sf.inets[f[1]]
		creds := st.rootCreds
		if f[3] == "user" {
			creds = st.userCreds
		}
		return fmt.Sprintf("ok %t", creds.HasCapabilityIn(linux.Capability(vtInt(f[2])), n.UserNamespace()))
	case "inetinode":
		n := sf.inets[f[1]]
		i := nsfs.NewInode(ctx, sf.nsfsMnt, n)
		n.SetInode(i)
		sf.inodes[f[1]] = i
		n.IncRef()
		r1 := i.ReadRefs()
		n.DecRef(ctx)
		return fmt.Sprintf("ok %s refs=%d/%d same=%t", i.Name(), r1, i.ReadRefs(), n.GetInode() == i)
	case "sock":
		sf.socks[f[1]] = &sfSock{sf: sf, name: f[1], refs: 1}
		return "ok"
	case "sockdec":
		s := sf.socks[f[1]]
		s.DecRef(ctx)
		return fmt.Sprintf("ok refs=%d", s.refs)
	case "abind":
		n := sf.inets[f[1]]
		path := vtPathArg(f[2])
		if path != "" {
			path = "\x00" + path
		}
		s := sf.socks[f[3]]
		p, serr := n.AbstractSockets().Bind(ctx, path, &sfBoundEP{sf: sf, name: f[3]}, s)
		if serr != nil {
			return fmt.Sprintf("err=%d %s", serr.ToLinux(), serr.String())
		}
		if f[2] == "''" {
			// The autobind name is random; check its form.
			ok := len(p) == 6 && p[0] == 0
			for _, c := range p[1:] {
				ok = ok && strings.ContainsRune("0123456789abcdef", c)
			}
			if ok {
				sf.socks[f[3]+".auto"] = &sfSock{name: p[1:]}
			}
			return fmt.Sprintf("ok auto=%t", ok)
		}
		return fmt.Sprintf("ok %q", p)
	case "aget":
		n := sf.inets[f[1]]
		name := f[2]
		if a, ok := sf.socks[name+".auto"]; ok {
			name = a.name
		}
		ep := n.AbstractSockets().BoundEndpoint(name)
		if ep == nil {
			return "ok nil"
		}
		var refsBefore []string
		for _, k := range sfSortedKeys(sf.socks) {
			if s := sf.socks[k]; s.sf != nil {
				refsBefore = append(refsBefore, fmt.Sprintf("%s=%d", k, s.refs))
			}
		}
		ep.Release(ctx)
		return fmt.Sprintf("ok found refs=[%s] %s", strings.Join(refsBefore, " "), sf.flushLog())
	case "arm":
		n := sf.inets[f[1]]
		name := f[2]
		if a, ok := sf.socks[name+".auto"]; ok {
			name = a.name
		}
		var r string
		func() {
			defer func() {
				if p := recover(); p != nil {
					r = fmt.Sprintf("panic: %v", p)
				}
			}()
			n.AbstractSockets().Remove(name, sf.socks[f[3]])
			r = "ok"
		}()
		return r
	case "nlsock":
		sf.nlsocks[f[1]] = &sfNlSock{sf: sf, name: f[1], proto: int(vtInt(f[2])), groups: vtHex(f[3])}
		return "ok"
	case "mcadd", "mcrm":
		t := sf.inets[f[1]].NetlinkMcastTable()
		s := sf.nlsocks[f[2]]
		t.WithTableLocked(func() {
			if f[0] == "mcadd" {
				t.AddSocket(s)
			} else {
				t.RemoveSocket(s)
			}
		})
		return "ok"
	case "mcev":
		t := sf.inets[f[1]].NetlinkMcastTable()
		iface := inet.Interface{Name: "eth0"}
		switch f[2] {
		case "change":
			t.OnInterfaceChangeEvent(ctx, 2, iface)
		case "delete":
			t.OnInterfaceDeleteEvent(ctx, 2, iface)
		case "addr":
			t.OnAddressEvent(ctx, 2, iface, inet.InterfaceAddr{Family: uint8(vtInt(f[3]))}, f[4] == "add")
		case "route":
			t.OnRouteEvent(ctx, inet.Route{Family: uint8(vtInt(f[3]))}, f[4] == "add", uint16(vtHex(f[5])))
		}
		return "ok " + sf.flushLog()
	case "origin":
		c := ctx
		if len(f) > 1 {
			c = inet.WithNetlinkOrigin(ctx, inet.NetlinkOrigin{PortID: int32(vtInt(f[1])), Seq: uint32(vtInt(f[2]))})
		}
		o := inet.NetlinkOriginFromContext(c)
		return fmt.Sprintf("ok port=%d seq=%d", o.PortID, o.Seq)
	case "ctxstack":
		s := inet.StackFromContext(ctx)
		b := inet.NamespaceByFDFromContext(ctx)
		return fmt.Sprintf("ok stack=%t byfd=%t", s != nil, b != nil)
	case "ts":
		return sf.testStack(f)
	}
	return st.run(line)
}

func sfSortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sfAddrs(as []inet.InterfaceAddr) string {
	var s []string
	for _, a := range as {
		s = append(s, fmt.Sprintf("%d/%d/%d/%x", a.Family, a.PrefixLen, a.Flags, a.Addr))
	}
	return "[" + strings.Join(s, " ") + "]"
}

func sfErrBool(err error) string {
	if err == nil {
		return "ok"
	}
	return "fail"
}

// testStack runs TestStack operations on a fresh TestStack per script,
// kept as stack 0 of the "ts" list.
func (sf *sfState) testStack(f []string) string {
	ctx := sf.vt.ctx
	if f[1] == "new" {
		sf.stacks = append(sf.stacks, inet.NewTestStack())
		return "ok"
	}
	s := sf.stacks[len(sf.stacks)-1].(*inet.TestStack)
	switch f[1] {
	case "iface":
		s.InterfacesMap[int32(vtInt(f[2]))] = inet.Interface{Name: f[3], MTU: uint32(vtInt(f[4]))}
		return "ok"
	case "ifaces":
		var out []string
		for _, id := range s.InterfaceIDs() {
			i := s.Interfaces()[id]
			out = append(out, fmt.Sprintf("%d:%s:%d", id, i.Name, i.MTU))
		}
		return "ok " + strings.Join(out, " ")
	case "rmiface":
		return sfErrBool(s.RemoveInterface(ctx, int32(vtInt(f[2]))))
	case "addaddr":
		return sfErrBool(s.AddInterfaceAddr(ctx, int32(vtInt(f[2])), inet.InterfaceAddr{Family: uint8(vtInt(f[3])), PrefixLen: uint8(vtInt(f[4])), Addr: []byte(f[5])}))
	case "rmaddr":
		return sfErrBool(s.RemoveInterfaceAddr(ctx, int32(vtInt(f[2])), inet.InterfaceAddr{Family: uint8(vtInt(f[3])), PrefixLen: uint8(vtInt(f[4])), Addr: []byte(f[5])}))
	case "addrs":
		as := s.InterfaceAddrs()
		ids := make([]int, 0, len(as))
		for id := range as {
			ids = append(ids, int(id))
		}
		sort.Ints(ids)
		var out []string
		for _, id := range ids {
			out = append(out, fmt.Sprintf("%d=%s", id, sfAddrs(as[int32(id)])))
		}
		return "ok " + strings.Join(out, " ")
	case "knobs":
		s.SetTCPReceiveBufferSize(inet.TCPBufferSize{Min: 1, Default: 2, Max: 3})
		s.SetTCPSendBufferSize(inet.TCPBufferSize{Min: 4, Default: 5, Max: 6})
		s.SetTCPSACKEnabled(true)
		s.SetTCPRecovery(inet.TCP_RACK_STATIC_REO_WND | inet.TCP_RACK_NO_DUPTHRESH)
		s.SetIPv6KeepAddrOnDown(true)
		s.SetForwarding(2048, true)
		s.SetAllowExternalLoopbackTraffic(2048, true)
		s.SetPortRange(1, 2)
		s.SetRemoveConf(true)
		r, _ := s.TCPReceiveBufferSize()
		w, _ := s.TCPSendBufferSize()
		sack, _ := s.TCPSACKEnabled()
		rec, _ := s.TCPRecovery()
		loop, _ := s.GetAllowExternalLoopbackTraffic(2048)
		lo, hi := s.PortRange()
		return fmt.Sprintf("ok r=%v w=%v sack=%t rec=%d keep=%t fwd=%t loop=%t ports=%d-%d v6=%t rmconf=%t stats=%v route=%v new=%v rm=%v",
			r, w, sack, rec, s.IPv6KeepAddrOnDown(), s.IPForwarding, loop, lo, hi, s.SupportsIPv6(), s.GetRemoveConf(),
			s.Statistics(nil, "x"), len(s.RouteTable()), s.NewRoute(ctx, nil) == syserr.ErrNotPermitted, s.RemoveRoute(ctx, nil) == nil)
	case "reset":
		s.ResetConfig()
		return fmt.Sprintf("ok ifaces=%d addrs=%d routes=%d", len(s.Interfaces()), len(s.InterfaceAddrs()), len(s.RouteTable()))
	}
	panic("unknown ts command " + f[1])
}

var sfEventfdScripts = []string{
	// Counter mode: reads drain the counter, writes add to it.
	`newsf
efd e 0
fstat e
fstatfs e
readiness e 0x5
watch e w 0x5
eread e
ewrite e 3
log
readiness e 0x5
ewrite e 4
eread e
log
eread e
eread e 7
eread e 16
ewrite e ffffffffffffffff
ewrite e fffffffffffffffe
log
readiness e 0x5
ewrite e 1
eread e
ewrite e 1
pread e 0 8
pwrite e 0 12345678
ewriten e 3
ewriten e 9
ewriten e 0
unwatch e w
esignal e 5
log
esignal e ffffffffffffffff
eread e
numfiles
close e
numfiles
`,
	// Semaphore mode, initial values, and file flags.
	`newsf
efd s 3 sem nonblock
eread s
eread s
ewrite s 2
eread s
eread s
eread s
eread s
efd r 9 rdonly
eread r
ewrite r 1
esignal r 1
eread r
efd big ffffffff00000001
eread big
setfl s rdonly
fstat s
close s
close r
close big
`,
	// Epoll on eventfds.
	`newsf
epoll p
efd a 0
efd b 0 sem
ectl p add a 3 0x5 30
ectl p add b 4 0x1 40
ewait p 8
esignal a 2
esignal b 2
ewait p 8
eread a
ewait p 8
eread b
ewait p 8
eread b
ewait p 8
close a
ewait p 8
close b
close p
numfiles
`,
	// Host-backed eventfds: the counter moves to a host eventfd.
	`newsf
efd h 5
esignal h 2
ehost h
readiness h 0x5
eread h
eread h
readiness h 0x5
ewrite h 9
esignal h 1
readiness h 0x5
eread h
esignal h ffffffffffffffff
efd hs 2 sem
ehost hs
eread hs
eread hs
eread hs
efd big 1ffffffff
ehost big
eread big
efromhost x 4
eread x
eread x
esignal x 3
readiness x 0x5
eread x
efromhost y 2 sem
eread y
close h
close hs
close big
close x
close y
numfiles
`,
}

var sfNsfsScripts = []string{
	`newsf
nsfs
nsnew a net
nsnew b mnt
nsinfo a
nsinfo b
nsstat a
nschmod a 0644
nsopen fa a rdonly
nsinfo a
fstat fa
fstatfs fa
fchmod fa 0600
nsioctl fa b703
nsioctl fa 5401
nsioctl fa 9409
nsdentry fa
flock fa 1 1
funlock fa
lockp fa 7 1 0 10
testp fa 8 1 0 10
nsopen fb b rdwr
nsioctl fb b703
nsdentry fb
efd e 0
nsdentry e
close fa
nsinfo a
nsref a dec
nsref b dec
close fb
numfiles
`,
	// Every namespace type answers NS_GET_NSTYPE.
	`newsf
nsfs
nsnew c cgroup
nsnew i ipc
nsnew m mnt
nsnew n net
nsnew p pid
nsnew u user
nsnew t uts
nsnew x time
nsopen fc c rdonly
nsopen fi i rdonly
nsopen fm m rdonly
nsopen fn n rdonly
nsopen fp p rdonly
nsopen fu u rdonly
nsopen ft t rdonly
nsopen fx x rdonly
nsioctl fc b703
nsioctl fi b703
nsioctl fm b703
nsioctl fn b703
nsioctl fp b703
nsioctl fu b703
nsioctl ft b703
nsioctl fx b703
nsref x inc
nsref x dec
close fx
nsref x dec
nsinfo x
`,
	// A mount namespace whose reference counter is an nsfs inode.
	`newsf
nsfs
nsmntns
nsinfo mntns
nsopen fm mntns rdonly
nsdentry fm
nsioctl fm b703
close fm
nsref mntns dec
numfiles
`,
}

var sfSockfsScripts = []string{
	`newsf
sockfs
sockd a
sockd b
sockrefs a
sockfd fa a
sockrefs a
sockput a
sockrefs a
fstat fa
fstatfs fa
sockstat a
sockstat b
sockpath a
sockpath b
sockopen a
fchmod fa 0700
fstat fa
read fa 4
write fa hi
close fa
sockrefs a
numfiles
`,
}

var sfDevScripts = []string{
	`newsf
devinit
devreg char 1 3 null 0666
devreg char 1 5 zero 0666
devreg char 10 200 net/tun 0666
devreg char 5 2 - 0666
devreg block 7 0 loop0 0660
mkdir /dev 0755
devmount dev /dev
tree /dev
readlink /dev/stdin
readlink /dev/char/10:200
devfile /dev fuse 10 229 020666
devfile /dev fuse 10 229 020666
devfile /dev sub/dir/node 4 1 020600 uid=5 gid=6
devfile /dev blk 8 0 060660 gid=6
devfile /dev fifo 0 0 010644
devfile / /dev/abs 1 9 020666
devfile / /other/node 1 10 020666
devfile / /dev/sub/../x 1 11 020666
devfile /dev null 9 9 020600
tree /dev
`,
	`newsf
devinit
mkdir /d 0755
mkdir /e 0755
devmount dev /d shm=01777
devmount dev /e shm=0700
tree /d
tree /e
mknod /d/char 0100644
devfile /d tty 5 0 020666
devfile /d nochar/../tty1 4 1 020620
mkdir /d/block 0755
mknod /d/block/8:0 0100644
devfile /d sda 8 0 060660
devfile /d shm/x 1 1 020600
tree /d
`,
}

var sfInetScripts = []string{
	// Root namespaces and children created from creators.
	`newsf
nsfs
inetroot r full cplain
inetinfo r
inetchild c1 r
inetchild c2 r newuser
inetchild c3 c1
inetinfo c3
inetpause r
inetresume r
inetrestorechildren r
inetrestorechildren r
inetcb 0 pause
inetdestroy c2
inetpause r
inetdestroy c3
inetdestroy c1
inetpause r
inetdestroy r
inetcap r 12 root
inetcap r 12 user
inetinode r
inetinode c1
ctxstack
origin
origin 5 9
`,
	// Root namespaces without a creator take one from their stack.
	`newsf
inetroot a plain none
inetchild a1 a
inetroot b plain+cpub none
inetchild b1 b
inetroot c pub+rcb none
inetchild c1 c
inetroot d none none
inetchild d1 d
inetroot e cb rfull
inetchild e1 e
inetchild e2 e1
inetcb 0 resume
`,
	// Restoring root stacks.
	`newsf
inetroot r full rplain
inetchild c r
inetrestoreroot r same
inetrestoreroot r plain
inetroot q pub none
inetchild qc q
inetrestoreroot q cb
inetroot n none none
inetrestoreroot n full+cpub
inetchild nc n
inetrestoreroot nc none
inetrestoreroot nc pub
inetresetstack nc
inetroot m cb none
inetchild mc m
inetresetstack mc
inetrestoreroot mc none
inetroot k none none
inetrestoreroot k none
`,
	// Abstract sockets.
	`newsf
inetroot r none none
sock s1
sock s2
abind r foo s1
abind r foo s2
aget r foo
aget r bar
abind r '' s2
aget r s2
sockdec s1
aget r foo
arm r foo s2
aget r foo
arm r foo s1
aget r foo
arm r foo s1
arm r s2 s2
aget r s2
`,
	// Netlink multicast groups.
	`newsf
inetroot r none none
nlsock a 0 1
nlsock b 0 ffffffff
nlsock c 0 0
nlsock d 15 ffffffff
nlsock e 0 550
mcadd r a
mcadd r b
mcadd r c
mcadd r d
mcadd r e
mcadd r a
mcev r change
mcev r delete
mcev r addr 2 add
mcev r addr 10 del
mcev r addr 1 add
mcev r route 2 add 600
mcev r route 10 del 0
mcev r route 7 add 0
mcrm r a
mcrm r a
mcrm r d
mcev r change
`,
	// TestStack.
	`newsf
ts new
ts iface 3 eth1 1500
ts iface 1 lo 65536
ts iface 2 eth0 1400
ts ifaces
ts rmiface 2
ts ifaces
ts addaddr 1 2 8 aaaa
ts addaddr 1 2 24 bbbb
ts addaddr 3 10 64 cccc
ts addrs
ts rmaddr 1 2 8 aaaa
ts addrs
ts rmaddr 3 10 64 cccc
ts addrs
ts rmaddr 9 2 8 aaaa
ts knobs
ts reset
`,
}

func sfGolden(dir string, scripts []string) error {
	var outs []string
	for run := 0; run < 4; run++ {
		var b strings.Builder
		for _, script := range scripts {
			sf := &sfState{}
			for _, line := range strings.Split(strings.TrimSpace(script), "\n") {
				line = strings.TrimSpace(line)
				if os.Getenv("VT_TRACE") != "" {
					fmt.Fprintln(os.Stderr, line)
				}
				fmt.Fprintf(&b, "%s => %s\n", line, sf.run(line))
			}
		}
		outs = append(outs, b.String())
		if outs[run] != outs[0] {
			return fmt.Errorf("%s scripts are not deterministic: run %d differs", filepath.Base(dir), run)
		}
	}
	return createText(filepath.Join(dir, "scripts.txt"), func(w *bufio.Writer) {
		w.WriteString(outs[0])
	})
}
