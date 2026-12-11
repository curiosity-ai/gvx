package main

// memfs is a small in-memory lisafs server implementation for the server
// golden (lisafs_golden_test.go) and the server benchmark. Its C# twin is
// tests/Gvx.Tests/LisafsMemFS.cs; the two must stay identical. Every result
// is a function of the request sequence: inode numbers and times come from
// counters, listings are sorted, and host FDs are /dev/null descriptors.

import (
	"sort"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/lisafs"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
)

type memInode struct {
	ino                  uint64
	mode                 uint16
	uid, gid             uint32
	nlink                uint32
	rdevMajor, rdevMinor uint32
	data                 []byte
	target               string
	children             map[string]*memInode
	xattrs               map[string]string
	atime, mtime         int64
	ctime, btime         int64
}

type memFS struct {
	mu      sync.Mutex
	nextIno uint64
	clock   int64
	root    *memInode
}

func newMemFS() *memFS {
	fs := &memFS{}
	fs.root = fs.newInode(unix.S_IFDIR|0o755, 0, 0)
	return fs
}

// tick advances the logical clock. Callers hold fs.mu.
func (fs *memFS) tick() int64 {
	fs.clock++
	return fs.clock
}

func (fs *memFS) newInode(mode uint16, uid, gid uint32) *memInode {
	fs.nextIno++
	t := fs.tick()
	i := &memInode{ino: fs.nextIno, mode: mode, uid: uid, gid: gid, nlink: 1, atime: t, mtime: t, ctime: t, btime: t}
	if mode&unix.S_IFMT == unix.S_IFDIR {
		i.children = map[string]*memInode{}
		i.nlink = 2
	}
	return i
}

func (i *memInode) isDir() bool { return i.mode&unix.S_IFMT == unix.S_IFDIR }

// add populates the tree before serving: path is relative to the root.
func (fs *memFS) add(path string, mode uint16, data string) *memInode {
	dir := fs.root
	parts := strings.Split(path, "/")
	for _, p := range parts[:len(parts)-1] {
		dir = dir.children[p]
	}
	i := fs.newInode(mode, 1000, 1000)
	if mode&unix.S_IFMT == unix.S_IFLNK {
		i.target = data
	} else {
		i.data = []byte(data)
	}
	fs.link(dir, parts[len(parts)-1], i)
	return i
}

// link inserts i into dir. Callers hold fs.mu.
func (fs *memFS) link(dir *memInode, name string, i *memInode) {
	dir.children[name] = i
	if i.isDir() {
		dir.nlink++
	}
	t := fs.tick()
	dir.mtime, dir.ctime = t, t
}

func memOwner(uid lisafs.UID, gid lisafs.GID) (uint32, uint32) {
	u, g := uint32(uid), uint32(gid)
	if uid == lisafs.NoUID {
		u = 0
	}
	if gid == lisafs.NoGID {
		g = 0
	}
	return u, g
}

func (fs *memFS) statx(i *memInode) lisafs.Statx {
	size := uint64(len(i.data))
	switch i.mode & unix.S_IFMT {
	case unix.S_IFDIR:
		size = uint64(len(i.children))
	case unix.S_IFLNK:
		size = uint64(len(i.target))
	}
	return lisafs.Statx{
		Mask:      linux.STATX_BASIC_STATS,
		Blksize:   4096,
		Nlink:     i.nlink,
		UID:       i.uid,
		GID:       i.gid,
		Mode:      i.mode,
		Ino:       i.ino,
		Size:      size,
		Blocks:    (size + 511) / 512,
		Atime:     lisafs.StatxTimestamp{Sec: i.atime},
		Btime:     lisafs.StatxTimestamp{Sec: i.btime},
		Ctime:     lisafs.StatxTimestamp{Sec: i.ctime},
		Mtime:     lisafs.StatxTimestamp{Sec: i.mtime, Nsec: 5},
		RdevMajor: i.rdevMajor,
		RdevMinor: i.rdevMinor,
		DevMinor:  7,
	}
}

func memDevNull() int {
	fd, err := unix.Open("/dev/null", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		panic(err)
	}
	return fd
}

// memConnImpl implements lisafs.ConnectionImpl.
type memConnImpl struct {
	fs        *memFS
	maxSize   uint32
	supported []lisafs.MID
}

func (m *memConnImpl) Mount(c *lisafs.Connection, mountNode *lisafs.Node) (*lisafs.ControlFD, lisafs.Statx, int, error) {
	m.fs.mu.Lock()
	i := m.fs.root
	for _, p := range strings.Split(mountNode.FilePath(), "/") {
		if p == "" {
			continue
		}
		if i.children == nil || i.children[p] == nil {
			m.fs.mu.Unlock()
			return nil, lisafs.Statx{}, -1, unix.ENOENT
		}
		i = i.children[p]
	}
	stat := m.fs.statx(i)
	m.fs.mu.Unlock()
	fd := &memControlFD{fs: m.fs, inode: i}
	mountNode.IncRef()
	fd.ControlFD.Init(c, mountNode, linux.FileMode(i.mode), fd)
	return fd.FD(), stat, -1, nil
}

func (m *memConnImpl) SupportedMessages() []lisafs.MID { return m.supported }

func (m *memConnImpl) MaxMessageSize() uint32 { return m.maxSize }

// memAllMIDs lists every message the server handles.
func memAllMIDs() []lisafs.MID {
	var ms []lisafs.MID
	for m := lisafs.Mount; m <= lisafs.ConnectWithGroups; m++ {
		ms = append(ms, m)
	}
	return ms
}

type memControlFD struct {
	lisafs.ControlFD
	fs    *memFS
	inode *memInode
}

// newControlFD opens a control FD on child i of parent's node.
func (fd *memControlFD) newChild(name string, i *memInode) *memControlFD {
	var childNode *lisafs.Node
	parentNode := fd.Node()
	parentNode.WithChildrenMu(func() {
		childNode = parentNode.LookupChildLocked(name)
		if childNode == nil {
			childNode = &lisafs.Node{}
			childNode.InitLocked(name, parentNode)
		} else {
			childNode.IncRef()
		}
	})
	child := &memControlFD{fs: fd.fs, inode: i}
	child.ControlFD.Init(fd.Conn(), childNode, linux.FileMode(i.mode), child)
	return child
}

func (fd *memControlFD) FD() *lisafs.ControlFD { return &fd.ControlFD }

func (fd *memControlFD) Close() {}

func (fd *memControlFD) Stat() (lisafs.Statx, error) {
	fd.fs.mu.Lock()
	defer fd.fs.mu.Unlock()
	return fd.fs.statx(fd.inode), nil
}

func (fd *memControlFD) SetStat(stat lisafs.SetStatReq) (uint32, error) {
	fd.fs.mu.Lock()
	defer fd.fs.mu.Unlock()
	i := fd.inode
	var failureMask uint32
	var failureErr error
	if stat.Mask&unix.STATX_MODE != 0 {
		i.mode = i.mode&unix.S_IFMT | uint16(stat.Mode&0o7777)
	}
	if stat.Mask&unix.STATX_UID != 0 {
		i.uid = uint32(stat.UID)
	}
	if stat.Mask&unix.STATX_GID != 0 {
		i.gid = uint32(stat.GID)
	}
	if stat.Mask&unix.STATX_SIZE != 0 {
		if i.mode&unix.S_IFMT != unix.S_IFREG {
			failureMask |= unix.STATX_SIZE
			failureErr = unix.EINVAL
		} else {
			data := make([]byte, stat.Size)
			copy(data, i.data)
			i.data = data
			i.mtime = fd.fs.tick()
		}
	}
	if stat.Mask&unix.STATX_ATIME != 0 {
		i.atime = stat.Atime.Sec
	}
	if stat.Mask&unix.STATX_MTIME != 0 {
		i.mtime = stat.Mtime.Sec
	}
	i.ctime = fd.fs.tick()
	return failureMask, failureErr
}

func (fd *memControlFD) Walk(name string) (*lisafs.ControlFD, lisafs.Statx, error) {
	fd.fs.mu.Lock()
	child := fd.inode.children[name]
	if child == nil {
		fd.fs.mu.Unlock()
		return nil, lisafs.Statx{}, unix.ENOENT
	}
	stat := fd.fs.statx(child)
	fd.fs.mu.Unlock()
	return fd.newChild(name, child).FD(), stat, nil
}

func (fd *memControlFD) WalkStat(path lisafs.StringArray, recordStat func(lisafs.Statx)) error {
	fd.fs.mu.Lock()
	defer fd.fs.mu.Unlock()
	cur := fd.inode
	if len(path) > 0 && len(path[0]) == 0 {
		recordStat(fd.fs.statx(cur))
		path = path[1:]
	}
	for _, name := range path {
		if !cur.isDir() {
			return unix.ENOTDIR
		}
		child := cur.children[name]
		if child == nil {
			return nil
		}
		recordStat(fd.fs.statx(child))
		if child.mode&unix.S_IFMT == unix.S_IFLNK {
			return nil
		}
		cur = child
	}
	return nil
}

func (fd *memControlFD) Open(flags uint32) (*lisafs.OpenFD, int, error) {
	fd.fs.mu.Lock()
	switch fd.inode.mode & unix.S_IFMT {
	case unix.S_IFSOCK, unix.S_IFIFO:
		fd.fs.mu.Unlock()
		return nil, -1, unix.EPERM
	}
	if flags&unix.O_TRUNC != 0 {
		fd.inode.data = nil
		fd.inode.mtime = fd.fs.tick()
	}
	fd.fs.mu.Unlock()
	o := &memOpenFD{fs: fd.fs, inode: fd.inode}
	o.OpenFD.Init(&fd.ControlFD, flags, o)
	hostFD := -1
	if fd.inode.mode&unix.S_IFMT == unix.S_IFCHR {
		hostFD = memDevNull()
	}
	return &o.OpenFD, hostFD, nil
}

// create makes a new child; it panics for the name "panic" to test the
// server's recovery.
func (fd *memControlFD) create(name string, mode uint16, uid lisafs.UID, gid lisafs.GID) (*memInode, error) {
	if name == "panic" {
		panic("memfs: create panic")
	}
	fd.fs.mu.Lock()
	defer fd.fs.mu.Unlock()
	if fd.inode.children[name] != nil {
		return nil, unix.EEXIST
	}
	u, g := memOwner(uid, gid)
	i := fd.fs.newInode(mode, u, g)
	fd.fs.link(fd.inode, name, i)
	return i, nil
}

func (fd *memControlFD) childResult(name string, i *memInode) (*lisafs.ControlFD, lisafs.Statx) {
	fd.fs.mu.Lock()
	stat := fd.fs.statx(i)
	fd.fs.mu.Unlock()
	return fd.newChild(name, i).FD(), stat
}

func (fd *memControlFD) OpenCreate(mode linux.FileMode, uid lisafs.UID, gid lisafs.GID, name string, flags uint32) (*lisafs.ControlFD, lisafs.Statx, *lisafs.OpenFD, int, error) {
	i, err := fd.create(name, unix.S_IFREG|uint16(mode.Permissions()), uid, gid)
	if err != nil {
		return nil, lisafs.Statx{}, nil, -1, err
	}
	child, stat := fd.childResult(name, i)
	o := &memOpenFD{fs: fd.fs, inode: i}
	o.OpenFD.Init(child, flags, o)
	return child, stat, &o.OpenFD, -1, nil
}

func (fd *memControlFD) Mkdir(mode linux.FileMode, uid lisafs.UID, gid lisafs.GID, name string) (*lisafs.ControlFD, lisafs.Statx, error) {
	i, err := fd.create(name, unix.S_IFDIR|uint16(mode.Permissions()), uid, gid)
	if err != nil {
		return nil, lisafs.Statx{}, err
	}
	child, stat := fd.childResult(name, i)
	return child, stat, nil
}

func (fd *memControlFD) Mknod(mode linux.FileMode, uid lisafs.UID, gid lisafs.GID, name string, minor uint32, major uint32) (*lisafs.ControlFD, lisafs.Statx, error) {
	ftype := uint16(mode.FileType())
	if ftype == 0 {
		ftype = unix.S_IFREG
	}
	if ftype == unix.S_IFDIR || ftype == unix.S_IFLNK {
		return nil, lisafs.Statx{}, unix.EINVAL
	}
	i, err := fd.create(name, ftype|uint16(mode.Permissions()), uid, gid)
	if err != nil {
		return nil, lisafs.Statx{}, err
	}
	if ftype == unix.S_IFCHR || ftype == unix.S_IFBLK {
		i.rdevMajor, i.rdevMinor = major, minor
	}
	child, stat := fd.childResult(name, i)
	return child, stat, nil
}

func (fd *memControlFD) Symlink(name string, target string, uid lisafs.UID, gid lisafs.GID) (*lisafs.ControlFD, lisafs.Statx, error) {
	i, err := fd.create(name, unix.S_IFLNK|0o777, uid, gid)
	if err != nil {
		return nil, lisafs.Statx{}, err
	}
	i.target = target
	child, stat := fd.childResult(name, i)
	return child, stat, nil
}

func (fd *memControlFD) Link(dir lisafs.ControlFDImpl, name string) (*lisafs.ControlFD, lisafs.Statx, error) {
	d := dir.(*memControlFD)
	fd.fs.mu.Lock()
	if d.inode.children[name] != nil {
		fd.fs.mu.Unlock()
		return nil, lisafs.Statx{}, unix.EEXIST
	}
	fd.inode.nlink++
	fd.inode.ctime = fd.fs.tick()
	fd.fs.link(d.inode, name, fd.inode)
	fd.fs.mu.Unlock()
	child, stat := d.childResult(name, fd.inode)
	return child, stat, nil
}

func (fd *memControlFD) StatFS() (lisafs.StatFS, error) {
	fd.fs.mu.Lock()
	defer fd.fs.mu.Unlock()
	return lisafs.StatFS{Type: 0x01021994, BlockSize: 4096, Blocks: 1000, BlocksFree: 600, BlocksAvailable: 500, Files: fd.fs.nextIno + 100, FilesFree: 100, NameLength: 255}, nil
}

func (fd *memControlFD) Readlink(getLinkBuf func(uint32) []byte) (uint16, error) {
	fd.fs.mu.Lock()
	defer fd.fs.mu.Unlock()
	buf := getLinkBuf(uint32(len(fd.inode.target)))
	return uint16(copy(buf, fd.inode.target)), nil
}

func (fd *memControlFD) Connect(sockType uint32) (int, error) {
	if sockType != unix.SOCK_STREAM {
		return -1, unix.ECONNREFUSED
	}
	return memDevNull(), nil
}

func (fd *memControlFD) ConnectWithCreds(sockType uint32, uid lisafs.UID, gid lisafs.GID) (int, error) {
	if uid == 0 {
		return -1, unix.EACCES
	}
	return fd.Connect(sockType)
}

func (fd *memControlFD) ConnectWithGroups(sockType uint32, uid lisafs.UID, gid lisafs.GID, groups []lisafs.GID) (int, error) {
	if len(groups) > 2 {
		return -1, unix.EINVAL
	}
	return fd.ConnectWithCreds(sockType, uid, gid)
}

func (fd *memControlFD) BindAt(name string, sockType uint32, mode linux.FileMode, uid lisafs.UID, gid lisafs.GID) (*lisafs.ControlFD, lisafs.Statx, *lisafs.BoundSocketFD, int, error) {
	if sockType != unix.SOCK_STREAM {
		return nil, lisafs.Statx{}, nil, -1, unix.EINVAL
	}
	i, err := fd.create(name, unix.S_IFSOCK|uint16(mode.Permissions()), uid, gid)
	if err != nil {
		return nil, lisafs.Statx{}, nil, -1, err
	}
	child, stat := fd.childResult(name, i)
	b := &memBoundSocketFD{}
	b.BoundSocketFD.Init(child, b)
	return child, stat, &b.BoundSocketFD, memDevNull(), nil
}

func (fd *memControlFD) Unlink(name string, flags uint32) error {
	fd.fs.mu.Lock()
	defer fd.fs.mu.Unlock()
	i := fd.inode.children[name]
	if i == nil {
		return unix.ENOENT
	}
	if flags&unix.AT_REMOVEDIR != 0 {
		if !i.isDir() {
			return unix.ENOTDIR
		}
		if len(i.children) != 0 {
			return unix.ENOTEMPTY
		}
		fd.inode.nlink--
	} else if i.isDir() {
		return unix.EISDIR
	}
	delete(fd.inode.children, name)
	i.nlink--
	t := fd.fs.tick()
	i.ctime = t
	fd.inode.mtime, fd.inode.ctime = t, t
	return nil
}

func (fd *memControlFD) RenameAt(oldName string, newDir lisafs.ControlFDImpl, newName string) error {
	return fd.RenameAt2(oldName, newDir, newName, 0)
}

func (fd *memControlFD) RenameAt2(oldName string, newDir lisafs.ControlFDImpl, newName string, flags uint32) error {
	nd := newDir.(*memControlFD).inode
	od := fd.inode
	fd.fs.mu.Lock()
	defer fd.fs.mu.Unlock()
	src := od.children[oldName]
	if src == nil {
		return unix.ENOENT
	}
	dst := nd.children[newName]
	switch flags {
	case 0:
		if dst != nil && dst.isDir() && len(dst.children) != 0 {
			return unix.ENOTEMPTY
		}
		delete(od.children, oldName)
		if dst != nil {
			dst.nlink--
		}
		nd.children[newName] = src
	case linux.RENAME_NOREPLACE:
		if dst != nil {
			return unix.EEXIST
		}
		delete(od.children, oldName)
		nd.children[newName] = src
	case linux.RENAME_EXCHANGE:
		if dst == nil {
			return unix.ENOENT
		}
		od.children[oldName] = dst
		nd.children[newName] = src
	default:
		return unix.EINVAL
	}
	t := fd.fs.tick()
	src.ctime = t
	od.mtime, od.ctime = t, t
	nd.mtime, nd.ctime = t, t
	return nil
}

func (fd *memControlFD) Renamed() {}

func (fd *memControlFD) GetXattr(name string, size uint32, getValueBuf func(uint32) []byte) (uint16, error) {
	fd.fs.mu.Lock()
	defer fd.fs.mu.Unlock()
	v, ok := fd.inode.xattrs[name]
	if !ok {
		return 0, unix.ENODATA
	}
	if size != 0 && uint32(len(v)) > size {
		return 0, unix.ERANGE
	}
	buf := getValueBuf(uint32(len(v)))
	return uint16(copy(buf, v)), nil
}

func (fd *memControlFD) SetXattr(name string, value string, flags uint32) error {
	fd.fs.mu.Lock()
	defer fd.fs.mu.Unlock()
	_, ok := fd.inode.xattrs[name]
	if flags&unix.XATTR_CREATE != 0 && ok {
		return unix.EEXIST
	}
	if flags&unix.XATTR_REPLACE != 0 && !ok {
		return unix.ENODATA
	}
	if fd.inode.xattrs == nil {
		fd.inode.xattrs = map[string]string{}
	}
	fd.inode.xattrs[name] = value
	fd.inode.ctime = fd.fs.tick()
	return nil
}

func (fd *memControlFD) ListXattr(size uint64) (lisafs.StringArray, error) {
	fd.fs.mu.Lock()
	defer fd.fs.mu.Unlock()
	var names lisafs.StringArray
	total := uint64(0)
	for n := range fd.inode.xattrs {
		names = append(names, n)
		total += uint64(len(n)) + 1
	}
	sort.Strings(names)
	if size != 0 && total > size {
		return nil, unix.ERANGE
	}
	return names, nil
}

func (fd *memControlFD) RemoveXattr(name string) error {
	fd.fs.mu.Lock()
	defer fd.fs.mu.Unlock()
	if _, ok := fd.inode.xattrs[name]; !ok {
		return unix.ENODATA
	}
	delete(fd.inode.xattrs, name)
	fd.inode.ctime = fd.fs.tick()
	return nil
}

type memOpenFD struct {
	lisafs.OpenFD
	fs     *memFS
	inode  *memInode
	dirPos int
}

func (fd *memOpenFD) FD() *lisafs.OpenFD { return &fd.OpenFD }

func (fd *memOpenFD) Close() {}

func (fd *memOpenFD) Stat() (lisafs.Statx, error) {
	fd.fs.mu.Lock()
	defer fd.fs.mu.Unlock()
	return fd.fs.statx(fd.inode), nil
}

func (fd *memOpenFD) Sync() error {
	if fd.inode.mode&unix.S_IFMT == unix.S_IFDIR {
		return unix.EINVAL
	}
	return nil
}

func (fd *memOpenFD) Write(buf []byte, off uint64) (uint64, error) {
	fd.fs.mu.Lock()
	defer fd.fs.mu.Unlock()
	if off > 1<<20 {
		return 0, unix.EFBIG
	}
	end := off + uint64(len(buf))
	if end > uint64(len(fd.inode.data)) {
		data := make([]byte, end)
		copy(data, fd.inode.data)
		fd.inode.data = data
	}
	copy(fd.inode.data[off:], buf)
	fd.inode.mtime = fd.fs.tick()
	return uint64(len(buf)), nil
}

func (fd *memOpenFD) Read(buf []byte, off uint64) (uint64, error) {
	fd.fs.mu.Lock()
	defer fd.fs.mu.Unlock()
	if off >= uint64(len(fd.inode.data)) {
		return 0, nil
	}
	return uint64(copy(buf, fd.inode.data[off:])), nil
}

func (fd *memOpenFD) Allocate(mode, off, length uint64) error {
	fd.fs.mu.Lock()
	defer fd.fs.mu.Unlock()
	if mode != 0 {
		return unix.EOPNOTSUPP
	}
	if end := off + length; end > uint64(len(fd.inode.data)) {
		data := make([]byte, end)
		copy(data, fd.inode.data)
		fd.inode.data = data
	}
	return nil
}

func (fd *memOpenFD) Flush() error { return nil }

func (fd *memOpenFD) Getdent64(count uint32, seek0 bool, recordDirent func(lisafs.Dirent64)) error {
	fd.fs.mu.Lock()
	defer fd.fs.mu.Unlock()
	if seek0 {
		fd.dirPos = 0
	}
	names := make([]string, 0, len(fd.inode.children))
	for n := range fd.inode.children {
		names = append(names, n)
	}
	sort.Strings(names)
	used := uint32(0)
	for ; fd.dirPos < len(names); fd.dirPos++ {
		name := names[fd.dirPos]
		size := uint32(27 + len(name))
		if used+size > count {
			break
		}
		used += size
		i := fd.inode.children[name]
		recordDirent(lisafs.Dirent64{
			Ino:      primitive.Uint64(i.ino),
			DevMinor: 7,
			Off:      primitive.Uint64(fd.dirPos + 1),
			Type:     primitive.Uint8(i.mode >> 12),
			Name:     lisafs.SizedString(name),
		})
	}
	return nil
}

func (fd *memOpenFD) Renamed() {}

type memBoundSocketFD struct {
	lisafs.BoundSocketFD
	listening bool
}

func (fd *memBoundSocketFD) FD() *lisafs.BoundSocketFD { return &fd.BoundSocketFD }

func (fd *memBoundSocketFD) Listen(backlog int32) error {
	if backlog < 0 {
		return unix.EINVAL
	}
	fd.listening = true
	return nil
}

func (fd *memBoundSocketFD) Accept() (int, string, error) {
	if !fd.listening {
		return -1, "", unix.EINVAL
	}
	return memDevNull(), "peer", nil
}

func (fd *memBoundSocketFD) Close() {}

// newMemServerFS builds the tree both the golden and the benchmark serve.
func newMemServerFS() *memFS {
	fs := newMemFS()
	fs.add("file", unix.S_IFREG|0o644, "0123456789abcdefghij")
	fs.add("dir", unix.S_IFDIR|0o755, "")
	fs.add("dir/sub", unix.S_IFDIR|0o700, "")
	fs.add("dir/f2", unix.S_IFREG|0o600, "dir file")
	fs.add("lnk", unix.S_IFLNK|0o777, "dir/sub")
	fs.add("null", unix.S_IFCHR|0o666, "")
	fs.root.children["file"].xattrs = map[string]string{"user.a": "va", "user.b": "longer value"}
	return fs
}
