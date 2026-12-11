package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/lisafs"
	"z.gfire.dev/gvx/pkg/unet"
)

// lisafsTap sits between a client and one server connection. It forwards
// client requests, records every exchange, and lets the test inject raw
// request frames while the client is idle.
type lisafsTap struct {
	name   string
	mu     sync.Mutex
	server *unet.Socket
	out    func(format string, a ...any)
}

// exchange sends one request frame to the server and returns its response.
func (t *lisafsTap) exchange(req []byte) ([]byte, []int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.out("req %s %s", t.name, hex.EncodeToString(req))
	if err := lisafsWriteMsg(t.server, req, nil); err != nil {
		return nil, nil, err
	}
	resp, fds, err := lisafsReadMsg(t.server, 4)
	if err != nil {
		return nil, nil, err
	}
	t.out("resp %s %d %s", t.name, len(fds), hex.EncodeToString(resp))
	return resp, fds, nil
}

// relay forwards requests from the client socket until it closes.
func (t *lisafsTap) relay(client *unet.Socket, done chan<- struct{}) {
	defer close(done)
	for {
		req, _, err := lisafsReadMsg(client, 0)
		if err != nil {
			t.server.Shutdown()
			return
		}
		resp, fds, err := t.exchange(req)
		if err != nil {
			return
		}
		if err := lisafsWriteMsg(client, resp, fds); err != nil {
			return
		}
		for _, fd := range fds {
			unix.Close(fd)
		}
	}
}

// raw sends a hand-built request payload as message mid and returns the
// response payload.
func (t *lisafsTap) raw(mid lisafs.MID, payload []byte) []byte {
	frame := make([]byte, 8+len(payload))
	binary.LittleEndian.PutUint32(frame, uint32(len(payload)))
	binary.LittleEndian.PutUint16(frame[4:], uint16(mid))
	copy(frame[8:], payload)
	resp, fds, err := t.exchange(frame)
	if err != nil {
		panic(err)
	}
	for _, fd := range fds {
		unix.Close(fd)
	}
	return resp[8:]
}

type lisafsMarshaller interface {
	SizeBytes() int
	MarshalBytes([]byte) []byte
}

func (t *lisafsTap) msg(mid lisafs.MID, m lisafsMarshaller) []byte {
	b := make([]byte, m.SizeBytes())
	m.MarshalBytes(b)
	return t.raw(mid, b)
}

// open sends an OpenAt request and returns the new FD, or 0 on failure.
func (t *lisafsTap) open(fd lisafs.FDID, flags uint32) lisafs.FDID {
	p := t.msg(lisafs.OpenAt, &lisafs.OpenAtReq{FD: fd, Flags: flags})
	if len(p) != 8 {
		return 0
	}
	return lisafs.FDID(binary.LittleEndian.Uint64(p))
}

// TestGoldenLisafsServer records the Go lisafs server, serving the memfs
// fixture (lisafs_memfs_test.go), answering the Go client and injected raw
// requests on two connections. GVX_GOLDEN_LISAFS names the output
// directory.
//
// server.txt:
//
//	conn <c> <mount> <readonly> <walkstat> <maxsize> <unsupported MIDs>
//	req <c> <hex>          a request frame (header and payload)
//	resp <c> <nfds> <hex>  the response frame and its FD count
//	res <op> <result>      what the client API returned
func TestGoldenLisafsServer(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_LISAFS")
	if dir == "" {
		t.Skip("GVX_GOLDEN_LISAFS not set")
	}
	var (
		linesMu sync.Mutex
		lines   []string
	)
	out := func(format string, a ...any) {
		linesMu.Lock()
		defer linesMu.Unlock()
		lines = append(lines, fmt.Sprintf(format, a...))
	}
	fs := newMemServerFS()
	server := lisafs.NewServer()
	type conn struct {
		tap    *lisafsTap
		client *lisafs.Client
		root   lisafs.Inode
		done   chan struct{}
	}
	connect := func(name, mount string, opts lisafs.ConnectionOpts, maxSize uint32, without lisafs.MID) *conn {
		var mids []lisafs.MID
		for _, m := range memAllMIDs() {
			if m != without {
				mids = append(mids, m)
			}
		}
		out("conn %s %s %v %v %d %d", name, mount, opts.Readonly, opts.WalkStatSupported, maxSize, without)
		clientSock, relayClient, err := unet.SocketPair(false)
		if err != nil {
			t.Fatal(err)
		}
		relayServer, serverSock, err := unet.SocketPair(false)
		if err != nil {
			t.Fatal(err)
		}
		c, err := server.CreateConnection(serverSock, mount, opts, &memConnImpl{fs: fs, maxSize: maxSize, supported: mids})
		if err != nil {
			t.Fatal(err)
		}
		server.StartConnection(c)
		k := &conn{tap: &lisafsTap{name: name, server: relayServer, out: out}, done: make(chan struct{})}
		go k.tap.relay(relayClient, k.done)
		client, root, hostFD, err := lisafs.NewClient(clientSock)
		if err != nil {
			t.Fatal(err)
		}
		if hostFD >= 0 {
			unix.Close(hostFD)
		}
		k.client, k.root = client, root
		return k
	}

	ctx := context.Background()
	newFD := func(c *lisafs.Client, id lisafs.FDID) *lisafs.ClientFD {
		f := c.NewFD(id)
		return &f
	}
	errText := func(err error) string {
		if err == nil {
			return "ok"
		}
		if e, ok := err.(unix.Errno); ok {
			return fmt.Sprintf("errno_%d", int(e))
		}
		return strings.ReplaceAll(err.Error(), " ", "_")
	}
	inodeText := func(i lisafs.Inode) string {
		b := make([]byte, i.SizeBytes())
		i.MarshalUnsafe(b)
		return hex.EncodeToString(b)
	}
	closeHost := func(fd int) bool {
		if fd >= 0 {
			unix.Close(fd)
		}
		return fd >= 0
	}

	a := connect("a", "/", lisafs.ConnectionOpts{}, 1<<20, 0)
	out("res mount-a %s", inodeText(a.root))
	ra := a.tap
	rootFD := a.client.NewFD(a.root.ControlFD)
	rootID := a.root.ControlFD

	// Malformed and unsupported requests.
	ra.raw(lisafs.Error, nil)
	ra.raw(99, nil)
	ra.raw(lisafs.Mount, nil)
	ra.raw(lisafs.FStat, []byte{1, 0, 0, 0})
	ra.raw(lisafs.Walk, []byte{1, 0, 0, 0, 0, 0, 0, 0, 5, 0})

	// Walks.
	fileIno, err := rootFD.Walk(ctx, "file")
	out("res walk %s %s", errText(err), inodeText(fileIno))
	fileID := fileIno.ControlFD
	fileFD := a.client.NewFD(fileID)
	_, err = rootFD.Walk(ctx, "missing")
	out("res walk-missing %s", errText(err))
	status, inodes, err := rootFD.WalkMultiple(ctx, []string{"dir", "sub", "none"})
	out("res walk-multiple %s %d %d", errText(err), status, len(inodes))
	for _, i := range inodes {
		out("res walk-multiple-inode %s", inodeText(i))
	}
	dirID := inodes[0].ControlFD
	status, inodes, err = rootFD.WalkMultiple(ctx, []string{"lnk", "x"})
	out("res walk-symlink %s %d %d", errText(err), status, len(inodes))
	lnkID := inodes[0].ControlFD
	stats, err := rootFD.WalkStat(ctx, []string{"", "dir", "sub", "none"})
	out("res walk-stat %s %d", errText(err), len(stats))
	stats, err = rootFD.WalkStat(ctx, []string{"lnk", "x"})
	out("res walk-stat-symlink %s %d", errText(err), len(stats))
	ra.msg(lisafs.Walk, &lisafs.WalkReq{DirFD: fileID, Path: lisafs.StringArray{"x"}})
	for _, bad := range []string{"..", ".", "a/b", ""} {
		ra.msg(lisafs.Walk, &lisafs.WalkReq{DirFD: rootID, Path: lisafs.StringArray{"dir", bad}})
	}
	ra.msg(lisafs.WalkStat, &lisafs.WalkReq{DirFD: fileID, Path: lisafs.StringArray{""}})
	ra.msg(lisafs.WalkStat, &lisafs.WalkReq{DirFD: fileID, Path: lisafs.StringArray{"x"}})
	ra.msg(lisafs.WalkStat, &lisafs.WalkReq{DirFD: rootID, Path: lisafs.StringArray{"dir", ".."}})
	ra.msg(lisafs.WalkStat, &lisafs.WalkReq{DirFD: rootID, Path: lisafs.StringArray{"file", "x"}})

	// Stat, open, read, and write.
	var st lisafs.Statx
	err = fileFD.StatTo(ctx, &st)
	out("res stat %s %d %d", errText(err), st.Size, st.Ino)
	openID, openHost, err := fileFD.OpenAt(ctx, unix.O_RDWR)
	out("res open %s %d %v", errText(err), openID, closeHost(openHost))
	openFD := a.client.NewFD(openID)
	buf := make([]byte, 64)
	n, err := openFD.Read(ctx, buf, 2)
	out("res read %s %d %s", errText(err), n, hex.EncodeToString(buf[:n]))
	n, err = openFD.Write(ctx, []byte("hello"), 3)
	out("res write %s %d", errText(err), n)
	n, err = openFD.Read(ctx, buf[:10], 0)
	out("res read2 %s %d %s", errText(err), n, hex.EncodeToString(buf[:n]))
	n, err = openFD.Write(ctx, []byte("x"), 2<<20)
	out("res write-big %s %d", errText(err), n)
	ra.msg(lisafs.FStat, &lisafs.StatReq{FD: openID})
	ra.msg(lisafs.Walk, &lisafs.WalkReq{DirFD: openID, Path: lisafs.StringArray{"x"}})
	ra.open(rootID, unix.O_RDWR)
	ra.open(rootID, unix.O_RDONLY|unix.O_TRUNC)
	rawDir := ra.open(rootID, unix.O_RDONLY|unix.O_CREAT|unix.O_DIRECTORY|unix.O_NOFOLLOW)
	ra.open(lnkID, unix.O_RDONLY)
	wronly := ra.open(fileID, unix.O_WRONLY)
	ra.msg(lisafs.PRead, &lisafs.PReadReq{FD: wronly, Count: 4})
	ra.msg(lisafs.PWrite, &lisafs.PWriteReq{FD: rawDir, Offset: 0, NumBytes: 2, Buf: []byte("zz")})
	ra.msg(lisafs.PWrite, &lisafs.PWriteReq{FD: wronly, Offset: 1, NumBytes: 2, Buf: []byte("zz")})
	ra.msg(lisafs.PRead, &lisafs.PReadReq{FD: openID, Count: 0xffffffff})
	ra.msg(lisafs.PRead, &lisafs.PReadReq{FD: openID, Count: 8, Offset: 100})
	ra.msg(lisafs.PRead, &lisafs.PReadReq{FD: openID, Count: 8, Offset: 4})
	ra.msg(lisafs.Getdents64, &lisafs.Getdents64Req{DirFD: openID, Count: 100})
	ra.msg(lisafs.FSync, &lisafs.FsyncReq{FDs: []lisafs.FDID{openID, 9999, rawDir}})
	ra.msg(lisafs.FSync, &lisafs.FsyncReq{FDs: []lisafs.FDID{rawDir, openID}})
	ra.msg(lisafs.Close, &lisafs.CloseReq{FDs: []lisafs.FDID{12345, wronly}})

	// Creation.
	newIno, newID, newHost, err := rootFD.OpenCreateAt(ctx, "new", unix.O_RDWR, 0o644, lisafs.NoUID, lisafs.NoGID)
	out("res create %s %s %d %v", errText(err), inodeText(newIno), newID, closeHost(newHost))
	_, _, _, err = rootFD.OpenCreateAt(ctx, "new", unix.O_RDWR, 0o644, lisafs.NoUID, lisafs.NoGID)
	out("res create-again %s", errText(err))
	_, _, _, err = rootFD.OpenCreateAt(ctx, "x/y", unix.O_RDWR, 0o644, lisafs.NoUID, lisafs.NoGID)
	out("res create-bad %s", errText(err))
	_, _, _, err = fileFD.OpenCreateAt(ctx, "x", unix.O_RDWR, 0o644, lisafs.NoUID, lisafs.NoGID)
	out("res create-notdir %s", errText(err))
	dirIno, err := rootFD.MkdirAt(ctx, "d2", 0o755, 5, 6)
	out("res mkdir %s %s", errText(err), inodeText(dirIno))
	_, err = rootFD.MkdirAt(ctx, "panic", 0o755, lisafs.NoUID, lisafs.NoGID)
	out("res mkdir-panic %s", errText(err))
	lnIno, err := rootFD.SymlinkAt(ctx, "ln", "file", lisafs.NoUID, lisafs.NoGID)
	out("res symlink %s %s", errText(err), inodeText(lnIno))
	lnFD := a.client.NewFD(lnIno.ControlFD)
	target, err := lnFD.ReadLinkAt(ctx)
	out("res readlink %s %s", errText(err), target)
	_, err = fileFD.ReadLinkAt(ctx)
	out("res readlink-file %s", errText(err))
	hardIno, err := rootFD.LinkAt(ctx, fileID, "hard")
	out("res link %s %s", errText(err), inodeText(hardIno))
	_, err = rootFD.LinkAt(ctx, dirID, "hard2")
	out("res link-dir %s", errText(err))
	fifoIno, err := rootFD.MknodAt(ctx, "fifo", linux.S_IFIFO|0o644, lisafs.NoUID, lisafs.NoGID, 0, 0)
	out("res mknod %s %s", errText(err), inodeText(fifoIno))
	chrIno, err := rootFD.MknodAt(ctx, "chr", linux.S_IFCHR|0o600, lisafs.NoUID, lisafs.NoGID, 3, 1)
	out("res mknod-chr %s %s", errText(err), inodeText(chrIno))
	_, err = rootFD.MknodAt(ctx, "md", linux.S_IFDIR|0o600, lisafs.NoUID, lisafs.NoGID, 0, 0)
	out("res mknod-dir %s", errText(err))
	ra.open(fifoIno.ControlFD, unix.O_RDONLY)
	nullIno, err := rootFD.Walk(ctx, "null")
	out("res walk-null %s", errText(err))
	nullOpen, nullHost, err := newFD(a.client, nullIno.ControlFD).OpenAt(ctx, unix.O_RDWR)
	out("res open-null %s %d %v", errText(err), nullOpen, closeHost(nullHost))

	// Attributes.
	mask, serr, err := fileFD.SetStat(ctx, &linux.Statx{Mask: linux.STATX_SIZE | linux.STATX_MODE | linux.STATX_MTIME, Size: 7, Mode: 0o600, Mtime: linux.StatxTimestamp{Sec: 42}})
	out("res setstat %s %d %s", errText(err), mask, errText(serr))
	mask, serr, err = newFD(a.client, dirID).SetStat(ctx, &linux.Statx{Mask: linux.STATX_SIZE | linux.STATX_UID | linux.STATX_GID | linux.STATX_ATIME, Size: 1, UID: 7, GID: 8, Atime: linux.StatxTimestamp{Sec: 9}})
	out("res setstat-dir %s %d %s", errText(err), mask, errText(serr))
	ra.msg(lisafs.SetStat, &lisafs.SetStatReq{FD: fileID, Mask: linux.STATX_INO})
	ra.msg(lisafs.SetStat, &lisafs.SetStatReq{FD: openID, Mask: linux.STATX_SIZE})
	var sfs lisafs.StatFS
	err = rootFD.StatFSTo(ctx, &sfs)
	out("res statfs %s %d %d %d", errText(err), sfs.Type, sfs.Files, sfs.NameLength)
	out("res allocate %s", errText(openFD.Allocate(ctx, 0, 0, 100)))
	out("res allocate-mode %s", errText(openFD.Allocate(ctx, 1, 0, 10)))
	ra.msg(lisafs.FAllocate, &lisafs.FAllocateReq{FD: rawDir, Length: 1})

	// Directory listings.
	dirOpenID, dirHost, err := rootFD.OpenAt(ctx, unix.O_RDONLY)
	out("res open-dir %s %d %v", errText(err), dirOpenID, closeHost(dirHost))
	dirOpenFD := a.client.NewFD(dirOpenID)
	for _, count := range []int32{4096, 4096, -60, 60, 60} {
		dirents, err := dirOpenFD.Getdents64(ctx, count)
		out("res getdents %d %s %d", count, errText(err), len(dirents))
		for _, d := range dirents {
			out("res dirent %d %d %d %s", d.Ino, d.Off, d.Type, d.Name)
		}
	}

	// Extended attributes.
	for _, x := range []struct {
		name string
		size uint64
	}{{"user.a", 64}, {"user.b", 4}, {"user.b", 0}, {"user.none", 64}} {
		v, err := fileFD.GetXattr(ctx, x.name, x.size)
		out("res getxattr %s %d %s %s", x.name, x.size, errText(err), v)
	}
	out("res setxattr %s", errText(fileFD.SetXattr(ctx, "user.c", "vc", 0)))
	out("res setxattr-create %s", errText(fileFD.SetXattr(ctx, "user.c", "x", unix.XATTR_CREATE)))
	out("res setxattr-replace %s", errText(fileFD.SetXattr(ctx, "user.d", "x", unix.XATTR_REPLACE)))
	for _, size := range []uint64{0, 5, 1 << 40} {
		names, err := fileFD.ListXattr(ctx, size)
		out("res listxattr %d %s %s", size, errText(err), strings.Join(names, ","))
	}
	out("res removexattr %s", errText(fileFD.RemoveXattr(ctx, "user.a")))
	out("res removexattr-again %s", errText(fileFD.RemoveXattr(ctx, "user.a")))
	ra.msg(lisafs.FGetXattr, &lisafs.FGetXattrReq{FD: fileID, Name: "user.b", BufSize: 0xffffffff})

	// Sockets.
	sockIno, bound, err := rootFD.BindAt(ctx, unix.SOCK_STREAM, "sock", 0o755, lisafs.NoUID, lisafs.NoGID)
	out("res bind %s %s %v", errText(err), inodeText(sockIno), bound != nil && bound.NotificationFD() >= 0)
	_, _, err = rootFD.BindAt(ctx, unix.SOCK_DGRAM, "sock2", 0o755, lisafs.NoUID, lisafs.NoGID)
	out("res bind-dgram %s", errText(err))
	_, err = bound.Accept(ctx)
	out("res accept-early %s", errText(err))
	out("res listen-bad %s", errText(bound.Listen(ctx, -1)))
	out("res listen %s", errText(bound.Listen(ctx, 5)))
	fd, err := bound.Accept(ctx)
	out("res accept %s %v", errText(err), closeHost(fd))
	sockFD := a.client.NewFD(sockIno.ControlFD)
	fd, err = sockFD.Connect(ctx, unix.SOCK_STREAM, lisafs.NoUID, lisafs.NoGID, nil)
	out("res connect %s %v", errText(err), closeHost(fd))
	fd, err = sockFD.Connect(ctx, unix.SOCK_DGRAM, lisafs.NoUID, lisafs.NoGID, nil)
	out("res connect-dgram %s %v", errText(err), closeHost(fd))
	fd, err = sockFD.Connect(ctx, unix.SOCK_STREAM, 5, 6, []lisafs.GID{1})
	out("res connect-groups %s %v", errText(err), closeHost(fd))
	fd, err = sockFD.Connect(ctx, unix.SOCK_STREAM, 5, 6, []lisafs.GID{1, 2, 3})
	out("res connect-groups-many %s %v", errText(err), closeHost(fd))
	fd, err = fileFD.Connect(ctx, unix.SOCK_STREAM, lisafs.NoUID, lisafs.NoGID, nil)
	out("res connect-file %s %v", errText(err), closeHost(fd))
	ra.msg(lisafs.ConnectWithCreds, &lisafs.ConnectWithCredsReq{ConnectReq: lisafs.ConnectReq{FD: sockIno.ControlFD, SockType: unix.SOCK_STREAM}, UID: 0, GID: 0})
	ra.msg(lisafs.ConnectWithCreds, &lisafs.ConnectWithCredsReq{ConnectReq: lisafs.ConnectReq{FD: sockIno.ControlFD, SockType: unix.SOCK_STREAM}, UID: 1, GID: 0})
	ra.msg(lisafs.Listen, &lisafs.ListenReq{FD: sockIno.ControlFD})
	ra.msg(lisafs.Accept, &lisafs.AcceptReq{FD: fileID})

	// A second, read-only connection mounted on /dir.
	b := connect("b", "/dir", lisafs.ConnectionOpts{Readonly: true, WalkStatSupported: true}, 4096, lisafs.Flush)
	out("res mount-b %s", inodeText(b.root))
	rb := b.tap
	bRoot := b.client.NewFD(b.root.ControlFD)
	f2Ino, err := bRoot.Walk(ctx, "f2")
	out("res b-walk %s %s", errText(err), inodeText(f2Ino))
	stats, err = bRoot.WalkStat(ctx, []string{"", "sub", "none"})
	out("res b-walk-stat %s %d", errText(err), len(stats))
	stats, err = bRoot.WalkStat(ctx, []string{"f2", "x"})
	out("res b-walk-stat-notdir %s %d", errText(err), len(stats))
	f2Open, _, err := newFD(b.client, f2Ino.ControlFD).OpenAt(ctx, unix.O_RDONLY)
	out("res b-open %s %d", errText(err), f2Open)
	_, _, err = newFD(b.client, f2Ino.ControlFD).OpenAt(ctx, unix.O_RDWR)
	out("res b-open-rw %s", errText(err))
	_, err = bRoot.MkdirAt(ctx, "m", 0o755, lisafs.NoUID, lisafs.NoGID)
	out("res b-mkdir %s", errText(err))
	out("res b-flush %s", errText(newFD(b.client, f2Open).Flush(ctx)))
	rb.msg(lisafs.Flush, &lisafs.FlushReq{FD: f2Open})
	rb.msg(lisafs.SetStat, &lisafs.SetStatReq{FD: f2Ino.ControlFD, Mask: linux.STATX_MODE})
	rb.open(f2Ino.ControlFD, unix.O_RDONLY|unix.O_TRUNC)
	rb.msg(lisafs.PRead, &lisafs.PReadReq{FD: f2Open, Count: 5000})
	rb.msg(lisafs.PRead, &lisafs.PReadReq{FD: f2Open, Count: 4088})
	rb.msg(lisafs.PWrite, &lisafs.PWriteReq{FD: f2Open, NumBytes: 1, Buf: []byte("q")})
	rb.raw(lisafs.FStat, make([]byte, 5000))
	many := make(lisafs.StringArray, 27)
	for i := range many {
		many[i] = "sub"
	}
	rb.msg(lisafs.Walk, &lisafs.WalkReq{DirFD: b.root.ControlFD, Path: many})
	rb.msg(lisafs.WalkStat, &lisafs.WalkReq{DirFD: b.root.ControlFD, Path: append(many, "x", "y")})
	for _, op := range []lisafs.MID{lisafs.UnlinkAt, lisafs.RenameAt, lisafs.RenameAt2, lisafs.FSetXattr, lisafs.FRemoveXattr, lisafs.FAllocate, lisafs.OpenCreateAt, lisafs.MknodAt, lisafs.SymlinkAt, lisafs.LinkAt, lisafs.BindAt} {
		rb.raw(op, nil)
	}

	// Removal and renames, seen from both connections.
	out("res unlink %s", errText(rootFD.UnlinkAt(ctx, "hard", 0)))
	out("res unlink-missing %s", errText(rootFD.UnlinkAt(ctx, "hard", 0)))
	out("res unlink-dir %s", errText(rootFD.UnlinkAt(ctx, "dir", 0)))
	out("res unlink-notempty %s", errText(rootFD.UnlinkAt(ctx, "dir", unix.AT_REMOVEDIR)))
	out("res rename %s", errText(rootFD.RenameAt(ctx, "new", rootID, "new2", 0)))
	out("res rename-same %s", errText(rootFD.RenameAt(ctx, "new2", rootID, "new2", 0)))
	out("res rename-noreplace %s", errText(rootFD.RenameAt(ctx, "new2", rootID, "file", linux.RENAME_NOREPLACE)))
	out("res rename-exchange %s", errText(rootFD.RenameAt(ctx, "fifo", rootID, "ln", linux.RENAME_EXCHANGE)))
	out("res rename-bad %s", errText(rootFD.RenameAt(ctx, "fifo", rootID, "ln", 8)))
	out("res rename-over %s", errText(rootFD.RenameAt(ctx, "new2", dirID, "f2", 0)))
	out("res rename-notdir %s", errText(rootFD.RenameAt(ctx, "fifo", fileID, "x", 0)))
	target, err = lnFD.ReadLinkAt(ctx)
	out("res readlink-after %s %s", errText(err), target)
	var st2 lisafs.Statx
	err = newFD(b.client, f2Ino.ControlFD).StatTo(ctx, &st2)
	out("res b-stat-replaced %s %d", errText(err), st2.Size)
	rb.open(f2Ino.ControlFD, unix.O_RDONLY)
	rb.msg(lisafs.PRead, &lisafs.PReadReq{FD: f2Open, Count: 16})
	f2New, err := bRoot.Walk(ctx, "f2")
	out("res b-walk-renamed %s %s", errText(err), inodeText(f2New))

	d2FD := a.client.NewFD(dirIno.ControlFD)
	subIno, err := d2FD.MkdirAt(ctx, "s", 0o700, lisafs.NoUID, lisafs.NoGID)
	out("res mkdir-sub %s %s", errText(err), inodeText(subIno))
	d2Open, _, err := d2FD.OpenAt(ctx, unix.O_RDONLY)
	out("res open-d2 %s %d", errText(err), d2Open)
	out("res unlink-sub %s", errText(d2FD.UnlinkAt(ctx, "s", unix.AT_REMOVEDIR)))
	out("res unlink-d2 %s", errText(rootFD.UnlinkAt(ctx, "d2", unix.AT_REMOVEDIR)))
	_, err = d2FD.MkdirAt(ctx, "t", 0o700, lisafs.NoUID, lisafs.NoGID)
	out("res mkdir-deleted %s", errText(err))
	status, inodes, err = d2FD.WalkMultiple(ctx, []string{"t"})
	out("res walk-deleted %s %d %d", errText(err), status, len(inodes))
	stats, err = newFD(a.client, subIno.ControlFD).WalkStat(ctx, []string{"", "x"})
	out("res walk-stat-deleted %s %d", errText(err), len(stats))
	_, err = newFD(a.client, d2Open).Getdents64(ctx, 100)
	out("res getdents-deleted %s", errText(err))
	mask, serr, err = d2FD.SetStat(ctx, &linux.Statx{Mask: linux.STATX_MODE, Mode: 0o700})
	out("res setstat-deleted %s %d %s", errText(err), mask, errText(serr))
	out("res setxattr-deleted %s", errText(d2FD.SetXattr(ctx, "user.x", "y", 0)))
	_, err = d2FD.ListXattr(ctx, 0)
	out("res listxattr-deleted %s", errText(err))
	_, err = d2FD.GetXattr(ctx, "user.x", 0)
	out("res getxattr-deleted %s", errText(err))
	out("res removexattr-deleted %s", errText(d2FD.RemoveXattr(ctx, "user.x")))
	out("res unlink-deleted %s", errText(d2FD.UnlinkAt(ctx, "x", 0)))
	out("res rename-deleted %s", errText(d2FD.RenameAt(ctx, "x", rootID, "y", 0)))
	_, _, err = d2FD.OpenAt(ctx, unix.O_RDONLY)
	out("res open-deleted %s", errText(err))
	ra.raw(lisafs.Channel, nil)

	// Final syncs and closes.
	out("res sync %s", errText(openFD.Sync(ctx)))
	out("res flush %s", errText(openFD.Flush(ctx)))
	bad := a.client.NewFD(9999)
	out("res stat-bad %s", errText(bad.StatTo(ctx, &st)))
	out("res syncfds %s", errText(a.client.SyncFDs(ctx, []lisafs.FDID{openID, newID})))
	for _, id := range []lisafs.FDID{openID, newID, dirOpenID, lnIno.ControlFD, fileID, dirID, lnkID, rawDir} {
		a.client.CloseFD(ctx, id, false)
	}
	out("res flushcloses %s", errText(a.client.FlushCloses(ctx)))
	bound.Close(ctx)
	b.client.Close()
	<-b.done
	a.client.Close()
	<-a.done
	server.Wait()
	server.Destroy()
	if err := os.WriteFile(filepath.Join(dir, "server.txt"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}
