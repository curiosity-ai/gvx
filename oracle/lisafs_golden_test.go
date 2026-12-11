package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/lisafs"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
	"z.gfire.dev/gvx/pkg/unet"
	fsgofer "z.gfire.dev/gvx/runsc/gofer/fs"
)

// lisafsReadMsg reads one framed lisafs message (8-byte header, then
// payload) and any FDs sent with its first bytes.
func lisafsReadMsg(s *unet.Socket, wantFDs int) ([]byte, []int, error) {
	read := func(buf []byte, fdsWanted int) ([]int, error) {
		r := s.Reader(true)
		r.EnableFDs(fdsWanted)
		var fds []int
		got := false
		for n := 0; n < len(buf); {
			cur, err := r.ReadVec([][]byte{buf[n:]})
			if err != nil && (err != io.EOF || cur == 0) {
				return nil, err
			}
			if !got && cur > 0 {
				fds, _ = r.ExtractFDs()
				got = true
				r.EnableFDs(0)
			}
			n += cur
		}
		return fds, nil
	}
	hdr := make([]byte, 8)
	fds, err := read(hdr, wantFDs)
	if err != nil {
		return nil, nil, err
	}
	n := binary.LittleEndian.Uint32(hdr)
	msg := append(hdr, make([]byte, n)...)
	if n > 0 {
		if _, err := read(msg[8:], 0); err != nil {
			return nil, nil, err
		}
	}
	return msg, fds, nil
}

func lisafsWriteMsg(s *unet.Socket, msg []byte, fds []int) error {
	w := s.Writer(true)
	if len(fds) > 0 {
		w.PackFDs(fds...)
	}
	for n := 0; n < len(msg); {
		cur, err := w.WriteVec([][]byte{msg[n:]})
		if err != nil {
			return err
		}
		if n == 0 && cur > 0 {
			w.UnpackFDs()
		}
		n += cur
	}
	return nil
}

// lisafsNormalizer rewrites host-dependent fields of server responses:
// inode numbers become first-seen indexes, devices, times, and block
// counts become constants, and directory listings are sorted by name.
type lisafsNormalizer struct {
	inos map[uint64]uint64
	uid  uint32
	gid  uint32
}

func (z *lisafsNormalizer) stat(s *lisafs.Statx) {
	ino, ok := z.inos[s.Ino]
	if !ok {
		ino = uint64(len(z.inos) + 1)
		z.inos[s.Ino] = ino
	}
	s.Ino = ino
	s.DevMajor, s.DevMinor = 0, 1
	ts := lisafs.StatxTimestamp{Sec: 1700000000}
	s.Atime, s.Btime, s.Ctime, s.Mtime = ts, ts, ts, ts
	s.Blksize, s.Blocks = 4096, 0
	s.Attributes, s.AttributesMask = 0, 0
	if s.UID == z.uid {
		s.UID = 1000
	}
	if s.GID == z.gid {
		s.GID = 1000
	}
	if s.Mode&unix.S_IFMT == unix.S_IFDIR {
		s.Size, s.Nlink = 4096, 2
	}
}

func (z *lisafsNormalizer) inode(i *lisafs.Inode) { z.stat(&i.Stat) }

// fix rewrites the payload of response mid in place.
func (z *lisafsNormalizer) fix(mid lisafs.MID, p []byte) {
	type msg interface {
		CheckedUnmarshal([]byte) ([]byte, bool)
		MarshalBytes([]byte) []byte
	}
	var m msg
	var after func()
	switch mid {
	case lisafs.Mount:
		v := &lisafs.MountResp{}
		m, after = v, func() { z.inode(&v.Root) }
	case lisafs.FStat:
		v := &lisafs.Statx{}
		m, after = v, func() { z.stat(v) }
	case lisafs.Walk:
		v := &lisafs.WalkResp{}
		m, after = v, func() {
			for i := range v.Inodes {
				z.inode(&v.Inodes[i])
			}
		}
	case lisafs.WalkStat:
		v := &lisafs.WalkStatResp{}
		m, after = v, func() {
			for i := range v.Stats {
				z.stat(&v.Stats[i])
			}
		}
	case lisafs.OpenCreateAt:
		v := &lisafs.OpenCreateAtResp{}
		m, after = v, func() { z.inode(&v.Child) }
	case lisafs.MkdirAt:
		v := &lisafs.MkdirAtResp{}
		m, after = v, func() { z.inode(&v.ChildDir) }
	case lisafs.MknodAt:
		v := &lisafs.MknodAtResp{}
		m, after = v, func() { z.inode(&v.Child) }
	case lisafs.SymlinkAt:
		v := &lisafs.SymlinkAtResp{}
		m, after = v, func() { z.inode(&v.Symlink) }
	case lisafs.LinkAt:
		v := &lisafs.LinkAtResp{}
		m, after = v, func() { z.inode(&v.Link) }
	case lisafs.FStatFS:
		v := &lisafs.StatFS{}
		m, after = v, func() {
			*v = lisafs.StatFS{Type: 0x1021994, BlockSize: 4096, Blocks: 1000, BlocksFree: 500, BlocksAvailable: 400, Files: 100, FilesFree: 50, NameLength: 255}
		}
	case lisafs.Getdents64:
		v := &lisafs.Getdents64Resp{}
		m, after = v, func() {
			sort.Slice(v.Dirents, func(i, j int) bool { return v.Dirents[i].Name < v.Dirents[j].Name })
			for i := range v.Dirents {
				d := &v.Dirents[i]
				ino, ok := z.inos[uint64(d.Ino)]
				if !ok {
					ino = uint64(len(z.inos) + 1)
					z.inos[uint64(d.Ino)] = ino
				}
				d.Ino, d.DevMinor, d.DevMajor, d.Off = primitive.Uint64(ino), 1, 0, primitive.Uint64(i+1)
			}
		}
	default:
		return
	}
	if _, ok := m.CheckedUnmarshal(p); !ok {
		panic(fmt.Sprintf("cannot decode response %d", mid))
	}
	after()
	m.MarshalBytes(p)
}

// TestGoldenLisafs records a conversation between the Go lisafs client and
// the Go gofer server (runsc/gofer/fs) over a socket, through a relay that
// normalizes host-dependent response fields. GVX_GOLDEN_LISAFS names the
// output directory.
//
// conversation.txt:
//
//	req <hex>              a request frame (header and payload)
//	resp <nfds> <hex>      the normalized response frame and its FD count
//	res <op> <result>      what the client API returned
func TestGoldenLisafs(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_LISAFS")
	if dir == "" {
		t.Skip("GVX_GOLDEN_LISAFS not set")
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "file"), []byte("0123456789abcdefghij"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "dir", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := fsgofer.OpenProcSelfFD("/proc/self/fd"); err != nil {
		t.Fatal(err)
	}
	clientSock, relayClient, err := unet.SocketPair(false)
	if err != nil {
		t.Fatal(err)
	}
	relayServer, serverSock, err := unet.SocketPair(false)
	if err != nil {
		t.Fatal(err)
	}
	server := lisafs.NewServer()
	conn, err := server.CreateConnection(serverSock, root, fsgofer.ConnectionOpts(false), fsgofer.NewConnectionImpl(&fsgofer.Config{
		RUID: os.Getuid(), EUID: os.Geteuid(), RGID: os.Getgid(), EGID: os.Getegid(),
	}))
	if err != nil {
		t.Fatal(err)
	}
	server.StartConnection(conn)

	var (
		linesMu sync.Mutex
		lines   []string
	)
	out := func(format string, a ...any) {
		linesMu.Lock()
		defer linesMu.Unlock()
		lines = append(lines, fmt.Sprintf(format, a...))
	}
	z := &lisafsNormalizer{inos: map[uint64]uint64{}, uid: uint32(os.Getuid()), gid: uint32(os.Getgid())}
	relayDone := make(chan struct{})
	go func() {
		defer close(relayDone)
		for {
			req, _, err := lisafsReadMsg(relayClient, 0)
			if err != nil {
				relayServer.Shutdown()
				return
			}
			out("req %s", hex.EncodeToString(req))
			if err := lisafsWriteMsg(relayServer, req, nil); err != nil {
				return
			}
			resp, fds, err := lisafsReadMsg(relayServer, 4)
			if err != nil {
				return
			}
			z.fix(lisafs.MID(binary.LittleEndian.Uint16(resp[4:])), resp[8:])
			out("resp %d %s", len(fds), hex.EncodeToString(resp))
			if err := lisafsWriteMsg(relayClient, resp, fds); err != nil {
				return
			}
			for _, fd := range fds {
				unix.Close(fd)
			}
		}
	}()

	ctx := context.Background()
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
	client, rootIno, hostFD, err := lisafs.NewClient(clientSock)
	if err != nil {
		t.Fatal(err)
	}
	out("res mount %s %v", inodeText(rootIno), closeHost(hostFD))
	rootFD := client.NewFD(rootIno.ControlFD)
	fileIno, err := rootFD.Walk(ctx, "file")
	out("res walk %s %s", errText(err), inodeText(fileIno))
	_, err = rootFD.Walk(ctx, "missing")
	out("res walk-missing %s", errText(err))
	status, inodes, err := rootFD.WalkMultiple(ctx, []string{"dir", "sub", "none"})
	out("res walk-multiple %s %d %d", errText(err), status, len(inodes))
	for _, i := range inodes {
		out("res walk-multiple-inode %s", inodeText(i))
	}
	stats, err := rootFD.WalkStat(ctx, []string{"", "file"})
	out("res walk-stat %s %d", errText(err), len(stats))
	fileFD := client.NewFD(fileIno.ControlFD)
	var st lisafs.Statx
	err = fileFD.StatTo(ctx, &st)
	out("res stat %s %d %d", errText(err), st.Size, st.Ino)
	openID, openHost, err := fileFD.OpenAt(ctx, unix.O_RDWR)
	out("res open %s %d %v", errText(err), openID, closeHost(openHost))
	openFD := client.NewFD(openID)
	buf := make([]byte, 64)
	n, err := openFD.Read(ctx, buf, 2)
	out("res read %s %d %s", errText(err), n, hex.EncodeToString(buf[:n]))
	n, err = openFD.Write(ctx, []byte("hello"), 3)
	out("res write %s %d", errText(err), n)
	n, err = openFD.Read(ctx, buf[:10], 0)
	out("res read2 %s %d %s", errText(err), n, hex.EncodeToString(buf[:n]))
	newIno, newID, newHost, err := rootFD.OpenCreateAt(ctx, "new", unix.O_RDWR, 0o644, lisafs.NoUID, lisafs.NoGID)
	out("res create %s %s %d %v", errText(err), inodeText(newIno), newID, closeHost(newHost))
	dirIno, err := rootFD.MkdirAt(ctx, "d2", 0o755, lisafs.NoUID, lisafs.NoGID)
	out("res mkdir %s %s", errText(err), inodeText(dirIno))
	lnIno, err := rootFD.SymlinkAt(ctx, "ln", "file", lisafs.NoUID, lisafs.NoGID)
	out("res symlink %s %s", errText(err), inodeText(lnIno))
	lnFD := client.NewFD(lnIno.ControlFD)
	target, err := lnFD.ReadLinkAt(ctx)
	out("res readlink %s %s", errText(err), target)
	hardIno, err := rootFD.LinkAt(ctx, fileIno.ControlFD, "hard")
	out("res link %s %s", errText(err), inodeText(hardIno))
	fifoIno, err := rootFD.MknodAt(ctx, "fifo", linux.S_IFIFO|0o644, lisafs.NoUID, lisafs.NoGID, 0, 0)
	out("res mknod %s %s", errText(err), inodeText(fifoIno))
	mask, serr, err := fileFD.SetStat(ctx, &linux.Statx{Mask: linux.STATX_SIZE, Size: 7})
	out("res setstat %s %d %s", errText(err), mask, errText(serr))
	var sfs lisafs.StatFS
	err = rootFD.StatFSTo(ctx, &sfs)
	out("res statfs %s %d %d", errText(err), sfs.Type, sfs.NameLength)
	err = openFD.Allocate(ctx, 0, 0, 100)
	out("res allocate %s", errText(err))
	dirOpenID, dirHost, err := rootFD.OpenAt(ctx, unix.O_RDONLY)
	out("res open-dir %s %d %v", errText(err), dirOpenID, closeHost(dirHost))
	dirOpenFD := client.NewFD(dirOpenID)
	dirents, err := dirOpenFD.Getdents64(ctx, 4096)
	out("res getdents %s %d", errText(err), len(dirents))
	for _, d := range dirents {
		out("res dirent %d %d %d %s", d.Ino, d.Off, d.Type, d.Name)
	}
	out("res unlink %s", errText(rootFD.UnlinkAt(ctx, "hard", 0)))
	out("res rename %s", errText(rootFD.RenameAt(ctx, "new", rootIno.ControlFD, "new2", 0)))
	out("res rename2 %s", errText(rootFD.RenameAt(ctx, "new2", rootIno.ControlFD, "file", linux.RENAME_NOREPLACE)))
	out("res sync %s", errText(openFD.Sync(ctx)))
	out("res flush %s", errText(openFD.Flush(ctx)))
	_, err = fileFD.GetXattr(ctx, "user.x", 64)
	out("res getxattr %s", errText(err))
	bad := client.NewFD(9999)
	out("res stat-bad %s", errText(bad.StatTo(ctx, &st)))
	out("res syncfds %s", errText(client.SyncFDs(ctx, []lisafs.FDID{openID, newID})))
	for _, id := range []lisafs.FDID{openID, newID, dirOpenID, lnIno.ControlFD, fileIno.ControlFD} {
		client.CloseFD(ctx, id, false)
	}
	out("res flushcloses %s", errText(client.FlushCloses(ctx)))
	client.Close()
	<-relayDone
	if err := os.WriteFile(filepath.Join(dir, "conversation.txt"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}
