package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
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
	"z.gfire.dev/gvx/runsc/config"
	fsgofer "z.gfire.dev/gvx/runsc/gofer/fs"
)

// goferfsNormalizer rewrites host-dependent fields of gofer responses.
// Inode numbers become first-seen indexes, so hard links stay visible.
// Devices, block counts, and the statx mask bits past STATX_BTIME become
// constants. Times the scenario set (seconds below 1<<20) stay; host clock
// times become a constant. Directory sizes and listings are host-dependent,
// so sizes become 4096 and listings are sorted by name.
type goferfsNormalizer struct {
	inos map[uint64]uint64
}

func (z *goferfsNormalizer) ino(i uint64) uint64 {
	n, ok := z.inos[i]
	if !ok {
		n = uint64(len(z.inos) + 1)
		z.inos[i] = n
	}
	return n
}

func goferfsTime(t *lisafs.StatxTimestamp) {
	if t.Sec >= 1<<20 || t.Sec < 0 {
		*t = lisafs.StatxTimestamp{Sec: 1700000000}
	}
}

func (z *goferfsNormalizer) stat(s *lisafs.Statx) {
	s.Ino = z.ino(s.Ino)
	s.Mask &= linux.STATX_BASIC_STATS | linux.STATX_BTIME
	s.DevMajor, s.DevMinor = 0, 1
	goferfsTime(&s.Atime)
	goferfsTime(&s.Btime)
	goferfsTime(&s.Ctime)
	goferfsTime(&s.Mtime)
	s.Blksize, s.Blocks = 4096, 0
	if s.Mode&unix.S_IFMT == unix.S_IFDIR {
		s.Size = 4096
	}
}

// fix rewrites the payload of response mid in place.
func (z *goferfsNormalizer) fix(mid lisafs.MID, p []byte) {
	type msg interface {
		CheckedUnmarshal([]byte) ([]byte, bool)
		MarshalBytes([]byte) []byte
	}
	var m msg
	var after func()
	switch mid {
	case lisafs.Mount:
		v := &lisafs.MountResp{}
		m, after = v, func() { z.stat(&v.Root.Stat) }
	case lisafs.FStat:
		v := &lisafs.Statx{}
		m, after = v, func() { z.stat(v) }
	case lisafs.Walk:
		v := &lisafs.WalkResp{}
		m, after = v, func() {
			for i := range v.Inodes {
				z.stat(&v.Inodes[i].Stat)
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
		m, after = v, func() { z.stat(&v.Child.Stat) }
	case lisafs.MkdirAt:
		v := &lisafs.MkdirAtResp{}
		m, after = v, func() { z.stat(&v.ChildDir.Stat) }
	case lisafs.MknodAt:
		v := &lisafs.MknodAtResp{}
		m, after = v, func() { z.stat(&v.Child.Stat) }
	case lisafs.SymlinkAt:
		v := &lisafs.SymlinkAtResp{}
		m, after = v, func() { z.stat(&v.Symlink.Stat) }
	case lisafs.LinkAt:
		v := &lisafs.LinkAtResp{}
		m, after = v, func() { z.stat(&v.Link.Stat) }
	case lisafs.BindAt:
		v := &lisafs.BindAtResp{}
		m, after = v, func() { z.stat(&v.Child.Stat) }
	case lisafs.FStatFS:
		v := &lisafs.StatFS{}
		m, after = v, func() {
			*v = lisafs.StatFS{Type: 0x1021994, BlockSize: 4096, Blocks: 1000, BlocksFree: 500, BlocksAvailable: 400, Files: 100, FilesFree: 50, NameLength: v.NameLength}
		}
	case lisafs.Getdents64:
		v := &lisafs.Getdents64Resp{}
		m, after = v, func() {
			sort.Slice(v.Dirents, func(i, j int) bool { return v.Dirents[i].Name < v.Dirents[j].Name })
			for i := range v.Dirents {
				d := &v.Dirents[i]
				d.Ino = primitive.Uint64(z.ino(uint64(d.Ino)))
				d.Off = primitive.Uint64(i + 1)
				if d.DevMinor != 0 || d.DevMajor != 0 {
					d.DevMinor, d.DevMajor = 1, 0
				}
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

// goferfsTree is the host tree the scenario serves. Both sides build it
// from the mk lines of server.txt.
var goferfsTree = [][]string{
	{"dir", ".", "755"},
	{"file", "file", "644", "hello world\n"},
	{"xattr", "file", "user.a", "va"},
	{"xattr", "file", "user.b", "vbvbvb"},
	{"dir", "dir", "755"},
	{"file", "dir/f2", "600", "f2data"},
	{"dir", "dir/sub", "755"},
	{"file", "dir/sub/x", "644", "x"},
	{"symlink", "lnk", "dir"},
	{"symlink", "dangling", "nowhere"},
	{"dir", "one", "755"},
	{"file", "one/only", "644", ""},
	{"fifo", "fifo", "644"},
	{"big", "big", "644", "8192"},
	{"chr", "null", "666", "1", "3"},
}

func goferfsBuildTree(t *testing.T, root string, out func(string, ...any)) {
	for _, e := range goferfsTree {
		args := make([]string, len(e))
		for i, a := range e {
			args[i] = hex.EncodeToString([]byte(a))
		}
		out("mk %s", strings.Join(args, " "))
		p := filepath.Join(root, e[1])
		var mode uint32
		if len(e) > 2 && e[0] != "symlink" && e[0] != "xattr" {
			fmt.Sscanf(e[2], "%o", &mode)
		}
		var err error
		switch e[0] {
		case "dir":
			if e[1] != "." {
				err = unix.Mkdir(p, mode)
			}
			if err == nil {
				err = unix.Chmod(p, mode)
			}
		case "file":
			err = os.WriteFile(p, []byte(e[3]), 0)
			if err == nil {
				err = unix.Chmod(p, mode)
			}
		case "big":
			var n int
			fmt.Sscanf(e[3], "%d", &n)
			b := make([]byte, n)
			for i := range b {
				b[i] = byte(i % 251)
			}
			err = os.WriteFile(p, b, 0)
			if err == nil {
				err = unix.Chmod(p, mode)
			}
		case "xattr":
			err = unix.Setxattr(p, e[2], []byte(e[3]), 0)
		case "symlink":
			err = unix.Symlink(e[2], p)
		case "fifo":
			err = unix.Mkfifo(p, mode)
			if err == nil {
				err = unix.Chmod(p, mode)
			}
		case "chr":
			var maj, min uint32
			fmt.Sscanf(e[3], "%d", &maj)
			fmt.Sscanf(e[4], "%d", &min)
			err = unix.Mknod(p, unix.S_IFCHR|mode, int(unix.Mkdev(maj, min)))
			if err == nil {
				err = unix.Chmod(p, mode)
			}
		}
		if err != nil {
			t.Fatalf("mk %v: %v", e, err)
		}
	}
}

// TestGoldenGoferFs records the Go gofer server (runsc/gofer/fs) serving a
// temporary host tree to the Go lisafs client and raw requests, through
// the relay of lisafs_server_golden_test.go. Responses are normalized with
// goferfsNormalizer. GVX_GOLDEN_GOFERFS names the output directory.
//
// server.txt:
//
//	mk <hex fields...>     one entry of goferfsTree
//	conn <c> <mount> <readonly> <hostuds> <hostfifo> <chardev> <inodes> <donate> <cansetgroups> <reject>
//	req <c> <hex>          a request frame (header and payload)
//	resp <c> <nfds> <hex>  the normalized response frame and its FD count
//	res <op> <result>      what the client API returned
//	close <c>              the client hung up
func TestGoldenGoferFs(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_GOFERFS")
	if dir == "" {
		t.Skip("GVX_GOLDEN_GOFERFS not set")
	}
	if os.Geteuid() != 0 {
		t.Fatal("the gofer golden needs root: it changes owners and makes devices")
	}
	unix.Umask(0o022)
	var (
		linesMu sync.Mutex
		lines   []string
	)
	z := &goferfsNormalizer{inos: map[uint64]uint64{}}
	out := func(format string, a ...any) {
		linesMu.Lock()
		defer linesMu.Unlock()
		if strings.HasPrefix(format, "resp ") {
			frame, err := hex.DecodeString(a[2].(string))
			if err != nil {
				panic(err)
			}
			z.fix(lisafs.MID(binary.LittleEndian.Uint16(frame[4:])), frame[8:])
			a = []any{a[0], a[1], hex.EncodeToString(frame)}
		}
		lines = append(lines, fmt.Sprintf(format, a...))
	}
	root, err := os.MkdirTemp("", "gf")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	goferfsBuildTree(t, root, out)
	if err := fsgofer.OpenProcSelfFD("/proc/self/fd"); err != nil {
		t.Fatal(err)
	}

	server := lisafs.NewServer()
	type conn struct {
		tap    *lisafsTap
		client *lisafs.Client
		root   lisafs.Inode
		done   chan struct{}
	}
	type connCfg struct {
		readonly     bool
		hostUDS      config.HostUDS
		hostFifo     config.HostFifo
		charDev      config.CharacterDevicePolicy
		inodes       config.InodeNumbers
		donate       bool
		canSetGroups bool
		reject       bool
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
	closeHost := func(fd int) bool {
		if fd >= 0 {
			unix.Close(fd)
		}
		return fd >= 0
	}
	connect := func(name, mount string, cc connCfg) *conn {
		out("conn %s %s %v %d %d %d %d %v %v %v", name, mount, cc.readonly, cc.hostUDS, cc.hostFifo, cc.charDev, cc.inodes, cc.donate, cc.canSetGroups, cc.reject)
		clientSock, relayClient, err := unet.SocketPair(false)
		if err != nil {
			t.Fatal(err)
		}
		relayServer, serverSock, err := unet.SocketPair(false)
		if err != nil {
			t.Fatal(err)
		}
		impl := fsgofer.NewConnectionImpl(&fsgofer.Config{
			HostUDS:                cc.hostUDS,
			HostFifo:               cc.hostFifo,
			CharDevicePolicy:       cc.charDev,
			InodeNumbers:           cc.inodes,
			DonateMountPointFD:     cc.donate,
			RUID:                   os.Getuid(),
			EUID:                   os.Geteuid(),
			RGID:                   os.Getgid(),
			EGID:                   os.Getegid(),
			Groups:                 []int{0},
			CanSetGroups:           cc.canSetGroups,
			RejectDirOrSymlinkRoot: cc.reject,
		})
		c, err := server.CreateConnection(serverSock, root+mount, fsgofer.ConnectionOpts(cc.readonly), impl)
		if err != nil {
			t.Fatal(err)
		}
		server.StartConnection(c)
		k := &conn{tap: &lisafsTap{name: name, server: relayServer, out: out}, done: make(chan struct{})}
		go k.tap.relay(relayClient, k.done)
		client, rootIno, hostFD, err := lisafs.NewClient(clientSock)
		out("res mount-%s %s %v", name, errText(err), closeHost(hostFD))
		if err != nil {
			<-k.done
			out("close %s", name)
			return nil
		}
		k.client, k.root = client, rootIno
		return k
	}
	hangUp := func(name string, k *conn) {
		k.client.Close()
		<-k.done
		out("close %s", name)
	}

	ctx := context.Background()
	newFD := func(c *lisafs.Client, id lisafs.FDID) *lisafs.ClientFD {
		f := c.NewFD(id)
		return &f
	}

	// Connection a serves the whole tree with every host access allowed.
	a := connect("a", "/", connCfg{hostUDS: config.HostUDSAll, hostFifo: config.HostFifoOpen, canSetGroups: true})
	ra := a.tap
	rootFD := a.client.NewFD(a.root.ControlFD)
	rootID := a.root.ControlFD

	// Walks.
	fileIno, err := rootFD.Walk(ctx, "file")
	out("res walk %s", errText(err))
	fileID := fileIno.ControlFD
	fileFD := a.client.NewFD(fileID)
	_, err = rootFD.Walk(ctx, "missing")
	out("res walk-missing %s", errText(err))
	status, inodes, err := rootFD.WalkMultiple(ctx, []string{"dir", "sub", "none"})
	out("res walk-multiple %s %d %d", errText(err), status, len(inodes))
	dirID := inodes[0].ControlFD
	subID := inodes[1].ControlFD
	status, inodes, err = rootFD.WalkMultiple(ctx, []string{"lnk", "x"})
	out("res walk-symlink %s %d %d", errText(err), status, len(inodes))
	lnkID := inodes[0].ControlFD
	dangIno, err := rootFD.Walk(ctx, "dangling")
	out("res walk-dangling %s", errText(err))
	fifoIno, err := rootFD.Walk(ctx, "fifo")
	out("res walk-fifo %s", errText(err))
	nullIno, err := rootFD.Walk(ctx, "null")
	out("res walk-null %s", errText(err))
	bigIno, err := rootFD.Walk(ctx, "big")
	out("res walk-big %s", errText(err))
	oneIno, err := rootFD.Walk(ctx, "one")
	out("res walk-one %s", errText(err))
	stats, err := rootFD.WalkStat(ctx, []string{"", "dir", "sub", "none"})
	out("res walk-stat %s %d", errText(err), len(stats))
	stats, err = rootFD.WalkStat(ctx, []string{"lnk", "x"})
	out("res walk-stat-symlink %s %d", errText(err), len(stats))
	stats, err = rootFD.WalkStat(ctx, []string{"file", "x"})
	out("res walk-stat-notdir %s %d", errText(err), len(stats))
	stats, err = newFD(a.client, lnkID).WalkStat(ctx, []string{"", "x"})
	out("res walk-stat-from-symlink %s %d", errText(err), len(stats))
	ra.msg(lisafs.Walk, &lisafs.WalkReq{DirFD: fileID, Path: lisafs.StringArray{"x"}})
	ra.msg(lisafs.Walk, &lisafs.WalkReq{DirFD: rootID, Path: lisafs.StringArray{"file", "x"}})

	// Stat, open, read, and write.
	var st lisafs.Statx
	err = fileFD.StatTo(ctx, &st)
	out("res stat %s %d", errText(err), st.Size)
	openID, openHost, err := fileFD.OpenAt(ctx, unix.O_RDWR)
	out("res open %s %d %v", errText(err), openID, closeHost(openHost))
	openFD := a.client.NewFD(openID)
	buf := make([]byte, 64)
	n, err := openFD.Read(ctx, buf, 2)
	out("res read %s %d %s", errText(err), n, hex.EncodeToString(buf[:n]))
	n, err = openFD.Write(ctx, []byte("HELLO"), 3)
	out("res write %s %d", errText(err), n)
	n, err = openFD.Read(ctx, buf[:10], 0)
	out("res read2 %s %d %s", errText(err), n, hex.EncodeToString(buf[:n]))
	ra.msg(lisafs.FStat, &lisafs.StatReq{FD: openID})
	ra.open(rootID, unix.O_RDWR)
	ra.open(rootID, unix.O_WRONLY)
	ra.open(dangIno.ControlFD, unix.O_RDONLY)
	ra.open(lnkID, unix.O_RDONLY)
	wronly := ra.open(fileID, unix.O_WRONLY)
	ra.msg(lisafs.PRead, &lisafs.PReadReq{FD: wronly, Count: 4})
	rdonly := ra.open(fileID, unix.O_RDONLY)
	ra.msg(lisafs.PWrite, &lisafs.PWriteReq{FD: rdonly, Offset: 0, NumBytes: 2, Buf: []byte("zz")})
	bigOpen := ra.open(bigIno.ControlFD, unix.O_RDONLY)
	ra.msg(lisafs.PRead, &lisafs.PReadReq{FD: bigOpen, Count: 4096})
	ra.msg(lisafs.PRead, &lisafs.PReadReq{FD: bigOpen, Count: 4096, Offset: 8000})
	ra.msg(lisafs.PRead, &lisafs.PReadReq{FD: bigOpen, Count: 16, Offset: 9000})
	fifoOpen := ra.open(fifoIno.ControlFD, unix.O_RDWR)
	ra.msg(lisafs.PRead, &lisafs.PReadReq{FD: fifoOpen, Count: 16})
	ra.open(nullIno.ControlFD, unix.O_RDONLY)

	// Creation.
	newIno, newID, newHost, err := rootFD.OpenCreateAt(ctx, "new", unix.O_RDWR, 0o644, lisafs.NoUID, lisafs.NoGID)
	out("res create %s %d %v", errText(err), newID, closeHost(newHost))
	_, _, _, err = rootFD.OpenCreateAt(ctx, "new", unix.O_RDWR, 0o644, lisafs.NoUID, lisafs.NoGID)
	out("res create-again %s", errText(err))
	_, _, _, err = rootFD.OpenCreateAt(ctx, "owned", unix.O_WRONLY, 0o640, 5, 6)
	out("res create-owned %s", errText(err))
	_, _, _, err = fileFD.OpenCreateAt(ctx, "x", unix.O_RDWR, 0o644, lisafs.NoUID, lisafs.NoGID)
	out("res create-notdir %s", errText(err))
	_, _, _, err = rootFD.OpenCreateAt(ctx, "bad", unix.O_RDWR|unix.O_DIRECTORY, 0o644, lisafs.NoUID, lisafs.NoGID)
	out("res create-dirflag %s", errText(err))
	d2Ino, err := rootFD.MkdirAt(ctx, "d2", 0o750, 5, 6)
	out("res mkdir %s", errText(err))
	_, err = rootFD.MkdirAt(ctx, "dir", 0o755, lisafs.NoUID, lisafs.NoGID)
	out("res mkdir-exists %s", errText(err))
	lnIno, err := rootFD.SymlinkAt(ctx, "ln", "file", lisafs.NoUID, lisafs.NoGID)
	out("res symlink %s", errText(err))
	_, err = rootFD.SymlinkAt(ctx, "ln", "other", lisafs.NoUID, lisafs.NoGID)
	out("res symlink-exists %s", errText(err))
	_, err = rootFD.SymlinkAt(ctx, "ln2", "file", 7, 8)
	out("res symlink-owned %s", errText(err))
	lnFD := a.client.NewFD(lnIno.ControlFD)
	target, err := lnFD.ReadLinkAt(ctx)
	out("res readlink %s %s", errText(err), target)
	_, err = fileFD.ReadLinkAt(ctx)
	out("res readlink-file %s", errText(err))
	_, err = rootFD.LinkAt(ctx, fileID, "hard")
	out("res link %s", errText(err))
	_, err = rootFD.LinkAt(ctx, dirID, "hard2")
	out("res link-dir %s", errText(err))
	_, err = rootFD.LinkAt(ctx, fileID, "hard")
	out("res link-exists %s", errText(err))
	_, err = newFD(a.client, subID).LinkAt(ctx, lnIno.ControlFD, "lnhard")
	out("res link-symlink %s", errText(err))
	_, err = rootFD.MknodAt(ctx, "reg", linux.S_IFREG|0o600, 3, 4, 0, 0)
	out("res mknod-reg %s", errText(err))
	_, err = rootFD.MknodAt(ctx, "wh", linux.S_IFCHR, lisafs.NoUID, lisafs.NoGID, 0, 0)
	out("res mknod-whiteout %s", errText(err))
	_, err = rootFD.MknodAt(ctx, "chr", linux.S_IFCHR|0o600, lisafs.NoUID, lisafs.NoGID, 3, 1)
	out("res mknod-chr %s", errText(err))
	_, err = rootFD.MknodAt(ctx, "fifo2", linux.S_IFIFO|0o600, lisafs.NoUID, lisafs.NoGID, 0, 0)
	out("res mknod-fifo %s", errText(err))
	_, err = rootFD.MknodAt(ctx, "reg", linux.S_IFREG|0o600, lisafs.NoUID, lisafs.NoGID, 0, 0)
	out("res mknod-exists %s", errText(err))

	// Attributes.
	mask, serr, err := fileFD.SetStat(ctx, &linux.Statx{Mask: linux.STATX_SIZE | linux.STATX_MODE | linux.STATX_MTIME, Size: 7, Mode: 0o600, Mtime: linux.StatxTimestamp{Sec: 42, Nsec: 5}})
	out("res setstat %s %d %s", errText(err), mask, errText(serr))
	mask, serr, err = newFD(a.client, dirID).SetStat(ctx, &linux.Statx{Mask: linux.STATX_UID | linux.STATX_GID | linux.STATX_ATIME, UID: 7, GID: 8, Atime: linux.StatxTimestamp{Sec: 9}})
	out("res setstat-dir %s %d %s", errText(err), mask, errText(serr))
	mask, serr, err = newFD(a.client, dirID).SetStat(ctx, &linux.Statx{Mask: linux.STATX_SIZE, Size: 1})
	out("res setstat-dir-size %s %d %s", errText(err), mask, errText(serr))
	mask, serr, err = lnFD.SetStat(ctx, &linux.Statx{Mask: linux.STATX_MODE | linux.STATX_MTIME | linux.STATX_ATIME, Mode: 0o600, Mtime: linux.StatxTimestamp{Sec: 50}, Atime: linux.StatxTimestamp{Sec: 51}})
	out("res setstat-symlink %s %d %s", errText(err), mask, errText(serr))
	mask, serr, err = lnFD.SetStat(ctx, &linux.Statx{Mask: linux.STATX_UID, UID: 3})
	out("res setstat-symlink-uid %s %d %s", errText(err), mask, errText(serr))
	mask, serr, err = newFD(a.client, fifoIno.ControlFD).SetStat(ctx, &linux.Statx{Mask: linux.STATX_SIZE | linux.STATX_MODE, Size: 3, Mode: 0o640})
	out("res setstat-fifo %s %d %s", errText(err), mask, errText(serr))
	mask, serr, err = newFD(a.client, newIno.ControlFD).SetStat(ctx, &linux.Statx{Mask: linux.STATX_MTIME | linux.STATX_ATIME, Mtime: linux.StatxTimestamp{Sec: 60, Nsec: linux.UTIME_OMIT}, Atime: linux.StatxTimestamp{Sec: 61, Nsec: 7}})
	out("res setstat-new %s %d %s", errText(err), mask, errText(serr))
	ra.msg(lisafs.FStat, &lisafs.StatReq{FD: fileID})
	ra.msg(lisafs.FStat, &lisafs.StatReq{FD: lnIno.ControlFD})
	var sfs lisafs.StatFS
	err = rootFD.StatFSTo(ctx, &sfs)
	out("res statfs %s %d", errText(err), sfs.NameLength)
	out("res allocate %s", errText(openFD.Allocate(ctx, 0, 0, 100)))
	out("res allocate-keep %s", errText(openFD.Allocate(ctx, unix.FALLOC_FL_KEEP_SIZE, 0, 200)))
	out("res allocate-bad %s", errText(openFD.Allocate(ctx, 0xff, 0, 10)))
	ra.msg(lisafs.FStat, &lisafs.StatReq{FD: openID})

	// Directory listings.
	dirOpenID, dirHost, err := rootFD.OpenAt(ctx, unix.O_RDONLY)
	out("res open-dir %s %d %v", errText(err), dirOpenID, closeHost(dirHost))
	dirOpenFD := a.client.NewFD(dirOpenID)
	for _, count := range []int32{8192, 8192, -8192} {
		dirents, err := dirOpenFD.Getdents64(ctx, count)
		out("res getdents %d %s %d", count, errText(err), len(dirents))
	}
	oneOpen, _, err := newFD(a.client, oneIno.ControlFD).OpenAt(ctx, unix.O_RDONLY)
	out("res open-one %s", errText(err))
	for _, count := range []int32{10, 24, 24, -24, 100} {
		dirents, err := newFD(a.client, oneOpen).Getdents64(ctx, count)
		out("res getdents-one %d %s %d", count, errText(err), len(dirents))
	}
	ra.msg(lisafs.Getdents64, &lisafs.Getdents64Req{DirFD: openID, Count: 100})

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
	_, err = lnFD.GetXattr(ctx, "user.x", 0)
	out("res getxattr-symlink %s", errText(err))
	out("res setxattr-symlink %s", errText(lnFD.SetXattr(ctx, "user.x", "y", 0)))
	out("res setxattr-symlink-trusted %s", errText(lnFD.SetXattr(ctx, "trusted.t", "tv", 0)))
	names, err := lnFD.ListXattr(ctx, 0)
	out("res listxattr-symlink %s %s", errText(err), strings.Join(names, ","))
	v, err := lnFD.GetXattr(ctx, "trusted.t", 0)
	out("res getxattr-symlink-trusted %s %s", errText(err), v)
	out("res removexattr-symlink %s", errText(lnFD.RemoveXattr(ctx, "trusted.t")))
	out("res setxattr-dir %s", errText(newFD(a.client, dirID).SetXattr(ctx, "user.dx", "1", 0)))
	ra.msg(lisafs.FGetXattr, &lisafs.FGetXattrReq{FD: fileID, Name: "user.b", BufSize: 0xffffffff})

	// Sockets.
	sockIno, bound, err := rootFD.BindAt(ctx, unix.SOCK_STREAM, "sock", 0o755, lisafs.NoUID, lisafs.NoGID)
	out("res bind %s %v", errText(err), bound != nil && bound.NotificationFD() >= 0)
	_, _, err = rootFD.BindAt(ctx, unix.SOCK_STREAM, "sock", 0o755, lisafs.NoUID, lisafs.NoGID)
	out("res bind-again %s", errText(err))
	_, _, err = rootFD.BindAt(ctx, unix.SOCK_STREAM, strings.Repeat("s", 120), 0o755, lisafs.NoUID, lisafs.NoGID)
	out("res bind-long %s", errText(err))
	_, _, err = rootFD.BindAt(ctx, unix.SOCK_RAW, "sockraw", 0o755, lisafs.NoUID, lisafs.NoGID)
	out("res bind-raw %s", errText(err))
	dgIno, dgBound, err := rootFD.BindAt(ctx, unix.SOCK_DGRAM, "dgram", 0o777, 9, 10)
	out("res bind-dgram %s", errText(err))
	_, err = bound.Accept(ctx)
	out("res accept-early %s", errText(err))
	out("res listen %s", errText(bound.Listen(ctx, 5)))
	sockFD := a.client.NewFD(sockIno.ControlFD)
	fd, err := sockFD.Connect(ctx, unix.SOCK_STREAM, lisafs.NoUID, lisafs.NoGID, nil)
	out("res connect %s %v", errText(err), closeHost(fd))
	fd, err = bound.Accept(ctx)
	out("res accept %s %v", errText(err), closeHost(fd))
	fd, err = sockFD.Connect(ctx, unix.SOCK_DGRAM, lisafs.NoUID, lisafs.NoGID, nil)
	out("res connect-dgram %s %v", errText(err), closeHost(fd))
	fd, err = sockFD.Connect(ctx, unix.SOCK_RAW, lisafs.NoUID, lisafs.NoGID, nil)
	out("res connect-raw %s %v", errText(err), closeHost(fd))
	fd, err = sockFD.Connect(ctx, unix.SOCK_STREAM, 5, 6, nil)
	out("res connect-creds %s %v", errText(err), closeHost(fd))
	fd, err = sockFD.Connect(ctx, unix.SOCK_STREAM, 0, 0, []lisafs.GID{0})
	out("res connect-groups-same %s %v", errText(err), closeHost(fd))
	fd, err = sockFD.Connect(ctx, unix.SOCK_STREAM, 0, 0, []lisafs.GID{1, 2, 3})
	out("res connect-groups %s %v", errText(err), closeHost(fd))
	fd, err = sockFD.Connect(ctx, unix.SOCK_STREAM, 5, 6, []lisafs.GID{1, 2})
	out("res connect-groups-creds %s %v", errText(err), closeHost(fd))
	fd, err = newFD(a.client, dgIno.ControlFD).Connect(ctx, unix.SOCK_DGRAM, 5, 6, nil)
	out("res connect-dgram-creds %s %v", errText(err), closeHost(fd))
	fd, err = fileFD.Connect(ctx, unix.SOCK_STREAM, lisafs.NoUID, lisafs.NoGID, nil)
	out("res connect-file %s %v", errText(err), closeHost(fd))
	ra.open(sockIno.ControlFD, unix.O_RDONLY)
	mask, serr, err = sockFD.SetStat(ctx, &linux.Statx{Mask: linux.STATX_MODE, Mode: 0o700})
	out("res setstat-sock %s %d %s", errText(err), mask, errText(serr))
	_, err = sockFD.GetXattr(ctx, "user.x", 0)
	out("res getxattr-sock %s", errText(err))

	// Connection b serves the whole tree read-only with no host access and
	// virtual inode numbers, and donates its mount point.
	b := connect("b", "/", connCfg{readonly: true, inodes: config.InodeNumbersVirtual, donate: true})
	bRoot := b.client.NewFD(b.root.ControlFD)
	bOpen, bHost, err := bRoot.OpenAt(ctx, unix.O_RDONLY)
	out("res b-open-root %s %v", errText(err), closeHost(bHost))
	dirents, err := newFD(b.client, bOpen).Getdents64(ctx, 8192)
	out("res b-getdents %s %d", errText(err), len(dirents))
	for _, name := range []string{"fifo", "sock", "null"} {
		ino, err := bRoot.Walk(ctx, name)
		out("res b-walk %s %s", name, errText(err))
		_, _, err = newFD(b.client, ino.ControlFD).OpenAt(ctx, unix.O_RDONLY|unix.O_NONBLOCK)
		out("res b-open %s %s", name, errText(err))
	}
	bSock, err := bRoot.Walk(ctx, "sock")
	out("res b-walk-sock %s", errText(err))
	fd, err = newFD(b.client, bSock.ControlFD).Connect(ctx, unix.SOCK_STREAM, lisafs.NoUID, lisafs.NoGID, nil)
	out("res b-connect %s %v", errText(err), closeHost(fd))
	fd, err = newFD(b.client, bSock.ControlFD).Connect(ctx, unix.SOCK_STREAM, 0, 0, nil)
	out("res b-connect-creds %s %v", errText(err), closeHost(fd))
	_, err = bRoot.MkdirAt(ctx, "m", 0o755, lisafs.NoUID, lisafs.NoGID)
	out("res b-mkdir %s", errText(err))
	hangUp("b", b)

	// Connection c serves one file and rejects directory roots.
	c := connect("c", "/file", connCfg{donate: true, reject: true})
	cOpen, cHost, err := newFD(c.client, c.root.ControlFD).OpenAt(ctx, unix.O_RDONLY)
	out("res c-open %s %d %v", errText(err), cOpen, closeHost(cHost))
	hangUp("c", c)
	connect("d", "/dir", connCfg{reject: true})
	connect("e", "/lnk", connCfg{reject: true})
	connect("f", "/missing", connCfg{})
	if g := connect("g", "/lnk", connCfg{}); g != nil {
		hangUp("g", g)
	}

	// Removal and renames.
	out("res unlink %s", errText(rootFD.UnlinkAt(ctx, "hard", 0)))
	out("res unlink-missing %s", errText(rootFD.UnlinkAt(ctx, "hard", 0)))
	out("res unlink-dir %s", errText(rootFD.UnlinkAt(ctx, "dir", 0)))
	out("res rmdir-notempty %s", errText(rootFD.UnlinkAt(ctx, "dir", unix.AT_REMOVEDIR)))
	out("res rmdir-file %s", errText(rootFD.UnlinkAt(ctx, "file", unix.AT_REMOVEDIR)))
	out("res rename %s", errText(rootFD.RenameAt(ctx, "new", rootID, "new2", 0)))
	out("res rename-missing %s", errText(rootFD.RenameAt(ctx, "new", rootID, "new3", 0)))
	out("res rename-noreplace %s", errText(rootFD.RenameAt(ctx, "new2", rootID, "file", linux.RENAME_NOREPLACE)))
	out("res rename-exchange %s", errText(rootFD.RenameAt(ctx, "fifo", rootID, "ln", linux.RENAME_EXCHANGE)))
	out("res rename-into-self %s", errText(rootFD.RenameAt(ctx, "dir", subID, "loop", 0)))
	out("res rename-over %s", errText(rootFD.RenameAt(ctx, "new2", dirID, "f2", 0)))
	out("res rename-dir-over-file %s", errText(rootFD.RenameAt(ctx, "one", rootID, "reg", 0)))
	target, err = lnFD.ReadLinkAt(ctx)
	out("res readlink-after %s %s", errText(err), target)
	stats, err = rootFD.WalkStat(ctx, []string{"dir", "f2"})
	out("res walk-stat-after %s %d", errText(err), len(stats))

	d2FD := a.client.NewFD(d2Ino.ControlFD)
	out("res unlink-d2 %s", errText(rootFD.UnlinkAt(ctx, "d2", unix.AT_REMOVEDIR)))
	_, err = d2FD.MkdirAt(ctx, "t", 0o700, lisafs.NoUID, lisafs.NoGID)
	out("res mkdir-deleted %s", errText(err))
	mask, serr, err = d2FD.SetStat(ctx, &linux.Statx{Mask: linux.STATX_MODE, Mode: 0o700})
	out("res setstat-deleted %s %d %s", errText(err), mask, errText(serr))
	ra.msg(lisafs.FStat, &lisafs.StatReq{FD: d2Ino.ControlFD})

	// Final syncs and closes.
	out("res sync %s", errText(openFD.Sync(ctx)))
	out("res flush %s", errText(openFD.Flush(ctx)))
	out("res syncfds %s", errText(a.client.SyncFDs(ctx, []lisafs.FDID{openID, newID, bigOpen, dirOpenID})))
	for _, id := range []lisafs.FDID{openID, newID, dirOpenID, lnIno.ControlFD, fileID, dirID, lnkID, wronly, rdonly, bigOpen, fifoOpen} {
		a.client.CloseFD(ctx, id, false)
	}
	out("res flushcloses %s", errText(a.client.FlushCloses(ctx)))
	bound.Close(ctx)
	dgBound.Close(ctx)
	hangUp("a", a)
	server.Wait()
	server.Destroy()
	if err := os.WriteFile(filepath.Join(dir, "server.txt"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}
